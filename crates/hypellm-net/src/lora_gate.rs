//! Client of the LoRA serving gate (`lora-gate`).
//!
//! The gate decides, per request, whether a caller may be served a LoRA
//! adapter: it introspects the end user's delegated token, checks SpiceDB and
//! verifies a signed serving set. The router does none of that and holds none
//! of the secrets it takes; it sends one line and reads one line back, the
//! same shape as the identity verifier (`crate::helper`).
//!
//! ```text
//! → GATE <principal> <alias> <mode> <token-length>\n<token bytes>
//!       mode = auto | adapter:<served-name>
//! ← ADAPTER <adapter-id> <served-name> <decision-id>\n
//! ← BASE <reason> <decision-id>\n          (auto only)
//! ← DENY <reason> <decision-id>\n
//! ← ERR <code>\n
//! ```
//!
//! One fresh connection per request, nothing pipelined, and every failure of
//! the exchange is [`GateError`] — which a caller must treat as "no adapter".
//! Nothing here can produce a [`GateReply::Adapter`] the gate did not send.

use core::fmt;
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

/// The longest delegated token the router forwards. A larger
/// `X-SG-On-Behalf-Of` is refused before the gate is asked.
pub const MAX_TOKEN_BYTES: usize = 4096;

/// The longest reply line, newline included.
pub const MAX_REPLY_BYTES: usize = 512;

/// The longest identifier the router sends or accepts in a field.
const MAX_FIELD_BYTES: usize = 128;

/// What the gate decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateReply {
    /// Serve this adapter, and only this one.
    Adapter {
        /// The gate's identifier for the adapter.
        adapter_id: String,
        /// The upstream model name it is served under; a target must declare
        /// exactly this model to carry the request.
        served_name: String,
        /// The gate's audit identifier for this decision.
        decision_id: String,
    },
    /// Serve the base model (an `auto` alias only).
    Base {
        /// Why no adapter, from a closed vocabulary the gate owns.
        reason: String,
        /// The gate's audit identifier for this decision.
        decision_id: String,
    },
    /// Serve nothing: the caller is not entitled to what it asked for.
    Deny {
        /// Why, from a closed vocabulary the gate owns.
        reason: String,
        /// The gate's audit identifier for this decision.
        decision_id: String,
    },
}

/// Why the exchange did not produce a decision.
#[derive(Debug)]
pub enum GateError {
    /// The socket could not be reached or the exchange timed out.
    Unavailable(io::Error),
    /// The gate answered `ERR`.
    Refused {
        /// The gate's code, bounded and narrowed to an identifier alphabet.
        code: String,
    },
    /// The reply did not match the protocol.
    ProtocolViolation,
    /// The reply line exceeded [`MAX_REPLY_BYTES`].
    ReplyTooLarge,
    /// The request could not be framed: a field outside the identifier
    /// alphabet, or a token over [`MAX_TOKEN_BYTES`]. Nothing was sent.
    InvalidRequest,
}

impl GateError {
    /// Stable code, for logs and metrics.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Unavailable(_) => "gate_unavailable",
            Self::Refused { .. } => "gate_refused",
            Self::ProtocolViolation => "gate_protocol_violation",
            Self::ReplyTooLarge => "gate_reply_too_large",
            Self::InvalidRequest => "gate_invalid_request",
        }
    }
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(e) => write!(f, "LoRA gate unavailable: {e}"),
            Self::Refused { code } => write!(f, "LoRA gate could not decide: {code}"),
            Self::ProtocolViolation => f.write_str("LoRA gate reply violated the protocol"),
            Self::ReplyTooLarge => f.write_str("LoRA gate reply exceeded the permitted size"),
            Self::InvalidRequest => f.write_str("LoRA gate request could not be framed"),
        }
    }
}

impl std::error::Error for GateError {}

/// The request mode: automatic selection, or one named adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateMode<'a> {
    /// `auto`.
    Auto,
    /// `adapter:<served-name>`.
    Adapter(&'a str),
}

/// A client of the gate at one socket path.
#[derive(Debug, Clone)]
pub struct GateClient {
    socket_path: String,
    timeout: Duration,
}

impl GateClient {
    /// A client for the gate at `socket_path`; `timeout` bounds the whole
    /// exchange, connect to reply.
    #[must_use]
    pub fn new(socket_path: impl Into<String>, timeout: Duration) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout,
        }
    }

    /// The configured socket path.
    #[must_use]
    pub fn socket_path(&self) -> &str {
        &self.socket_path
    }

    /// Ask the gate about one request. `token` is the caller's delegated
    /// token, empty when it sent none; it is written to the socket and
    /// nowhere else.
    ///
    /// # Errors
    ///
    /// Every way the exchange can fail; see [`GateError`].
    pub fn decide(
        &self,
        principal: &str,
        alias: &str,
        mode: GateMode<'_>,
        token: &[u8],
    ) -> Result<GateReply, GateError> {
        let request = frame(principal, alias, mode, token)?;
        let deadline = Instant::now() + self.timeout;
        let stream =
            crate::egress::connect_unix(std::path::Path::new(&self.socket_path), self.timeout)
                .map_err(GateError::Unavailable)?;
        let remaining = remaining(deadline)?;
        stream
            .set_write_timeout(Some(remaining))
            .map_err(GateError::Unavailable)?;
        let mut writer = &stream;
        writer.write_all(&request).map_err(GateError::Unavailable)?;
        writer.flush().map_err(GateError::Unavailable)?;
        let line = read_reply(&stream, deadline)?;
        parse_reply(&line, mode)
    }
}

/// Encode one request, refusing anything that would not be a single
/// well-formed frame.
fn frame(principal: &str, alias: &str, mode: GateMode<'_>, token: &[u8]) -> Result<Vec<u8>, GateError> {
    if !is_field(principal) || !is_field(alias) || token.len() > MAX_TOKEN_BYTES {
        return Err(GateError::InvalidRequest);
    }
    let mode = match mode {
        GateMode::Auto => "auto".to_owned(),
        GateMode::Adapter(name) if is_field(name) => format!("adapter:{name}"),
        GateMode::Adapter(_) => return Err(GateError::InvalidRequest),
    };
    let mut out = format!("GATE {principal} {alias} {mode} {}\n", token.len()).into_bytes();
    out.extend_from_slice(token);
    Ok(out)
}

/// `^[A-Za-z0-9_:.-]{1,128}$`: no space, newline or anything else that could
/// split or extend a frame.
fn is_field(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_FIELD_BYTES
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'.' | b'-'))
}

fn remaining(deadline: Instant) -> Result<Duration, GateError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| GateError::Unavailable(io::Error::from(io::ErrorKind::TimedOut)))
}

/// Read one newline-terminated line, bounded in size and in time. A reply
/// split across reads is assembled; bytes after the newline are a violation,
/// because the protocol has exactly one reply.
fn read_reply(stream: &std::os::unix::net::UnixStream, deadline: Instant) -> Result<String, GateError> {
    let mut line = Vec::with_capacity(64);
    let mut buffer = [0u8; 128];
    let mut reader = stream;
    loop {
        reader
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(GateError::Unavailable)?;
        let read = match reader.read(&mut buffer) {
            Ok(0) => return Err(GateError::ProtocolViolation),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(GateError::Unavailable(e)),
        };
        let chunk = buffer.get(..read).ok_or(GateError::ProtocolViolation)?;
        if line.len().saturating_add(chunk.len()) > MAX_REPLY_BYTES {
            return Err(GateError::ReplyTooLarge);
        }
        line.extend_from_slice(chunk);
        if let Some(end) = line.iter().position(|&b| b == b'\n') {
            if end.saturating_add(1) != line.len() {
                return Err(GateError::ProtocolViolation);
            }
            line.truncate(end);
            return String::from_utf8(line).map_err(|_| GateError::ProtocolViolation);
        }
    }
}

/// Parse one reply line. Every field is checked against the identifier
/// alphabet, so nothing the gate writes reaches a log or a response body
/// unbounded. A `BASE` for an explicit adapter is a violation: the gate may
/// not substitute the base model for an arm the caller named.
fn parse_reply(line: &str, mode: GateMode<'_>) -> Result<GateReply, GateError> {
    let mut parts = line.split(' ');
    let verb = parts.next().ok_or(GateError::ProtocolViolation)?;
    let fields: Vec<&str> = parts.collect();
    if verb == "ERR" {
        let [code] = fields.as_slice() else {
            return Err(GateError::ProtocolViolation);
        };
        return Err(GateError::Refused {
            code: if is_field(code) { (*code).to_owned() } else { "unreadable".to_owned() },
        });
    }
    if !fields.iter().all(|f| is_field(f)) {
        return Err(GateError::ProtocolViolation);
    }
    match (verb, fields.as_slice(), mode) {
        ("ADAPTER", [adapter_id, served_name, decision_id], _) => {
            if let GateMode::Adapter(asked) = mode
                && asked != *served_name
            {
                return Err(GateError::ProtocolViolation);
            }
            Ok(GateReply::Adapter {
                adapter_id: (*adapter_id).to_owned(),
                served_name: (*served_name).to_owned(),
                decision_id: (*decision_id).to_owned(),
            })
        }
        ("BASE", [reason, decision_id], GateMode::Auto) => Ok(GateReply::Base {
            reason: (*reason).to_owned(),
            decision_id: (*decision_id).to_owned(),
        }),
        ("DENY", [reason, decision_id], _) => Ok(GateReply::Deny {
            reason: (*reason).to_owned(),
            decision_id: (*decision_id).to_owned(),
        }),
        _ => Err(GateError::ProtocolViolation),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

    use super::*;
    use std::os::unix::net::UnixListener;

    /// A one-shot gate that records the request and replies with `reply`
    /// written in `chunks` pieces.
    fn stub(reply: Vec<Vec<u8>>) -> (GateClient, std::thread::JoinHandle<Vec<u8>>, tempdir::Dir) {
        let dir = tempdir::Dir::new();
        let path = dir.path().join("gate.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            let mut seen = Vec::new();
            let mut buffer = [0u8; 8192];
            // Read the head line, then exactly the declared token length.
            loop {
                let n = stream.read(&mut buffer).unwrap_or(0);
                if n == 0 {
                    break;
                }
                seen.extend_from_slice(&buffer[..n]);
                if let Some(end) = seen.iter().position(|&b| b == b'\n') {
                    let head = String::from_utf8_lossy(&seen[..end]).to_string();
                    let length: usize = head.rsplit(' ').next().unwrap().parse().unwrap();
                    if seen.len() >= end + 1 + length {
                        break;
                    }
                }
            }
            for chunk in reply {
                stream.write_all(&chunk).unwrap();
                stream.flush().unwrap();
                std::thread::sleep(Duration::from_millis(5));
            }
            seen
        });
        (
            GateClient::new(path.to_string_lossy().to_string(), Duration::from_millis(500)),
            handle,
            dir,
        )
    }

    mod tempdir {
        pub(super) struct Dir(std::path::PathBuf);
        impl Dir {
            pub(super) fn new() -> Self {
                let mut path = std::env::temp_dir();
                let unique = format!(
                    "hypellm-gate-{}-{}",
                    std::process::id(),
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_nanos()
                );
                path.push(unique);
                std::fs::create_dir_all(&path).unwrap();
                Self(path)
            }
            pub(super) fn path(&self) -> &std::path::Path {
                &self.0
            }
        }
        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    #[test]
    fn the_request_is_one_frame_carrying_the_token_and_nothing_else() {
        let (client, handle, _dir) = stub(vec![b"ADAPTER a1 m-lora-v2 d1\n".to_vec()]);
        let reply = client
            .decide("svc:harness", "m", GateMode::Auto, b"tok en\nGATE x")
            .unwrap();
        assert_eq!(
            reply,
            GateReply::Adapter {
                adapter_id: "a1".into(),
                served_name: "m-lora-v2".into(),
                decision_id: "d1".into()
            }
        );
        // A token carrying a newline and a second verb is length-framed, so
        // it cannot become a second request.
        assert_eq!(handle.join().unwrap(), b"GATE svc:harness m auto 13\ntok en\nGATE x".to_vec());
    }

    #[test]
    fn a_reply_split_across_reads_is_assembled() {
        let (client, handle, _dir) = stub(vec![b"DENY no_".to_vec(), b"grant d9\n".to_vec()]);
        let reply = client
            .decide("p", "m-lora-v2", GateMode::Adapter("m-lora-v2"), b"")
            .unwrap();
        assert_eq!(
            reply,
            GateReply::Deny { reason: "no_grant".into(), decision_id: "d9".into() }
        );
        assert_eq!(handle.join().unwrap(), b"GATE p m-lora-v2 adapter:m-lora-v2 0\n".to_vec());
    }

    #[test]
    fn an_oversized_reply_is_never_a_decision() {
        let mut long = b"ADAPTER a1 m-lora-v2 ".to_vec();
        long.extend(std::iter::repeat_n(b'd', MAX_REPLY_BYTES));
        long.push(b'\n');
        let (client, handle, _dir) = stub(vec![long]);
        assert!(matches!(
            client.decide("p", "m", GateMode::Auto, b""),
            Err(GateError::ReplyTooLarge)
        ));
        handle.join().unwrap();
    }

    #[test]
    fn a_missing_socket_or_a_silent_gate_is_unavailable_not_a_decision() {
        let missing = GateClient::new("/nonexistent/hypellm-gate.sock", Duration::from_millis(100));
        assert!(matches!(
            missing.decide("p", "m", GateMode::Auto, b""),
            Err(GateError::Unavailable(_))
        ));
        // Accepts and never answers: the deadline ends the exchange.
        let (client, handle, _dir) = stub(Vec::new());
        let client = GateClient::new(client.socket_path().to_owned(), Duration::from_millis(100));
        assert!(client.decide("p", "m", GateMode::Auto, b"").is_err());
        handle.join().unwrap();
    }

    #[test]
    fn malformed_replies_are_violations() {
        for (reply, mode) in [
            // An adapter other than the one the explicit alias names.
            (&b"ADAPTER a1 m-lora-v3 d1\n"[..], GateMode::Adapter("m-lora-v2")),
            // The base model substituted for a named arm.
            (b"BASE no_grant d1\n", GateMode::Adapter("m-lora-v2")),
            // Missing a field.
            (b"ADAPTER a1 m-lora-v2\n", GateMode::Auto),
            // A field outside the alphabet.
            (b"ADAPTER a1 m/../x d1\n", GateMode::Auto),
            // Two replies.
            (b"BASE r d1\nADAPTER a1 m-lora-v2 d2\n", GateMode::Auto),
            // An unknown verb.
            (b"OK\n", GateMode::Auto),
        ] {
            assert!(parse_or_violation(reply, mode), "{}", String::from_utf8_lossy(reply));
        }
    }

    fn parse_or_violation(reply: &[u8], mode: GateMode<'_>) -> bool {
        let (client, handle, _dir) = stub(vec![reply.to_vec()]);
        let result = client.decide("p", "m", mode, b"");
        handle.join().unwrap();
        matches!(result, Err(GateError::ProtocolViolation))
    }

    #[test]
    fn nothing_unframeable_is_sent() {
        let client = GateClient::new("/nonexistent/x.sock", Duration::from_millis(50));
        for (principal, alias) in [("a b", "m"), ("p", "m\nGATE"), ("", "m")] {
            assert!(matches!(
                client.decide(principal, alias, GateMode::Auto, b""),
                Err(GateError::InvalidRequest)
            ));
        }
        let big = vec![b'x'; MAX_TOKEN_BYTES + 1];
        assert!(matches!(
            client.decide("p", "m", GateMode::Auto, &big),
            Err(GateError::InvalidRequest)
        ));
    }

    #[test]
    fn an_err_code_is_bounded_to_the_identifier_alphabet() {
        let (client, handle, _dir) = stub(vec![b"ERR spicedb<script>\n".to_vec()]);
        match client.decide("p", "m", GateMode::Auto, b"") {
            Err(GateError::Refused { code }) => assert_eq!(code, "unreadable"),
            other => panic!("{other:?}"),
        }
        handle.join().unwrap();
    }
}
