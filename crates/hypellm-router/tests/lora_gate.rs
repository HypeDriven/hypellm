//! The LoRA serving gate, end to end: real HTTP in, a stub gate on a real
//! Unix socket, and two fake upstreams — one serving the base model, one the
//! adapter — so where a request lands is visible from outside.
//!
//! The properties:
//!
//! - an adapter is served only when the gate named it for that request;
//! - an explicit adapter alias is refused, never served the base model, when
//!   the gate denies it or cannot decide;
//! - an auto alias is served the base model when the gate denies or fails;
//! - a conversation the adapter served is not kept on it once the gate stops
//!   naming it, though affinity points there;
//! - the caller's delegated token reaches the gate, byte for byte, and no
//!   upstream;
//! - the gate is not asked about an alias the caller cannot see;
//! - an explicit adapter alias is listed nowhere.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use hypellm_core::time::Clock;
use hypellm_router::routes::InferenceHandler;
use hypellm_router::server::{Server, ServerConfig};
use hypellm_router::testing::{CannedResponse, FakeUpstream, TestRouter, router_with_config};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const TOKEN: &str = "sg-user-token-7f3a";

// -- Stub gate ---------------------------------------------------------------

/// What the stub saw: one request head and token per connection.
#[derive(Debug, Clone)]
struct Asked {
    head: String,
    token: Vec<u8>,
}

/// A gate on a real socket that answers every connection with whatever the
/// current reply is, and records what it was asked.
struct StubGate {
    path: std::path::PathBuf,
    reply: Arc<Mutex<String>>,
    asked: Arc<Mutex<Vec<Asked>>>,
    dir: std::path::PathBuf,
}

impl StubGate {
    fn start(reply: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hypellm-gate-it-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("gate.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let reply = Arc::new(Mutex::new(reply.to_owned()));
        let asked = Arc::new(Mutex::new(Vec::new()));
        let (thread_reply, thread_asked) = (Arc::clone(&reply), Arc::clone(&asked));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut head = String::new();
                if reader.read_line(&mut head).unwrap_or(0) == 0 {
                    continue;
                }
                let head = head.trim_end().to_owned();
                let length: usize = head.rsplit(' ').next().unwrap().parse().unwrap();
                let mut token = vec![0u8; length];
                reader.read_exact(&mut token).unwrap();
                thread_asked.lock().unwrap().push(Asked { head, token });
                let reply = thread_reply.lock().unwrap().clone();
                if !reply.is_empty() {
                    let _ = stream.write_all(reply.as_bytes());
                }
            }
        });
        Self { path, reply, asked, dir }
    }

    fn answer(&self, reply: &str) {
        *self.reply.lock().unwrap() = reply.to_owned();
    }

    fn asked(&self) -> Vec<Asked> {
        self.asked.lock().unwrap().clone()
    }
}

impl Drop for StubGate {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

// -- Router and HTTP ---------------------------------------------------------

struct Harness {
    address: SocketAddr,
    shutdown: hypellm_router::server::ShutdownHandle,
    thread: Option<std::thread::JoinHandle<()>>,
    router: TestRouter,
    base: FakeUpstream,
    adapter: FakeUpstream,
    gate: StubGate,
}

impl Harness {
    /// `extra` is appended to the configuration: grants and aliases.
    fn start(socket: Option<&str>, extra: &str) -> Self {
        Self::start_with(socket, "", Duration::ZERO, extra)
    }

    /// With settings appended and the adapter upstream answering after
    /// `adapter_delay`.
    fn start_with(socket: Option<&str>, settings: &str, adapter_delay: Duration, extra: &str) -> Self {
        let gate = StubGate::start("");
        let socket = socket.map_or_else(|| gate.path.display().to_string(), str::to_owned);
        let responses = |delay: Duration| (0..64).map(|_| ok().after(delay)).collect::<Vec<_>>();
        let base = FakeUpstream::start_sequence(responses(Duration::ZERO));
        let adapter = FakeUpstream::start_sequence(responses(adapter_delay));
        let config = format!(
            "\
settings default_deadline_ms=5000 retry_budget_ms=5000 max_attempts=3 lora_gate_socket={socket} \
lora_gate_timeout_ms=500 {settings}
tenant id=acme
provider id=pa family=openai scheme=http host=127.0.0.1 port={} base_path=/v1 egress=local
provider id=pb family=openai scheme=http host=127.0.0.1 port={} base_path=/v1 egress=local
target id=pa:base provider=pa model=m local=true operations=chat context=100000 max_output=8192 concurrency=8
target id=pb:v2 provider=pb model=m-lora-v2 adapter=true local=true operations=chat context=100000 \\
       max_output=8192 concurrency=8
alias id=m gate=auto targets=pa:base,pb:v2
alias id=m-lora-v2 gate=explicit targets=pb:v2
binding id=default scope=tenant:acme model=* prefer=*
{extra}
",
            base.address.port(),
            adapter.address.port()
        );
        let router = router_with_config(&base, &config);
        let clock: Arc<dyn Clock> = Arc::clone(&router.state.clock);
        let server = Server::bind("127.0.0.1:0", ServerConfig::inference(), clock).expect("bind");
        let address = server.local_addr().expect("address");
        let shutdown = server.shutdown_handle();
        let handler = Arc::new(InferenceHandler::new(Arc::clone(&router.state)));
        let thread = std::thread::spawn(move || {
            let _ = server.serve(handler);
        });
        Self {
            address,
            shutdown,
            thread: Some(thread),
            router,
            base,
            adapter,
            gate,
        }
    }

    fn granted() -> Self {
        Self::start(None, "grant scope=tenant:acme model=* allow=true")
    }

    fn chat(&self, model: &str, headers: &str) -> Response {
        let body = format!(r#"{{"model":"{model}","messages":[{{"role":"user","content":"hi"}}]}}"#);
        self.send("POST", "/v1/chat/completions", &body, headers)
    }

    fn send(&self, method: &str, path: &str, body: &str, headers: &str) -> Response {
        let mut stream = TcpStream::connect(self.address).expect("connect");
        stream.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
        let raw = format!(
            "{method} {path} HTTP/1.1\r\nHost: router.test\r\nContent-Type: application/json\r\n\
             Connection: close\r\nAuthorization: Bearer {}\r\n{headers}Content-Length: {}\r\n\r\n{body}",
            self.router.api_key,
            body.len()
        );
        stream.write_all(raw.as_bytes()).expect("write");
        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader.read_line(&mut status_line).expect("status line");
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                break;
            }
        }
        let mut body = String::new();
        let _ = reader.read_to_string(&mut body);
        Response {
            status: status_line.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0),
            body,
        }
    }

    /// Requests each upstream has received so far.
    fn served(&self) -> (usize, usize) {
        (self.base.received().len(), self.adapter.received().len())
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.shutdown.shutdown();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct Response {
    status: u16,
    body: String,
}

impl Response {
    fn code(&self) -> String {
        let json = wire_json::parse_str(&self.body, &wire_json::Limits::DEFAULT)
            .unwrap_or_else(|e| panic!("not JSON ({e}): {}", self.body));
        json.get("error")
            .and_then(|e| e.get("code"))
            .and_then(wire_json::Value::as_str)
            .unwrap_or_default()
            .to_owned()
    }
}

fn ok() -> CannedResponse {
    CannedResponse::json(
        200,
        r#"{"id":"c","model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"x"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#,
    )
}

fn on_behalf() -> String {
    format!("X-SG-On-Behalf-Of: {TOKEN}\r\n")
}

// -- Properties --------------------------------------------------------------

#[test]
fn an_adapter_is_served_only_when_the_gate_names_it() {
    let h = Harness::granted();

    h.gate.answer("ADAPTER a76f m-lora-v2 d1\n");
    assert_eq!(h.chat("m", &on_behalf()).status, 200);
    assert_eq!(h.served(), (0, 1), "the gate named the adapter");

    h.gate.answer("BASE no_eligible_adapter d2\n");
    assert_eq!(h.chat("m", &on_behalf()).status, 200);
    assert_eq!(h.served(), (1, 1), "the gate chose the base model");

    h.gate.answer("DENY missing_key d3\n");
    assert_eq!(h.chat("m", &on_behalf()).status, 200);
    assert_eq!(h.served(), (2, 1), "a denial in auto is the base model");
}

#[test]
fn an_explicit_adapter_alias_is_refused_never_served_the_base_model() {
    let h = Harness::granted();

    h.gate.answer("DENY missing_key d1\n");
    let denied = h.chat("m-lora-v2", &on_behalf());
    assert_eq!((denied.status, denied.code().as_str()), (403, "adapter_not_authorized"));

    h.gate.answer("DENY adapter_retired d2\n");
    let retired = h.chat("m-lora-v2", &on_behalf());
    assert_eq!((retired.status, retired.code().as_str()), (403, "adapter_retired"));

    // The gate substitutes the base model for the named arm: a violation.
    h.gate.answer("BASE no_eligible_adapter d3\n");
    let substituted = h.chat("m-lora-v2", &on_behalf());
    assert_eq!((substituted.status, substituted.code().as_str()), (503, "adapter_gate_unavailable"));

    // The gate says nothing at all.
    h.gate.answer("");
    let silent = h.chat("m-lora-v2", &on_behalf());
    assert_eq!((silent.status, silent.code().as_str()), (503, "adapter_gate_unavailable"));

    assert_eq!(h.served(), (0, 0), "nothing reached either upstream");

    h.gate.answer("ADAPTER a76f m-lora-v2 d4\n");
    assert_eq!(h.chat("m-lora-v2", &on_behalf()).status, 200);
    assert_eq!(h.served(), (0, 1));
}

#[test]
fn an_unreachable_gate_serves_no_adapter() {
    let h = Harness::start(
        Some("/nonexistent/hypellm-lora-gate.sock"),
        "grant scope=tenant:acme model=* allow=true",
    );
    // Auto falls back to the base model by default...
    assert_eq!(h.chat("m", &on_behalf()).status, 200);
    // ...and the explicit arm refuses.
    let refused = h.chat("m-lora-v2", &on_behalf());
    assert_eq!((refused.status, refused.code().as_str()), (503, "adapter_gate_unavailable"));
    assert_eq!(h.served(), (1, 0));
}

#[test]
fn an_adapter_no_target_serves_is_not_substituted() {
    let h = Harness::granted();
    h.gate.answer("ADAPTER a99 m-lora-v9 d1\n");
    let response = h.chat("m", &on_behalf());
    assert_eq!((response.status, response.code().as_str()), (503, "adapter_not_routable"));
    assert_eq!(h.served(), (0, 0));
}

#[test]
fn a_revoked_conversation_leaves_the_adapter_though_affinity_points_there() {
    let h = Harness::granted();
    let conversation = r#""hypellm_routing":{"conversation_id":"conv-1"},"#;
    let body = format!(
        r#"{{{conversation}"model":"m","messages":[{{"role":"user","content":"hi"}}]}}"#
    );
    h.gate.answer("ADAPTER a76f m-lora-v2 d1\n");
    for _ in 0..3 {
        assert_eq!(h.send("POST", "/v1/chat/completions", &body, &on_behalf()).status, 200);
    }
    assert_eq!(h.served(), (0, 3), "the conversation settled on the adapter");

    // Revoked: the gate stops naming the adapter. The next turn of the same
    // conversation goes to the base model.
    h.gate.answer("DENY missing_key d2\n");
    assert_eq!(h.send("POST", "/v1/chat/completions", &body, &on_behalf()).status, 200);
    assert_eq!(h.served(), (1, 3));
}

#[test]
fn the_token_reaches_the_gate_and_no_upstream() {
    let h = Harness::granted();
    h.gate.answer("ADAPTER a76f m-lora-v2 d1\n");
    assert_eq!(h.chat("m", &on_behalf()).status, 200);
    h.gate.answer("BASE no_eligible_adapter d2\n");
    assert_eq!(h.chat("m", &on_behalf()).status, 200);

    let asked = h.gate.asked();
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[0].head, format!("GATE svc:test m auto {}", TOKEN.len()));
    assert_eq!(asked[0].token, TOKEN.as_bytes());

    for received in h.base.received().iter().chain(h.adapter.received().iter()) {
        let text = String::from_utf8_lossy(received).to_ascii_lowercase();
        assert!(!text.contains(&TOKEN.to_ascii_lowercase()), "token upstream: {text}");
        assert!(!text.contains("x-sg-on-behalf-of"), "header upstream: {text}");
    }
    // The explicit arm asks for its adapter by served name, and a caller with
    // no token is asked about with an empty one.
    h.gate.answer("DENY no_token d3\n");
    assert_eq!(h.chat("m-lora-v2", "").status, 403);
    assert_eq!(h.gate.asked()[2].head, "GATE svc:test m-lora-v2 adapter:m-lora-v2 0");
}

#[test]
fn a_repeated_or_oversized_token_is_refused_before_the_gate_is_asked() {
    let h = Harness::granted();
    h.gate.answer("ADAPTER a76f m-lora-v2 d1\n");
    let twice = format!("{}{}", on_behalf(), on_behalf());
    assert_eq!(h.chat("m", &twice).status, 400);
    let huge = format!("X-SG-On-Behalf-Of: {}\r\n", "t".repeat(4097));
    assert_eq!(h.chat("m", &huge).status, 400);
    assert!(h.gate.asked().is_empty());
    assert_eq!(h.served(), (0, 0));
}

#[test]
fn the_gate_is_not_asked_about_an_alias_the_caller_cannot_see() {
    // Granted the base alias only.
    let h = Harness::start(None, "grant scope=tenant:acme model=m allow=true");
    h.gate.answer("ADAPTER a76f m-lora-v2 d1\n");
    assert_eq!(h.chat("m-lora-v2", &on_behalf()).status, 404);
    assert!(h.gate.asked().is_empty(), "the gate learned nothing");
}

#[test]
fn an_explicit_adapter_alias_is_listed_nowhere() {
    let h = Harness::granted();
    for path in ["/v1/models", "/v1/model-availability"] {
        let listed = h.send("GET", path, "", "");
        assert_eq!(listed.status, 200, "{path}");
        assert!(listed.body.contains(r#""m""#), "{path}: {}", listed.body);
        assert!(!listed.body.contains("m-lora-v2"), "{path}: {}", listed.body);
    }
    assert!(h.gate.asked().is_empty(), "a listing asks no gate");
}

#[test]
fn an_adapter_answer_is_bounded_by_the_gate_ceiling_not_only_the_deadline() {
    let grant = "grant scope=tenant:acme model=* allow=true";
    // Within the request deadline (5 s), beyond the gate's ceiling.
    let bounded = Harness::start_with(None, "lora_gate_max_stream_ms=100", Duration::from_millis(600), grant);
    bounded.gate.answer("ADAPTER a76f m-lora-v2 d1\n");
    let cut = bounded.chat("m-lora-v2", &on_behalf());
    assert_eq!((cut.status, cut.code().as_str()), (504, "deadline_exceeded"), "{}", cut.body);

    // The same answer with the default ceiling is served: the bound is the
    // ceiling, not the delay.
    let unbounded = Harness::start_with(None, "", Duration::from_millis(600), grant);
    unbounded.gate.answer("ADAPTER a76f m-lora-v2 d1\n");
    assert_eq!(unbounded.chat("m-lora-v2", &on_behalf()).status, 200);
}

#[test]
fn a_gate_refusal_never_enters_recovery_wait_or_becomes_no_eligible_target() {
    use hypellm_core::ids::TargetId;

    let gate = StubGate::start("");
    let socket = gate.path.display().to_string();
    let base = FakeUpstream::start_sequence((0..16).map(|_| ok()).collect());
    let adapter = FakeUpstream::start_sequence((0..16).map(|_| ok()).collect());
    // Two targets per alias with recovery_wait_ms > 0; one is marked probe-unreachable
    // while the other stays healthy so routing passes to the gate with an unreachable
    // target already recorded in `trace.exclusions`.
    let config = format!(
        "\
settings default_deadline_ms=1500 retry_budget_ms=1500 max_attempts=3 lora_gate_socket={socket} \
lora_gate_timeout_ms=500
tenant id=acme
provider id=pa family=openai scheme=http host=127.0.0.1 port={} base_path=/v1 egress=local recovery_wait_ms=30000
provider id=pb family=openai scheme=http host=127.0.0.1 port={} base_path=/v1 egress=local recovery_wait_ms=30000
target id=pa:base provider=pa model=m local=true operations=chat context=100000 max_output=8192 concurrency=8
target id=pb:base provider=pb model=m local=true operations=chat context=100000 max_output=8192 concurrency=8
target id=pa:v2 provider=pa model=m-lora-v2 adapter=true local=true operations=chat context=100000 max_output=8192 concurrency=8
target id=pb:v2 provider=pb model=m-lora-v2 adapter=true local=true operations=chat context=100000 max_output=8192 concurrency=8
alias id=m gate=auto targets=pa:base,pb:base,pa:v2,pb:v2
alias id=m-lora-v2 gate=explicit targets=pa:v2,pb:v2
binding id=default scope=tenant:acme model=* prefer=*
grant scope=tenant:acme model=* allow=true
",
        base.address.port(),
        adapter.address.port()
    );
    let router = router_with_config(&base, &config);
    for down in ["pa:base", "pa:v2"] {
        let id = TargetId::new(down).unwrap();
        for _ in 0..3 {
            router.state.health.record_probe(&id, false);
        }
    }
    let clock: Arc<dyn Clock> = Arc::clone(&router.state.clock);
    let server = Server::bind("127.0.0.1:0", ServerConfig::inference(), clock).expect("bind");
    let address = server.local_addr().expect("address");
    let shutdown = server.shutdown_handle();
    let handler = Arc::new(InferenceHandler::new(Arc::clone(&router.state)));
    let thread = std::thread::spawn(move || {
        let _ = server.serve(handler);
    });
    let h = Harness {
        address,
        shutdown,
        thread: Some(thread),
        router,
        base,
        adapter,
        gate,
    };

    let no_recovery = format!("{}X-HypeLLM-Recovery-Wait: 0\r\n", on_behalf());
    let cases = [
        ("m-lora-v2", "DENY missing_key d1\n", 403, "adapter_not_authorized"),
        ("m-lora-v2", "DENY adapter_retired d2\n", 403, "adapter_retired"),
        ("m-lora-v2", "", 503, "adapter_gate_unavailable"),
        ("m", "ADAPTER a99 m-lora-v9 d3\n", 503, "adapter_not_routable"),
    ];
    let mut expected_asks = 0usize;
    for (model, reply, status, code) in cases {
        h.gate.answer(reply);
        for headers in [&no_recovery, &on_behalf()] {
            let response = h.chat(model, headers);
            expected_asks += 1;
            assert_eq!(
                (response.status, response.code().as_str()),
                (status, code),
                "model={model} reply={reply:?} headers={headers:?} body={}",
                response.body
            );
            assert_eq!(
                h.gate.asked().len(),
                expected_asks,
                "gate must be consulted once, never looped in recovery wait (model={model}, reply={reply:?})"
            );
        }
    }
    assert_eq!(h.served(), (0, 0));
}

#[test]
fn a_credential_probe_never_hits_an_adapter_target() {
    use hypellm_admin_api::CredentialSink as _;
    use hypellm_core::ids::CredentialRef;
    use hypellm_router::state::CredentialSinkAdapter;

    let gate = StubGate::start("DENY never_asked d0\n");
    let socket = gate.path.display().to_string();
    let upstream = FakeUpstream::start_sequence((0..8).map(|_| ok()).collect());
    // `p:a-lora` sorts alphabetically before `p:z-base` at the same cost class;
    // the credential probe must still pick `p:z-base` and never invoke the adapter.
    // `q` has only an adapter target, so probing `cred_q` must return None rather
    // than bypassing the gate.
    let config = format!(
        "\
settings default_deadline_ms=5000 retry_budget_ms=5000 lora_gate_socket={socket}
tenant id=acme
credential id=cred_p
credential id=cred_q
provider id=p family=openai scheme=http host=127.0.0.1 port={} base_path=/v1 egress=local credential=cred_p
provider id=q family=openai scheme=http host=127.0.0.1 port={} base_path=/v1 egress=local credential=cred_q
target id=p:a-lora provider=p model=m-lora-v2 adapter=true local=true operations=chat context=100000 max_output=8192 cost=1
target id=p:z-base provider=p model=m local=true operations=chat context=100000 max_output=8192 cost=1
target id=q:a-lora provider=q model=m-lora-v2 adapter=true local=true operations=chat context=100000 max_output=8192 cost=1
alias id=m gate=auto targets=p:z-base,p:a-lora,q:a-lora
binding id=default scope=tenant:acme model=* prefer=*
grant scope=tenant:acme model=* allow=true
",
        upstream.address.port(),
        upstream.address.port()
    );
    let router = router_with_config(&upstream, &config);
    let cred_p = CredentialRef::new("cred_p").unwrap();
    let cred_q = CredentialRef::new("cred_q").unwrap();
    router.state.credentials.set(&cred_p, b"sk-p".to_vec());
    router.state.credentials.set(&cred_q, b"sk-q".to_vec());

    let sink = CredentialSinkAdapter::new(Arc::clone(&router.state));
    let outcome_p = sink.probe(&cred_p).expect("base target on p is probeable");
    assert_eq!(outcome_p.target, "p:z-base");
    assert!(outcome_p.ok);
    let received = upstream.received();
    assert_eq!(received.len(), 1);
    let sent = String::from_utf8_lossy(&received[0]);
    assert!(!sent.contains("m-lora-v2"), "probe sent adapter model upstream: {sent}");

    assert!(
        sink.probe(&cred_q).is_none(),
        "a provider whose only target is an adapter must not be probed without the gate"
    );
    assert_eq!(upstream.received().len(), 1);
    assert!(gate.asked().is_empty());
}
