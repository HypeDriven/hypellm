//! The LoRA serving gate, applied to one routing pass.
//!
//! An adapter is served to a caller only when the gate (`lora-gate`, a local
//! helper outside the router) says so for that request. The router's part is
//! narrow and entirely here:
//!
//! 1. For an alias with `gate=`, ask the gate once per pass, after routing has
//!    found the alias servable to this caller at all. An alias the caller may
//!    not see is answered `model_not_found` without the gate being told it was
//!    asked about.
//! 2. Narrow the ranked candidates to what the gate allowed: the targets whose
//!    upstream model is the adapter it named, or the base (non-adapter) targets
//!    when it chose the base model. Everything else leaves the list, so no
//!    later step — failover, conversation affinity, a preference — can bring
//!    an adapter back. Affinity is a score term inside routing; this filter
//!    runs after it, which is what confines affinity to the allowed set.
//! 3. Every failure to decide serves no adapter: an explicit alias refuses, an
//!    auto alias does what its `on_gate_error` says.
//!
//! The router caches nothing. The gate owns its own bounded decision cache,
//! and with it the revocation bound.

use crate::state::RouterState;
use hypellm_config::{AliasGate, GateErrorPolicy, GateMode, ValidatedConfig};
use hypellm_core::canonical::CanonicalRequest;
use hypellm_core::decision::{Candidate, Exclusion, ExclusionReason};
use hypellm_core::error::{ErrorCode, RouterError};
use hypellm_net::lora_gate::{GateClient, GateError, GateReply};
use std::time::Duration;

/// What the gate allowed for one pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Allowed {
    /// Only targets serving this adapter model.
    Adapter(String),
    /// Only base targets.
    Base,
}

/// Ask the gate about `request`, if its alias is gated.
///
/// `Ok(None)` for an ungated alias, which is every alias in a configuration
/// with no `gate=`: nothing is asked and nothing changes.
///
/// # Errors
///
/// The refusal to send the caller: `adapter_not_authorized` or
/// `adapter_retired` when the gate denies an explicit adapter, and
/// `adapter_gate_unavailable` when it cannot decide and the alias may not
/// fall back to the base model.
pub fn consult(
    state: &RouterState,
    config: &ValidatedConfig,
    request: &CanonicalRequest,
) -> Result<Option<Allowed>, RouterError> {
    let Some(gate) = config.gates.get(&request.requested_model) else {
        return Ok(None);
    };
    let Some(socket) = config.settings.lora_gate_socket.as_deref() else {
        // Configuration refuses a gate without a socket; reaching here would
        // be a bug, and the answer to a bug in the gate path is no adapter.
        return Err(unavailable());
    };
    let client = GateClient::new(
        socket,
        Duration::from_millis(config.settings.lora_gate_timeout_ms),
    );
    let mode = match (gate.mode, gate.adapter.as_deref()) {
        (GateMode::Explicit, Some(served)) => hypellm_net::lora_gate::GateMode::Adapter(served),
        (GateMode::Explicit, None) => return Err(unavailable()),
        (GateMode::Auto, _) => hypellm_net::lora_gate::GateMode::Auto,
    };
    let reply = client.decide(
        request.principal.as_str(),
        request.requested_model.as_str(),
        mode,
        request.delegation.expose(),
    );
    record(state, request, &reply);
    decide(gate, reply)
}

/// Map the gate's reply, or its failure, onto what this pass may serve.
fn decide(gate: &AliasGate, reply: Result<GateReply, GateError>) -> Result<Option<Allowed>, RouterError> {
    match reply {
        Ok(GateReply::Adapter { served_name, .. }) => Ok(Some(Allowed::Adapter(served_name))),
        // The client refuses a `BASE` for an explicit adapter as a protocol
        // violation, so only an auto alias reaches this arm.
        Ok(GateReply::Base { .. }) => Ok(Some(Allowed::Base)),
        Ok(GateReply::Deny { reason, .. }) => match gate.mode {
            // A denial in auto mode is the ordinary case — most callers hold
            // only some keys — and the base model is always theirs to use.
            GateMode::Auto => Ok(Some(Allowed::Base)),
            GateMode::Explicit if reason == "adapter_retired" => Err(RouterError::new(
                ErrorCode::AdapterRetired,
                "the adapter this model names has been retired",
            )),
            GateMode::Explicit => Err(RouterError::new(
                ErrorCode::AdapterNotAuthorized,
                "this caller is not authorized for the adapter this model names",
            )),
        },
        Err(_) => match gate.on_error {
            GateErrorPolicy::Base => Ok(Some(Allowed::Base)),
            GateErrorPolicy::Refuse => Err(unavailable()),
        },
    }
}

fn unavailable() -> RouterError {
    RouterError::new(
        ErrorCode::AdapterGateUnavailable,
        "the adapter serving gate could not decide; no adapter is served",
    )
    .with_retry_after(1)
}

/// Narrow `candidates` to what the gate allowed, recording every target it
/// removes as an exclusion so the decision trace says why.
///
/// # Errors
///
/// `adapter_not_routable` when the gate named an adapter no candidate serves:
/// configuration and the gate's serving set disagree, and the base model is
/// not a substitute for an adapter the gate chose.
pub fn narrow(
    config: &ValidatedConfig,
    allowed: &Allowed,
    candidates: &mut Vec<Candidate>,
    exclusions: &mut Vec<Exclusion>,
) -> Result<(), RouterError> {
    let mut kept = Vec::with_capacity(candidates.len());
    for candidate in candidates.drain(..) {
        let adapter = config.adapter_targets.contains(&candidate.target);
        let keep = match allowed {
            Allowed::Base => !adapter,
            Allowed::Adapter(served) => {
                adapter
                    && config
                        .snapshot
                        .targets
                        .get(&candidate.target)
                        .is_some_and(|t| t.native_model == *served)
            }
        };
        if keep {
            kept.push(candidate);
        } else {
            exclusions.push(Exclusion {
                target: candidate.target,
                reason: ExclusionReason::AdapterNotGranted,
            });
        }
    }
    *candidates = kept;
    if candidates.is_empty() && matches!(allowed, Allowed::Adapter(_)) {
        return Err(RouterError::new(
            ErrorCode::AdapterNotRoutable,
            "the adapter the gate selected is not served by any available target",
        )
        .with_retry_after(1));
    }
    Ok(())
}

/// One log line per decision: the request, the gate's decision id, and the
/// outcome. Never the token. The principal is pseudonymised as in every
/// other request log line.
fn record(state: &RouterState, request: &CanonicalRequest, reply: &Result<GateReply, GateError>) {
    use hypellm_telemetry::{Event, Field};
    let (outcome, reason, decision) = match reply {
        Ok(GateReply::Adapter { served_name, decision_id, .. }) => {
            ("adapter", served_name.as_str(), decision_id.as_str())
        }
        Ok(GateReply::Base { reason, decision_id }) => ("base", reason.as_str(), decision_id.as_str()),
        Ok(GateReply::Deny { reason, decision_id }) => ("deny", reason.as_str(), decision_id.as_str()),
        Err(error) => ("error", error.code(), ""),
    };
    let event = if reply.is_ok() { Event::info("lora_gate.decision") } else { Event::warn("lora_gate.decision") };
    state.telemetry.log(
        &event
            .str_field(Field::RequestId, &request.request_id.to_string())
            .str_field(
                Field::Principal,
                &state.telemetry.pseudonyms.principal(request.principal.as_str()),
            )
            .str_field(Field::Alias, request.requested_model.as_str())
            .str_field(Field::Status, outcome)
            .str_field(Field::Reason, reason)
            .str_field(Field::Detail, decision),
    );
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn gate(mode: GateMode, on_error: GateErrorPolicy) -> AliasGate {
        AliasGate {
            mode,
            on_error,
            adapter: (mode == GateMode::Explicit).then(|| "m-lora-v2".to_owned()),
        }
    }

    fn deny(reason: &str) -> Result<GateReply, GateError> {
        Ok(GateReply::Deny { reason: reason.into(), decision_id: "d".into() })
    }

    #[test]
    fn an_explicit_alias_is_refused_never_served_the_base_model() {
        let explicit = gate(GateMode::Explicit, GateErrorPolicy::Refuse);
        assert_eq!(
            decide(&explicit, deny("missing_key")).unwrap_err().code,
            ErrorCode::AdapterNotAuthorized
        );
        assert_eq!(
            decide(&explicit, deny("adapter_retired")).unwrap_err().code,
            ErrorCode::AdapterRetired
        );
        assert_eq!(
            decide(&explicit, Err(GateError::ProtocolViolation)).unwrap_err().code,
            ErrorCode::AdapterGateUnavailable
        );
    }

    #[test]
    fn an_auto_alias_falls_back_to_the_base_model_unless_told_to_refuse() {
        let auto = gate(GateMode::Auto, GateErrorPolicy::Base);
        assert_eq!(decide(&auto, deny("missing_key")).unwrap(), Some(Allowed::Base));
        assert_eq!(decide(&auto, Err(GateError::ReplyTooLarge)).unwrap(), Some(Allowed::Base));
        let refusing = gate(GateMode::Auto, GateErrorPolicy::Refuse);
        assert_eq!(
            decide(&refusing, Err(GateError::ReplyTooLarge)).unwrap_err().code,
            ErrorCode::AdapterGateUnavailable
        );
        // A denial is still the base model: refusing is for a gate that could
        // not decide, not for a caller it decided about.
        assert_eq!(decide(&refusing, deny("missing_key")).unwrap(), Some(Allowed::Base));
    }

    #[test]
    fn only_an_adapter_reply_ever_allows_an_adapter() {
        for (mode, on_error) in [
            (GateMode::Auto, GateErrorPolicy::Base),
            (GateMode::Auto, GateErrorPolicy::Refuse),
            (GateMode::Explicit, GateErrorPolicy::Refuse),
        ] {
            let g = gate(mode, on_error);
            for reply in [
                deny("x"),
                Ok(GateReply::Base { reason: "x".into(), decision_id: "d".into() }),
                Err(GateError::ProtocolViolation),
                Err(GateError::Refused { code: "spicedb".into() }),
                Err(GateError::InvalidRequest),
            ] {
                assert!(
                    !matches!(decide(&g, reply), Ok(Some(Allowed::Adapter(_)))),
                    "{mode:?}/{on_error:?}"
                );
            }
        }
    }
}
