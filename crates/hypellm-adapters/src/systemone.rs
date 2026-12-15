//! Typed-decision scorers that serve `POST /v1/systemone`.
//!
//! Kev, Clef-flash, vLLM-SR d3 and decider-2b each publish the same request
//! shape: a `state` to decide on and a map of typed `questions`, answered with
//! one probability per option in a single forward pass. Like SemIf, a scorer
//! of this family generates nothing, so it serves [`Operation::Rerank`] and no
//! other operation. The family is the wire shape, not a model: which scorer a
//! target runs is its `model`, and nothing here branches on it.
//!
//! # The mapping
//!
//! | Rerank | `/v1/systemone` field | Source |
//! |---|---|---|
//! | `model` | `model` | the target's configured native model |
//! | `context` | `state` | the caller's context, or the query again |
//! | `query` | `questions.<id>.instructions` | the caller's query |
//! | `documents[i]` | `questions.<id>.criteria["i"]` | the caller's documents |
//! | — | `questions.<id>.type` | always `choice` |
//! | — | `<id>` | the router's request identifier |
//!
//! One `choice` question per request. The question id is the router's request
//! identifier and the option names are decimal positions, as SemIf's option ids
//! are; every other string is the caller's. Kev documents that question ids are
//! never shown to the model; whether the option *names* are shown is not
//! documented by any of the four.
//!
//! # The reply
//!
//! `answers` must hold exactly the one `choice` answer, and its
//! `probabilities` object is read by option name: a name the router did not
//! send, or one sent twice, is a protocol violation rather than a score
//! attached to somebody else's document. The probabilities are a softmax over
//! the options the scorer was given and are carried through unchanged, never
//! renormalised; `confidence` is the top probability and is not read.
//! `usage.output_tokens` counts the serialised answer (Kev's README), not
//! generated tokens, so output is reported as zero, as for SemIf.

use crate::contract::{
    Adapter, CredentialHandle, ErrorClassification, RequestMeta, SensitiveHeaders,
    ValidationFailure, ValidationResult, class_for_status, sanitize_provider_code,
};
use crate::semif::{SemIfAdapter, narrow_score, protocol_violation, safe_detail_for};
use hypellm_core::canonical::{CanonicalRequest, Operation};
use hypellm_core::event::{CanonicalEvent, CanonicalUsage, FinishReason};
use hypellm_core::sensitive::Capped;
use hypellm_core::target::{Capabilities, ProviderFamily};
use wire_json::{Limits, Object, Value, parse, to_vec};

/// The fewest options scored: one option is not a decision.
pub const MIN_OPTIONS: usize = 2;

/// The most options scored.
///
/// Kev's README: a `choice` question takes 1 to 255 options. The other three
/// publish no bound, so Kev's is the one enforced.
pub const MAX_OPTIONS: usize = 255;

/// The `/v1/systemone` adapter.
#[derive(Debug, Clone, Copy)]
pub struct SystemOneAdapter;

impl Adapter for SystemOneAdapter {
    fn family(&self) -> ProviderFamily {
        ProviderFamily::SystemOne
    }

    fn path_for(&self, request: &CanonicalRequest) -> Result<&'static str, ValidationFailure> {
        match request.operation {
            Operation::Rerank => Ok("/v1/systemone"),
            Operation::Chat
            | Operation::Responses
            | Operation::Embeddings
            | Operation::Tokenize
            | Operation::Job => Err(ValidationFailure::new(
                "operation_unsupported",
                "a systemone scorer serves rerank only; it generates no tokens",
            )),
        }
    }

    fn validate(
        &self,
        request: &CanonicalRequest,
        capabilities: &Capabilities,
    ) -> ValidationResult {
        if request.operation != Operation::Rerank {
            return Err(ValidationFailure::new(
                "operation_unsupported",
                "a systemone scorer serves rerank only; it generates no tokens",
            ));
        }
        if !capabilities.supports_operation(Operation::Rerank) {
            return Err(ValidationFailure::new(
                "operation_unsupported",
                "the selected model does not serve this operation",
            ));
        }
        if request.stream.enabled {
            return Err(ValidationFailure::new(
                "streaming_unsupported",
                "a systemone scorer answers in one forward pass and cannot stream",
            )
            .with_param("stream"));
        }
        if request.requires_tools() {
            return Err(ValidationFailure::new(
                "tools_unsupported",
                "a systemone scorer does not call tools",
            )
            .with_param("tools"));
        }
        if request.response_format.is_some() {
            return Err(ValidationFailure::new(
                "response_format_unsupported",
                "a systemone scorer returns scores, not generated content",
            )
            .with_param("response_format"));
        }
        if SemIfAdapter::evidence_and_criterion(request).is_none() {
            return Err(ValidationFailure::new(
                "invalid_request",
                "a rerank request needs a non-empty query",
            )
            .with_param("query"));
        }
        check_documents(request)
    }

    fn encode_headers(
        &self,
        credential: Option<&CredentialHandle<'_>>,
        meta: &RequestMeta<'_>,
    ) -> SensitiveHeaders {
        let mut headers = SensitiveHeaders::new();
        headers.push("content-type", "application/json");
        headers.push("accept", "application/json");
        headers.push("x-request-id", meta.request_id.clone());
        // Kev checks `Authorization: Bearer` when `KEV_API_KEY` is set; a
        // provider with no `credential_ref` sends none.
        if let Some(secret) = credential.and_then(CredentialHandle::expose_str) {
            headers.push_secret("authorization", format!("Bearer {secret}"));
        }
        headers
    }

    fn encode_request(
        &self,
        request: &CanonicalRequest,
        meta: &RequestMeta<'_>,
    ) -> Result<Vec<u8>, ValidationFailure> {
        let (evidence, criterion) =
            SemIfAdapter::evidence_and_criterion(request).ok_or_else(|| {
                ValidationFailure::new("invalid_request", "a rerank request needs a non-empty query")
                    .with_param("query")
            })?;
        check_documents(request)?;

        let mut criteria = Object::with_capacity(request.inputs.len());
        for (index, document) in request.inputs.iter().enumerate() {
            criteria.push(index.to_string(), Value::from(document.as_str()));
        }
        let mut question = Object::new();
        question.push("type", Value::from("choice"));
        question.push("instructions", Value::from(criterion.as_str()));
        question.push("criteria", Value::Object(criteria));
        let mut questions = Object::new();
        questions.push(meta.request_id.as_str(), Value::Object(question));

        let mut body = Object::new();
        body.push("model", Value::from(meta.target.native_model.as_str()));
        body.push("state", Value::from(evidence.as_str()));
        body.push("questions", Value::Object(questions));
        Ok(to_vec(&Value::Object(body)))
    }

    fn decode_response(
        &self,
        status: u16,
        body: &[u8],
    ) -> Result<Vec<CanonicalEvent>, ErrorClassification> {
        if !(200..300).contains(&status) {
            return Err(self.classify_error(status, body));
        }
        let value = parse(body, &Limits::DEFAULT).map_err(|_| protocol_violation("malformed"))?;
        let Some(answers) = value.get("answers").and_then(Value::as_object) else {
            return Err(protocol_violation("fields"));
        };
        // One question was asked, so one answer is the only readable reply.
        let mut entries = answers.iter();
        let (Some((_, answer)), None) = (entries.next(), entries.next()) else {
            return Err(protocol_violation("answers"));
        };
        // A `noul` or `score` answer also carries `probabilities`, keyed by
        // something other than the options the router sent.
        if answer.get("type").and_then(Value::as_str) != Some("choice") {
            return Err(protocol_violation("answer type"));
        }
        let Some(probabilities) = answer.get("probabilities").and_then(Value::as_object) else {
            return Err(protocol_violation("fields"));
        };
        if probabilities.is_empty() || probabilities.len() > MAX_OPTIONS {
            return Err(protocol_violation("length"));
        }

        let mut events = Vec::with_capacity(probabilities.len() + 3);
        events.push(CanonicalEvent::Start {
            upstream_id: value.get("id").and_then(Value::as_str).map(str::to_owned),
            native_model: value.get("model").and_then(Value::as_str).map(str::to_owned),
        });

        let mut seen = [false; MAX_OPTIONS];
        for (name, probability) in probabilities.iter() {
            // The name is the decimal position this adapter sent, spelled as it
            // was sent (`+1` and `01` parse to 1 but were never sent); anything
            // else would attach a score to a document the caller never offered.
            let Some(index) = name
                .parse::<u32>()
                .ok()
                .filter(|index| index.to_string() == name)
            else {
                return Err(protocol_violation("option id"));
            };
            let Some(slot) = usize::try_from(index).ok().and_then(|i| seen.get_mut(i)) else {
                return Err(protocol_violation("option id"));
            };
            if core::mem::replace(slot, true) {
                return Err(protocol_violation("duplicate option"));
            }
            let score = probability
                .as_f64()
                .filter(|value| value.is_finite())
                .ok_or_else(|| protocol_violation("probability"))?;
            events.push(CanonicalEvent::Score {
                index,
                score: narrow_score(score),
            });
        }

        if let Some(input_tokens) = value
            .get("usage")
            .and_then(|usage| usage.get("input_tokens"))
            .and_then(Value::as_u64)
        {
            events.push(CanonicalEvent::Usage(CanonicalUsage::reported(
                input_tokens,
                0,
            )));
        }
        events.push(CanonicalEvent::Finish {
            reason: FinishReason::Stop,
        });
        Ok(events)
    }

    fn decode_stream_event(
        &self,
        _event_name: Option<&str>,
        _data: &str,
    ) -> Result<Vec<CanonicalEvent>, ErrorClassification> {
        // Unreachable through `validate`, which refuses streaming.
        Err(protocol_violation("stream"))
    }

    fn is_stream_terminator(&self, _data: &str) -> bool {
        false
    }

    fn classify_error(&self, status: u16, body: &[u8]) -> ErrorClassification {
        // vLLM and SGLang name an error `type`, at the top level or under
        // `error`; that is recorded. Messages and FastAPI's `detail` are free
        // text that may echo the state, and are not.
        let provider_code = parse(body, &Limits::SMALL)
            .ok()
            .and_then(|value| {
                value
                    .get("error")
                    .and_then(|error| error.get("type"))
                    .or_else(|| value.get("type"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .filter(|token| !token.is_empty())
            .map(|token| sanitize_provider_code(&token));

        ErrorClassification {
            class: class_for_status(status),
            provider_code,
            safe_detail: Capped::new(safe_detail_for(status), 200),
            retry_after_secs: None,
        }
    }
}

fn check_documents(request: &CanonicalRequest) -> ValidationResult {
    if !(MIN_OPTIONS..=MAX_OPTIONS).contains(&request.inputs.len()) {
        return Err(ValidationFailure::new(
            "invalid_request",
            "a systemone scorer takes between 2 and 255 documents",
        )
        .with_param("documents"));
    }
    if request.inputs.iter().any(String::is_empty) {
        return Err(ValidationFailure::new(
            "invalid_request",
            "every document must be a non-empty string",
        )
        .with_param("documents"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{
        endpoint_fixture, meta_fixture, rerank_capabilities, rerank_request_fixture, target_fixture,
    };
    use hypellm_core::canonical::{Message, Role};
    use hypellm_core::event::UpstreamErrorClass;

    fn encoded(request: &CanonicalRequest) -> Value {
        let target = target_fixture();
        let endpoint = endpoint_fixture("scorer.example");
        let meta = meta_fixture(&target, &endpoint, false);
        let body = SystemOneAdapter
            .encode_request(request, &meta)
            .expect("the fixture is a valid rerank request");
        parse(&body, &Limits::DEFAULT).expect("the adapter emitted valid JSON")
    }

    fn question(value: &Value) -> &Value {
        let questions = value
            .get("questions")
            .and_then(Value::as_object)
            .expect("questions");
        assert_eq!(questions.len(), 1, "one choice question per request");
        questions.iter().next().map(|(_, q)| q).expect("a question")
    }

    #[test]
    fn a_document_becomes_a_choice_option_named_by_its_position() {
        let value = encoded(&rerank_request_fixture());
        let question = question(&value);
        assert_eq!(question.get("type").and_then(Value::as_str), Some("choice"));
        let criteria = question
            .get("criteria")
            .and_then(Value::as_object)
            .expect("criteria");
        let names: Vec<&str> = criteria.iter().map(|(name, _)| name).collect();
        assert_eq!(names, ["0", "1", "2"]);
        assert_eq!(
            criteria.get("2").and_then(Value::as_str),
            Some("Escalate to a supervisor")
        );
    }

    #[test]
    fn the_query_is_the_instructions_and_the_context_is_the_state() {
        let value = encoded(&rerank_request_fixture());
        assert_eq!(
            question(&value).get("instructions").and_then(Value::as_str),
            Some("What should the agent do?")
        );
        assert_eq!(
            value.get("state").and_then(Value::as_str),
            Some("The customer asked for a refund after 40 days.")
        );
        assert_eq!(
            value.get("model").and_then(Value::as_str),
            Some(target_fixture().native_model.as_str()),
            "the scorer is named by the target's configured model, never the caller's alias"
        );
    }

    #[test]
    fn a_query_without_a_context_is_sent_as_both_rather_than_padded() {
        let request = CanonicalRequest {
            messages: vec![Message::text(Role::User, "Which is cheapest?")],
            ..rerank_request_fixture()
        };
        let value = encoded(&request);
        assert_eq!(value.get("state").and_then(Value::as_str), Some("Which is cheapest?"));
        assert_eq!(
            question(&value).get("instructions").and_then(Value::as_str),
            Some("Which is cheapest?")
        );
    }

    #[test]
    fn every_word_the_scorer_reads_came_from_the_caller() {
        // As for SemIf: every string is caller text, an option position, the
        // router's request id, the configured model, or the `choice` type
        // token. Keys are checked as well as values.
        let request = rerank_request_fixture();
        let value = encoded(&request);
        let mut allowed: Vec<String> = request.inputs.clone();
        for message in &request.messages {
            allowed.extend(message.as_text());
        }
        allowed.push("0123456789abcdef0123456789abcdef".to_owned());
        allowed.push(target_fixture().native_model);
        allowed.push("choice".to_owned());
        let fields = ["model", "state", "questions", "type", "instructions", "criteria"];

        fn strings(value: &Value, into: &mut Vec<String>) {
            match value {
                Value::String(text) => into.push(text.clone()),
                Value::Array(items) => items.iter().for_each(|item| strings(item, into)),
                Value::Object(object) => object.iter().for_each(|(key, item)| {
                    into.push(key.to_owned());
                    strings(item, into);
                }),
                _ => {}
            }
        }
        let mut written = Vec::new();
        strings(&value, &mut written);
        for text in written {
            let is_option = text.parse::<usize>().is_ok_and(|i| i < MAX_OPTIONS);
            assert!(
                allowed.contains(&text) || is_option || fields.contains(&text.as_str()),
                "the adapter wrote {text:?}, which the caller never sent"
            );
        }
    }

    #[test]
    fn a_candidate_list_outside_the_scorers_range_is_refused_before_the_network() {
        let capabilities = rerank_capabilities();
        for count in [0_usize, 1, 256] {
            let request = CanonicalRequest {
                inputs: (0..count).map(|i| format!("option {i}")).collect(),
                ..rerank_request_fixture()
            };
            let failure = SystemOneAdapter
                .validate(&request, &capabilities)
                .expect_err("2 to 255 options");
            assert_eq!(failure.param, Some("documents"), "{count} documents");
        }
        for count in [2_usize, 17, 255] {
            let request = CanonicalRequest {
                inputs: (0..count).map(|i| format!("option {i}")).collect(),
                ..rerank_request_fixture()
            };
            SystemOneAdapter
                .validate(&request, &capabilities)
                .expect("2 to 255 options is what Kev takes");
        }
    }

    #[test]
    fn a_scorer_serves_rerank_and_refuses_every_other_operation() {
        let capabilities = rerank_capabilities();
        for operation in [
            Operation::Chat,
            Operation::Responses,
            Operation::Embeddings,
            Operation::Tokenize,
            Operation::Job,
        ] {
            let request = CanonicalRequest {
                operation,
                ..rerank_request_fixture()
            };
            assert!(SystemOneAdapter.path_for(&request).is_err(), "{operation:?}");
            let failure = SystemOneAdapter
                .validate(&request, &capabilities)
                .expect_err("a scorer generates nothing");
            assert_eq!(failure.code, "operation_unsupported");
        }
        assert_eq!(
            SystemOneAdapter.path_for(&rerank_request_fixture()),
            Ok("/v1/systemone")
        );
    }

    #[test]
    fn a_message_carrying_an_image_is_refused_rather_than_silently_flattened() {
        use hypellm_core::canonical::{ContentPart, ImageSource};
        let request = CanonicalRequest {
            messages: vec![Message {
                role: Role::User,
                content: vec![
                    ContentPart::Text("Which of these?".to_owned()),
                    ContentPart::Image(ImageSource::Url("https://example.invalid/a.png".to_owned())),
                ],
                name: None,
                tool_calls: Vec::new(),
            }],
            ..rerank_request_fixture()
        };
        let failure = SystemOneAdapter
            .validate(&request, &rerank_capabilities())
            .expect_err("images are not mapped");
        assert_eq!(failure.param, Some("query"));
    }

    #[test]
    fn a_configured_credential_is_a_bearer_and_none_sends_no_header() {
        use hypellm_core::ids::CredentialRef;
        let reference = CredentialRef::new("cred_scorer").expect("valid identifier");
        let handle = CredentialHandle::new(&reference, b"kev-secret");
        let target = target_fixture();
        let endpoint = endpoint_fixture("scorer.example");
        let meta = meta_fixture(&target, &endpoint, false);

        let with = SystemOneAdapter.encode_headers(Some(&handle), &meta);
        assert!(with.iter().any(|(n, v)| n == "authorization" && v == "Bearer kev-secret"));
        assert!(!format!("{with:?}").contains("kev-secret"), "redacted in Debug");

        let without = SystemOneAdapter.encode_headers(None, &meta);
        assert!(!without.iter().any(|(n, _)| n.eq_ignore_ascii_case("authorization")));
    }

    fn decode(body: &str) -> Result<Vec<CanonicalEvent>, ErrorClassification> {
        SystemOneAdapter.decode_response(200, body.as_bytes())
    }

    #[test]
    fn a_non_choice_answer_is_refused_rather_than_read_as_option_scores() {
        let body = r#"{"model":"m","answers":{"q":{"type":"noul","noul":0.6,
            "probabilities":{"yes":0.6,"no":0.4}}},"usage":{"input_tokens":9,"output_tokens":0}}"#;
        let failure = decode(body).expect_err("a noul answer has no option scores");
        assert_eq!(failure.class, UpstreamErrorClass::ProtocolViolation);
        assert_eq!(failure.provider_code.as_ref().map(Capped::as_str), Some("answer_type"));
    }

    #[test]
    fn a_reply_with_more_than_the_one_question_asked_is_refused() {
        let body = r#"{"answers":{"a":{"type":"choice","probabilities":{"0":0.5,"1":0.5}},
            "b":{"type":"choice","probabilities":{"0":0.5,"1":0.5}}}}"#;
        let failure = decode(body).expect_err("two answers to one question");
        assert_eq!(failure.provider_code.as_ref().map(Capped::as_str), Some("answers"));
        assert!(decode(r#"{"answers":{}}"#).is_err(), "no answer at all");
    }

    #[test]
    fn an_option_name_the_router_never_sent_is_a_violation() {
        for name in ["refund", "-1", "255", "1.0", "+1", "01"] {
            let body = format!(
                r#"{{"answers":{{"q":{{"type":"choice","probabilities":{{"0":0.5,"{name}":0.5}}}}}}}}"#
            );
            let failure = decode(&body).expect_err(name);
            assert_eq!(
                failure.provider_code.as_ref().map(Capped::as_str),
                Some("option_id"),
                "{name}"
            );
        }
    }

    #[test]
    fn the_highest_position_scorer_accepts_is_attributed() {
        let events = decode(r#"{"answers":{"q":{"type":"choice","probabilities":{"254":1.0,"0":0.0}}}}"#)
            .expect("254 is a position the router can send");
        assert!(events.contains(&CanonicalEvent::Score { index: 254, score: 1.0 }));
    }

    #[test]
    fn a_scorer_that_answers_with_a_stream_is_a_violation() {
        let failure = SystemOneAdapter
            .decode_stream_event(None, "data: {}")
            .expect_err("nothing to stream");
        assert_eq!(failure.class, UpstreamErrorClass::ProtocolViolation);
        assert!(!SystemOneAdapter.is_stream_terminator("[DONE]"));
    }
}
