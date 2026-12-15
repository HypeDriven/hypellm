//! What a completed request's log line says about where its time went.
//!
//! Whole-request time mixes prompt processing with generation, and an A/B
//! between a base model and an adapter differs in one far more than the other.
//! `request.completed` therefore carries the time to the first streamed event
//! and the prompt tokens the provider served from its cache, so the two halves
//! can be separated from the log alone.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use hypellm_core::canonical::CanonicalRequest;
use hypellm_core::event::CanonicalEvent;
use hypellm_core::ids::AliasId;
use hypellm_core::rbac::PermissionSet;
use hypellm_router::dispatch::{EventSink, SinkClosed};
use hypellm_router::pipeline;
use hypellm_router::testing::{
    CannedResponse, FakeUpstream, TestRouter, default_config_text, router_with_config,
};
use wire_json::Value;

struct Accept;

impl EventSink for Accept {
    fn deliver(&mut self, _event: &CanonicalEvent) -> Result<(), SinkClosed> {
        Ok(())
    }
}

fn request(stream: bool) -> CanonicalRequest {
    let mut request = hypellm_adapters::testing::request_fixture();
    request.requested_model = AliasId::new("test-alias").unwrap();
    request.stream.enabled = stream;
    request
}

fn completed(router: &TestRouter, request: &CanonicalRequest) -> Value {
    let outcome = pipeline::execute(&router.state, request, &[], PermissionSet::empty(), &mut Accept);
    assert!(outcome.is_success(), "{:?}", outcome.error);
    pipeline::record_completion(&router.state, request, &outcome, 1, None);
    let line = router
        .logs
        .lines()
        .into_iter()
        .find(|line| line.contains("\"request.completed\""))
        .expect("a request.completed line");
    wire_json::parse(line.as_bytes(), &wire_json::Limits::default()).unwrap()
}

const PAUSE: Duration = Duration::from_millis(400);

#[test]
fn a_streamed_request_logs_the_wait_for_its_first_event_not_for_the_response_head() {
    // The head arrives at once and the first event only after the pause: what
    // a server that answers before prefill does. Timing the head would log ~0.
    let upstream = FakeUpstream::start(
        CannedResponse::event_stream(&[
            r#"{"choices":[{"delta":{"content":"hi"}}]}"#,
            r#"{"choices":[{"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":900,"completion_tokens":1,"prompt_tokens_details":{"cached_tokens":768}}}"#,
        ])
        .silent_before_body(PAUSE),
    );
    let router = router_with_config(&upstream, &default_config_text(upstream.address.port()));

    let line = completed(&router, &request(true));
    let first = line.field_i64("first_byte_ms").expect("first_byte_ms on a streamed success");
    let pause = i64::try_from(PAUSE.as_millis()).unwrap();
    assert!(first >= pause, "first_byte_ms {first} is shorter than the silence before the first event");
    assert_eq!(line.field_i64("cached_input_tokens").unwrap(), 768);
    assert_eq!(line.field_i64("input_tokens").unwrap(), 900);
}

#[test]
fn an_unstreamed_request_logs_no_first_byte_because_it_would_be_the_whole_response() {
    let upstream = FakeUpstream::start(
        CannedResponse::json(
            200,
            r#"{"id":"x","object":"chat.completion","model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":900,"completion_tokens":1,"prompt_tokens_details":{"cached_tokens":512}}}"#,
        )
        .after(PAUSE),
    );
    let router = router_with_config(&upstream, &default_config_text(upstream.address.port()));

    let line = completed(&router, &request(false));
    assert!(
        line.field_i64("first_byte_ms").is_err(),
        "an unstreamed first byte is the whole response, not prompt processing: {line:?}"
    );
    assert_eq!(line.field_i64("cached_input_tokens").unwrap(), 512);
}
