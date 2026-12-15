//! Waiting out an outage instead of failing at once.
//!
//! `provider recovery_wait_ms` lets a request ride out a machine that is
//! briefly down — rebooting, or still loading its model — rather than failing
//! on the first refused connection. The properties: it waits only when the
//! operator asked, only for an outage (never for a refusal time cannot cure),
//! and never past the request's own deadline.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use hypellm_core::canonical::CanonicalRequest;
use hypellm_core::event::CanonicalEvent;
use hypellm_core::ids::AliasId;
use hypellm_core::rbac::PermissionSet;
use hypellm_router::dispatch::{EventSink, SinkClosed};
use hypellm_router::pipeline;
use hypellm_router::testing::{CannedResponse, FakeUpstream, default_config_text, router_with_config};
use hypellm_telemetry::{LabelName, Labels, names};
use std::time::Instant;

const OK_BODY: &str = r#"{"id":"ok","model":"test-model","choices":[{"message":{"content":"fine"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}"#;
const LOADING: &str = r#"{"error":{"message":"Loading model","type":"unavailable_error"}}"#;

fn request() -> CanonicalRequest {
    let mut request = hypellm_adapters::testing::request_fixture();
    request.requested_model = AliasId::new("test-alias").unwrap();
    request
}

#[derive(Default)]
struct Collect(Vec<CanonicalEvent>);

impl EventSink for Collect {
    fn deliver(&mut self, event: &CanonicalEvent) -> Result<(), SinkClosed> {
        self.0.push(event.clone());
        Ok(())
    }
}

fn config(port: u16, wait_ms: u64) -> String {
    default_config_text(port).replace(
        "egress=local\n",
        &format!("egress=local recovery_wait_ms={wait_ms}\n"),
    )
}

#[test]
fn a_machine_that_is_still_loading_is_waited_for_rather_than_failed() {
    let upstream = FakeUpstream::start_sequence(vec![
        CannedResponse::json(503, LOADING),
        CannedResponse::json(503, LOADING),
        CannedResponse::json(200, OK_BODY),
    ]);
    let router = router_with_config(&upstream, &config(upstream.address.port(), 4_000));

    let outcome = pipeline::execute(
        &router.state,
        &request(),
        &[],
        PermissionSet::empty(),
        &mut Collect::default(),
    );
    assert!(outcome.is_success(), "{:?}", outcome.error);
    assert_eq!(upstream.served(), 3, "it must have retried until the model answered");
    assert_eq!(
        router.state.recovery_waiters.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the waiter slot is returned"
    );

    // While it waited it was counted as pending; now it is not.
    let metrics = &router.state.telemetry.metrics;
    assert!(outcome.recovery_waited, "the client response must be able to report the hold");
    let pending = Labels::new()
        .with(LabelName::Reason, "recovery")
        .with(LabelName::Alias, "test-alias")
        .with(LabelName::Target, "local:model");
    assert_eq!(metrics.gauge_value(names::PENDING_REQUESTS, &pending), Some(0));

    // The completion is attributed to the model that served it.
    pipeline::record_completion(&router.state, &request(), &outcome, 10, None);
    let by_model = Labels::new()
        .with(LabelName::Target, "local:model")
        .with(LabelName::Alias, "test-alias");
    assert_eq!(metrics.counter_value(names::MODEL_OUTPUT_TOKENS, &by_model), Some(1));
    assert_eq!(metrics.counter_value(names::MODEL_INPUT_TOKENS, &by_model), Some(1));
    let exposition = metrics.exposition();
    assert!(
        exposition.contains("hypellm_output_tokens_per_second_bucket{target=\"local:model\""),
        "{exposition}"
    );
}

#[test]
fn without_a_recovery_wait_the_outage_fails_at_once() {
    // The control for the test above: the same upstream, no wait configured.
    let upstream = FakeUpstream::start_sequence(vec![
        CannedResponse::json(503, LOADING),
        CannedResponse::json(200, OK_BODY),
    ]);
    let router = router_with_config(&upstream, &config(upstream.address.port(), 0));
    let outcome = pipeline::execute(
        &router.state,
        &request(),
        &[],
        PermissionSet::empty(),
        &mut Collect::default(),
    );
    assert!(!outcome.is_success());
    assert_eq!(upstream.served(), 1);
}

#[test]
fn a_refusal_time_cannot_cure_is_not_waited_out() {
    let upstream = FakeUpstream::start_sequence(vec![
        CannedResponse::json(400, r#"{"error":{"message":"bad request"}}"#),
        CannedResponse::json(200, OK_BODY),
    ]);
    let router = router_with_config(&upstream, &config(upstream.address.port(), 4_000));
    let started = Instant::now();
    let outcome = pipeline::execute(
        &router.state,
        &request(),
        &[],
        PermissionSet::empty(),
        &mut Collect::default(),
    );
    assert!(!outcome.is_success());
    assert_eq!(upstream.served(), 1, "a client error must not be retried");
    assert!(started.elapsed().as_millis() < 1_000);
}

#[test]
fn a_machine_that_stays_down_fails_within_its_wait_and_the_deadline() {
    // Nothing listens: bind a port and let it go.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let upstream = FakeUpstream::start(CannedResponse::json(200, OK_BODY));
    // The wait is far longer than this request's 3 s deadline: the deadline wins.
    let router = router_with_config(&upstream, &config(port, 60_000));
    let mut request = request();
    request.limits.deadline = hypellm_core::time::Deadline::after(
        router.state.clock.as_ref(),
        std::time::Duration::from_secs(3),
    );
    let started = Instant::now();
    let outcome = pipeline::execute(
        &router.state,
        &request,
        &[],
        PermissionSet::empty(),
        &mut Collect::default(),
    );
    let elapsed = started.elapsed().as_millis();
    assert!(!outcome.is_success());
    assert!(elapsed >= 1_000, "it must have waited, not failed at once ({elapsed} ms)");
    assert!(elapsed < 4_500, "it must not wait past the request deadline ({elapsed} ms)");
    assert_eq!(upstream.served(), 0);
}

#[derive(Debug)]
struct RebootClock {
    inner: hypellm_core::time::TestClock,
    health: std::sync::Mutex<Option<std::sync::Weak<hypellm_core::health::HealthRegistry>>>,
}

impl hypellm_core::time::Clock for RebootClock {
    fn now_millis(&self) -> u64 {
        self.inner.now_millis()
    }
    fn now_micros(&self) -> u64 {
        self.inner.now_micros()
    }
    fn wall_millis(&self) -> u64 {
        self.inner.wall_millis()
    }
    fn sleep(&self, duration: std::time::Duration) {
        self.inner.sleep(duration);
        if self.now_millis() >= 2_400_000
            && let Some(health) = self
                .health
                .lock()
                .unwrap()
                .as_ref()
                .and_then(std::sync::Weak::upgrade)
        {
            let target = hypellm_core::ids::TargetId::new("local:model").unwrap();
            health.record_probe(&target, true);
            health.record_probe(&target, true);
        }
    }
}

#[test]
fn a_synchronous_request_survives_a_forty_minute_gpu_node_cold_start() {
    use hypellm_core::health::{BreakerConfig, HealthRegistry};
    use hypellm_core::time::{Clock, Deadline, TestClock};
    use std::sync::Arc;
    use std::time::Duration;

    let upstream = FakeUpstream::start(CannedResponse::json(200, OK_BODY));
    let mut router = router_with_config(&upstream, &config(upstream.address.port(), 2_400_000));
    let clock = Arc::new(RebootClock {
        inner: TestClock::new(),
        health: std::sync::Mutex::new(None),
    });
    let health = Arc::new(HealthRegistry::new(clock.clone(), BreakerConfig::DEFAULT));
    *clock.health.lock().unwrap() = Some(Arc::downgrade(&health));
    let target = hypellm_core::ids::TargetId::new("local:model").unwrap();
    health.record_probe(&target, false);
    health.record_probe(&target, false);
    let state = Arc::get_mut(&mut router.state).unwrap();
    state.clock = clock.clone();
    state.health = health;
    let mut request = request();
    request.limits.deadline = Deadline::after(clock.as_ref(), Duration::from_millis(2_520_000));
    let outcome = pipeline::execute(
        state,
        &request,
        &[],
        PermissionSet::empty(),
        &mut Collect::default(),
    );
    assert!(outcome.is_success(), "{:?}", outcome.error);
    assert_eq!(clock.now_millis(), 2_400_000);
    assert_eq!(upstream.served(), 1);
    assert_eq!(
        state
            .recovery_waiters
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

/// A router whose only target the probe has found unreachable since `t=0`,
/// on a test clock.
fn router_down_since_zero(
    wait_ms: u64,
    extra_settings: &str,
) -> (
    hypellm_router::testing::TestRouter,
    FakeUpstream,
    std::sync::Arc<hypellm_core::time::TestClock>,
) {
    router_down_since_zero_with(wait_ms, "", extra_settings)
}

/// [`router_down_since_zero`], with `provider_fields` added to the provider.
fn router_down_since_zero_with(
    wait_ms: u64,
    provider_fields: &str,
    extra_settings: &str,
) -> (
    hypellm_router::testing::TestRouter,
    FakeUpstream,
    std::sync::Arc<hypellm_core::time::TestClock>,
) {
    use hypellm_core::health::{BreakerConfig, HealthRegistry};
    use std::sync::Arc;
    let upstream = FakeUpstream::start(CannedResponse::json(200, OK_BODY));
    let text = default_config_text(upstream.address.port())
        .replace(
            "egress=local\n",
            &format!("egress=local recovery_wait_ms={wait_ms} {provider_fields}\n"),
        )
        .replace("max_attempts=3", &format!("max_attempts=3 {extra_settings}"));
    let mut router = router_with_config(&upstream, &text);
    let clock = Arc::new(hypellm_core::time::TestClock::new());
    let health = Arc::new(HealthRegistry::new(clock.clone(), BreakerConfig::DEFAULT));
    let target = hypellm_core::ids::TargetId::new("local:model").unwrap();
    health.record_probe(&target, false);
    health.record_probe(&target, false);
    let state = Arc::get_mut(&mut router.state).unwrap();
    state.clock = clock.clone();
    state.health = health;
    (router, upstream, clock)
}

fn far_deadline(router: &hypellm_router::testing::TestRouter) -> CanonicalRequest {
    let mut request = request();
    request.limits.deadline = hypellm_core::time::Deadline::after(
        router.state.clock.as_ref(),
        std::time::Duration::from_secs(3_600),
    );
    request
}

#[test]
fn an_outage_older_than_its_recovery_wait_is_refused_at_once_with_a_retry_hint() {
    use hypellm_core::time::Clock;
    let (router, upstream, clock) = router_down_since_zero(60_000, "");
    // Down for longer than the alias's whole recovery wait.
    clock.advance(60_001);
    let before = clock.now_millis();
    let outcome = pipeline::execute(
        &router.state,
        &far_deadline(&router),
        &[],
        PermissionSet::empty(),
        &mut Collect::default(),
    );
    let error = outcome.error.expect("refused");
    assert_eq!(clock.now_millis(), before, "it must not have waited at all");
    assert_eq!(error.retry_after_secs, Some(60));
    assert!(!outcome.recovery_waited);
    assert_eq!(upstream.served(), 0);
    let outlived = Labels::new()
        .with(LabelName::Outcome, "outlived")
        .with(LabelName::Alias, "test-alias");
    assert_eq!(
        router.state.telemetry.metrics.counter_value(names::RECOVERY_WAITS, &outlived),
        Some(1)
    );
}

/// Reads the recovery pending gauge at the moment the wait begins.
struct PendingAtWait {
    telemetry: std::sync::Arc<hypellm_telemetry::Telemetry>,
    seen: Option<i64>,
}

impl EventSink for PendingAtWait {
    fn deliver(&mut self, _event: &CanonicalEvent) -> Result<(), SinkClosed> {
        Ok(())
    }
    fn recovery_wait(&mut self) {
        let pending = Labels::new()
            .with(LabelName::Reason, "recovery")
            .with(LabelName::Alias, "test-alias")
            .with(LabelName::Target, "local:model");
        self.seen = self.telemetry.metrics.gauge_value(names::PENDING_REQUESTS, &pending);
    }
}

#[test]
fn a_request_to_an_on_demand_target_down_longer_than_its_recovery_wait_still_waits_and_counts_as_pending() {
    // The same outage the test above refuses, on a provider an autoscaler
    // starts on demand: an autoscaler that reads the pending gauge would never
    // wake a model whose requests are refused before they are counted.
    use hypellm_core::time::Clock;
    let (router, upstream, clock) = router_down_since_zero_with(60_000, "on_demand=true", "");
    clock.advance(60_001);
    let before = clock.now_millis();
    let mut sink = PendingAtWait {
        telemetry: router.state.telemetry.clone(),
        seen: None,
    };
    let outcome = pipeline::execute(
        &router.state,
        &far_deadline(&router),
        &[],
        PermissionSet::empty(),
        &mut sink,
    );
    assert!(outcome.recovery_waited, "it must have waited");
    assert!(clock.now_millis() >= before + 60_000, "for the whole recovery wait");
    assert_eq!(sink.seen, Some(1), "and been counted as pending while it did");
    assert_eq!(upstream.served(), 0);
    let outlived = Labels::new()
        .with(LabelName::Outcome, "outlived")
        .with(LabelName::Alias, "test-alias");
    assert_eq!(
        router.state.telemetry.metrics.counter_value(names::RECOVERY_WAITS, &outlived),
        None
    );
}

#[test]
fn an_outage_younger_than_its_recovery_wait_is_still_waited_out() {
    // The control: the same outage a moment earlier is waited for.
    use hypellm_core::time::Clock;
    let (router, _upstream, clock) = router_down_since_zero(60_000, "");
    clock.advance(30_000);
    let before = clock.now_millis();
    let outcome = pipeline::execute(
        &router.state,
        &far_deadline(&router),
        &[],
        PermissionSet::empty(),
        &mut Collect::default(),
    );
    assert!(!outcome.is_success());
    assert!(outcome.recovery_waited, "it must have waited");
    assert!(clock.now_millis() >= before + 60_000);
}

#[test]
fn one_alias_cannot_hold_every_recovery_waiter() {
    let (router, upstream, _clock) =
        router_down_since_zero(60_000, "max_recovery_waiters_per_alias=2");
    // Two requests for this alias are already waiting.
    router
        .state
        .recovery_waiters_by_alias
        .lock()
        .unwrap()
        .insert(AliasId::new("test-alias").unwrap(), 2);
    let outcome = pipeline::execute(
        &router.state,
        &far_deadline(&router),
        &[],
        PermissionSet::empty(),
        &mut Collect::default(),
    );
    assert!(!outcome.is_success());
    assert!(!outcome.recovery_waited, "a third waiter for one alias is refused");
    assert_eq!(upstream.served(), 0);
    assert_eq!(
        router.state.recovery_waiters.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the router-wide place it took is given back"
    );
    let refused = Labels::new()
        .with(LabelName::Outcome, "refused")
        .with(LabelName::Alias, "test-alias");
    assert_eq!(
        router.state.telemetry.metrics.counter_value(names::RECOVERY_WAITS, &refused),
        Some(1)
    );
}

#[test]
fn waiters_for_another_alias_leave_this_one_its_places() {
    // The control: the same occupancy, on a different alias, does not refuse.
    let (router, _upstream, _clock) =
        router_down_since_zero(60_000, "max_recovery_waiters_per_alias=2");
    router
        .state
        .recovery_waiters_by_alias
        .lock()
        .unwrap()
        .insert(AliasId::new("other-alias").unwrap(), 2);
    let outcome = pipeline::execute(
        &router.state,
        &far_deadline(&router),
        &[],
        PermissionSet::empty(),
        &mut Collect::default(),
    );
    assert!(outcome.recovery_waited, "it must have waited");
    let by_alias = router.state.recovery_waiters_by_alias.lock().unwrap();
    assert_eq!(by_alias.get(&AliasId::new("test-alias").unwrap()), None, "its place is returned");
    assert_eq!(by_alias.get(&AliasId::new("other-alias").unwrap()), Some(&2));
}
