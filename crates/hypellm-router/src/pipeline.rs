//! The request lifecycle.
//!
//! Specification 3.1 numbers the steps; this module is steps 4 through 8:
//!
//! ```text
//! 4. resolve alias, compute eligible targets
//! 5. rank, reserve capacity atomically, attach a decision identifier
//! 6. serialize, send, stream with bounded buffers and cancellation
//! 7. normalize usage, errors, finish reasons, tool calls, stream events
//! 8. commit metering and a redacted audit record; release reservations once
//! ```
//!
//! # Routing happens once
//!
//! The ranked candidate list is computed once per request and the retry loop
//! walks it. Re-routing between attempts would evaluate a *different* policy
//! snapshot if a reload landed mid-request, and Appendix B requires that equal
//! inputs produce equal ordered candidates — including across the attempts of
//! one request. The snapshot a request starts under is the snapshot it
//! finishes under.
//!
//! # Reservations
//!
//! Appendix B: "Every successful selection owns an admission reservation before
//! outbound I/O" and "Every reservation is released exactly once". A
//! reservation is taken immediately before an attempt and committed or dropped
//! immediately after, so a failed attempt returns its capacity before the next
//! one asks for any.

use hypellm_adapters::adapter_for;
use hypellm_core::admission::PriorityClass;
use hypellm_core::canonical::CanonicalRequest;
use hypellm_core::decision::{Attempt, AttemptOutcome, DecisionTrace, ExclusionReason};
use hypellm_core::error::{ErrorCode, RouterError};
use hypellm_core::event::CanonicalEvent;
use hypellm_core::ids::{AliasId, GroupId, KeyId, TargetId};
use hypellm_core::policy::RoutingContext;
use hypellm_core::target::ProviderFamily;
use hypellm_core::time::Deadline;
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::dispatch::{self, AttemptFailure, AttemptSummary, EventSink, WaitStatus};
use crate::state::RouterState;

struct MonitoredSink<'a> {
    inner: &'a mut dyn EventSink,
    activity: Option<hypellm_admin_api::in_flight::InFlightRequest<'a>>,
    clock: &'a dyn hypellm_core::time::Clock,
}

impl EventSink for MonitoredSink<'_> {
    fn deliver(&mut self, event: &CanonicalEvent) -> Result<(), dispatch::SinkClosed> {
        self.inner.deliver(event)
    }

    fn observe_stream_output(&mut self, bytes: u64) {
        if let Some(activity) = &self.activity {
            activity.observe_output(self.clock.now_millis(), bytes);
        }
        self.inner.observe_stream_output(bytes);
    }

    fn keepalive(&mut self) -> Result<(), dispatch::SinkClosed> {
        self.inner.keepalive()
    }

    fn admitted(&mut self) {
        self.inner.admitted();
    }

    fn dispatching(&mut self, model: &str) {
        self.inner.dispatching(model);
    }

    fn recovery_wait(&mut self) {
        self.inner.recovery_wait();
    }

    fn wait_status(&mut self, status: dispatch::WaitStatus) {
        self.inner.wait_status(status);
    }
}

/// What the pipeline produced.
#[derive(Debug)]
pub struct Outcome {
    /// The redacted decision trace.
    pub trace: DecisionTrace,
    /// The successful attempt's summary, if one succeeded.
    pub summary: Option<AttemptSummary>,
    /// The error to report, if none succeeded.
    pub error: Option<RouterError>,
    /// Whether semantic output reached the client.
    ///
    /// Once true, the caller must not send an error body: the response has
    /// already begun (specification 6.5).
    pub saw_output: bool,
    /// Whether this request waited for an unreachable target to recover.
    pub recovery_waited: bool,
}

impl Outcome {
    /// Whether the request succeeded.
    #[must_use]
    pub const fn is_success(&self) -> bool {
        self.error.is_none()
    }
}

/// Execute a request end to end.
///
/// `permissions` are the principal's, and are consulted for exactly one
/// thing: whether this caller may cause an artifact to be fetched. Starting a
/// model is not a permission (specification 26.10): any caller the alias grant
/// and the fleet grants admit may cause a start, under the fleet's own
/// governance. Neither is permission to *reach* a model — that is the alias
/// grant, unchanged.
pub fn execute(
    state: &RouterState,
    request: &CanonicalRequest,
    groups: &[GroupId],
    permissions: hypellm_core::rbac::PermissionSet,
    sink: &mut dyn EventSink,
) -> Outcome {
    execute_for_key(state, request, groups, permissions, None, sink)
}

/// [`execute`], for a request authenticated by a router API key.
///
/// `key` is what specification 12.1's token budget is charged to: every
/// upstream attempt first reserves against it, and a key that cannot fund one
/// is refused with `token_budget_exhausted` before anything is sent. `None`
/// is a caller with no key — anonymous access, a management probe — and has
/// no budget to charge.
pub fn execute_for_key(
    state: &RouterState,
    request: &CanonicalRequest,
    groups: &[GroupId],
    permissions: hypellm_core::rbac::PermissionSet,
    key: Option<&KeyId>,
    sink: &mut dyn EventSink,
) -> Outcome {
    execute_for_key_with_recovery(state, request, groups, permissions, key, sink, true)
}

/// [`execute_for_key`], with a per-request choice about waiting out an outage.
///
/// When `recovery_wait` is false, an otherwise recoverable outage returns
/// immediately as a 503 with a retry hint. Other failures are unchanged.
#[allow(clippy::too_many_arguments)]
pub fn execute_for_key_with_recovery(
    state: &RouterState,
    request: &CanonicalRequest,
    groups: &[GroupId],
    permissions: hypellm_core::rbac::PermissionSet,
    key: Option<&KeyId>,
    sink: &mut dyn EventSink,
    recovery_wait: bool,
) -> Outcome {
    // One snapshot for every round, recovery rounds included: a reload that
    // lands while a request waits for a machine to come back does not change
    // the policy that request is decided under.
    let config = state.config();
    // The alias's operator-fixed sampler settings, applied once so every round —
    // recovery rounds included — sends the same request.
    let with_alias_sampling = alias_sampling(&config, request);
    let request = with_alias_sampling.as_ref().unwrap_or(request);
    // A stream settles a finite budget against the usage the provider
    // reports, and an OpenAI-shaped provider reports it on a stream only when
    // asked. Without this, a client that did not ask would be charged its whole
    // reservation on every stream. The cost is one trailing usage chunk the
    // client did not request, which is the chunk llama.cpp sends unasked
    // anyway; keys without a limit are left exactly as they were.
    let with_usage = key
        .filter(|key| {
            request.stream.enabled
                && !request.stream.include_usage
                && state.budgets.view(key).limit.is_some()
        })
        .map(|_| {
            let mut request = request.clone();
            request.stream.include_usage = true;
            request
        });
    let request = with_usage.as_ref().unwrap_or(request);
    let mut first = execute_once(
        state,
        &config,
        request,
        groups,
        &permissions,
        key,
        sink,
        Pass::INTERACTIVE,
    );
    if awaits_activation(&first) {
        first = await_activation(
            state,
            &config,
            request,
            groups,
            &permissions,
            key,
            sink,
            first,
        );
    }
    if !awaits_recovery(&first) {
        return first;
    }
    if !recovery_wait {
        let mut outcome = first;
        outcome.error = Some(
            RouterError::new(
                ErrorCode::NoEligibleTarget,
                "the target is unreachable and recovery waiting is disabled",
            )
            .with_retry_after(1),
        );
        return outcome;
    }
    let budget = recovery_budget(&config, request);
    if budget.is_zero() {
        return first;
    }
    if outage_outlived(state, &config, request, budget) {
        record_recovery(state, request, "outlived");
        let mut outcome = first;
        outcome.error = Some(
            RouterError::new(
                ErrorCode::NoEligibleTarget,
                "every model behind this alias has been unreachable for longer than its recovery wait",
            )
            .with_retry_after(OUTLIVED_RETRY_AFTER_SECS),
        );
        return outcome;
    }
    await_recovery(
        state,
        &config,
        request,
        groups,
        &permissions,
        key,
        sink,
        first,
        budget,
        Pass::INTERACTIVE,
    )
}

/// One pass of a queued job (orchestration §11.9).
///
/// [`execute_for_key`] without its two waits for capacity. A job waits in the
/// job queue and nowhere else: it never joins the admission queue, so a
/// refusal for a full slot comes back at once, and it never parks, so a model
/// still to be started comes back as `activation_queued`. The job queue puts
/// it back in its place either way, and a worker is free for a job a slave
/// can take now.
///
/// `parked` is whether the job queue already counts this job as parked demand
/// for its capability (specification 26.10): it re-asks the batching queue
/// without being counted again, as a parked request does. An outage also
/// returns immediately so the job queue can retry without holding a worker.
#[allow(
    clippy::too_many_arguments,
    reason = "a pass of one job, fully specified; a struct here would only move the arguments"
)]
pub fn execute_job_pass(
    state: &RouterState,
    request: &CanonicalRequest,
    groups: &[GroupId],
    permissions: hypellm_core::rbac::PermissionSet,
    key: Option<&KeyId>,
    sink: &mut dyn EventSink,
    parked: bool,
    artifact: Option<&crate::job_exchange::ArtifactRun<'_>>,
) -> Outcome {
    let config = state.config();
    let with_alias_sampling = alias_sampling(&config, request);
    let request = with_alias_sampling.as_ref().unwrap_or(request);
    let pass = Pass {
        parked,
        queue_wait: false,
        artifact,
    };
    execute_once(
        state,
        &config,
        request,
        groups,
        &permissions,
        key,
        sink,
        pass,
    )
}

/// The queue class a request from this caller belongs to.
///
/// The principal's class, else its tenant's (`AdmissionController::class_for`),
/// which a key may lower and never raise. One function, so the admission queue
/// and the job queue cannot disagree about who a caller is.
#[must_use]
pub fn priority_class(state: &RouterState, request: &CanonicalRequest, key: Option<&KeyId>) -> PriorityClass {
    let principal_class = state
        .admission
        .class_for(&request.tenant, &request.principal);
    key_restriction(state, key)
        .as_ref()
        .map_or(principal_class, |r| r.cap_priority(principal_class))
}

/// How one pass through the pipeline may wait, and what it sends.
#[derive(Debug, Clone, Copy)]
struct Pass<'a> {
    /// Already counted in the batching queue for the whole of its wait
    /// (specification 26.10), so it re-asks without being counted again.
    parked: bool,
    /// May wait in the admission queue for a slot. A job may not: it waits in
    /// the job queue instead, in that queue's order.
    queue_wait: bool,
    /// An artifact job, run against a shim in place of one exchange
    /// (orchestration §11.5).
    artifact: Option<&'a crate::job_exchange::ArtifactRun<'a>>,
}

impl Pass<'static> {
    /// A request holding its connection, on its first pass.
    const INTERACTIVE: Self = Self {
        parked: false,
        queue_wait: true,
        artifact: None,
    };
    /// A parked request's later passes.
    const PARKED: Self = Self {
        parked: true,
        queue_wait: true,
        artifact: None,
    };
}

/// One routing pass decided under `config`, whatever the router's current
/// configuration is.
///
/// For tests of the moment between routing and acting: a publication that
/// lands after a request was routed must still be honoured where the request
/// makes a slave do work, and this is how a test puts a request in exactly
/// that position without racing a thread.
#[cfg(any(test, feature = "test-harness"))]
pub fn execute_under(
    state: &RouterState,
    config: &hypellm_config::ValidatedConfig,
    request: &CanonicalRequest,
    groups: &[GroupId],
    permissions: &hypellm_core::rbac::PermissionSet,
    sink: &mut dyn EventSink,
) -> Outcome {
    execute_once(state, config, request, groups, permissions, None, sink, Pass::INTERACTIVE)
}

/// The request with its alias's llama.cpp sampler defaults filled in, or
/// `None` when there is nothing to fill (the common case, which costs no copy).
///
/// Defaults, not overrides: a field the client sent is the client's.
fn alias_sampling(
    config: &hypellm_config::ValidatedConfig,
    request: &CanonicalRequest,
) -> Option<CanonicalRequest> {
    let fixed = config
        .snapshot
        .aliases
        .get(&request.requested_model)?
        .llamacpp_sampling;
    let sent = &request.sampling.llamacpp;
    let fills = (sent.dry_multiplier.is_none() && fixed.dry_multiplier.is_some())
        || (sent.repeat_penalty.is_none() && fixed.repeat_penalty.is_some());
    if !fills {
        return None;
    }
    let mut request = request.clone();
    let llamacpp = &mut request.sampling.llamacpp;
    llamacpp.dry_multiplier = llamacpp.dry_multiplier.or(fixed.dry_multiplier);
    llamacpp.repeat_penalty = llamacpp.repeat_penalty.or(fixed.repeat_penalty);
    Some(request)
}

/// The longest recovery wait any of the alias's targets allows.
///
/// Per provider, because a provider is one machine's endpoint: a flaky LAN box
/// deserves a minute to come back, a hosted API none. The alias's candidates
/// are known before routing, so the wait does not depend on which of them the
/// router last tried.
pub(crate) fn recovery_budget(
    config: &hypellm_config::ValidatedConfig,
    request: &CanonicalRequest,
) -> Duration {
    let snapshot = &config.snapshot;
    let Some(alias) = snapshot.aliases.get(&request.requested_model) else {
        return Duration::ZERO;
    };
    let longest = alias
        .permitted_targets
        .iter()
        .filter_map(|id| snapshot.targets.get(id))
        .filter_map(|target| snapshot.providers.get(&target.provider_id))
        .map(|provider| provider.recovery_wait_ms)
        .max()
        .unwrap_or(0);
    Duration::from_millis(longest)
}

/// The `Retry-After` on a refusal for want of capacity.
const CAPACITY_RETRY_AFTER_SECS: u32 = 5;

/// The `Retry-After` on a refusal for an outage that outlived its recovery
/// wait: long enough not to invite a retry loop, short enough that a caller
/// notices a model started again within a minute.
const OUTLIVED_RETRY_AFTER_SECS: u32 = 60;

/// How long a queued job waits out an outage of its alias's targets.
///
/// The providers' `recovery_wait_ms` where any is set; otherwise, when a
/// target is a job shim whose record leaves it unset, the job's whole
/// patience. A job holds no connection while it waits, so the bound that makes
/// an interactive wait short does not apply; the job's own deadline still ends
/// it. An explicit `recovery_wait_ms=0` keeps failing at once.
pub(crate) fn job_recovery_budget(
    config: &hypellm_config::ValidatedConfig,
    request: &CanonicalRequest,
) -> Duration {
    let configured = recovery_budget(config, request);
    if !configured.is_zero() {
        return configured;
    }
    let snapshot = &config.snapshot;
    let defaults_to_patience = snapshot
        .aliases
        .get(&request.requested_model)
        .into_iter()
        .flat_map(|alias| alias.permitted_targets.iter())
        .filter_map(|id| snapshot.targets.get(id))
        .filter_map(|target| snapshot.providers.get(&target.provider_id))
        .any(|provider| {
            provider.family == hypellm_core::target::ProviderFamily::Job
                && !config.recovery_wait_explicit.contains(&provider.id)
        });
    if defaults_to_patience {
        Duration::from_millis(
            config
                .settings
                .job_retention_ms
                .max(config.settings.default_deadline_ms),
        )
    } else {
        Duration::ZERO
    }
}

/// Whether a failed outcome is "every model is down" rather than a refusal.
///
/// Only an outage is worth waiting out: nothing reached the client, at least
/// one target was unreachable, and nothing failed for a reason time does not
/// cure. A caller over quota, an unknown alias, or a provider rejecting the
/// request must hear so at once — waiting would only make the answer slower.
pub(crate) fn awaits_recovery(outcome: &Outcome) -> bool {
    use hypellm_core::event::UpstreamErrorClass;
    if outcome.is_success()
        || outcome.saw_output
        || outcome.error.as_ref().is_some_and(|e| {
            matches!(
                e.code,
                ErrorCode::TokenBudgetExhausted
                    | ErrorCode::InternalFault
                    | ErrorCode::Forbidden
                    | ErrorCode::RateLimited
                    | ErrorCode::InvalidRequest
                    | ErrorCode::Unauthenticated
                    | ErrorCode::AdapterNotAuthorized
                    | ErrorCode::AdapterRetired
                    | ErrorCode::AdapterGateUnavailable
                    | ErrorCode::AdapterNotRoutable
            )
        })
    {
        return false;
    }
    let unreachable = |reason: ExclusionReason| {
        matches!(
            reason,
            ExclusionReason::CircuitOpen
                | ExclusionReason::ProbeUnreachable
                | ExclusionReason::Unhealthy
                | ExclusionReason::FleetStateStale
                | ExclusionReason::FleetAgentUnavailable
        )
    };
    let mut any_unreachable = outcome
        .trace
        .exclusions
        .iter()
        .any(|e| unreachable(e.reason));
    for attempt in &outcome.trace.attempts {
        match attempt.outcome {
            // A 5xx before acceptance counts: llama.cpp answers 503 while it is
            // still loading weights, which is exactly a machine coming back.
            AttemptOutcome::FailedBeforeAcceptance(
                UpstreamErrorClass::Connection
                | UpstreamErrorClass::Timeout
                | UpstreamErrorClass::ServerError,
            ) => any_unreachable = true,
            _ => return false,
        }
    }
    any_unreachable
        && !outcome.trace.exclusions.iter().any(|e| {
            matches!(
                e.reason,
                ExclusionReason::CapacityExhausted | ExclusionReason::BudgetExceeded
            )
        })
}

/// Wait, with backoff, for a target to come back, re-running the request.
///
/// Bounded three ways: by the providers' `recovery_wait_ms`, by the request's
/// own deadline, and by `settings max_recovery_waiters` concurrent waiters —
/// past that, the outage is reported at once, as it was before this existed.
/// Every round is an ordinary pass through the pipeline, so reservations,
/// breakers and the no-splice rule apply unchanged: nothing has been sent, so
/// a later round is a first attempt as far as the client is concerned.
#[allow(clippy::too_many_arguments)]
fn await_recovery(
    state: &RouterState,
    config: &hypellm_config::ValidatedConfig,
    request: &CanonicalRequest,
    groups: &[GroupId],
    permissions: &hypellm_core::rbac::PermissionSet,
    key: Option<&KeyId>,
    sink: &mut dyn EventSink,
    first: Outcome,
    budget: Duration,
    pass: Pass<'_>,
) -> Outcome {
    const FIRST_DELAY: Duration = Duration::from_millis(250);
    const MAX_DELAY: Duration = Duration::from_secs(2);

    let limit = config.settings.max_recovery_waiters;
    let admitted = state
        .recovery_waiters
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
            (n < limit).then(|| n + 1)
        })
        .is_ok();
    if !admitted {
        record_recovery(state, request, "refused");
        return first;
    }
    if !enter_alias_recovery(state, config, &request.requested_model) {
        state.recovery_waiters.fetch_sub(1, Ordering::SeqCst);
        record_recovery(state, request, "refused");
        return first;
    }

    let clock = state.clock.as_ref();
    let until = Deadline::after(clock, budget).min(request.limits.deadline);
    let target = pending_target(&first).cloned();
    let pending = PendingGauge::enter(state, request, target.as_ref(), "recovery");
    sink.recovery_wait();
    sink.wait_status(WaitStatus::Recovery);
    let mut outcome = first;
    let mut delay = FIRST_DELAY;
    let result = loop {
        if until.is_expired(clock) {
            break "expired";
        }
        clock.sleep(delay.min(until.remaining(clock)));
        // A streamed request gets a keepalive each round, so an idle-timeout
        // intermediary does not drop it; and a client that left is noticed
        // here rather than after the next attempt.
        if sink.keepalive().is_err() {
            break "client_gone";
        }
        outcome = execute_once(state, config, request, groups, permissions, key, sink, pass);
        // The machine may be back before its model has started. Keep the
        // ordinary cold-model queueing behavior during that transition too.
        if pass.queue_wait && awaits_activation(&outcome) {
            outcome = await_activation(
                state,
                config,
                request,
                groups,
                permissions,
                key,
                sink,
                outcome,
            );
        }
        if !awaits_recovery(&outcome) {
            break if outcome.is_success() {
                "recovered"
            } else {
                "failed"
            };
        }
        // A round may have reported a different wait; this is the one in force.
        sink.wait_status(WaitStatus::Recovery);
        delay = delay.saturating_mul(2).min(MAX_DELAY);
    };
    pending.leave();
    leave_alias_recovery(state, &request.requested_model);
    state.recovery_waiters.fetch_sub(1, Ordering::SeqCst);
    record_recovery(state, request, result);
    outcome.recovery_waited = true;
    outcome
}

/// Take one of an alias's recovery-waiter places, if it has one free.
fn enter_alias_recovery(
    state: &RouterState,
    config: &hypellm_config::ValidatedConfig,
    alias: &AliasId,
) -> bool {
    let limit = config.settings.max_recovery_waiters_per_alias;
    let Ok(mut by_alias) = state.recovery_waiters_by_alias.lock() else {
        return false;
    };
    let count = by_alias.entry(alias.clone()).or_insert(0);
    if limit != 0 && *count >= limit {
        if *count == 0 {
            by_alias.remove(alias);
        }
        return false;
    }
    *count = count.saturating_add(1);
    true
}

/// Give back what [`enter_alias_recovery`] took, exactly once.
fn leave_alias_recovery(state: &RouterState, alias: &AliasId) {
    let mut by_alias = state
        .recovery_waiters_by_alias
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(count) = by_alias.get_mut(alias) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            by_alias.remove(alias);
        }
    }
}

/// Whether every target of the request's alias has been unreachable to the
/// liveness probe for longer than `budget`.
///
/// A wait that long has already been given to the requests that came before:
/// a machine back from a reboot answers well within it. Past it, the models
/// were most likely stopped on purpose, and holding every new caller for the
/// whole budget only turns a fast refusal into a slow one. A target the probe
/// does not watch — a fleet deployment, or with probing off — never counts as
/// outlived, so those keep waiting as before. Nor does one whose provider sets
/// `on_demand`: an autoscaler starts it, so however long it has been down it
/// is cold, and the waiting request is what it counts to wake it.
fn outage_outlived(
    state: &RouterState,
    config: &hypellm_config::ValidatedConfig,
    request: &CanonicalRequest,
    budget: Duration,
) -> bool {
    let Some(alias) = config.snapshot.aliases.get(&request.requested_model) else {
        return false;
    };
    let budget_ms = u64::try_from(budget.as_millis()).unwrap_or(u64::MAX);
    let now = state.clock.now_millis();
    !alias.permitted_targets.is_empty()
        && alias.permitted_targets.iter().all(|target| {
            let on_demand = config
                .snapshot
                .targets
                .get(target)
                .and_then(|t| config.snapshot.providers.get(&t.provider_id))
                .is_some_and(|provider| provider.on_demand);
            !on_demand
                && state
                    .health
                    .probe_status(target)
                    .and_then(|status| status.unreachable_for_ms(now))
                    .is_some_and(|down| down >= budget_ms)
        })
}

/// Whether a failed request should park for a cold model (specification 26.10).
///
/// Only when the one thing in the way is an activation that is coming but has
/// not started — demand batching has not reached its trigger, or the host is
/// busy with another activation — and nothing was sent. A key-budget refusal
/// ends the request (specification 12.2), and so does any client-visible
/// output, so neither parks.
fn awaits_activation(outcome: &Outcome) -> bool {
    !outcome.is_success()
        && !outcome.saw_output
        && outcome
            .trace
            .exclusions
            .iter()
            .any(|e| e.reason == ExclusionReason::ActivationQueued)
        && !outcome
            .trace
            .exclusions
            .iter()
            .any(|e| e.reason == ExclusionReason::BudgetExceeded)
}

/// How long a parked request waits between rounds when nothing wakes it.
///
/// The fleet wakes parked requests on every commitment, settlement and
/// observation; this bounds the two things it does not signal — a warm target
/// freeing a concurrency slot, and the batching queue's age trigger coming due.
const PARK_SLICE: Duration = Duration::from_millis(250);

/// Park a request until a cold model it can use is started, a warm one frees
/// up, or its deadline passes (specification 26.10).
///
/// The request stays counted in the batching queue for its capability for the
/// whole wait, so its demand and its age accumulate toward the trigger — a
/// request that asked, left, and asked again would restart the age each time
/// and never reach it. Each round is an ordinary pass through the pipeline,
/// so it holds no admission reservation or budget between rounds, re-routes
/// against current belief (a warm target with a free slot outranks a cold one
/// and is simply taken), rides an activation somebody else started, or pays
/// for the activation itself once the queue says so.
///
/// Bounded by the request deadline and by `settings max_parked_requests`
/// concurrent parked requests; past that, the request fails over as it did
/// before parking existed. Like a recovery waiter, a parked request holds its
/// connection.
#[allow(clippy::too_many_arguments)]
fn await_activation(
    state: &RouterState,
    config: &hypellm_config::ValidatedConfig,
    request: &CanonicalRequest,
    groups: &[GroupId],
    permissions: &hypellm_core::rbac::PermissionSet,
    key: Option<&KeyId>,
    sink: &mut dyn EventSink,
    first: Outcome,
) -> Outcome {
    let Some(fleet) = state.fleet() else {
        return first;
    };
    let Some(capability) = config
        .snapshot
        .aliases
        .get(&request.requested_model)
        .and_then(|alias| alias.capability)
    else {
        return first;
    };
    let limit = config.settings.max_parked_requests;
    let admitted = state
        .parked_requests
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
            (n < limit).then(|| n + 1)
        })
        .is_ok();
    if !admitted {
        record_parking(state, request, "refused");
        return first;
    }
    if !fleet.park(capability) {
        state.parked_requests.fetch_sub(1, Ordering::SeqCst);
        record_parking(state, request, "refused");
        return first;
    }
    let class = priority_class(state, request, key);
    fleet.park_alias(&request.requested_model, class);

    let clock = state.clock.as_ref();
    let until = request.limits.deadline;
    let target = pending_target(&first).cloned();
    let pending = PendingGauge::enter(state, request, target.as_ref(), "parked");
    sink.wait_status(WaitStatus::Parked);
    let mut outcome = first;
    let mut seen = fleet.wake_signal().generation();
    let result = loop {
        if until.is_expired(clock) {
            break "expired";
        }
        let _ = clock.wait_signal(
            fleet.wake_signal(),
            seen,
            PARK_SLICE.min(until.remaining(clock)),
        );
        if sink.keepalive().is_err() {
            break "client_gone";
        }
        // Read before the round, so a change made while it runs wakes the
        // next wait at once rather than being slept through.
        seen = fleet.wake_signal().generation();
        outcome = execute_once(
            state,
            config,
            request,
            groups,
            permissions,
            key,
            sink,
            Pass::PARKED,
        );
        if !awaits_activation(&outcome) {
            break if outcome.is_success() {
                "served"
            } else {
                "failed"
            };
        }
        // A round may have reported a different wait; this is the one in force.
        sink.wait_status(WaitStatus::Parked);
    };
    pending.leave();
    fleet.unpark_alias(&request.requested_model, class);
    fleet.unpark(capability);
    state.parked_requests.fetch_sub(1, Ordering::SeqCst);
    record_parking(state, request, result);
    outcome
}

fn record_parking(state: &RouterState, request: &CanonicalRequest, result: &str) {
    let mut labels = hypellm_telemetry::Labels::one(hypellm_telemetry::LabelName::Outcome, result);
    if let Some(alias) = alias_label(state, request) {
        labels = labels.with(hypellm_telemetry::LabelName::Alias, alias);
    }
    state.telemetry.count(
        hypellm_telemetry::names::PARKED_WAITS,
        "Requests that parked for a cold model to be started, by outcome.",
        &labels,
    );
}

fn record_recovery(state: &RouterState, request: &CanonicalRequest, result: &str) {
    let mut labels = hypellm_telemetry::Labels::one(hypellm_telemetry::LabelName::Outcome, result);
    if let Some(alias) = alias_label(state, request) {
        labels = labels.with(hypellm_telemetry::LabelName::Alias, alias);
    }
    state.telemetry.count(
        hypellm_telemetry::names::RECOVERY_WAITS,
        "Requests that waited for an unreachable target to recover, by outcome.",
        &labels,
    );
}

/// The configured target whose attempt or relevant exclusion caused a wait.
fn pending_target(outcome: &Outcome) -> Option<&TargetId> {
    outcome
        .trace
        .attempts
        .last()
        .map(|attempt| &attempt.target)
        .or_else(|| {
            outcome
                .trace
                .exclusions
                .iter()
                .find(|exclusion| {
                    matches!(
                        exclusion.reason,
                        ExclusionReason::ActivationQueued
                            | ExclusionReason::CircuitOpen
                            | ExclusionReason::ProbeUnreachable
                            | ExclusionReason::Unhealthy
                            | ExclusionReason::FleetStateStale
                            | ExclusionReason::FleetAgentUnavailable
                    )
                })
                .map(|exclusion| &exclusion.target)
        })
}

/// What a client is told while a model starts: the plan's estimate, if any.
fn activation_status(view: &crate::fleet::FleetView, target: &TargetId) -> WaitStatus {
    let eta = view.eta_ms(target);
    WaitStatus::Activation {
        eta_ms: (eta > 0).then_some(eta),
    }
}

/// One request counted in `hypellm_pending_requests` while it waits.
///
/// Left explicitly with [`PendingGauge::leave`]; `Drop` covers only an unwind,
/// so the gauge cannot drift upward if a path forgets.
struct PendingGauge<'a> {
    state: &'a RouterState,
    labels: Option<hypellm_telemetry::Labels>,
}

impl<'a> PendingGauge<'a> {
    fn enter(
        state: &'a RouterState,
        request: &CanonicalRequest,
        target: Option<&TargetId>,
        reason: &str,
    ) -> Self {
        let mut labels =
            hypellm_telemetry::Labels::one(hypellm_telemetry::LabelName::Reason, reason);
        if let Some(alias) = alias_label(state, request) {
            labels = labels.with(hypellm_telemetry::LabelName::Alias, alias);
        }
        if let Some(target) = target {
            labels = labels.with(hypellm_telemetry::LabelName::Target, target.as_str());
        }
        state.telemetry.metrics.gauge_add(
            hypellm_telemetry::names::PENDING_REQUESTS,
            "Requests waiting for a model, by target, alias, and what they wait for.",
            &labels,
            1,
        );
        Self {
            state,
            labels: Some(labels),
        }
    }

    fn leave(mut self) {
        self.release();
    }

    fn release(&mut self) {
        if let Some(labels) = self.labels.take() {
            self.state.telemetry.metrics.gauge_add(
                hypellm_telemetry::names::PENDING_REQUESTS,
                "Requests waiting for a model, by target, alias, and what they wait for.",
                &labels,
                -1,
            );
        }
    }
}

impl Drop for PendingGauge<'_> {
    fn drop(&mut self) {
        self.release();
    }
}

/// The tokens one attempt against `target` reserves from the key's budget.
///
/// Specification 12.1: "a conservative input-token bound plus the enforced
/// maximum output tokens", and when the client supplied no output limit, "the
/// effective policy/target limit". The input bound uses the target's own
/// declarations, as the context-window filter does. The output bound is the
/// client's limit, else the limit the adapter will send on the target's
/// behalf, else — for a target that declares none — its context window, which
/// is the only ceiling left. Operations that generate nothing reserve no
/// output.
fn budget_tokens(
    request: &CanonicalRequest,
    target: &hypellm_core::target::Target,
    default_document_token_estimate: u32,
) -> u64 {
    use hypellm_core::canonical::Operation;
    let estimate = target.token_estimate(request.reasoning_effort, default_document_token_estimate);
    let input = request.estimated_input_tokens_for(&estimate);
    let output = match request.operation {
        Operation::Embeddings | Operation::Rerank | Operation::Tokenize | Operation::Job => 0,
        Operation::Chat | Operation::Responses => {
            let capabilities = &target.capabilities;
            let cap = request.limits.max_output_tokens.unwrap_or(
                if capabilities.max_output_tokens == 0 {
                    capabilities.max_context_tokens
                } else {
                    capabilities.max_output_tokens
                },
            );
            // The reasoning tier's multiplier, for the reason the admission
            // estimate applies it: a high-effort request can produce several
            // times its visible output.
            u64::from(cap).saturating_mul(u64::from(estimate.output_multiplier.max(1)))
        }
    };
    input.saturating_add(output)
}

/// Finish a budget hold and say so if the ledger could not keep up with it.
fn finish_budget(
    state: &RouterState,
    hold: Option<hypellm_core::budget::BudgetReservation>,
    usage: Option<u64>,
) {
    let Some(hold) = hold else { return };
    let settlement = match usage {
        Some(actual) => hold.settle(actual),
        None => hold.retain(),
    };
    if !settlement.durable {
        // The charge stands in memory and the key admits nothing until it is
        // written; what an operator needs to know is that the disk is why.
        state.telemetry.log(
            &hypellm_telemetry::Event::critical("budget.overrun_not_durable").int_field(
                hypellm_telemetry::Field::Count,
                settlement.overrun,
            ),
        );
    }
}

/// The affinity table's limits from the configuration in force.
fn affinity_limits(config: &hypellm_config::ValidatedConfig) -> hypellm_core::AffinityLimits {
    hypellm_core::AffinityLimits {
        ttl_ms: config.settings.conversation_affinity_ttl_ms,
        max_entries: usize::try_from(config.settings.conversation_affinity_max_entries)
            .unwrap_or(usize::MAX),
    }
}

/// The request's conversation, when affinity is on.
///
/// An explicit `hypellm_routing.conversation_id` wins; otherwise the
/// conversation is recognised by its opening messages, which is how a harness
/// that sends no identifier still gets affinity (`crate::conversation`).
fn conversation_key(
    state: &RouterState,
    config: &hypellm_config::ValidatedConfig,
    request: &CanonicalRequest,
) -> Option<hypellm_core::ConversationKey> {
    if affinity_limits(config).disabled() {
        return None;
    }
    let derived;
    let id = match request.hints.conversation_id.as_deref() {
        Some(id) => id,
        None => {
            derived = crate::conversation::prefix_fingerprint(
                state.conversation_fingerprint_key.expose(),
                request,
            )?;
            derived.as_str()
        }
    };
    hypellm_core::ConversationKey::new(
        request.tenant.clone(),
        request.principal.clone(),
        request.requested_model.clone(),
        id,
    )
}

/// The current activation epoch of `target`; zero without a fleet.
fn activation_epoch(state: &RouterState, target: &TargetId) -> u64 {
    state
        .fleet
        .get()
        .map_or(0, |fleet| fleet.activation_epoch(target))
}

/// The target that last served this conversation, if its cache can still hold
/// the prefix.
///
/// A target the fleet has started again since, or that is no longer running,
/// has an empty cache, so the observation is dropped rather than steering the
/// conversation to a cold prefix.
fn conversation_target(
    state: &RouterState,
    view: &crate::fleet::FleetView,
    key: &hypellm_core::ConversationKey,
    now_ms: u64,
) -> Option<TargetId> {
    let mut table = state.conversation_affinity.lock().ok()?;
    let observation = table.preferred(key, now_ms)?;
    let target = observation.target.clone();
    let running = matches!(
        view.class(&target),
        hypellm_core::decision::ResidencyClass::Unmanaged | hypellm_core::decision::ResidencyClass::Resident | hypellm_core::decision::ResidencyClass::ResidentBusy
    );
    if running && observation.epoch == activation_epoch(state, &target) {
        Some(target)
    } else {
        table.forget(key);
        None
    }
}

/// Remember that `target` served this conversation successfully.
fn observe_conversation(
    state: &RouterState,
    config: &hypellm_config::ValidatedConfig,
    key: hypellm_core::ConversationKey,
    target: &TargetId,
) {
    let epoch = activation_epoch(state, target);
    let now = state.clock.now_millis();
    if let Ok(mut table) = state.conversation_affinity.lock() {
        table.observe(key, target.clone(), epoch, now, affinity_limits(config));
    }
}

/// One pass through routing and the attempt loop.
#[allow(clippy::too_many_arguments)]
fn execute_once(
    state: &RouterState,
    config: &hypellm_config::ValidatedConfig,
    request: &CanonicalRequest,
    groups: &[GroupId],
    permissions: &hypellm_core::rbac::PermissionSet,
    key: Option<&KeyId>,
    sink: &mut dyn EventSink,
    pass: Pass<'_>,
) -> Outcome {
    let clock = state.clock.as_ref();
    // Specification 19 budgets the *whole* router overhead at 2 ms p50. The
    // millisecond clock that governs deadlines cannot resolve that, so routing
    // is measured on the microsecond source instead.
    let started_micros = clock.now_micros();
    let snapshot = &config.snapshot;

    let attempted: Vec<TargetId> = Vec::new();
    // Read once per round from the live record, so a restriction tightened
    // while this request waited for a machine applies to its next round.
    let restriction = key_restriction(state, key);
    let context = RoutingContext {
        principal: &request.principal,
        groups,
        tenant: &request.tenant,
        attempted: &attempted,
        now_millis: clock.now_millis(),
        key: restriction.as_ref(),
    };

    // Sampled once, before routing, and borrowed for the whole decision. A
    // second sample could classify a target one way for the filter and another
    // for the score.
    let fleet_view = state.fleet_view(request, groups, permissions);
    // Conversation affinity is a soft score, never a pin or an eligibility
    // override: the live state reports it as part of the affinity term.
    let conversation = conversation_key(state, config, request);
    let conversation_target = conversation
        .as_ref()
        .and_then(|key| conversation_target(state, &fleet_view, key, context.now_millis));
    let live = crate::fleet::FleetAwareLiveState::new(state.health.as_ref(), &fleet_view)
        .with_conversation_target(conversation_target.as_ref())
        .with_admission(&state.admission);
    let mut route = snapshot.route(&context, request, &live);

    let mut trace = DecisionTrace {
        request_id: request.request_id,
        policy_digest: snapshot.digest,
        candidates: route.candidates.clone(),
        exclusions: route.exclusions.clone(),
        chosen: None,
        attempts: Vec::new(),
        routing_micros: clock.now_micros().saturating_sub(started_micros),
        pinned: route.pinned,
    };

    if route.candidates.is_empty() {
        return Outcome {
            error: Some(no_candidate_error(&route.exclusions, snapshot, request)),
            trace,
            summary: None,
            saw_output: false,
            recovery_waited: false,
        };
    }

    // The LoRA serving gate, asked only once routing has found the alias
    // servable to this caller. What it allows narrows the ranked list here,
    // after scoring, so neither conversation affinity nor failover below can
    // reach a target it did not allow (`crate::lora_gate`).
    let allowed = match crate::lora_gate::consult(state, config, request) {
        Ok(allowed) => allowed,
        Err(error) => {
            return Outcome {
                error: Some(error),
                trace,
                summary: None,
                saw_output: false,
                recovery_waited: false,
            };
        }
    };
    if let Some(allowed) = &allowed {
        let narrowed = crate::lora_gate::narrow(
            config,
            allowed,
            &mut route.candidates,
            &mut route.exclusions,
        );
        trace.candidates.clone_from(&route.candidates);
        trace.exclusions.clone_from(&route.exclusions);
        if let Err(error) = narrowed {
            return Outcome {
                error: Some(error),
                trace,
                summary: None,
                saw_output: false,
                recovery_waited: false,
            };
        }
        if route.candidates.is_empty() {
            return Outcome {
                error: Some(no_candidate_error(&route.exclusions, snapshot, request)),
                trace,
                summary: None,
                saw_output: false,
                recovery_waited: false,
            };
        }
    }

    let idempotent = request.hints.idempotency_key.is_some();
    let max_attempts = config.settings.max_attempts.max(1);
    let retry_budget = Deadline::after(
        clock,
        Duration::from_millis(config.settings.retry_budget_ms),
    );
    let overall = request.limits.deadline.min(retry_budget);
    // An adapter's answer is bounded besides: a grant revoked after admission
    // keeps it at most this long (`settings lora_gate_max_stream_ms`).
    let overall = if matches!(allowed, Some(crate::lora_gate::Allowed::Adapter(_))) {
        overall.min(Deadline::after(
            clock,
            Duration::from_millis(config.settings.lora_gate_max_stream_ms),
        ))
    } else {
        overall
    };
    let queue_timeout_ms = config.settings.queue_timeout_ms;

    let mut last_failure: Option<AttemptFailure> = None;
    let mut saw_output = false;

    // Specification 6.5: "A model-family change must be explicitly allowed in
    // the alias failover policy."
    //
    // The policy engine also carries this check, but it is reachable only when
    // routing is given a non-empty attempted list, and routing runs once per
    // request with an empty one. Failover happens here, in the retry loop, so
    // the constraint is enforced here — against the family of the first target
    // actually dispatched to, which is the point the request became associated
    // with a model family.
    let allow_family_failover = snapshot
        .aliases
        .get(&request.requested_model)
        .is_none_or(|alias| alias.allow_family_failover);
    let mut first_family: Option<ProviderFamily> = None;

    for (sequence, candidate) in route.candidates.iter().enumerate() {
        if sequence >= usize::try_from(max_attempts).unwrap_or(usize::MAX) {
            break;
        }
        if overall.is_expired(clock) {
            // The deadline is terminal: whatever the last failure was, the
            // caller is told the request ran out of time.
            trace.attempts.push(Attempt {
                target: candidate.target.clone(),
                sequence: u16::try_from(sequence).unwrap_or(u16::MAX),
                first_byte_millis: None,
                total_millis: 0,
                outcome: AttemptOutcome::DeadlineExceeded,
                upstream_status: None,
                provider_code: None,
                output: hypellm_core::decision::OutputTally::default(),
            });
            return Outcome {
                error: Some(RouterError::new(
                    ErrorCode::DeadlineExceeded,
                    "the request deadline expired before a provider responded",
                )),
                trace,
                summary: None,
                saw_output,
                recovery_waited: false,
            };
        }

        let Some(target) = snapshot.targets.get(&candidate.target) else {
            continue;
        };
        let Some(provider) = snapshot.providers.get(&target.provider_id) else {
            continue;
        };

        if !allow_family_failover && first_family.is_some_and(|f| f != provider.family) {
            trace.exclusions.push(hypellm_core::decision::Exclusion {
                target: target.id.clone(),
                reason: ExclusionReason::FamilyFailoverNotAllowed,
            });
            continue;
        }

        // The breaker gate. A half-open breaker admits a limited probe here and
        // is told the outcome below, which is what advances its state machine.
        //
        // The permit is finished exactly once on every path out of this
        // iteration: with an outcome when the attempt says something about the
        // target, and released without one on every other path — refused by a
        // byte, rate, or admission limit, a failed activation, a client that
        // went away. A half-open probe slot that was taken and never returned
        // would refuse the target for good.
        let health = state.health.entry(&target.id, request.operation);
        let Some(permit) = health.breaker.admit(clock.now_millis()) else {
            trace.exclusions.push(hypellm_core::decision::Exclusion {
                target: target.id.clone(),
                reason: ExclusionReason::CircuitOpen,
            });
            continue;
        };

        // Specification 12's Global-layer input byte rate (`DI-053`), checked
        // before the reservation so an exhausted byte budget refuses with no
        // narrower bookkeeping to unwind. This catches what a request-rate
        // limit cannot: a modest number of very large requests.
        // `max_body_bytes` bounds any one of them and the request rate bounds
        // how many arrive, but neither bounds their product.
        if let Err(rejection) = state.admission.try_admit_bytes(
            u64::try_from(request.input_byte_len()).unwrap_or(u64::MAX),
            clock.now_millis(),
        ) {
            trace.exclusions.push(hypellm_core::decision::Exclusion {
                target: target.id.clone(),
                reason: rejection.exclusion_reason(),
            });
            permit.release(clock.now_millis());
            continue;
        }

        // Reserve before any outbound I/O (Appendix B).
        let estimate = request.estimated_total_tokens();
        // Specification 3.2 makes a queue timeout mandatory, and specification
        // 12 removes requests past their deadline "without invoking the
        // provider" — so the wait is the smaller of the two, and a request that
        // has already run out of deadline waits not at all.
        // A job's pass waits not at all: it waits in the job queue instead.
        let queue_budget = if pass.queue_wait {
            std::time::Duration::from_millis(queue_timeout_ms).min(overall.remaining(clock))
        } else {
            std::time::Duration::ZERO
        };
        // The key may lower the principal's class and never raise it.
        let principal_class = state
            .admission
            .class_for(&request.tenant, &request.principal);
        let class = restriction
            .as_ref()
            .map_or(principal_class, |r| r.cap_priority(principal_class));
        // The alias, not just the resolved target: specification 12's
        // "Alias/model" layer limits what the caller asked for, which is the
        // thing they control. A limit attached only to targets would be spread
        // across however many the alias resolves to.
        let waiting = PendingGauge::enter(state, request, Some(&target.id), "capacity");
        // The request id is stable across a job's passes, so it is the job's
        // place in line for its target's machine memory (`hypellm_core::machine`).
        // Only a job leaves a claim behind: a request that may wait waits on the
        // machine itself, and one that may not has no next pass to present it.
        let claim = (!pass.queue_wait).then(|| request.request_id.to_string());
        let reserved = state.admission.reserve_queued_observed(
            &request.tenant,
            &request.principal,
            Some((&request.requested_model, request.operation)),
            &target.id,
            estimate,
            class,
            queue_budget,
            claim.as_deref(),
            &mut |progress| {
                let position = match progress {
                    hypellm_core::admission::QueueProgress::Queued { position } => Some(position),
                    hypellm_core::admission::QueueProgress::AwaitingMemory => None,
                };
                sink.wait_status(WaitStatus::Capacity { position });
            },
        );
        waiting.leave();
        let reservation = match reserved {
            Ok((reservation, waited_millis)) => {
                if waited_millis > 0 {
                    state.telemetry.metrics.histogram_observe(
                        hypellm_telemetry::names::QUEUE_WAIT_MS,
                        "Time spent waiting in the admission queue.",
                        &hypellm_telemetry::Labels::one(
                            hypellm_telemetry::LabelName::Target,
                            target.id.as_str(),
                        ),
                        waited_millis,
                    );
                }
                publish_queue_depth(state, &target.id);
                reservation
            }
            Err((rejection, scope)) => {
                publish_queue_depth(state, &target.id);
                trace.exclusions.push(hypellm_core::decision::Exclusion {
                    target: target.id.clone(),
                    reason: rejection.exclusion_reason(),
                });
                state.telemetry.count(
                    hypellm_telemetry::names::ADMISSION_REJECTIONS,
                    "Admission rejections by scope and reason.",
                    &hypellm_telemetry::Labels::new()
                        .with(hypellm_telemetry::LabelName::Scope, &scope)
                        .with(hypellm_telemetry::LabelName::Reason, rejection.as_str()),
                );
                last_failure = Some(AttemptFailure {
                    phase: dispatch::AttemptPhase::BeforeAcceptance,
                    class: hypellm_core::event::UpstreamErrorClass::RateLimited,
                    error: RouterError::new(
                        rejection.error_code(),
                        "the request exceeded a configured capacity or rate limit",
                    ),
                    provider_code: None,
                    client_cancelled: false,
                });
                permit.release(clock.now_millis());
                continue;
            }
        };

        // Specification 12.1: "After authentication and authorization,
        // admission MUST atomically reserve ... before upstream dispatch", and
        // "each retry/failover attempt needs funded capacity before dispatch".
        // So: per attempt, after the admission reservation (a request the
        // rate limits would refuse anyway should not touch the ledger) and
        // before the fleet step (a model must not be evicted for a request
        // the key cannot pay for).
        //
        // A refusal ends the request. Trying the next candidate would be
        // specification 12.2's "fail over to bypass the key budget": a target
        // with a smaller output limit reserves less, and the caller would be
        // quietly steered to it by an empty balance.
        //
        // `/v1/tokenize` is not a token-metered inference operation and is
        // not charged, and neither is an artifact job, whose cost is
        // accelerator time (orchestration §11.5) — nothing token-denominated
        // can say what it spent.
        let metered = !matches!(
            request.operation,
            hypellm_core::canonical::Operation::Tokenize | hypellm_core::canonical::Operation::Job
        );
        let mut budget_hold = match key.filter(|_| metered) {
            None => None,
            Some(key) => {
                let tokens =
                    budget_tokens(request, target, snapshot.default_document_token_estimate);
                match state.budgets.reserve(key, &request.tenant, tokens) {
                    Ok(hold) => Some(hold),
                    Err(refusal) => {
                        reservation.release_unused();
                        permit.release(clock.now_millis());
                        trace.exclusions.push(hypellm_core::decision::Exclusion {
                            target: target.id.clone(),
                            reason: ExclusionReason::BudgetExceeded,
                        });
                        let error = match refusal {
                            hypellm_core::budget::BudgetRefusal::Exhausted { payment } => {
                                state.telemetry.count(
                                    hypellm_telemetry::names::ADMISSION_REJECTIONS,
                                    "Admission rejections by scope and reason.",
                                    &hypellm_telemetry::Labels::new()
                                        .with(hypellm_telemetry::LabelName::Scope, "key")
                                        .with(
                                            hypellm_telemetry::LabelName::Reason,
                                            ErrorCode::TokenBudgetExhausted.as_str(),
                                        ),
                                );
                                // The key's own instructions, else its
                                // tenant's, else none.
                                RouterError::token_budget_exhausted(payment.or_else(|| {
                                    config
                                        .tenants
                                        .get(&request.tenant)
                                        .and_then(|tenant| tenant.payment.clone())
                                }))
                            }
                            // The ledger could not be written. That says
                            // nothing about the balance, so it is not a 402 —
                            // and it is not admitted on the strength of a
                            // reservation that would not survive a restart.
                            hypellm_core::budget::BudgetRefusal::Unavailable => {
                                state.telemetry.log(&hypellm_telemetry::Event::critical(
                                    "budget.reservation_not_durable",
                                ));
                                RouterError::internal()
                            }
                        };
                        return Outcome {
                            trace,
                            summary: None,
                            error: Some(error),
                            saw_output,
                            recovery_waited: false,
                        };
                    }
                }
            }
        };

        // Every reservation this attempt needs is now held.
        sink.admitted();

        // The fleet step, placed here deliberately: after the admission
        // reservation and before any outbound I/O. Evicting a running model and
        // *then* discovering the tenant is over quota is exactly the unforced
        // error Appendix B's ordering exists to prevent.
        //
        // Activation failure is strictly before upstream acceptance, so
        // specification 6.5 failover applies unchanged and the no-splice rule
        // is untouched: the loop simply moves to the next candidate.
        if candidate.residency == hypellm_core::decision::ResidencyClass::Activating {
            // Somebody else already paid for this swap; this request rides on
            // it rather than dispatching into a model that has not finished
            // loading. This is what turns a burst of ten requests into one
            // activation *and* ten served requests, rather than one activation
            // and nine failovers.
            let waiting = PendingGauge::enter(state, request, Some(&target.id), "activation");
            sink.wait_status(activation_status(&fleet_view, &target.id));
            let waited = wait_for(state, request, candidate, overall);
            waiting.leave();
            if let Err(reason) = waited {
                trace.exclusions.push(hypellm_core::decision::Exclusion {
                    target: target.id.clone(),
                    reason,
                });
                // Nothing was sent: the whole estimate goes back.
                reservation.release_unused();
                if let Some(hold) = budget_hold.take() {
                    hold.release();
                }
                permit.release(clock.now_millis());
                continue;
            }
        } else if candidate.residency.requires_activation() {
            let waiting = PendingGauge::enter(state, request, Some(&target.id), "activation");
            sink.wait_status(activation_status(&fleet_view, &target.id));
            let activated =
                activate_for(
                    state,
                    request,
                    groups,
                    restriction.as_ref(),
                    &fleet_view,
                    candidate,
                    overall,
                    pass.parked,
                );
            waiting.leave();
            match activated {
                Ok(()) => {}
                Err(reason) => {
                    trace.exclusions.push(hypellm_core::decision::Exclusion {
                        target: target.id.clone(),
                        reason,
                    });
                    // The reservation is released here, on this path as on
                    // every other, before the next candidate asks for
                    // capacity. Nothing was sent, so nothing was consumed.
                    reservation.release_unused();
                    if let Some(hold) = budget_hold.take() {
                        hold.release();
                    }
                    permit.release(clock.now_millis());
                    last_failure = Some(AttemptFailure {
                        phase: dispatch::AttemptPhase::BeforeAcceptance,
                        class: hypellm_core::event::UpstreamErrorClass::Connection,
                        // Deliberately vague: "capability unavailable", and not
                        // a word about which host, which accelerator, or what
                        // else is loaded there.
                        error: RouterError::new(
                            ErrorCode::NoEligibleTarget,
                            "the requested capability is not available",
                        ),
                        provider_code: None,
                        client_cancelled: false,
                    });
                    continue;
                }
            }
        }

        // Counted against the deployment for the whole dispatch, so an idle
        // stop (specification 26.10) cannot take it down underneath this
        // request. Refused when an idle stop has already claimed it: the
        // model is going, so this is a target that is about to need
        // activation again, and the request parks rather than failing.
        let dispatch_hold = match state.fleet().map(|fleet| fleet.enter_dispatch(&target.id)) {
            None | Some(Ok(None)) => None,
            Some(Ok(Some(hold))) => Some(hold),
            Some(Err(_)) => {
                trace.exclusions.push(hypellm_core::decision::Exclusion {
                    target: target.id.clone(),
                    reason: ExclusionReason::ActivationQueued,
                });
                reservation.release_unused();
                if let Some(hold) = budget_hold.take() {
                    hold.release();
                }
                permit.release(clock.now_millis());
                continue;
            }
        };

        // Every wait is behind it: what follows is upstream I/O.
        sink.dispatching(&target.native_model);
        sink.wait_status(WaitStatus::Ready);

        // Recorded before dispatch: the request is bound to this family from
        // the moment an attempt is made against it, whether or not it succeeds.
        first_family.get_or_insert(provider.family);

        health.enter();
        // Specification 17 lists active streams among the required signals.
        // Bracketed around the dispatch itself rather than around the request,
        // because the number an operator needs is how many upstream exchanges
        // are open right now — a request queued behind admission is not one.
        let streaming = request.stream.enabled;
        let by_target =
            hypellm_telemetry::Labels::one(hypellm_telemetry::LabelName::Target, target.id.as_str());
        if streaming {
            state.telemetry.metrics.gauge_add(
                hypellm_telemetry::names::ACTIVE_STREAMS,
                "Upstream streams currently open, by target.",
                &by_target,
                1,
            );
        }
        let adapter = adapter_for(provider.family);
        // An artifact job runs against a shim, and only against one: a job
        // routed to any other family, or a single exchange routed to a shim,
        // is refused before anything is sent.
        // Filled by the exchange whatever its outcome, so a failed attempt
        // leaves a record of how far it got.
        let mut progress = dispatch::AttemptProgress::default();
        let mut monitored = MonitoredSink {
            inner: sink,
            activity: key.and_then(|key| state.traffic.in_flight.start(request, key, target)),
            clock,
        };
        let mut result = match pass.artifact {
            Some(run) if provider.family == hypellm_core::target::ProviderFamily::Job => {
                crate::job_exchange::run(state, request, target, provider, run, overall)
            }
            Some(_) => Err(dispatch::AttemptFailure {
                phase: dispatch::AttemptPhase::BeforeAcceptance,
                class: hypellm_core::event::UpstreamErrorClass::UnsupportedFeature,
                error: RouterError::new(
                    ErrorCode::NoEligibleTarget,
                    "an artifact job is served by a job service only",
                ),
                provider_code: None,
                client_cancelled: false,
            }),
            None => dispatch::attempt(
                state,
                request,
                target,
                provider,
                adapter,
                overall,
                &mut monitored,
                &mut progress,
            ),
        };

        // Specification 22.2 step 16's bounded overlap. A rotation performed
        // before the provider activated the new secret would otherwise take the
        // target out of service until somebody noticed; inside the window the
        // superseded secret carries the request instead.
        //
        // Deliberately narrow, because a fallback that quietly works is how a
        // bad rotation stays invisible until the window closes and everything
        // fails at once, uncorrelated with the change that caused it:
        //
        // - only on an authentication failure, and only *before acceptance*, so
        //   nothing has reached the client and no inference was billed;
        // - only once, and only if a superseded secret is still live;
        // - every use is a `critical` log event and sets `rotation_unaccepted`
        //   on the credential listing, so the operator is told that their new
        //   credential is not being accepted rather than left to find out.
        let mut served_by_superseded = false;
        if let Err(failure) = &result {
            if failure.class == hypellm_core::event::UpstreamErrorClass::Authentication
                && failure.phase == dispatch::AttemptPhase::BeforeAcceptance
                && provider.credential_ref.is_some()
                && pass.artifact.is_none()
            {
                let mut retried_progress = dispatch::AttemptProgress::default();
                let retried = dispatch::attempt_with(
                    state,
                    request,
                    target,
                    provider,
                    adapter,
                    overall,
                    &mut monitored,
                    dispatch::CredentialChoice::Superseded,
                    &mut retried_progress,
                );
                if retried.is_ok() {
                    state.telemetry.log(
                        &hypellm_telemetry::Event::critical("credential.rotation_unaccepted")
                            .str_field(
                                hypellm_telemetry::Field::Detail,
                                "the provider refused the rotated credential; the superseded \
                                 one is carrying requests until its overlap window closes",
                            )
                            .str_field(
                                hypellm_telemetry::Field::Target,
                                target.id.as_str(),
                            ),
                    );
                    state.telemetry.count(
                        hypellm_telemetry::names::CREDENTIAL_FALLBACKS,
                        "Requests served with a superseded credential after a rotation.",
                        &hypellm_telemetry::Labels::one(
                            hypellm_telemetry::LabelName::Target,
                            target.id.as_str(),
                        ),
                    );
                    result = retried;
                    progress = retried_progress;
                    served_by_superseded = true;
                }
            }
        }

        drop(monitored);

        // A success with the *current* secret retires the superseded one at
        // once, so in a healthy rotation the window lasts one request and
        // nothing above ever fires.
        //
        // Only the current one: retiring after a fallback success would discard
        // the secret that just carried the request and close the window on its
        // first use, which is the opposite of a bounded overlap.
        if result.is_ok() && !served_by_superseded {
            if let Some(reference) = &provider.credential_ref {
                state.credentials.retire_superseded(reference);
            }
        }
        if streaming {
            // Decremented on every path out of the dispatch — success, error,
            // timeout, cancellation — for the same reason a reservation is
            // released on every path: a gauge that only counts up is worse than
            // no gauge, because it reads as load that is not there.
            state.telemetry.metrics.gauge_add(
                hypellm_telemetry::names::ACTIVE_STREAMS,
                "Upstream streams currently open, by target.",
                &by_target,
                -1,
            );
        }
        health.exit();
        if let (Some(fleet), Some(hold)) = (state.fleet(), dispatch_hold) {
            fleet.leave_dispatch(hold);
        }

        match result {
            Ok(summary) => {
                saw_output |= summary.saw_output;
                // Reconcile the estimate against what the provider reported
                // (specification 12).
                let actual = summary.usage.total();
                // Reserved minus reconciled, which is what validates the
                // effort multipliers and the per-document constants against
                // reality. Labelled by what made the estimate hard: a request
                // with documents and one with a reasoning tier over-estimate
                // for different reasons, and an operator tuning one needs to
                // see it separately from the other.
                //
                // Only the over-estimate is recorded, because that is the
                // direction the estimator is *supposed* to err in; an
                // under-estimate would mean a request slipped past a quota,
                // which is a defect rather than a tuning signal.
                let source = if request.document_parts() > 0 {
                    "document"
                } else if request.reasoning_effort
                    != hypellm_core::canonical::ReasoningEffort::Unset
                {
                    "effort"
                } else {
                    "base"
                };
                // Labelled by target as well as by source, because that is
                // what makes the histogram actionable: `target bytes_per_token`
                // is declared per target, and an operator calibrating it needs
                // to know which target is over-reserving. The target id is
                // administrator-configured and therefore bounded — the same
                // reason `Host` and `Deployment` are admissible labels — so
                // this adds no unbounded cardinality (specification 17.1).
                state.telemetry.metrics.histogram_observe(
                    hypellm_telemetry::names::TOKEN_ESTIMATE_ERROR,
                    "Reserved minus reconciled tokens, when the estimate was high.",
                    &hypellm_telemetry::Labels::new()
                        .with(hypellm_telemetry::LabelName::UsageSource, source)
                        .with(hypellm_telemetry::LabelName::Target, target.id.as_str()),
                    estimate.saturating_sub(actual),
                );
                reservation.commit(actual);
                // The key's budget settles against *validated provider usage*
                // only. Where the provider reported none, the reservation is
                // kept as the charge: specification 12.1 retains it "rather
                // than refunding uncertain consumption", and the router's own
                // estimate of what was used is exactly that uncertainty.
                finish_budget(
                    state,
                    budget_hold.take(),
                    summary.usage.is_reported().then_some(actual),
                );
                health.finish_success(
                    permit,
                    summary.first_byte_millis.unwrap_or(0),
                    summary.total_millis,
                    clock.now_millis(),
                );
                publish_breaker_state(state, &health, &target.id, clock.now_millis());
                trace.attempts.push(Attempt {
                    target: target.id.clone(),
                    sequence: u16::try_from(sequence).unwrap_or(u16::MAX),
                    first_byte_millis: summary.first_byte_millis,
                    total_millis: summary.total_millis,
                    outcome: AttemptOutcome::Success,
                    upstream_status: progress.upstream_status,
                    provider_code: None,
                    output: progress.output,
                });
                trace.chosen = Some(target.id.clone());
                if let Some(key) = conversation {
                    observe_conversation(state, config, key, &target.id);
                }
                return Outcome {
                    trace,
                    summary: Some(summary),
                    error: None,
                    saw_output,
                    recovery_waited: false,
                };
            }
            Err(failure) => {
                // Released explicitly, never left to `Drop` (which charges
                // the whole estimate as if it had been consumed). A failure
                // before acceptance means the provider refused or never saw
                // the request, so nothing was consumed and the estimate is
                // refunded in full; without this, every pre-acceptance
                // failover attempt cost the caller a full estimate of token
                // budget. After acceptance the provider may have done the
                // work and reported nothing, so the estimate is charged —
                // the conservative direction.
                match failure.phase {
                    dispatch::AttemptPhase::BeforeAcceptance => {
                        reservation.release_unused();
                        // "Requests rejected before upstream acceptance incur
                        // no token charge."
                        if let Some(hold) = budget_hold.take() {
                            hold.release();
                        }
                    }
                    dispatch::AttemptPhase::AfterAcceptance
                    | dispatch::AttemptPhase::AfterOutput => {
                        reservation.commit(estimate);
                        // Accepted, and no usage to settle against: a cut
                        // stream, a timeout, a client that left.
                        finish_budget(state, budget_hold.take(), None);
                    }
                }
                if failure.client_cancelled {
                    // The caller went away. That is not the target's fault, so
                    // it is not recorded against it — but a probe slot this
                    // request held is still returned.
                    permit.release(clock.now_millis());
                } else {
                    health.finish_failure(permit, failure.class, clock.now_millis());
                }
                publish_breaker_state(state, &health, &target.id, clock.now_millis());

                if failure.phase == dispatch::AttemptPhase::AfterOutput {
                    saw_output = true;
                }
                // A client that left is recorded as that, not as the
                // connection failure it is reported to the caller as: the
                // trace is read by an operator asking whose fault it was.
                let outcome = match failure.phase {
                    _ if failure.client_cancelled => AttemptOutcome::Cancelled,
                    dispatch::AttemptPhase::BeforeAcceptance => {
                        AttemptOutcome::FailedBeforeAcceptance(failure.class)
                    }
                    dispatch::AttemptPhase::AfterAcceptance => {
                        AttemptOutcome::FailedAfterAcceptance(failure.class)
                    }
                    dispatch::AttemptPhase::AfterOutput => {
                        AttemptOutcome::FailedAfterOutput(failure.class)
                    }
                };
                trace.attempts.push(Attempt {
                    target: target.id.clone(),
                    sequence: u16::try_from(sequence).unwrap_or(u16::MAX),
                    first_byte_millis: progress.first_byte_millis,
                    total_millis: progress.total_millis,
                    outcome,
                    upstream_status: progress.upstream_status,
                    provider_code: failure.provider_code.clone(),
                    output: progress.output,
                });
                if !failure.client_cancelled
                    && let Some(attempt) = trace.attempts.last()
                {
                    log_failed_attempt(state, request, attempt);
                }

                state.telemetry.count(
                    hypellm_telemetry::names::UPSTREAM_ERRORS,
                    "Upstream errors by class.",
                    &hypellm_telemetry::Labels::new()
                        .with(hypellm_telemetry::LabelName::Target, target.id.as_str())
                        .with(hypellm_telemetry::LabelName::Reason, failure.class.as_str()),
                );

                let may_retry = failure.may_failover(idempotent);
                let error = failure.error.clone();
                last_failure = Some(failure);
                if !may_retry {
                    return Outcome {
                        trace,
                        summary: None,
                        error: Some(error),
                        saw_output,
                        recovery_waited: false,
                    };
                }
                state.telemetry.count(
                    hypellm_telemetry::names::RETRIES_TOTAL,
                    "Retries and failovers.",
                    &hypellm_telemetry::Labels::one(
                        hypellm_telemetry::LabelName::Target,
                        target.id.as_str(),
                    ),
                );
            }
        }
    }

    let error = last_failure.map_or_else(
        || {
            RouterError::new(
                ErrorCode::NoEligibleTarget,
                "no target met the policy, health, and capability requirements",
            )
        },
        |f| f.error,
    );

    Outcome {
        trace,
        summary: None,
        error: Some(error),
        saw_output,
        recovery_waited: false,
    }
}

/// Choose the error for a request that produced no candidate at all.
///
/// The distinction matters to a caller: an alias they are not authorized for
/// must look the same as one that does not exist (specification 8.2's
/// `model_not_found`: "Alias absent **or hidden for caller**"), while a
/// genuine capacity or health problem is a 503.
fn no_candidate_error(
    exclusions: &[hypellm_core::decision::Exclusion],
    snapshot: &hypellm_core::policy::PolicySnapshot,
    request: &CanonicalRequest,
) -> RouterError {
    // Fleet access and a key restriction count as authorization here: an
    // alias whose every target the caller is kept off is hidden from
    // `/v1/models`, so it must answer exactly as an absent alias does — and a
    // distinct error would tell the caller the model exists somewhere they
    // are kept off.
    if !snapshot.aliases.contains_key(&request.requested_model)
        || exclusions.iter().all(|e| {
            matches!(
                e.reason,
                ExclusionReason::NotAuthorizedForAlias
                    | ExclusionReason::FleetAccessDenied
                    | ExclusionReason::KeyRestricted
            )
        })
    {
        return RouterError::new(
            ErrorCode::ModelNotFound,
            "the requested model is not available",
        )
        .with_param("model");
    }

    if exclusions
        .iter()
        .any(|e| e.reason == ExclusionReason::CapacityExhausted)
    {
        // A hint, not a promise: a slot frees when a generation ends, which is
        // seconds for most. A caller who would rather not retry can send
        // `Prefer: respond-async` and be queued as a job instead.
        return RouterError::new(
            ErrorCode::CapacityExhausted,
            "no target has capacity for this request",
        )
        .with_retry_after(CAPACITY_RETRY_AFTER_SECS);
    }

    // Named, so a caller knows which field to drop or which alias to use.
    if exclusions
        .iter()
        .all(|e| e.reason == ExclusionReason::LogprobsUnsupported)
    {
        return RouterError::new(
            ErrorCode::NoEligibleTarget,
            "no target for this model returns logprobs or accepts logit_bias",
        )
        .with_param("logprobs");
    }

    RouterError::new(
        ErrorCode::NoEligibleTarget,
        "no target met the policy, health, and capability requirements",
    )
}

/// The restriction of the key a request was made with, if it was made with one.
///
/// A key whose record cannot be found is narrowed to nothing rather than to
/// nothing at all: records are never deleted, so this cannot happen, and if it
/// did, the direction to fail in is the one that serves no model.
pub(crate) fn key_restriction(
    state: &RouterState,
    key: Option<&KeyId>,
) -> Option<hypellm_core::key_restriction::KeyRestriction> {
    let key = key?;
    Some(state.keys.get(key).map_or_else(
        || hypellm_core::key_restriction::KeyRestriction {
            models: Some(std::collections::BTreeSet::new()),
            ..Default::default()
        },
        |record| record.restrictions,
    ))
}

/// Publish how many requests are waiting for this target's capacity.
///
/// Specification 17 lists queue depth among the required signals. Published
/// from the scope's own counter rather than tracked separately, so the gauge
/// cannot disagree with the bound `max_queued` actually enforces.
fn publish_queue_depth(state: &RouterState, target: &hypellm_core::ids::TargetId) {
    let Some(scope) = state.admission.target_scope(target) else {
        return;
    };
    state.telemetry.metrics.gauge_set(
        hypellm_telemetry::names::QUEUE_DEPTH,
        "Requests waiting for a concurrency slot, by target.",
        &hypellm_telemetry::Labels::one(hypellm_telemetry::LabelName::Target, target.as_str()),
        i64::from(scope.queued()),
    );
}

/// Publish the breaker's current state as a gauge.
///
/// Specification 17 lists breaker state among the required signals. Published
/// as one series per state with a zero/one value rather than as a single series
/// holding an enum ordinal, because an ordinal is unreadable in an alert
/// expression and its meaning changes silently if a variant is ever inserted.
fn publish_breaker_state(
    state: &RouterState,
    health: &hypellm_core::health::TargetHealth,
    target: &hypellm_core::ids::TargetId,
    now_ms: u64,
) {
    let current = health.breaker.state(now_ms);
    for candidate in [
        hypellm_core::health::BreakerState::Closed,
        hypellm_core::health::BreakerState::Open,
        hypellm_core::health::BreakerState::HalfOpen,
    ] {
        state.telemetry.metrics.gauge_set(
            hypellm_telemetry::names::BREAKER_STATE,
            "Circuit breaker state per target: 1 for the current state, 0 otherwise.",
            &hypellm_telemetry::Labels::new()
                .with(hypellm_telemetry::LabelName::Target, target.as_str())
                .with(
                    hypellm_telemetry::LabelName::BreakerState,
                    candidate.as_str(),
                ),
            i64::from(candidate == current),
        );
    }
}

/// Emit the metrics and the log line for a completed request.
pub fn record_completion(
    state: &RouterState,
    request: &CanonicalRequest,
    outcome: &Outcome,
    total_millis: u64,
    principal_key: Option<&hypellm_core::ids::KeyId>,
) {
    let code = outcome
        .error
        .as_ref()
        .map_or("ok", |e| e.code.as_str());

    let labels = hypellm_telemetry::Labels::new()
        .with(
            hypellm_telemetry::LabelName::Protocol,
            request.protocol.as_str(),
        )
        .with(
            hypellm_telemetry::LabelName::Operation,
            request.operation.as_str(),
        )
        .with(hypellm_telemetry::LabelName::Outcome, code);
    state.telemetry.count(
        hypellm_telemetry::names::REQUESTS_TOTAL,
        "Requests by protocol, operation, and outcome.",
        &labels,
    );

    // Whether the reasoning tiers are used as expected, and whether the
    // expensive ones succeed at the same rate as the cheap ones. Both labels
    // are closed enums, so the series count is bounded by construction.
    state.telemetry.count(
        hypellm_telemetry::names::REQUESTS_BY_EFFORT,
        "Requests by reasoning tier and outcome.",
        &hypellm_telemetry::Labels::new()
            .with(
                hypellm_telemetry::LabelName::Effort,
                request.reasoning_effort.as_str(),
            )
            .with(hypellm_telemetry::LabelName::Outcome, code),
    );

    // `hypellm_router_overhead_milliseconds` and the `router_ms` log field are
    // published series: changing their unit under a deployment would silently
    // reinterpret every existing dashboard and alert threshold, so the trace's
    // microseconds are converted here rather than the series being renamed.
    //
    // Rounding up keeps a bucketed sample an upper bound on the true value,
    // matching `Histogram::quantile_upper_bound`, and keeps a 1.4 ms overhead
    // from being reported as if it were under one millisecond. The cost is that
    // this metric cannot distinguish 1 µs from 1000 µs — which is precisely why
    // specification 19's targets are measured by `hypellm-bench` against the
    // trace's `routing_micros`, not by scraping this series.
    let routing_millis = outcome.trace.routing_micros.div_ceil(1000);

    state.telemetry.metrics.histogram_observe(
        hypellm_telemetry::names::ROUTER_OVERHEAD_MS,
        "Router processing time, excluding upstream time.",
        &hypellm_telemetry::Labels::one(
            hypellm_telemetry::LabelName::Operation,
            request.operation.as_str(),
        ),
        routing_millis,
    );

    // Specification 17 lists "target latency/error" among the required signals.
    // The error half was already emitted per attempt; this is the latency half,
    // and it is deliberately per *target* rather than per operation — the
    // question an operator asks of it is "which provider got slow", which a
    // per-operation series cannot answer.
    if let (Some(summary), Some(target)) = (&outcome.summary, &outcome.trace.chosen) {
        let by_target =
            hypellm_telemetry::Labels::one(hypellm_telemetry::LabelName::Target, target.as_str());
        if let Some(first_byte) = summary.first_byte_millis {
            state.telemetry.metrics.histogram_observe(
                hypellm_telemetry::names::UPSTREAM_FIRST_BYTE_MS,
                "Time to the first byte from the selected target.",
                &by_target,
                first_byte,
            );
        }
        state.telemetry.metrics.histogram_observe(
            hypellm_telemetry::names::UPSTREAM_LATENCY_MS,
            "Total upstream exchange time for the selected target.",
            &by_target,
            summary.total_millis,
        );
    }

    // Every exclusion the decision recorded. Without this the exposition can
    // say that requests failed but not why no target was eligible, which is the
    // first question asked when a routing change goes wrong — and the decision
    // trace that does carry the answer is sampled, not scraped.
    for exclusion in &outcome.trace.exclusions {
        state.telemetry.count(
            hypellm_telemetry::names::ROUTING_EXCLUSIONS,
            "Targets excluded from a routing decision, by reason.",
            &hypellm_telemetry::Labels::new()
                .with(
                    hypellm_telemetry::LabelName::Target,
                    exclusion.target.as_str(),
                )
                .with(
                    hypellm_telemetry::LabelName::Reason,
                    exclusion.reason.code(),
                ),
        );
    }

    if let Some(summary) = &outcome.summary {
        state.telemetry.metrics.counter_add(
            hypellm_telemetry::names::TOKENS_TOTAL,
            "Tokens accounted, by provenance.",
            &hypellm_telemetry::Labels::new()
                .with(
                    hypellm_telemetry::LabelName::UsageSource,
                    summary.usage.source.as_str(),
                )
                .with(
                    hypellm_telemetry::LabelName::Operation,
                    request.operation.as_str(),
                ),
            summary.usage.total(),
        );
        record_model_throughput(state, request, outcome, summary);
    }

    let event = hypellm_telemetry::Event::new(
        if outcome.is_success() {
            hypellm_telemetry::Severity::Info
        } else {
            hypellm_telemetry::Severity::Warn
        },
        "request.completed",
    )
    .str_field(
        hypellm_telemetry::Field::RequestId,
        &request.request_id.to_string(),
    )
    .str_field(
        hypellm_telemetry::Field::Tenant,
        &state.telemetry.pseudonyms.tenant(request.tenant.as_str()),
    )
    .str_field(
        hypellm_telemetry::Field::Principal,
        &state
            .telemetry
            .pseudonyms
            .principal(request.principal.as_str()),
    )
    .str_field(
        hypellm_telemetry::Field::Alias,
        request.requested_model.as_str(),
    )
    // On a failure nothing was chosen, and the target that failed is the
    // first thing an operator asks about.
    .opt_str_field(
        hypellm_telemetry::Field::Target,
        outcome
            .trace
            .chosen
            .as_ref()
            .or_else(|| outcome.trace.attempts.last().map(|a| &a.target))
            .map(TargetId::as_str),
    )
    .str_field(
        hypellm_telemetry::Field::Operation,
        request.operation.as_str(),
    )
    .str_field(hypellm_telemetry::Field::Code, code)
    .str_field(
        hypellm_telemetry::Field::ConfigDigest,
        &outcome.trace.policy_digest.short(),
    )
    .int_field(hypellm_telemetry::Field::RouterMs, routing_millis)
    .int_field(hypellm_telemetry::Field::TotalMs, total_millis)
    .int_field(
        hypellm_telemetry::Field::Attempts,
        u64::try_from(outcome.trace.attempts.len()).unwrap_or(u64::MAX),
    );

    // The trace is retained for the decision explorer (specification 15.3).
    // Recording it here, once, means every completed request is explorable and
    // no handler can forget to do it.
    state.decisions.record(
        request.tenant.clone(),
        outcome.trace.clone(),
        state.clock.wall_millis(),
    );

    record_traffic(state, request, outcome, routing_millis);
    record_usage(state, request, outcome, principal_key);

    let event = match &outcome.summary {
        Some(summary) => event
            .int_field(
                hypellm_telemetry::Field::InputTokens,
                summary.usage.input_tokens,
            )
            .int_field(
                hypellm_telemetry::Field::OutputTokens,
                summary.usage.output_tokens,
            )
            .int_field(
                hypellm_telemetry::Field::CachedInputTokens,
                summary.usage.cached_input_tokens,
            ),
        None => event,
    };
    // Time to the first streamed event: prompt processing plus queueing, the
    // half of latency that output tokens per second cannot show. Unstreamed,
    // the first byte is the whole response, so it is not logged as if it were.
    let event = match &outcome.summary {
        Some(summary) if outcome.is_success() && request.stream.enabled => {
            match summary.first_byte_millis {
                Some(first) => event.int_field(hypellm_telemetry::Field::FirstByteMs, first),
                None => event,
            }
        }
        _ => event,
    };
    let event = match outcome.trace.attempts.last() {
        Some(attempt) if !outcome.is_success() => with_failed_attempt(event, attempt),
        _ => event,
    };

    state.telemetry.log(&event);
}

/// One failed attempt, as it happens.
///
/// `request.completed` describes only the attempt a request ended on, and a
/// job pass that finds its shim busy and puts the job back completes nothing,
/// so without this an attempt that failed and was then retried left only a
/// counter. Bounded by the attempts a request may make (`max_attempts`, and a
/// job's pass and retry caps); a caller leaving is not the target's failure
/// and is not logged as one.
fn log_failed_attempt(state: &RouterState, request: &CanonicalRequest, attempt: &Attempt) {
    let event = hypellm_telemetry::Event::new(hypellm_telemetry::Severity::Warn, "request.attempt_failed")
        .str_field(
            hypellm_telemetry::Field::RequestId,
            &request.request_id.to_string(),
        )
        .str_field(
            hypellm_telemetry::Field::Alias,
            request.requested_model.as_str(),
        )
        .str_field(hypellm_telemetry::Field::Target, attempt.target.as_str())
        .str_field(
            hypellm_telemetry::Field::Operation,
            request.operation.as_str(),
        )
        .int_field(
            hypellm_telemetry::Field::Attempts,
            u64::from(attempt.sequence).saturating_add(1),
        );
    state.telemetry.log(&with_failed_attempt(event, attempt));
}

/// The last attempt of a failed request, on its `request.completed` line.
///
/// A failure has no usage to report, and without this a stream cut off after
/// twenty minutes of tool-call arguments and a refusal in the first second
/// left the same line. Statuses, codes and sizes only (specification 10): the
/// provider's message and the output itself stay out of the log.
fn with_failed_attempt(
    event: hypellm_telemetry::Event,
    attempt: &Attempt,
) -> hypellm_telemetry::Event {
    use hypellm_telemetry::Field;
    let output = &attempt.output;
    let mut event = event
        .str_field(Field::AttemptOutcome, attempt.outcome.code())
        .opt_str_field(
            Field::ErrorClass,
            attempt.outcome.error_class().map(|c| c.as_str()),
        )
        .opt_str_field(Field::ProviderCode, attempt.provider_code.as_deref())
        .int_field(Field::DurationMs, attempt.total_millis);
    if let Some(status) = attempt.upstream_status {
        event = event.int_field(Field::UpstreamStatus, u64::from(status));
    }
    if let Some(first_byte) = attempt.first_byte_millis {
        event = event.int_field(Field::FirstByteMs, first_byte);
    }
    if output.deltas > 0 {
        event = event
            .int_field(Field::OutputDeltas, output.deltas)
            .int_field(Field::TextBytes, output.text_bytes)
            .int_field(Field::ReasoningBytes, output.reasoning_bytes)
            .int_field(Field::ToolArgumentBytes, output.tool_argument_bytes)
            .int_field(Field::ToolCalls, u64::from(output.tool_calls));
    }
    if let (Some(period), Some(span)) = (output.repeat_period, output.repeat_bytes) {
        event = event
            .int_field(Field::RepeatPeriod, u64::from(period))
            .int_field(Field::RepeatBytes, u64::from(span));
    }
    event
}

/// Fold a completed request into the rolling rate and latency window.
///
/// Specification 15.3 puts "request rate, latency, errors" on the overview
/// screen, and none of the three can be read back from the metric registry: its
/// counters are cumulative since the router started, so a rate taken from them
/// is the average over the whole uptime rather than what is happening now. This
/// is the one place where the outcome class, the routing time and the upstream
/// time are all still in hand, so the window is written here.
///
/// On the monotonic clock rather than the wall clock. The window measures
/// intervals, and a wall clock that steps — an NTP correction, a virtual
/// machine resuming — would move a sample into a slot that has already been
/// summed, or into one that will never be.
/// The alias label for a request: the configured alias it named, or nothing.
///
/// `requested_model` is caller-supplied, so it is a label only when it names an
/// alias the administrator declared (specification 17.1: no label may take an
/// unbounded value from a request).
pub(crate) fn alias_label<'a>(state: &RouterState, request: &'a CanonicalRequest) -> Option<&'a str> {
    state
        .config()
        .snapshot
        .aliases
        .contains_key(&request.requested_model)
        .then(|| request.requested_model.as_str())
}

/// Per-model token counters and generation speed.
///
/// Counters rather than a precomputed rate, which is the Prometheus idiom:
/// `rate(hypellm_model_output_tokens_total[1m])` is throughput per model over
/// whatever window the query asks for. The histogram answers the other
/// question — how fast one request decodes — which a throughput figure cannot,
/// because ten slow requests in parallel look like one fast one.
fn record_model_throughput(
    state: &RouterState,
    request: &CanonicalRequest,
    outcome: &Outcome,
    summary: &AttemptSummary,
) {
    let Some(target) = outcome.trace.chosen.as_ref() else {
        return;
    };
    let mut labels =
        hypellm_telemetry::Labels::one(hypellm_telemetry::LabelName::Target, target.as_str());
    if let Some(alias) = alias_label(state, request) {
        labels = labels.with(hypellm_telemetry::LabelName::Alias, alias);
    }
    state.telemetry.metrics.counter_add(
        hypellm_telemetry::names::MODEL_INPUT_TOKENS,
        "Input tokens by target and alias.",
        &labels,
        summary.usage.input_tokens,
    );
    state.telemetry.metrics.counter_add(
        hypellm_telemetry::names::MODEL_OUTPUT_TOKENS,
        "Output tokens by target and alias.",
        &labels,
        summary.usage.output_tokens,
    );

    // Decode time: from the first byte to the end when the response streamed,
    // because time to first byte is prompt processing and queueing, not
    // generation. Unstreamed, the whole exchange is all there is to divide by.
    let generating_micros = match summary.first_byte_micros {
        Some(first) if request.stream.enabled && first < summary.total_micros => {
            summary.total_micros.saturating_sub(first)
        }
        _ => summary.total_micros,
    };
    let rate = summary
        .usage
        .output_tokens
        .saturating_mul(1_000_000)
        .checked_div(generating_micros);
    if let Some(rate) = rate.filter(|_| summary.usage.output_tokens > 0) {
        state.telemetry.metrics.histogram_observe_in(
            hypellm_telemetry::names::OUTPUT_TOKENS_PER_SECOND,
            "Output tokens per second of generation, per completed request.",
            &hypellm_telemetry::Labels::one(hypellm_telemetry::LabelName::Target, target.as_str()),
            hypellm_telemetry::metrics::RATE_BUCKETS_PER_SECOND,
            rate,
        );
    }
}

fn record_traffic(
    state: &RouterState,
    request: &CanonicalRequest,
    outcome: &Outcome,
    routing_millis: u64,
) {
    let status = match &outcome.error {
        None => hypellm_admin_api::UsageStatus::Success,
        Some(error) => hypellm_admin_api::UsageStatus::from_status(error.code.status()),
    };
    state.traffic.record(
        &request.tenant,
        &hypellm_admin_api::TrafficSample {
            status,
            router_millis: routing_millis,
            // Absent when the request never reached a target. A refusal is not
            // a fast upstream exchange, and recording it as zero would pull the
            // latency of a router that is refusing everything towards nothing.
            upstream_millis: outcome.summary.as_ref().map(|summary| summary.total_millis),
            input_tokens: outcome
                .summary
                .as_ref()
                .map_or(0, |summary| summary.usage.input_tokens),
            output_tokens: outcome
                .summary
                .as_ref()
                .map_or(0, |summary| summary.usage.output_tokens),
        },
        state.clock.now_millis(),
    );
}

/// Fold a completed request into the usage aggregate.
///
/// Specification 15.3's usage screen is "per authorized scope, model/alias,
/// operation, status, cost class". Every one of those dimensions is known here
/// and nowhere later, so the fold happens on the completion path rather than
/// being reconstructed from logs.
///
/// A request that never reached a target still counts: a tenant that is being
/// refused for capacity needs to see the refusals, and a usage screen that
/// showed only successes would make a broken deployment look idle.
fn record_usage(
    state: &RouterState,
    request: &CanonicalRequest,
    outcome: &Outcome,
    principal_key: Option<&hypellm_core::ids::KeyId>,
) {
    let status = match &outcome.error {
        None => hypellm_admin_api::UsageStatus::Success,
        Some(error) => hypellm_admin_api::UsageStatus::from_status(error.code.status()),
    };

    let target = outcome.trace.chosen.clone();
    let cost_class = target
        .as_ref()
        .and_then(|id| {
            state
                .config()
                .snapshot
                .targets
                .get(id)
                .map(|target| target.cost_class)
        })
        .unwrap_or(hypellm_core::canonical::CostClass::CHEAPEST);

    let usage = outcome
        .summary
        .as_ref()
        .map(|summary| summary.usage)
        .unwrap_or_default();

    state.usage.record(
        &hypellm_admin_api::UsageSample {
            tenant: request.tenant.clone(),
            principal: request.principal.clone(),
            alias: request.requested_model.clone(),
            target,
            operation: request.operation,
            status,
            cost_class,
            usage,
            key_id: principal_key.cloned(),
        },
        state.clock.wall_millis(),
    );

    // Specification 12's budget layer, charged from provider-reported usage
    // rather than from the admission estimate (`DI-053`). A scope with no
    // budget configured is unaffected: `record_spend` returns immediately when
    // the figure is zero, and a scope whose `budget_minor_units` is zero never
    // consults its ledger.
    let config = state.config();
    let spent = target_of(&outcome.trace)
        .and_then(|id| hypellm_config::price_in_effect(&config.prices, id, state.clock.wall_millis()))
        .map_or(0, |price| {
            // (input, output, cached input): the order `PriceSchedule`
            // declares and the usage view uses. Passing the cache second
            // charged output tokens at the cached rate.
            price.cost_minor_units(
                usage.input_tokens,
                usage.output_tokens,
                usage.cached_input_tokens,
            )
        });
    state.admission.record_spend(
        &request.tenant,
        &request.principal,
        Some((&request.requested_model, request.operation)),
        outcome.trace.chosen.as_ref(),
        spent,
        state.clock.now_millis(),
    );

}

/// The target a decision chose, if it chose one.
fn target_of(trace: &hypellm_core::decision::DecisionTrace) -> Option<&hypellm_core::ids::TargetId> {
    trace.chosen.as_ref()
}

/// Wait for an activation somebody else started.
///
/// Bounded by the request's own deadline. The wait is reported as
/// `hypellm_fleet_queue_wait_milliseconds`, which is the cost of batching as
/// the caller actually experienced it — the number an operator needs to decide
/// whether `activation_max_wait_ms` is set well.
fn wait_for(
    state: &RouterState,
    request: &CanonicalRequest,
    candidate: &hypellm_core::decision::Candidate,
    deadline: Deadline,
) -> Result<(), ExclusionReason> {
    let Some(fleet) = state.fleet() else {
        return Err(ExclusionReason::FleetAgentUnavailable);
    };
    let clock = state.clock.as_ref();
    let remaining = u64::try_from(deadline.remaining(clock).as_millis()).unwrap_or(u64::MAX);
    match fleet.await_ready(&candidate.target, remaining) {
        Ok(waited) => {
            let capability = state
                .config()
                .snapshot
                .aliases
                .get(&request.requested_model)
                .and_then(|a| a.capability);
            if let Some(capability) = capability {
                state.telemetry.metrics.histogram_observe(
                    hypellm_telemetry::names::FLEET_QUEUE_WAIT_MS,
                    "Time a request spent waiting for a cold capability to become available.",
                    &hypellm_telemetry::Labels::one(
                        hypellm_telemetry::LabelName::Capability,
                        capability.as_str(),
                    ),
                    waited,
                );
            }
            fleet.record_served(&candidate.target);
            Ok(())
        }
        Err("fleet_activation_timeout") => Err(ExclusionReason::ActivationExceedsDeadline),
        Err(_) => Err(ExclusionReason::HostCapacityInsufficient),
    }
}

/// Make a cold candidate ready, or say why it could not be.
///
/// Returns the exclusion reason to record against the target. Nothing here
/// names a host, an accelerator, or what else is loaded: specification-extension
/// 15 makes fleet topology management-plane data, and a data-plane error that
/// disclosed it would be a cross-tenant leak by another name.
#[allow(clippy::too_many_arguments)]
fn activate_for(
    state: &RouterState,
    request: &CanonicalRequest,
    groups: &[GroupId],
    restriction: Option<&hypellm_core::key_restriction::KeyRestriction>,
    view: &crate::fleet::FleetView,
    candidate: &hypellm_core::decision::Candidate,
    deadline: Deadline,
    parked: bool,
) -> Result<(), ExclusionReason> {
    // Asked again here, at the point where a request would make a slave do
    // work, and not only left to the routing filter that put this candidate
    // in the list. Routing ran against the snapshot of its moment; this runs
    // against the current one, so a publication that took the caller off this
    // slave between the two is honoured before a model is loaded for them.
    let current = state.config();
    let context = RoutingContext {
        principal: &request.principal,
        groups,
        tenant: &request.tenant,
        attempted: &[],
        now_millis: 0,
        key: restriction,
    };
    if !current
        .snapshot
        .fleet_access_permits(&context, &request.requested_model, &candidate.target)
    {
        return Err(ExclusionReason::FleetAccessDenied);
    }

    let Some(fleet) = state.fleet() else {
        // A candidate classified as needing activation by a router with no
        // fleet runtime is a contradiction; refuse rather than dispatch to
        // something that is not running.
        return Err(ExclusionReason::FleetAgentUnavailable);
    };
    let Some(plan) = view.plan(&candidate.target) else {
        return Err(ExclusionReason::FleetStateStale);
    };

    // Batching. Ten requests for one cold capability should cost one swap, not
    // ten, so only the request that trips the threshold pays for it.
    let config = state.config();
    let capability = config
        .snapshot
        .aliases
        .get(&request.requested_model)
        .and_then(|a| a.capability);
    //
    // A parked request is already counted in the queue for the whole of its
    // wait, so it re-asks without being counted again; anyone else is counted
    // for the length of this call.
    if let Some(capability) = capability {
        // Ranked by the asker's class (orchestration §11.9), resolved as
        // admission resolves it.
        let principal_class = state
            .admission
            .class_for(&request.tenant, &request.principal);
        let class = restriction.map_or(principal_class, |r| r.cap_priority(principal_class));
        let admission = if parked {
            fleet.poll_queue(capability, plan, class)
        } else {
            fleet.admit_to_queue(capability, plan, class)
        };
        match admission {
            hypellm_fleet::governance::QueueAdmission::Activate => {}
            hypellm_fleet::governance::QueueAdmission::Wait { .. } => {
                // Not this attempt's job to block here, holding an admission
                // slot for a whole model load: it moves on to the next
                // candidate, and if nothing serves it, the request parks
                // (specification 26.10) without holding anything.
                if !parked {
                    fleet.leave_queue(capability);
                }
                return Err(ExclusionReason::ActivationQueued);
            }
            hypellm_fleet::governance::QueueAdmission::Full => {
                if !parked {
                    fleet.leave_queue(capability);
                }
                return Err(ExclusionReason::ActivationBudgetExhausted);
            }
        }
    }

    let clock = state.clock.as_ref();
    let remaining = u64::try_from(deadline.remaining(clock).as_millis()).unwrap_or(u64::MAX);
    let result = fleet.ensure_ready(
        &candidate.target,
        plan,
        &request.request_id.to_hex(),
        remaining,
    );
    if let Some(capability) = capability.filter(|_| !parked) {
        fleet.leave_queue(capability);
    }

    if let crate::fleet::ActivationResult::Failed { code } = &result {
        // A refusal other than "the host is busy" means this deployment cannot
        // be activated right now; it must not keep outranking the others
        // waiting for the same host (specification 26.11).
        if *code != "fleet_busy" {
            fleet.note_refused(&plan.deployment, &plan.host);
        }
    }

    match result {
        crate::fleet::ActivationResult::Ready => {
            fleet.record_served(&candidate.target);
            Ok(())
        }
        crate::fleet::ActivationResult::Failed { code } => Err(match code {
            "fleet_budget_exhausted" => ExclusionReason::ActivationBudgetExhausted,
            // Another activation holds the host, or a plan made a moment ago
            // lost to one committed since. Both pass, so the request parks.
            "fleet_busy" => ExclusionReason::ActivationQueued,
            "fleet_activation_timeout" => ExclusionReason::ActivationExceedsDeadline,
            "fleet_unavailable" => ExclusionReason::FleetAgentUnavailable,
            _ => ExclusionReason::HostCapacityInsufficient,
        }),
    }
}

/// A terminal error event for a stream that has already begun.
///
/// Specification 14: "Emit protocol-supported error event if possible, then
/// close. **Never append failover output.**"
#[must_use]
pub fn terminal_error_event(error: &RouterError) -> CanonicalEvent {
    CanonicalEvent::Error(error.clone())
}

#[cfg(test)]
// The crate-root `deny` in `lib.rs` guards production code. A test module
// indexes its own fixtures and reports failure by panicking; holding it to the
// data-plane rules would only push the panics behind `unwrap_or_else`.
#[allow(
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::integer_division,
    clippy::panic,
    clippy::expect_used,
    reason = "test module: fixtures are indexed directly and failure is a panic"
)]
mod tests {
    use super::*;
    use hypellm_core::decision::Exclusion;
    use hypellm_core::ids::AliasId;

    fn request_for(alias: &str) -> CanonicalRequest {
        let mut request = hypellm_adapters::testing::request_fixture();
        request.requested_model = AliasId::new(alias).unwrap();
        request
    }

    fn empty_snapshot() -> hypellm_core::policy::PolicySnapshot {
        hypellm_core::policy::PolicySnapshot::empty()
    }

    #[test]
    fn an_unknown_alias_is_model_not_found() {
        let error = no_candidate_error(&[], &empty_snapshot(), &request_for("nope"));
        assert_eq!(error.code, ErrorCode::ModelNotFound);
        assert_eq!(error.param.expect("param").as_str(), "model");
    }

    #[test]
    fn an_unauthorized_alias_looks_identical_to_a_missing_one() {
        // Specification 8.2: "Alias absent or hidden for caller." Telling the
        // difference would enumerate the model catalogue.
        let mut snapshot = empty_snapshot();
        let alias = AliasId::new("secret-model").unwrap();
        snapshot.aliases.insert(
            alias.clone(),
            hypellm_core::target::Alias {
                id: alias.clone(),
                capability: None,
                permitted_targets: vec![TargetId::new("t").unwrap()],
                allow_family_failover: false,
                llamacpp_sampling: Default::default(),
                description: None,
            },
        );
        let exclusions = vec![Exclusion {
            target: TargetId::new("t").unwrap(),
            reason: ExclusionReason::NotAuthorizedForAlias,
        }];

        let hidden = no_candidate_error(&exclusions, &snapshot, &request_for("secret-model"));
        let absent = no_candidate_error(&[], &empty_snapshot(), &request_for("nope"));
        assert_eq!(hidden.code, absent.code);
        assert_eq!(hidden.detail.as_str(), absent.detail.as_str());
    }

    #[test]
    fn a_capacity_exclusion_reports_capacity_not_a_missing_model() {
        let mut snapshot = empty_snapshot();
        let alias = AliasId::new("code-premium").unwrap();
        snapshot.aliases.insert(
            alias.clone(),
            hypellm_core::target::Alias {
                id: alias,
                capability: None,
                permitted_targets: vec![TargetId::new("t").unwrap()],
                allow_family_failover: false,
                llamacpp_sampling: Default::default(),
                description: None,
            },
        );
        let exclusions = vec![Exclusion {
            target: TargetId::new("t").unwrap(),
            reason: ExclusionReason::CapacityExhausted,
        }];
        let error = no_candidate_error(&exclusions, &snapshot, &request_for("code-premium"));
        assert_eq!(error.code, ErrorCode::CapacityExhausted);
        assert_eq!(error.status(), 429);
    }

    #[test]
    fn other_exclusions_report_no_eligible_target() {
        let mut snapshot = empty_snapshot();
        let alias = AliasId::new("code-premium").unwrap();
        snapshot.aliases.insert(
            alias.clone(),
            hypellm_core::target::Alias {
                id: alias,
                capability: None,
                permitted_targets: vec![TargetId::new("t").unwrap()],
                allow_family_failover: false,
                llamacpp_sampling: Default::default(),
                description: None,
            },
        );
        // One target lacking logprobs does not make logprobs the reason.
        let exclusions = vec![
            Exclusion {
                target: TargetId::new("t").unwrap(),
                reason: ExclusionReason::ContextWindowTooSmall,
            },
            Exclusion {
                target: TargetId::new("u").unwrap(),
                reason: ExclusionReason::LogprobsUnsupported,
            },
        ];
        let error = no_candidate_error(&exclusions, &snapshot, &request_for("code-premium"));
        assert_eq!(error.code, ErrorCode::NoEligibleTarget);
        assert_eq!(error.status(), 503);
        assert!(error.param.is_none());
    }

    #[test]
    fn a_logprobs_refusal_names_the_field() {
        let mut snapshot = empty_snapshot();
        let alias = AliasId::new("code-premium").unwrap();
        snapshot.aliases.insert(
            alias.clone(),
            hypellm_core::target::Alias {
                id: alias,
                capability: None,
                permitted_targets: vec![TargetId::new("t").unwrap()],
                allow_family_failover: false,
                llamacpp_sampling: Default::default(),
                description: None,
            },
        );
        let exclusions = vec![Exclusion {
            target: TargetId::new("t").unwrap(),
            reason: ExclusionReason::LogprobsUnsupported,
        }];
        let error = no_candidate_error(&exclusions, &snapshot, &request_for("code-premium"));
        assert_eq!(error.code, ErrorCode::NoEligibleTarget);
        assert_eq!(error.param.expect("param").as_str(), "logprobs");
        assert!(error.detail.as_str().contains("logprobs"));
    }

    #[test]
    fn a_terminal_error_event_is_an_error_not_output() {
        let event = terminal_error_event(&RouterError::internal());
        assert!(event.is_terminal());
        assert!(
            !event.is_semantic_output(),
            "an error event must not count as model output"
        );
    }
}
