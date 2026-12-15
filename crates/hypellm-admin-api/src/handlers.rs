//! The `/admin/v1` handlers (specification 16).
//!
//! Every mutating handler goes through the same gate, in this order:
//!
//! 1. **Origin** — on the exact allowlist, or the request is refused
//!    (specification 15.4).
//! 2. **Session** — a valid, unexpired server-side session.
//! 3. **CSRF** — a session-bound token, for anything state-changing
//!    (specification 9.1).
//! 4. **Permission** — the role must carry it (specification 9.3).
//! 5. **Freshness** — sensitive actions need a recent authentication
//!    (specification 9.1).
//! 6. **`If-Match`** — optimistic concurrency on mutation (specification 15.4).
//!
//! The order matters: an unauthenticated caller must not learn whether a
//! resource exists, and a caller from a hostile origin must be stopped before
//! their session cookie is consulted at all.

use hypellm_auth::session::{self, Session};
use hypellm_auth::{SessionRejection, oidc};
use hypellm_config::ValidatedConfig;
use hypellm_core::canonical::Operation;
use hypellm_core::ids::{CredentialRef, PrincipalId, RequestId, TargetId, TenantId};
use hypellm_core::policy::RoutingContext;
use hypellm_core::rbac::Permission;
use hypellm_core::target::AdminState as TargetAdminState;
use hypellm_core::time::Clock;
use hypellm_store::{AuditAction, AuditEvent, AuditOutcome, Store};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use wire_http1::{Headers, Method};
use wire_json::{Limits, Object, Value, parse};

use crate::audit_index::AuditIndex;
use crate::cors::{CorsPolicy, PreflightOutcome};
use crate::decisions::DecisionCache;
use crate::drafts::{DraftStore, PublishRefusal};
use crate::response::{
    ApiError, ApiErrorCode, ApiErrorDetail, ApiResponse, Pagination, etag_for, if_match_satisfied,
    list_envelope,
};
use crate::usage::UsageAggregate;

/// Whether a caller-supplied value may be written into a configuration record.
///
/// The configuration grammar is line-oriented and space-separated
/// (specification 11.1), so a value carrying a space, a newline, or a `#` would
/// not add one field to one record — it would add fields, records, or a comment
/// that swallowed the rest of the line. That is configuration injection, and
/// the fact that the caller needs `EditPolicy` to get here does not make it
/// acceptable: a draft is reviewed by a *second* person, who reads what they
/// were shown and approves what is there.
///
/// The alphabet is the intersection of what the grammar's identifiers, target
/// ids (`provider:model`), and model names actually use. Anything outside it is
/// refused rather than escaped, because a quoted string would still parse and
/// the point is to reject the input, not to make it safe to embed.
fn is_configuration_token(raw: &str) -> bool {
    // A cap, because this becomes a line in a document every future reader of
    // the configuration has to scroll past. Generous next to any real model
    // name, which is the longest of the three fields.
    const MAX: usize = 128;
    !raw.is_empty()
        && raw.chars().count() <= MAX
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '/'))
}

/// Render a caller-supplied token safely into an error message.
///
/// An error naming the value it rejected is worth a great deal — "unknown scope
/// 'inferance'" tells an operator exactly what to fix, and "unknown scope"
/// does not. But the value is caller-controlled and unbounded, and a malformed
/// management body is very often a mis-pasted secret: without narrowing, the
/// whole of it comes back in the response and into whatever reads it.
///
/// So the value is echoed at typo scale and no further: 32 characters, narrowed
/// to an identifier alphabet so it cannot carry a quote, a newline, or JSON
/// structure into the message. A typo survives intact; a pasted key does not.
fn echo(raw: &str) -> String {
    const MAX: usize = 32;
    let mut out: String = raw
        .chars()
        .take(MAX)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if raw.chars().count() > MAX {
        out.push('…');
    }
    out
}

/// How many source networks one key may name.
///
/// Specification 3.2 bounds every input, and a restriction list is walked on
/// every request the key makes.
const MAX_SOURCE_NETWORKS: usize = 32;

/// Parse `source_networks` into a [`SourceRestriction`].
///
/// Absent means [`SourceRestriction::Any`], which is what a key gets when the
/// caller does not ask — the same default as before this existed, so an
/// existing client is unaffected.
///
/// Present but *empty* is an error rather than `Any`. An empty list reads as
/// "restrict to nothing", and quietly turning that into "restrict to nothing at
/// all" is the shape of fail-open this codebase has already been bitten by once
/// (`DI-002`: an explicitly empty `model=` widening a grant to every alias).
///
/// Each entry is `address/prefix`. A bare address without a prefix is refused
/// rather than assumed to be a /32: an operator who meant a single host and
/// typed one can say so, and an operator who forgot the prefix on a network
/// gets an error instead of a restriction one address wide.
fn parse_source_restriction(body: &Value) -> Result<hypellm_auth::SourceRestriction, ApiError> {
    let Some(entries) = body.opt_field_array("source_networks").ok().flatten() else {
        return Ok(hypellm_auth::SourceRestriction::Any);
    };
    if entries.is_empty() {
        return Err(ApiError::new(
            ApiErrorCode::InvalidRequest,
            "'source_networks' was present but empty; omit it for an unrestricted key",
        ));
    }
    if entries.len() > MAX_SOURCE_NETWORKS {
        return Err(ApiError::new(
            ApiErrorCode::InvalidRequest,
            "'source_networks' names more networks than a key may carry",
        ));
    }

    let mut networks = Vec::with_capacity(entries.len());
    for entry in entries {
        let text = entry.as_str().unwrap_or_default();
        let (address, prefix) = text.split_once('/').ok_or_else(|| {
            ApiError::new(
                ApiErrorCode::InvalidRequest,
                format!(
                    "'{}' is not a CIDR block; write a prefix length, such as \
                     '10.0.0.0/8' or '203.0.113.7/32'",
                    echo(text)
                ),
            )
        })?;
        let address: IpAddr = address.parse().map_err(|_| {
            ApiError::new(
                ApiErrorCode::InvalidRequest,
                format!("'{}' is not a valid IP address", echo(address)),
            )
        })?;
        let bits: u8 = prefix.parse().map_err(|_| {
            ApiError::new(
                ApiErrorCode::InvalidRequest,
                format!("'{}' is not a valid prefix length", echo(prefix)),
            )
        })?;
        let max_bits = if address.is_ipv4() { 32 } else { 128 };
        if bits > max_bits {
            return Err(ApiError::new(
                ApiErrorCode::InvalidRequest,
                format!("a prefix length of {bits} is too long for this address family"),
            ));
        }
        networks.push((address, bits));
    }
    Ok(hypellm_auth::SourceRestriction::Networks(networks))
}

/// Render a source restriction for a listing.
fn render_source_restriction(source: &hypellm_auth::SourceRestriction) -> Value {
    match source {
        hypellm_auth::SourceRestriction::Any => Value::Null,
        hypellm_auth::SourceRestriction::Addresses(list) => Value::Array(
            list.iter()
                .map(|a| Value::from(a.to_string().as_str()))
                .collect(),
        ),
        hypellm_auth::SourceRestriction::Networks(nets) => Value::Array(
            nets.iter()
                .map(|(a, bits)| Value::from(format!("{a}/{bits}").as_str()))
                .collect(),
        ),
    }
}

/// What a credential probe found.
///
/// Deliberately narrow. A probe result crosses from the data path into a
/// management response, so it carries a verdict, the target it reached, and a
/// *sanitised* provider code — never the provider's message, which
/// specification 10 keeps out of any client-visible surface and which is the
/// field most likely to echo a prompt or an internal hostname.
#[derive(Debug, Clone)]
pub struct ProbeOutcome {
    /// Whether the credential was accepted.
    pub ok: bool,
    /// The target the probe was issued against.
    pub target: String,
    /// The upstream error class, when it failed.
    pub class: Option<String>,
    /// The narrowed provider error code, when the provider supplied one.
    pub provider_code: Option<String>,
    /// How long the exchange took.
    pub millis: u64,
}

/// Whether a credential is past its declared rotation interval.
///
/// A credential with **no** recorded rotation is not reported overdue. The
/// audit chain is bounded and starts from whenever this deployment began
/// recording, so "never rotated" and "rotated before the window this router can
/// see" are indistinguishable — and reporting every credential overdue on the
/// first read would train an operator to ignore the field, which is worse than
/// not having it.
///
/// An interval of zero means "no rotation policy" and is never overdue.
#[must_use]
fn is_rotation_overdue(rotated_at: Option<u64>, after_days: u32, now_millis: u64) -> bool {
    if after_days == 0 {
        return false;
    }
    let Some(rotated_at) = rotated_at else {
        return false;
    };
    let interval = u64::from(after_days).saturating_mul(24 * 60 * 60 * 1000);
    now_millis.saturating_sub(rotated_at) > interval
}

/// How many durable pages one export may materialise.
///
/// Specification 3.2 bounds every input, and an export builds its whole answer
/// in memory. At `MAX_AUDIT_PAGE` (500) per page this is 100 000 records, which
/// is a large export and a bounded one. Past it the response says `truncated`
/// rather than stopping quietly.
const MAX_EXPORT_PAGES: usize = 200;

/// How many durable pages one filtered audit query may scan.
///
/// A filter can match nothing for a long stretch of the chain, and without a
/// bound the query would walk the whole log looking. Specification 3.2 bounds
/// every input; this is the bound on how much work one search may cause. When
/// it runs out, the response carries a cursor, so the caller continues rather
/// than being told the history ended.
const MAX_AUDIT_SCAN_PAGES: usize = 20;

/// Specification 22.3 step 20's audit search.
///
/// Every field narrows. There is deliberately no parameter that widens — a
/// query string must not be able to reach another tenant's records, and the
/// tenant filter is applied before any of these.
#[derive(Debug, Default)]
struct AuditFilter {
    actor: Option<String>,
    action: Option<String>,
    since_millis: Option<u64>,
    until_millis: Option<u64>,
    /// Read the durable chain even with no filter, for looking further back
    /// than the in-memory ring holds.
    durable: bool,
}

impl AuditFilter {
    fn from_query(query: Option<&str>) -> Result<Self, ApiError> {
        let params = query_params(query);
        let get = |key: &str| {
            param(&params, key)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let millis = |key: &str| -> Result<Option<u64>, ApiError> {
            match get(key) {
                None => Ok(None),
                Some(raw) => raw.parse::<u64>().map(Some).map_err(|_| {
                    ApiError::new(
                        ApiErrorCode::InvalidRequest,
                        format!(
                            "'{key}' must be milliseconds since the epoch, not '{}'",
                            echo(&raw)
                        ),
                    )
                }),
            }
        };

        let filter = Self {
            actor: get("actor"),
            action: get("action"),
            since_millis: millis("since")?,
            until_millis: millis("until")?,
            durable: get("durable").is_some_and(|v| v == "true"),
        };

        if let (Some(since), Some(until)) = (filter.since_millis, filter.until_millis) {
            if since > until {
                return Err(ApiError::new(
                    ApiErrorCode::InvalidRequest,
                    "'since' is after 'until', which can never match",
                ));
            }
        }
        Ok(filter)
    }

    const fn is_empty(&self) -> bool {
        self.actor.is_none()
            && self.action.is_none()
            && self.since_millis.is_none()
            && self.until_millis.is_none()
    }

    fn matches(&self, event: &AuditEvent) -> bool {
        if let Some(actor) = &self.actor {
            if event.actor != *actor {
                return false;
            }
        }
        if let Some(action) = &self.action {
            if event.action.as_str() != action {
                return false;
            }
        }
        if let Some(since) = self.since_millis {
            if event.timestamp_millis < since {
                return false;
            }
        }
        if let Some(until) = self.until_millis {
            if event.timestamp_millis > until {
                return false;
            }
        }
        true
    }
}

/// One audit row, rendered identically whether it came from the ring or the
/// durable chain — so a caller cannot tell which answered, and the two cannot
/// drift into different shapes.
fn render_audit_row(sequence: u64, event: &AuditEvent, link_short: &str) -> Value {
    let mut object = Object::new();
    object.push("sequence", Value::from(sequence));
    object.push(
        "timestamp",
        Value::from(hypellm_core::time::format_rfc3339(event.timestamp_millis)),
    );
    object.push("actor", Value::from(event.actor.as_str()));
    object.push("action", Value::from(event.action.as_str()));
    object.push("outcome", Value::from(event.outcome.as_str()));
    object.push_opt("object", event.object.as_deref().map(Value::from));
    object.push_opt("tenant", event.tenant.as_deref().map(Value::from));
    object.push_opt(
        "reason",
        event.reason.as_ref().map(|r| Value::from(r.as_str())),
    );
    object.push("link", Value::from(link_short));
    Value::Object(object)
}

/// The bounds of one durable audit scan.
#[derive(Debug, Clone, Copy)]
struct AuditScan {
    /// The most records one fetch returns; a shorter batch is the chain's end.
    batch: usize,
    /// The most fetches one request may make.
    max_batches: usize,
    /// The page size.
    limit: usize,
}

/// Page backwards through the audit chain, keeping what `keep` renders.
///
/// Returns the page and the cursor to continue from, which is `None` only when
/// the chain has been read to its oldest record.
///
/// The cursor is the sequence of the last record *examined*, advanced record by
/// record. It used to be set to the end of each batch before the page was
/// filled, so every matching record between the one that filled the page and
/// the end of the batch was skipped. And a scan that ran out of batches before
/// filling the page used to report no cursor at all — a truncated search
/// presented as a complete one.
fn scan_audit<R>(
    mut fetch: impl FnMut(Option<u64>) -> Result<Vec<(u64, R)>, ApiError>,
    start: Option<u64>,
    bounds: AuditScan,
    mut keep: impl FnMut(u64, &R) -> Option<Value>,
) -> Result<(Vec<Value>, Option<u64>), ApiError> {
    let mut collected = Vec::new();
    let mut cursor = start;
    // Whether older records than `cursor` may remain.
    let mut more_remain = true;
    'scan: for _ in 0..bounds.max_batches {
        let batch = fetch(cursor)?;
        more_remain = batch.len() >= bounds.batch;
        for (index, (sequence, record)) in batch.iter().enumerate() {
            cursor = Some(*sequence);
            let Some(row) = keep(*sequence, record) else {
                continue;
            };
            collected.push(row);
            if collected.len() >= bounds.limit {
                more_remain = more_remain || index.saturating_add(1) < batch.len();
                break 'scan;
            }
        }
        if !more_remain {
            break;
        }
    }
    Ok((collected, if more_remain { cursor } else { None }))
}

/// The shortest rollback reason accepted, for the same reason as break-glass:
/// this is the record a post-incident review reads.
const MIN_ROLLBACK_REASON: usize = 8;

/// The shortest break-glass reason accepted.
///
/// Long enough that "x" and "test" do not pass. Specification 22.4 makes
/// break-glass "reason-bound … and reviewed"; a reason nobody can read during a
/// review is the same as no reason.
const MIN_BREAK_GLASS_REASON: usize = 8;
/// The longest, so an audit record stays bounded (specification 3.2).
const MAX_BREAK_GLASS_REASON: usize = 256;

/// What a break-glass sign-in establishes, and for how long.
///
/// Specification 22.4: "Authorized operators use a preprovisioned local
/// break-glass method stored offline. Break-glass access is time-limited,
/// reason-bound, alerting, and reviewed."
#[derive(Debug, Clone)]
pub struct BreakGlassPolicy {
    /// SHA-256 of the domain-separated token. The token is never stored.
    pub verifier: Vec<u8>,
    /// The principal the session authenticates as.
    pub principal: PrincipalId,
    /// The tenant it belongs to.
    pub tenant: TenantId,
    /// The session's absolute lifetime, in milliseconds.
    pub ttl_millis: u64,
}

/// Everything the management API needs.
///
/// Deliberately a distinct type from the router's own state: specification 3
/// separates the management path from the data path, and this crate has no
/// access to the inference pipeline. The shared components arrive as `Arc`s so
/// both planes observe the same configuration and the same audit chain.
#[derive(Debug)]
pub struct AdminState {
    /// The active configuration.
    pub config: Arc<hypellm_store::Activatable<ValidatedConfig>>,
    /// Whether anonymous inference access is switched on.
    ///
    /// The same `AtomicBool` the inference listener reads, so a change here is
    /// in force for the next request without a configuration activation. It is
    /// runtime state on purpose: the configuration document declares who an
    /// anonymous caller would be and never whether one is served, so this
    /// endpoint is the only way to change it.
    pub anonymous_access: Arc<std::sync::atomic::AtomicBool>,
    /// API keys.
    pub keys: Arc<hypellm_auth::KeyStore>,
    /// Per-key token budgets (specification 12.1).
    ///
    /// The same ledger the inference path reserves against, so a committed
    /// credit is visible to the next admission with no reload in between.
    pub budgets: Arc<hypellm_core::budget::BudgetLedger>,
    /// Management sessions.
    pub sessions: Arc<hypellm_auth::SessionStore>,
    /// Open OIDC transactions.
    pub oidc: Arc<oidc::TransactionStore>,
    /// The OIDC configuration, when sign-in is enabled.
    pub oidc_config: Option<oidc::OidcConfig>,
    /// The identity verifier boundary.
    pub verifier: Option<Arc<dyn oidc::TokenVerifier>>,
    /// Target health, for the overview and for quarantine.
    pub health: Arc<hypellm_core::health::HealthRegistry>,
    /// The durable store, for audit.
    pub store: Arc<Store>,
    /// Metrics and logs.
    pub telemetry: Arc<hypellm_telemetry::Telemetry>,
    /// The clock.
    pub clock: Arc<dyn Clock>,
    /// The cross-origin policy.
    pub cors: CorsPolicy,
    /// Recent decision traces.
    pub decisions: Arc<DecisionCache>,
    /// Usage aggregates, for the usage screen.
    pub usage: Arc<UsageAggregate>,
    /// The rolling rate and latency window, for the overview.
    ///
    /// Written on the router's completion path and read here. It is the only
    /// source in the process for a *rate*: the metric registry holds cumulative
    /// counters, and a cumulative counter divided by uptime is the average
    /// since boot rather than what the router is doing now.
    pub traffic: Arc<crate::traffic::TrafficWindow>,
    /// Admission control, for the capacity half of the overview.
    ///
    /// Read-only here, and read-only by construction: this crate calls
    /// `in_flight`, `queued`, `limits` and the conservation counters, and there
    /// is no management endpoint that reserves, releases, or reconfigures a
    /// scope. Shared directly rather than through a trait because
    /// `AdmissionController` is a `hypellm-core` type with no I/O and no
    /// secrets — the same reason `health` is shared directly.
    ///
    /// `None` in a deployment with no data path, in which case the capacity
    /// panel reports that rather than rendering zeros that read as an idle
    /// router.
    pub admission: Option<Arc<hypellm_core::admission::AdmissionController>>,
    /// Recent audit events, for the audit view.
    pub audit: Arc<AuditIndex>,
    /// Policy drafts.
    pub drafts: DraftStore,
    /// The next configuration version to assign.
    pub next_version: AtomicU64,
    /// Verifies a break-glass token: the digest, never the token itself.
    ///
    /// `None` disables break-glass entirely, which is what a deployment that
    /// has not preprovisioned one should get — an endpoint that exists but
    /// cannot succeed is an oracle, and one that invents an identity is worse.
    pub break_glass: Option<BreakGlassPolicy>,
    /// Where a rotated provider credential is written.
    ///
    /// `None` in a deployment with no credential store, in which case the
    /// credential endpoints refuse rather than reporting a rotation that did
    /// not happen.
    pub credentials: Option<Arc<dyn CredentialSink>>,
    /// The live fleet, when orchestration is configured and enabled.
    ///
    /// `None` disables the whole `/admin/v1/fleet` surface with a stated
    /// reason rather than serving plausible-looking empty rows. Per the honesty
    /// rule: a screen with no backing endpoint renders "not available yet", and
    /// an idle-looking fleet that is in fact absent is exactly the kind of
    /// plausible emptiness that stops an operator from going to look.
    ///
    /// Empty until the router starts a fleet, which may be after startup.
    pub fleet: crate::fleet::FleetSlot,
    /// Slave enrollments (specification 26.8).
    ///
    /// Independent of `fleet`: a machine is enrolled before any fleet need be
    /// running, and the first enrolled machine is often what a fleet is
    /// switched on for. The router shares the same registry, and offers what
    /// is approved and published to the fleet agent.
    pub enrollments: Arc<hypellm_fleet::enroll::EnrollmentRegistry>,
    /// The job queue, when this router runs jobs (orchestration §11.9).
    ///
    /// `None` when `settings job_workers` is zero: `GET /admin/v1/jobs` then
    /// says the router runs no jobs, rather than listing an empty queue that
    /// reads as an idle one.
    pub jobs: Option<Arc<dyn crate::jobs::JobQueue>>,
}

/// Somewhere a provider credential can be put.
///
/// Deliberately write-only. Specification 15.3 requires credential values to be
/// "write-only" and specification 5 says the secret is "never returned through
/// management API" — a trait with no read method makes that structural rather
/// than a rule someone has to remember.
///
/// The implementation lives in the router, which owns the secrets directory;
/// the management API only needs to know that storing can succeed or fail.
pub trait CredentialSink: Send + Sync + std::fmt::Debug {
    /// Persist `secret` under `reference`, replacing any previous value.
    ///
    /// Must be durable before returning: a rotation reported as stored but
    /// lost on restart is worse than one that visibly failed.
    fn store(&self, reference: &CredentialRef, secret: Vec<u8>) -> Result<(), String>;

    /// Whether a reference currently resolves.
    fn contains(&self, reference: &CredentialRef) -> bool;

    /// Issue a low-cost probe using `reference` and report what happened.
    ///
    /// Specification 22.2 step 15: "Validate with a low-cost target-safe
    /// probe." Returns `None` when no probe is possible — no target uses the
    /// credential, or the deployment has no data path — which the handler
    /// reports as such rather than as a pass.
    ///
    /// Same boundary as `store` and `drain_connections`, for the same reason:
    /// this crate has no network access, and specification 3 keeps it that way.
    fn probe(&self, _reference: &CredentialRef) -> Option<ProbeOutcome> {
        None
    }

    /// Whether a rotation is still relying on the superseded secret.
    ///
    /// `false` by default, which is the honest answer for a deployment with no
    /// data path: there are no upstream requests, so nothing can be falling
    /// back.
    fn rotation_unaccepted(&self, _reference: &CredentialRef, _now_millis: u64) -> bool {
        false
    }

    /// Close idle pooled connections that were opened under `reference`.
    ///
    /// Specification 22.2 step 17: "Drain/recycle connections whose
    /// authentication is connection-bound." Returns how many were closed.
    ///
    /// This crate cannot do it itself — specification 3 keeps the management
    /// path free of the data path, and `hypellm-admin-api` has no network access
    /// at all — so it travels through the same boundary the secret does.
    ///
    /// Provider authentication in this router is per-request today, so a pooled
    /// socket carries no stale credential and the default is correctly a no-op.
    /// It becomes load-bearing the moment a provider with connection-bound
    /// authentication is added, and the point of wiring it now is that whoever
    /// adds that provider will not have to notice this.
    fn drain_connections(&self, _reference: &CredentialRef) -> usize {
        0
    }
}

impl AdminState {
    /// The active configuration.
    #[must_use]
    pub fn config(&self) -> Arc<ValidatedConfig> {
        self.config.load()
    }
}

/// A management request.
#[derive(Debug)]
pub struct AdminRequest<'a> {
    /// The method.
    pub method: &'a Method,
    /// The exact, undecoded path.
    pub path: &'a str,
    /// The query string, if any.
    pub query: Option<&'a str>,
    /// The headers.
    pub headers: &'a Headers,
    /// The body.
    pub body: &'a [u8],
    /// The peer address.
    pub peer: Option<IpAddr>,
    /// The identifier for this management request.
    pub request_id: String,
}

impl AdminRequest<'_> {
    fn origin(&self) -> Option<&str> {
        self.headers.get("origin")
    }

    fn session_token(&self) -> Option<&str> {
        self.headers
            .get("cookie")
            .and_then(|cookie| session::cookie_value(cookie, session::COOKIE_NAME))
    }

    fn oidc_handle(&self) -> Option<&str> {
        self.headers
            .get("cookie")
            .and_then(|cookie| session::cookie_value(cookie, oidc::TRANSACTION_COOKIE))
    }

    fn csrf(&self) -> Option<&str> {
        self.headers.get(session::CSRF_HEADER)
    }

    /// The API key presented on this request, if any.
    ///
    /// The same two headers the inference listener accepts, for the same
    /// reason: which one a client reaches for is a transport detail, not a
    /// separate credential type. `bearer_token` returns `None` for a scheme it
    /// does not recognise and for an empty `Bearer `, so a malformed
    /// credential reads as one presented and broken rather than as none.
    fn presented_key(&self) -> Option<&str> {
        self.headers
            .get("authorization")
            .and_then(hypellm_auth::apikey::bearer_token)
            .or_else(|| self.headers.get("x-api-key"))
    }

    fn if_match(&self) -> Option<&str> {
        self.headers.get("if-match")
    }

    fn idempotency_key(&self) -> Option<&str> {
        self.headers.get("idempotency-key")
    }

    fn is_mutating(&self) -> bool {
        !matches!(self.method, Method::Get | Method::Head | Method::Options)
    }

    fn json(&self, limits: &Limits) -> Result<Value, ApiError> {
        parse(self.body, limits).map_err(|e| {
            ApiError::new(
                ApiErrorCode::InvalidRequest,
                format!("the request body is not valid JSON ({})", e.kind.code()),
            )
        })
    }
}

/// How many distinct keys the first-use register will remember.
///
/// A bound rather than a set that grows with the key store: the register exists
/// to stop the same key writing a record on every request, and a router serving
/// more management keys than this in one lifetime has stopped being the case
/// the record was for. Past the cap, later keys simply get no first-use record;
/// their actions are still attributed to their principal.
const MAX_REMEMBERED_KEYS: usize = 512;

/// Which management keys have already been recorded as having signed in.
///
/// # Why a record at all
///
/// Every management action a key causes is audited against its *principal*,
/// exactly as a session's actions are. That leaves specification 22.3's first
/// question — which credential — answerable only if something, somewhere, ties
/// the key identifier to the principal at a point in time. One `login` record
/// per key does that, and it is the same shape a session sign-in already
/// writes.
///
/// # Why it is bounded and per-process
///
/// Specification 3.2 admits no unbounded log entry from a request. A record per
/// *request* would be exactly that; a record per key per router lifetime is
/// bounded by the key store, and bounded again by [`MAX_REMEMBERED_KEYS`]. A
/// restart writes them again, which is correct: an investigation reading one
/// router lifetime should not have to read the previous one to learn which
/// credentials were in use.
#[derive(Debug)]
struct KeyFirstUse {
    seen: Mutex<std::collections::BTreeSet<String>>,
}

impl KeyFirstUse {
    const fn new() -> Self {
        Self {
            seen: Mutex::new(std::collections::BTreeSet::new()),
        }
    }

    /// Whether this key should have a first-use record written now.
    ///
    /// Returns `true` at most once per key per process, and `false` — never a
    /// duplicate — if the lock is poisoned, because a second record is worse
    /// than a missing one in a trail an investigation counts.
    fn admit(&self, key_id: &str) -> bool {
        let Ok(mut seen) = self.seen.lock() else {
            return false;
        };
        if seen.len() >= MAX_REMEMBERED_KEYS {
            return false;
        }
        seen.insert(key_id.to_owned())
    }
}

/// How many sign-in failures an unauthenticated caller may make durable per
/// window before the rest are aggregated.
///
/// Ten is enough that an operator debugging their own sign-in sees their
/// attempts individually, and small enough that a flood cannot fill the log.
const MAX_ANONYMOUS_AUDITS_PER_WINDOW: u32 = 10;

/// The window those failures are counted over.
const ANONYMOUS_AUDIT_WINDOW_MILLIS: u64 = 60_000;

/// Bounds the durable records an unauthenticated caller can cause.
///
/// The sign-in endpoints run before any session by definition, so an
/// unauthenticated caller who can reach the management listener decides how
/// often they run. Each failure appended a `LoginFailed` audit record, which is
/// an `fsync` under the global store log mutex and a frame that never goes
/// away — specification 3.2 forbids exactly this: "No request may create an
/// unbounded thread, task, buffer, channel, retry loop, **or log entry**."
///
/// The consequence was worse than the write cost. `Log::replay` refuses a log
/// larger than `MAX_LOG_BYTES`, so filling it makes the router unbootable, and
/// the remedy — compaction — discards API keys, the audit chain, and
/// configuration activations (`DI-044`). An unauthenticated flood became a
/// denial of service that survived restart.
///
/// So the *records* are bounded and the *signal* is not: every failure still
/// increments `hypellm_auth_failures_total`, which is O(1) memory, and a window
/// in which anything was suppressed ends with one record saying how many. An
/// operator sees the flood in the metric immediately and in the audit trail
/// exactly once per window, instead of one frame per attacker request.
#[derive(Debug)]
struct AnonymousAuditBudget {
    /// Start of the current window, in wall milliseconds.
    window_start: AtomicU64,
    /// Failures made durable in the current window.
    recorded: AtomicU32,
    /// Failures suppressed in the current window.
    suppressed: AtomicU32,
}

impl AnonymousAuditBudget {
    const fn new() -> Self {
        Self {
            window_start: AtomicU64::new(0),
            recorded: AtomicU32::new(0),
            suppressed: AtomicU32::new(0),
        }
    }

    /// Decide whether this failure becomes a durable record.
    ///
    /// Returns `(record_it, suppressed_in_the_window_just_ended)`. A non-`None`
    /// second element means the caller should write one aggregate record — it
    /// is returned rather than written here so that this type does no I/O and
    /// stays testable without a store.
    fn admit(&self, now_millis: u64) -> (bool, Option<u32>) {
        let start = self.window_start.load(Ordering::SeqCst);
        let mut rolled = None;

        if now_millis.saturating_sub(start) >= ANONYMOUS_AUDIT_WINDOW_MILLIS {
            // `compare_exchange` so that exactly one thread rolls the window
            // and emits its summary. Two threads rolling concurrently would
            // report the same suppressed count twice, which is an audit trail
            // that overstates what happened.
            if self
                .window_start
                .compare_exchange(start, now_millis, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                let suppressed = self.suppressed.swap(0, Ordering::SeqCst);
                self.recorded.store(0, Ordering::SeqCst);
                if suppressed > 0 {
                    rolled = Some(suppressed);
                }
            }
        }

        if self.recorded.fetch_add(1, Ordering::SeqCst) < MAX_ANONYMOUS_AUDITS_PER_WINDOW {
            (true, rolled)
        } else {
            // Saturating: a long flood must not wrap the count back to a small
            // number and report a handful of suppressed attempts.
            let _ = self
                .suppressed
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                    Some(n.saturating_add(1))
                });
            (false, rolled)
        }
    }
}

// -- Password sign-in throttling --------------------------------------------

/// Consecutive failures an account tolerates before it stops being checked.
const MAX_PASSWORD_FAILURES: u32 = 5;

/// The window those failures are counted over, and the length of the lockout.
const PASSWORD_LOCKOUT_WINDOW_MILLIS: u64 = 60_000;

/// How many passwords the router will check at the same time.
///
/// Specification 3.2: no request may create unbounded work. A PBKDF2
/// verification is deliberately expensive — around 100 ms of CPU at
/// [`hypellm_crypto::pbkdf2::DEFAULT_ITERATIONS`] — and this endpoint runs
/// before any session, so without a bound an unauthenticated caller who can
/// reach the management listener owns every core the process has. Two is enough
/// for the humans who actually sign in this way.
const MAX_CONCURRENT_PASSWORD_CHECKS: u32 = 2;

/// Bounds what a failed password attempt costs, per account and in total.
///
/// Two separate mechanisms, because they defend different things:
///
/// - **The per-account window** bounds guessing. Five attempts a minute makes
///   an online attack on even a weak password hopeless, and it is checked
///   *before* the hash is computed, so a locked account costs nothing.
/// - **The concurrency bound** protects the CPU. The lockout alone does not:
///   with enough configured accounts a caller could still start one expensive
///   verification per account at once.
///
/// # What this does not hide
///
/// An unknown username is refused without hashing anything, so it is refused
/// faster than a known one with a wrong password. That is a username oracle,
/// and it is a deliberate trade: the alternative — hashing a dummy verifier so
/// the two take the same time — hands an unauthenticated caller a CPU
/// amplifier, and a management plane that stops answering is worse than one
/// that confirms `admin` exists. Recorded in `spec/deferred-issues.html`.
#[derive(Debug)]
struct PasswordThrottle {
    /// Recent failures, keyed by username.
    ///
    /// Bounded by the configuration: only a *configured* username is ever
    /// inserted, and `hypellm-config` caps how many of those there may be. An
    /// unknown name never reaches this map, so a caller cannot grow it.
    accounts: Mutex<BTreeMap<String, AccountFailures>>,
    /// Verifications currently running.
    in_flight: AtomicU32,
}

/// Failures for one account inside one window.
#[derive(Debug, Clone, Copy)]
struct AccountFailures {
    window_start_millis: u64,
    failures: u32,
}

/// A permit to run one password verification, released on drop.
///
/// `Drop` is trusted here in a way the router deliberately does not trust it
/// for admission reservations: this counter is process-local, is never handed
/// across a task boundary, and its only consequence if it leaked would be a
/// refusal to check passwords — it cannot over-admit anything.
struct KdfSlot<'a>(&'a AtomicU32);

impl Drop for KdfSlot<'_> {
    fn drop(&mut self) {
        // Saturating: the count must never wrap below zero and let the bound be
        // exceeded on the next attempt.
        let _ = self
            .0
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                Some(n.saturating_sub(1))
            });
    }
}

impl PasswordThrottle {
    const fn new() -> Self {
        Self {
            accounts: Mutex::new(BTreeMap::new()),
            in_flight: AtomicU32::new(0),
        }
    }

    /// A poisoned lock is recovered rather than propagated.
    ///
    /// Poisoning means a thread panicked while holding it, which this crate's
    /// lints exist to prevent. If it happened anyway, the failure counters are
    /// plain integers with no invariant to violate — and the alternative, a
    /// permanent refusal to check any password, would turn one panic into a
    /// lockout of the whole management plane.
    fn accounts(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, AccountFailures>> {
        match self.accounts.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Whether this account is inside its failure window.
    fn locked(&self, username: &str, now_millis: u64) -> bool {
        let map = self.accounts();
        map.get(username).is_some_and(|entry| {
            now_millis.saturating_sub(entry.window_start_millis)
                < PASSWORD_LOCKOUT_WINDOW_MILLIS
                && entry.failures >= MAX_PASSWORD_FAILURES
        })
    }

    /// Count a failure, starting a new window if the last one has expired.
    fn record_failure(&self, username: &str, now_millis: u64) {
        let mut map = self.accounts();
        let entry = map
            .entry(username.to_owned())
            .or_insert(AccountFailures {
                window_start_millis: now_millis,
                failures: 0,
            });
        if now_millis.saturating_sub(entry.window_start_millis) >= PASSWORD_LOCKOUT_WINDOW_MILLIS {
            entry.window_start_millis = now_millis;
            entry.failures = 0;
        }
        entry.failures = entry.failures.saturating_add(1);
    }

    /// Forget an account's failures, after a sign-in that worked.
    fn clear(&self, username: &str) {
        self.accounts().remove(username);
    }

    /// Take a verification permit, or `None` if the router is already at its
    /// bound.
    fn enter(&self) -> Option<KdfSlot<'_>> {
        self.in_flight
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < MAX_CONCURRENT_PASSWORD_CHECKS).then(|| n.saturating_add(1))
            })
            .ok()
            .map(|_| KdfSlot(&self.in_flight))
    }
}

/// Whether a local account's password is still its own username.
///
/// The shipped configuration declares `admin` with the password `admin`, and
/// the admin application shows a banner on every screen until it is changed.
/// Answering that costs one verification, which is far too much for
/// `GET /auth/session` — the application reads it on every navigation — so
/// the verdict is kept per verifier.
///
/// Keyed by the encoded verifier, not the username, so a changed password is a
/// new key and is checked afresh rather than served a stale verdict. A sign-in
/// fills the entry for nothing: having just matched the presented password
/// against the verifier, whether that password equals the username *is* the
/// verdict.
///
/// Bounded at twice [`hypellm_config::MAX_LOCAL_USERS`] and emptied when it
/// would exceed that, which only successive publications changing verifiers
/// can cause. Only configured verifiers are inserted; a caller cannot add one.
#[derive(Debug)]
struct DefaultPasswords {
    verdicts: Mutex<BTreeMap<String, bool>>,
}

impl DefaultPasswords {
    const fn new() -> Self {
        Self {
            verdicts: Mutex::new(BTreeMap::new()),
        }
    }

    /// Recovered rather than propagated, for the reason
    /// `PasswordThrottle::accounts` gives: the map holds plain booleans.
    fn verdicts(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, bool>> {
        match self.verdicts.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn record(&self, verifier: String, is_default: bool) {
        let mut map = self.verdicts();
        if map.len() >= hypellm_config::MAX_LOCAL_USERS.saturating_mul(2)
            && !map.contains_key(&verifier)
        {
            map.clear();
        }
        map.insert(verifier, is_default);
    }

    /// The verdict for `user`, computing it if it is not known yet.
    ///
    /// `None` when it is unknown and no verification permit was free: the
    /// question is asked again on the next read, and reporting `false` instead
    /// would hide the banner on exactly the router that is busiest.
    fn check(
        &self,
        user: &hypellm_config::LocalUser,
        throttle: &PasswordThrottle,
    ) -> Option<bool> {
        let key = user.verifier.encode();
        if let Some(verdict) = self.verdicts().get(&key) {
            return Some(*verdict);
        }
        // Outside the lock: a verification takes tens of milliseconds, and
        // the permit bounds how many run at once.
        let _slot = throttle.enter()?;
        let verdict = user.verifier.verify(&user.id);
        self.record(key, verdict);
        Some(verdict)
    }
}

/// The management API.
#[derive(Debug)]
pub struct AdminApi {
    state: Arc<AdminState>,
    /// Bounds durable records from unauthenticated OIDC sign-in failures.
    anonymous_audits: AnonymousAuditBudget,
    /// The same bound for break-glass, kept **separate** on purpose.
    ///
    /// A shared budget would let a flood of OIDC callbacks exhaust it and
    /// suppress the break-glass records that followed — an attacker could hide
    /// an attack on the emergency path behind noise on the ordinary one. Two
    /// budgets cost one more record per window and remove that.
    break_glass_audits: AnonymousAuditBudget,
    /// And a third for password sign-in, for the same reason: a flood on one
    /// sign-in path must not suppress the records of an attack on another.
    password_audits: AnonymousAuditBudget,
    /// Failure counters and the verification concurrency bound.
    passwords: PasswordThrottle,
    /// Which local accounts still have their username as their password.
    default_passwords: DefaultPasswords,
    /// Which management keys have already been recorded as having signed in.
    key_first_use: KeyFirstUse,
}

impl AdminApi {
    /// Create an API over shared state.
    #[must_use]
    pub const fn new(state: Arc<AdminState>) -> Self {
        Self {
            state,
            anonymous_audits: AnonymousAuditBudget::new(),
            break_glass_audits: AnonymousAuditBudget::new(),
            password_audits: AnonymousAuditBudget::new(),
            passwords: PasswordThrottle::new(),
            default_passwords: DefaultPasswords::new(),
            key_first_use: KeyFirstUse::new(),
        }
    }

    /// The shared state.
    #[must_use]
    pub fn state(&self) -> &Arc<AdminState> {
        &self.state
    }

    /// Serve one of the public enrollment endpoints under `/fleet/v1/`.
    ///
    /// Reached with no session and no key: the caller is a machine running
    /// the install script, and the one-time token in the body is its only
    /// credential (specification 26.8). That makes these the narrowest
    /// endpoints on the listener, deliberately:
    ///
    /// - **No browser.** A request carrying `Origin` is refused. `curl` sends
    ///   none, and a page that could POST here would be a page the token was
    ///   pasted into.
    /// - **Off unless configured.** Without `settings fleet_enroll_url` both
    ///   answer 404, so an unconfigured router exposes nothing new.
    /// - **One answer for every bad token**, throttled globally.
    pub fn handle_enrollment(&self, request: &AdminRequest<'_>) -> Result<ApiResponse, ApiError> {
        if request.origin().is_some() {
            return Err(ApiError::new(
                ApiErrorCode::OriginNotPermitted,
                "enrollment endpoints are not for browsers",
            ));
        }
        let config = self.state.config();
        if config.settings.fleet_enroll_url.is_none() {
            return Err(ApiError::new(
                ApiErrorCode::NotFound,
                "fleet enrollment is not configured on this router",
            ));
        }
        match (request.method, request.path) {
            (Method::Post, "/fleet/v1/enroll:begin") => self.enroll_begin(request),
            (Method::Post, "/fleet/v1/enroll:complete") => self.enroll_complete(request),
            _ => Err(ApiError::new(ApiErrorCode::NotFound, "no such endpoint")),
        }
    }

    fn enrollment_token(body: &Value) -> Result<&str, ApiError> {
        body.get("token").and_then(Value::as_str).ok_or_else(|| {
            ApiError::new(ApiErrorCode::InvalidRequest, "a 'token' is required")
        })
    }

    /// `POST /fleet/v1/enroll:begin` — what the script needs before it asks
    /// the operator anything: which host it will be, and the key to trust.
    /// Does not consume the token.
    fn enroll_begin(&self, request: &AdminRequest<'_>) -> Result<ApiResponse, ApiError> {
        let body = request.json(&Limits::SMALL.with_max_input_bytes(4 * 1024))?;
        let token = Self::enrollment_token(&body)?;
        let enrollment = self
            .state
            .enrollments
            .redeem_peek(token, self.state.clock.wall_millis())
            .map_err(crate::enroll::enroll_error)?;
        let config = self.state.config();
        let key = config
            .fleet
            .agents
            .get(&enrollment.agent)
            .and_then(|a| a.ssh_public_key.clone())
            .ok_or_else(|| {
                ApiError::new(
                    ApiErrorCode::Conflict,
                    "the fleet agent this machine would join no longer declares an SSH key; \
                     ask an administrator",
                )
            })?;
        let mut root = Object::new();
        root.push("host", Value::from(enrollment.host.as_str()));
        root.push("agent", Value::from(enrollment.agent.as_str()));
        root.push("agent_ssh_key", Value::from(key));
        root.push(
            "kit_version",
            Value::from(hypellm_fleet::enroll::HOST_KIT_VERSION),
        );
        root.push("expires_at", Value::from(enrollment.expires_at_ms));
        Ok(ApiResponse::ok(&Value::Object(root)))
    }

    /// `POST /fleet/v1/enroll:complete` — the slave's report. Consumes the
    /// token. The slave is registered, not admitted: an administrator decides.
    fn enroll_complete(&self, request: &AdminRequest<'_>) -> Result<ApiResponse, ApiError> {
        let body = request.json(&Limits::SMALL.with_max_input_bytes(16 * 1024))?;
        let token = Self::enrollment_token(&body)?;
        let registration = hypellm_fleet::enroll::parse_registration(&body)
            .map_err(|e| ApiError::new(ApiErrorCode::InvalidRequest, e.to_string()))?;
        let now = self.state.clock.wall_millis();
        let enrollment = self
            .state
            .enrollments
            .register(token, registration, now)
            .map_err(crate::enroll::enroll_error)?;
        // After the effect, because the token was the only thing standing
        // between an anonymous caller and a durable record; bounded, because
        // each token registers at most once and open enrollments are capped.
        let _ = self.record_audit_after_effect(
            AuditEvent::new(
                now,
                format!("slave:{}", enrollment.host),
                AuditAction::FleetEnrollmentRegistered,
            )
            .with_object(enrollment.id.as_str())
            .with_source(
                request
                    .peer
                    .map_or_else(|| "unknown".to_owned(), |p| p.to_string()),
            ),
        );
        let mut root = Object::new();
        root.push("id", Value::from(enrollment.id.as_str()));
        root.push("host", Value::from(enrollment.host.as_str()));
        root.push("state", Value::from(enrollment.state.as_str()));
        if let Some(registration) = &enrollment.registration {
            root.push(
                "ssh_host_key_fingerprint",
                Value::from(registration.host_key.fingerprint()),
            );
            root.push(
                "device_key_fingerprint",
                Value::from(registration.device_key.fingerprint()),
            );
        }
        Ok(ApiResponse::created(&Value::Object(root)))
    }

    /// Serve a management request.
    ///
    /// The cross-origin grant is applied here, on the way out, rather than at
    /// each handler: a preflight that admits an origin and an actual response
    /// that carries no `Access-Control-Allow-Origin` is a deployment the
    /// browser breaks after the router has already authorized and executed the
    /// request (specification 15.4).
    pub fn handle(&self, request: &AdminRequest<'_>) -> Result<ApiResponse, ApiError> {
        // A preflight already carries the grant, with the method and header
        // lists beside it; adding it twice would emit a duplicate header.
        let grant = if *request.method == Method::Options {
            Vec::new()
        } else {
            self.state.cors.response_headers(request.origin())
        };

        match self.serve(request) {
            Ok(mut response) => {
                response.headers.extend(grant);
                Ok(response)
            }
            // The grant goes on the error too. A browser cannot read a body it
            // was not granted access to, so without this an allowlisted admin
            // origin receives every 401, 403, 412 and 428 as an opaque failure
            // and can only tell the operator that something went wrong.
            //
            // A refused origin is unaffected: `response_headers` returns
            // nothing for an origin the policy does not permit, so this cannot
            // hand a grant to the caller it just turned away.
            Err(mut error) => {
                error.headers.extend(grant);
                Err(error)
            }
        }
    }

    fn serve(&self, request: &AdminRequest<'_>) -> Result<ApiResponse, ApiError> {
        // 1. Origin, before anything else looks at a cookie.
        if *request.method == Method::Options {
            return match self.state.cors.preflight(request.origin()) {
                PreflightOutcome::Allowed(headers) => {
                    let mut response = ApiResponse::no_content();
                    response.headers = headers;
                    Ok(response)
                }
                PreflightOutcome::NotCors => Ok(ApiResponse::no_content()),
                PreflightOutcome::Refused => Err(ApiError::new(
                    ApiErrorCode::OriginNotPermitted,
                    "this origin is not permitted to call the management API",
                )),
            };
        }

        if let Some(origin) = request.origin() {
            if !self.state.cors.permits(origin) {
                return Err(ApiError::new(
                    ApiErrorCode::OriginNotPermitted,
                    "this origin is not permitted to call the management API",
                ));
            }
        }

        // Sign-in endpoints run without a session, by definition.
        match (request.method, request.path) {
            (Method::Post, "/admin/v1/auth/google/start") => return self.oidc_start(request),
            (Method::Get, "/admin/v1/auth/google/callback") => {
                return self.oidc_callback(request);
            }
            // Specification 22.4's recovery path, and the only endpoint that
            // must keep working when the identity provider does not.
            (Method::Post, "/admin/v1/auth/break-glass") => {
                return self.break_glass(request);
            }
            (Method::Post, "/admin/v1/auth/password") => {
                return self.password_sign_in(request);
            }
            _ => {}
        }

        // 2. Session, or a management-scoped API key.
        //
        // The cookie wins whenever one is present, and the key path is reached
        // only when there is none. Two reasons, and the second is the one that
        // matters: a browser attaches the cookie by itself, so a request that
        // carries one is subject to CSRF and must go through the CSRF gate —
        // letting an `Authorization` header divert it to a path with no CSRF
        // check would be a bypass written into the router.
        let Some(token) = request.session_token() else {
            let session = self.key_caller(request)?;
            return self.dispatch(request, &session, "");
        };
        let session = self
            .state
            .sessions
            .validate(token, self.state.clock.now_millis())
            .map_err(session_error)?;
        let session = self.current_roles(session)?;

        // 3. CSRF, for anything state-changing.
        if request.is_mutating() {
            self.state
                .sessions
                .verify_csrf(&session, request.csrf())
                .map_err(session_error)?;
        }

        self.dispatch(request, &session, token)
    }

    /// Bring a session's roles up to date with the active configuration.
    ///
    /// Roles used to be fixed at sign-in, so a publication that removed an
    /// `identity`, `local_user` or `role_binding` left every session it
    /// covered holding the withdrawn authority for up to the absolute session
    /// lifetime. They are now re-resolved whenever the configuration version
    /// differs from the one they were resolved against — the same rule
    /// [`Self::key_caller`] applies on every request, at the cost of one
    /// comparison when nothing has changed.
    fn current_roles(&self, session: Session) -> Result<Session, ApiError> {
        if session.method == hypellm_auth::AuthMethod::BreakGlass {
            return Ok(session);
        }
        let config = self.state.config();
        let version = config.snapshot.version;
        if session.roles_version == Some(version) {
            return Ok(session);
        }
        let Some(roles) = resolve_session_roles(&config, &session) else {
            self.state.sessions.invalidate_digest(&session.digest);
            return Err(ApiError::new(
                ApiErrorCode::Unauthenticated,
                "the sign-in this session was issued for is no longer configured; \
                 sign in again",
            ));
        };
        self.state
            .sessions
            .refresh_roles(&session.digest, roles, version)
            .ok_or_else(|| session_error(SessionRejection::Unknown))
    }

    /// Resolve a management caller from a presented API key.
    ///
    /// Specification 9.2 lists the router API key among the credentials that
    /// establish a principal, and specification 16's management surface is not
    /// exempt from it — but a key reaching `/admin/v1` is a different privilege
    /// from a key reaching the inference listener, so it is gated three ways:
    ///
    /// 1. **Scope.** The key must carry `management:read`; a mutating request
    ///    additionally needs `management:write`. These are the scopes the Keys
    ///    screen has always offered, and they now mean what the screen says.
    /// 2. **Roles from configuration.** Permissions come from the role bindings
    ///    for the key's principal in the *active* configuration, resolved on
    ///    every request. The key carries no roles of its own, so withdrawing a
    ///    binding de-powers every key that principal holds at once.
    /// 3. **A ceiling no key may exceed** — see [`Self::key_may_hold`].
    ///
    /// # Why there is no CSRF check here
    ///
    /// CSRF exists because a browser attaches a cookie to a cross-site request
    /// by itself. Nothing attaches an `Authorization` header by itself, so
    /// there is no forgery to prevent — and `serve` reaches this only when no
    /// session cookie was sent, so a request that *is* cookie-authenticated
    /// cannot route around the CSRF gate by adding a header.
    fn key_caller(&self, request: &AdminRequest<'_>) -> Result<Session, ApiError> {
        let Some(presented) = request.presented_key() else {
            return Err(session_error(SessionRejection::Missing));
        };

        let now = self.state.clock.now_millis();
        let record = self
            .state
            .keys
            .verify(presented, request.peer, self.state.clock.wall_millis())
            .map_err(|_| {
                // One answer for every key failure, as on the inference
                // listener: an unknown key, a wrong secret, a revoked key and a
                // key used from a forbidden address are all `unauthenticated`.
                ApiError::new(
                    ApiErrorCode::Unauthenticated,
                    "this credential is not valid for the management API",
                )
            })?;

        // Scope before roles, so a key with no management scope learns nothing
        // about whether its principal has bindings.
        if !record.has_scope(hypellm_auth::Scope::ManagementRead)
            && !record.has_scope(hypellm_auth::Scope::ManagementWrite)
        {
            return Err(ApiError::new(
                ApiErrorCode::Forbidden,
                "this key carries no management scope",
            ));
        }
        if request.is_mutating() && !record.has_scope(hypellm_auth::Scope::ManagementWrite) {
            return Err(ApiError::new(
                ApiErrorCode::Forbidden,
                "this key carries management:read, which does not permit a change",
            ));
        }

        let config = self.state.config();
        let roles = management_roles_for(&config, &record.principal, &record.tenant);
        if roles.is_empty() {
            // The same refusal as an unbound password or break-glass principal,
            // and the same reason: a credential proves who is calling, not what
            // they may do. A caller with no role can reach no endpoint, and
            // saying so is more useful than 403 on every path.
            return Err(ApiError::new(
                ApiErrorCode::Forbidden,
                "this key's principal has no role binding in this configuration",
            ));
        }

        // One record per key per router lifetime, so the audit chain ties this
        // key identifier to the principal every later action is attributed to.
        if self.key_first_use.admit(record.id.as_str()) {
            let _ = self.record_audit(
                AuditEvent::new(
                    self.state.clock.wall_millis(),
                    record.principal.as_str(),
                    AuditAction::Login,
                )
                .with_object(record.id.as_str())
                .with_tenant(record.tenant.as_str())
                .with_source(
                    request
                        .peer
                        .map_or_else(|| "unknown".to_owned(), |p| p.to_string()),
                )
                .with_reason("management api key"),
            );
        }

        Ok(Session {
            // Not a session token digest — no session was issued and none is
            // stored. It is derived from the key identifier, which is the key's
            // public prefix, so it is stable for logging and carries no secret.
            digest: hypellm_crypto::Digest::from_bytes(hypellm_crypto::sha256::sha256_parts(&[
                b"hypellm/management-key/v1\0",
                record.id.as_str().as_bytes(),
            ])),
            principal: record.principal.clone(),
            tenant: record.tenant.clone(),
            subject: None,
            email: None,
            roles,
            method: hypellm_auth::AuthMethod::ApiKey,
            created_at_millis: record.created_at_millis,
            last_seen_millis: now,
            absolute_expiry_millis: record.expires_at_millis.unwrap_or(u64::MAX),
            // The full credential was presented on *this* request, which is
            // what a reauthentication check asks for. The freshness rule exists
            // because a browser session is ambient authority that outlives the
            // moment its holder proved who they were; a key is not ambient and
            // has no second factor to re-prove. The permissions that rule
            // guards hardest are excluded from keys outright instead.
            authenticated_at_millis: now,
            roles_version: Some(config.snapshot.version),
            accountable: record.created_by.clone(),
        })
    }

    /// Whether an API key may exercise `permission` at all.
    ///
    /// Two permissions are refused to every key, whatever its principal's
    /// bindings say, and the check runs per request against live configuration
    /// — so a key that publishes a policy granting itself `break_glass_admin`
    /// still cannot use either one.
    ///
    /// - **`BreakGlass`.** Specification 22.4's recovery path is a human with a
    ///   token held offline, a stated reason, and an alert. A key that could
    ///   open a break-glass session is that whole control replaced by a string
    ///   in a CI secret store.
    /// - **`ManageKeys`.** A key that can mint keys can mint one with wider
    ///   scope, or a fresh one to replace itself the moment it is revoked.
    ///   Revocation has to be the end of a credential, not an inconvenience.
    const fn key_may_hold(permission: Permission) -> bool {
        !matches!(permission, Permission::BreakGlass | Permission::ManageKeys)
    }

    fn dispatch(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
        token: &str,
    ) -> Result<ApiResponse, ApiError> {
        let path = request.path;

        match (request.method, path) {
            (Method::Get, "/admin/v1/session") => self.session_info(session),
            (Method::Post, "/admin/v1/logout") => {
                // There is no server-side session to invalidate, so a `204`
                // here would tell a caller its credential had been withdrawn
                // when the key still works. Revoke the key instead.
                if session.method == hypellm_auth::AuthMethod::ApiKey {
                    return Err(ApiError::new(
                        ApiErrorCode::Forbidden,
                        "an API key holds no session to end; revoke the key instead",
                    ));
                }
                self.logout(session, token)
            }

            (Method::Get, "/admin/v1/targets") => self.list_targets(request, session),
            (Method::Get, "/admin/v1/providers") => self.list_providers(session),
            (Method::Get, "/admin/v1/machines") => self.list_machines(session),
            (Method::Get, "/admin/v1/aliases") => self.list_aliases(session),
            (Method::Get, "/admin/v1/overview") => self.overview(session),
            (Method::Get, "/admin/v1/traffic") => self.traffic(session),

            (Method::Get, "/admin/v1/policies") => self.list_drafts(session),
            (Method::Get, "/admin/v1/policies/active") => self.active_policy(session),
            (Method::Post, "/admin/v1/policies") => self.create_draft(request, session),
            (Method::Post, "/admin/v1/policies:rollback") => self.rollback_policy(request, session),
            (Method::Post, "/admin/v1/policies:edit") => self.edit_policy(request, session),
            (Method::Post, "/admin/v1/policies/active:simulate") => {
                self.simulate_active(request, session)
            }

            (Method::Get, "/admin/v1/keys") => self.list_keys(session),
            (Method::Post, "/admin/v1/keys") => self.create_key(request, session),
            (Method::Get, "/admin/v1/keys:ceiling") => self.principal_key_ceiling(request, session),

            (Method::Get, "/admin/v1/credentials") => self.list_credentials(session),

            (Method::Get, "/admin/v1/access") => self.list_access(session),
            (Method::Get, "/admin/v1/settings") => self.settings_view(session),
            (Method::Post, "/admin/v1/settings/anonymous") => {
                self.set_anonymous_access(request, session)
            }

            (Method::Get, "/admin/v1/usage") => self.list_usage(session),
            (Method::Get, "/admin/v1/jobs") => self.list_job_queue(session),
            (Method::Get, "/admin/v1/usage/principals") => {
                self.usage_by_principal(request, session)
            }

            (Method::Get, "/admin/v1/fleet/enrollments") => self.list_enrollments(session),
            (Method::Post, "/admin/v1/fleet/enrollments") => {
                self.issue_enrollment(request, session)
            }
            (Method::Post, _) if path.starts_with("/admin/v1/fleet/enrollments/") => {
                let rest = suffix(path, "/admin/v1/fleet/enrollments/")?;
                match rest.split_once(':') {
                    Some((id, "approve")) => self.approve_enrollment(session, id),
                    Some((id, "reject")) => self.decide_enrollment(session, id, false),
                    Some((id, "revoke")) => self.decide_enrollment(session, id, true),
                    _ => Err(ApiError::new(
                        ApiErrorCode::NotFound,
                        "no such enrollment action; expected :approve, :reject, or :revoke",
                    )),
                }
            }
            (Method::Get, "/admin/v1/fleet") => self.fleet_overview(session),
            (Method::Get, "/admin/v1/fleet/activations") => self.fleet_activations(session),
            (Method::Get, "/admin/v1/fleet/access") => self.fleet_access(session),
            (Method::Post, "/admin/v1/fleet:simulate") => self.fleet_simulate(request, session),
            (Method::Patch, _) if path.starts_with("/admin/v1/fleet/deployments/") => {
                let id = suffix(path, "/admin/v1/fleet/deployments/")?;
                self.patch_deployment(request, session, &id)
            }
            (Method::Post, _) if path.starts_with("/admin/v1/fleet/deployments/") => {
                let rest = suffix(path, "/admin/v1/fleet/deployments/")?;
                match rest.split_once(':') {
                    Some((id, "activate")) => self.fleet_activate(session, id),
                    Some((id, "deactivate")) => self.fleet_deactivate(session, id),
                    _ => Err(ApiError::new(
                        ApiErrorCode::NotFound,
                        "no such deployment action; expected :activate or :deactivate",
                    )),
                }
            }
            (Method::Post, _) if path.starts_with("/admin/v1/fleet/artifacts/") => {
                let rest = suffix(path, "/admin/v1/fleet/artifacts/")?;
                match rest.split_once(':') {
                    Some((id, "fetch")) => self.fleet_fetch(request, session, id),
                    Some((id, "copy")) => self.fleet_copy(request, session, id),
                    _ => Err(ApiError::new(
                        ApiErrorCode::NotFound,
                        "no such artifact action; expected :fetch or :copy",
                    )),
                }
            }

            (Method::Get, "/admin/v1/audit") => self.list_audit(request, session),
            (Method::Get, "/admin/v1/audit/export") => self.export_audit(request, session),

            (Method::Post, "/admin/v1/targets") => self.propose_target(request, session),
            (Method::Patch, _) if path.starts_with("/admin/v1/targets/") => {
                let id = suffix(path, "/admin/v1/targets/")?;
                self.patch_target(request, session, &id)
            }
            (Method::Get, _) if budget_route(path).is_some_and(|(_, credit)| !credit) => {
                let (id, _) = budget_route(path).unwrap_or_default();
                self.key_budget(session, id)
            }
            (Method::Put, _) if budget_route(path).is_some_and(|(_, credit)| !credit) => {
                let (id, _) = budget_route(path).unwrap_or_default();
                self.set_key_budget(request, session, id)
            }
            (Method::Post, _) if budget_route(path).is_some_and(|(_, credit)| credit) => {
                let (id, _) = budget_route(path).unwrap_or_default();
                self.credit_key_budget(request, session, id)
            }
            (Method::Put, _) if expiry_route(path).is_some() => {
                let id = expiry_route(path).unwrap_or_default();
                self.set_key_expiry(request, session, id)
            }
            (Method::Put, _) if scopes_route(path).is_some() => {
                let id = scopes_route(path).unwrap_or_default();
                self.set_key_scopes(request, session, id)
            }
            (Method::Get, _) if restrictions_route(path).is_some() => {
                let id = restrictions_route(path).unwrap_or_default();
                self.key_restrictions(session, id)
            }
            (Method::Put, _) if restrictions_route(path).is_some() => {
                let id = restrictions_route(path).unwrap_or_default();
                self.set_key_restrictions(request, session, id)
            }
            (Method::Delete, _) if path.starts_with("/admin/v1/keys/") => {
                let id = suffix(path, "/admin/v1/keys/")?;
                self.revoke_key(session, &id)
            }
            (Method::Get, _) if path.starts_with("/admin/v1/decisions/") => {
                let id = suffix(path, "/admin/v1/decisions/")?;
                self.decision(session, &id)
            }
            (Method::Post, _) if path.starts_with("/admin/v1/policies/") => {
                let rest = suffix(path, "/admin/v1/policies/")?;
                let (draft_id, action) = rest.split_once(':').ok_or_else(|| {
                    ApiError::new(
                        ApiErrorCode::NotFound,
                        "no such policy action; expected :validate, :simulate, or :publish",
                    )
                })?;
                match action {
                    "validate" => self.validate_draft(session, draft_id),
                    "simulate" => self.simulate_draft(request, session, draft_id),
                    "publish" => self.publish_draft(request, session, draft_id),
                    _ => Err(ApiError::new(
                        ApiErrorCode::NotFound,
                        "no such policy action",
                    )),
                }
            }
            (Method::Post, _) if path.starts_with("/admin/v1/credentials/") => {
                let rest = suffix(path, "/admin/v1/credentials/")?;
                match rest.split_once(':') {
                    Some((id, "rotate")) => self.rotate_credential(request, session, id),
                    Some((id, "probe")) => self.probe_credential(session, id),
                    _ => Err(ApiError::new(
                        ApiErrorCode::NotFound,
                        "no such credential action",
                    )),
                }
            }
            (Method::Post, "/admin/v1/credentials") => self.create_credential(request, session),

            _ => Err(ApiError::new(ApiErrorCode::NotFound, "no such endpoint")),
        }
    }

    // -- Session ----------------------------------------------------------

    fn session_info(&self, session: &Session) -> Result<ApiResponse, ApiError> {
        let config = self.state.config();
        // Filtered through the same ceiling `require` applies, so this reports
        // what the caller can actually do rather than what its roles would
        // grant a session. An automation reads this to decide what to attempt;
        // listing `manage_keys` for a key that will be refused it is the kind
        // of plausible-looking answer that sends someone debugging their role
        // bindings for a refusal that has nothing to do with them.
        let by_key = session.method == hypellm_auth::AuthMethod::ApiKey;
        let permissions: Vec<Value> = session
            .permissions()
            .as_slice()
            .iter()
            .filter(|p| !by_key || Self::key_may_hold(**p))
            .map(|p| Value::from(p.as_str()))
            .collect();

        let mut root = Object::new();
        root.push("principal", Value::from(session.principal.as_str()));
        root.push("tenant", Value::from(session.tenant.as_str()));
        root.push_opt("email", session.email.as_deref().map(Value::from));
        root.push("auth_method", Value::from(session.method.as_str()));
        root.push("permissions", Value::Array(permissions));
        root.push(
            "roles",
            Value::Array(
                session
                    .roles
                    .iter()
                    .map(|r| Value::from(r.as_str()))
                    .collect(),
            ),
        );
        // The CSRF token is delivered here rather than in a cookie, so a page
        // that cannot read it cannot forge a request with it.
        //
        // A key-authenticated caller gets none: there is no session for it to
        // be bound to, and handing one out would suggest a request needs it
        // when the key path does not read it.
        if session.method != hypellm_auth::AuthMethod::ApiKey {
            root.push(
                "csrf_token",
                Value::from(self.state.sessions.csrf_for(&session.digest)),
            );
        }
        root.push("config_version", Value::from(config.snapshot.version));
        root.push("config_digest", Value::from(config.digest_short()));
        // Never for a key, whatever its principal's roles say: `require`
        // refuses `BreakGlass` to every key, so a `true` here would announce a
        // capability the next request would deny.
        root.push(
            "break_glass",
            Value::from(!by_key && session.is_break_glass()),
        );
        // Whether a key this session mints or edits is capped at the
        // session's end — which `break_glass` alone does not say, because a
        // break-glass principal may also hold `key_manager`.
        root.push(
            "keys_capped_to_session",
            Value::from(!by_key && Self::keys_capped_to_session(session)),
        );
        root.push(
            "authenticated_at",
            Value::from(session.authenticated_at_millis),
        );
        // Whether this session's own local account still has its username as
        // its password — the shipped `admin/admin`. The admin application
        // shows a banner on every screen while it does. Read from the active
        // configuration each time, so a published or restarted change of
        // password clears it without signing out.
        if session.method == hypellm_auth::AuthMethod::Password {
            let account = config
                .local_users
                .iter()
                .find(|u| u.principal == session.principal && u.tenant == session.tenant);
            if let Some(is_default) =
                account.and_then(|u| self.default_passwords.check(u, &self.passwords))
            {
                root.push("default_password", Value::from(is_default));
            }
        }
        Ok(ApiResponse::ok(&Value::Object(root)))
    }

    fn logout(&self, session: &Session, token: &str) -> Result<ApiResponse, ApiError> {
        // Specification 22.4 pairs `BreakGlassOpened` with `BreakGlassClosed`,
        // so a review can see the window rather than only its start. An
        // expiring session leaves no record here; the opening record carries
        // the lifetime, which is what bounds the window in that case.
        if session.method == hypellm_auth::AuthMethod::BreakGlass {
            // Not fail-closed: refusing the sign-out because the record could
            // not be written would leave the break-glass session live, which is
            // the worse of the two outcomes.
            let _ = self.record_audit(
                AuditEvent::new(
                    self.state.clock.wall_millis(),
                    session.principal.as_str(),
                    AuditAction::BreakGlassClosed,
                )
                .with_tenant(session.tenant.as_str()),
            );
            self.state.telemetry.log(
                &hypellm_telemetry::Event::critical("auth.break_glass_closed").str_field(
                    hypellm_telemetry::Field::Detail,
                    "a break-glass session was ended",
                ),
            );
        }
        self.state.sessions.invalidate(token);
        Ok(ApiResponse::no_content().with_header(
            "Set-Cookie",
            format!(
                "{}=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax",
                session::COOKIE_NAME
            ),
        ))
    }

    // -- Sign-in ------------------------------------------------------------

    fn oidc_start(&self, request: &AdminRequest<'_>) -> Result<ApiResponse, ApiError> {
        let Some(config) = &self.state.oidc_config else {
            return Err(ApiError::new(
                ApiErrorCode::NotFound,
                "sign-in is not configured",
            ));
        };
        let return_path = request
            .json(&Limits::SMALL)
            .ok()
            .and_then(|v| v.opt_field_str("return_path").ok().flatten().map(str::to_owned))
            .unwrap_or_else(|| "/".to_owned());

        let authorization = self
            .state
            .oidc
            .begin(config, &return_path, self.state.clock.now_millis())
            .map_err(|e| {
                ApiError::new(
                    ApiErrorCode::InternalFault,
                    format!("cannot start sign-in ({})", e.code()),
                )
            })?;

        let mut root = Object::new();
        root.push("authorization_url", Value::from(authorization.url.as_str()));
        Ok(ApiResponse::ok(&Value::Object(root))
            .with_header("Set-Cookie", authorization.set_cookie_header()))
    }

    fn oidc_callback(&self, request: &AdminRequest<'_>) -> Result<ApiResponse, ApiError> {
        let Some(config) = &self.state.oidc_config else {
            return Err(ApiError::new(
                ApiErrorCode::NotFound,
                "sign-in is not configured",
            ));
        };
        let Some(verifier) = &self.state.verifier else {
            return Err(ApiError::new(
                ApiErrorCode::InternalFault,
                "the identity verifier is not configured",
            ));
        };

        let params = query_params(request.query);
        // A provider error arrives as a parameter rather than a token.
        if params.iter().any(|(k, _)| k == "error") {
            self.audit_login_failure(request, "provider_error");
            return Err(ApiError::new(
                ApiErrorCode::Unauthenticated,
                "the identity provider refused the sign-in",
            ));
        }

        let state_param = param(&params, "state").unwrap_or_default();
        let code = param(&params, "code").unwrap_or_default();

        let transaction = self
            .state
            .oidc
            .take(
                request.oidc_handle(),
                &state_param,
                self.state.clock.now_millis(),
            )
            .map_err(|e| {
                self.audit_login_failure(request, e.code());
                ApiError::new(ApiErrorCode::Unauthenticated, "the sign-in could not be completed")
            })?;

        // The authorization code is redeemed through the platform boundary,
        // which performs the token request and returns the verified claims.
        // This crate never speaks HTTPS (specification 4).
        if code.is_empty() {
            self.audit_login_failure(request, "missing_code");
            return Err(ApiError::new(
                ApiErrorCode::Unauthenticated,
                "the sign-in could not be completed",
            ));
        }

        // The PKCE verifier travels with the code. It was generated when the
        // transaction opened and held server-side ever since; sending it here
        // is what makes an intercepted code useless to anyone who does not
        // also hold the transaction. Passing the raw code to `verify` — as
        // this once did — treated an authorization code as though it were an
        // identity token, so no exchange happened, the verifier was never
        // transmitted, and sign-in could not complete at all.
        let claims = verifier
            .exchange_code(&oidc::CodeExchange {
                code: &code,
                code_verifier: &transaction.code_verifier,
                redirect_uri: &config.redirect_uri,
                client_id: &config.client_id,
                token_endpoint: &config.token_endpoint,
            })
            .map_err(|e| {
                self.audit_login_failure(request, e.code());
                ApiError::new(
                    ApiErrorCode::Unauthenticated,
                    "the sign-in could not be completed",
                )
            })?;

        oidc::validate_claims(
            &claims,
            config,
            &transaction.nonce,
            self.state.clock.wall_millis(),
        )
        .map_err(|e| {
            self.audit_login_failure(request, e.code());
            ApiError::new(ApiErrorCode::Unauthenticated, "the sign-in could not be completed")
        })?;

        // The stable identity is (iss, sub); the local principal is looked up
        // from configuration by that key, never by email.
        let identity = claims.identity_key();
        let config_snapshot = self.state.config();
        let (principal, tenant, roles) = resolve_identity(&config_snapshot, &claims.iss, &claims.sub)
            .ok_or_else(|| {
                self.audit_login_failure(request, "unknown_identity");
                // The refusal names the caller's own `(iss, sub)`, which is
                // exactly what an `identity` record needs and what an operator
                // otherwise has no way to learn: the pair is not the email
                // address, it is not shown by Google's account pages, and the
                // audit record for this refusal is written without a tenant and
                // so is invisible in the tenant-filtered audit view.
                //
                // It discloses nothing. The token was signature-verified and
                // claim-validated before this line, so the caller has just
                // proved they control this subject at this issuer; they are
                // being told a fact about themselves. It is emphatically not an
                // enumeration oracle — every response on this path is a refusal
                // whether or not the identity is enrolled, and reaching it at
                // all costs a valid identity token.
                ApiError::new(
                    ApiErrorCode::Forbidden,
                    "this identity is not bound to a principal in this deployment",
                )
                .with_details(vec![ApiErrorDetail {
                    code: "unknown_identity".to_owned(),
                    location: "identity".to_owned(),
                    // Bounded: an issuer other than Google may mint long
                    // subjects, and a refusal is not a place to copy an
                    // unbounded caller-influenced string into a response.
                    message: format!(
                        "no identity record matches issuer={} subject={}",
                        bounded_claim(&claims.iss),
                        bounded_claim(&claims.sub)
                    ),
                }])
            })?;

        let tenant_for_audit = tenant.clone();
        let issued = self
            .state
            .sessions
            .issue(
                principal.clone(),
                tenant,
                Some(identity),
                claims.email.clone(),
                roles,
                hypellm_auth::AuthMethod::Oidc,
                self.state.clock.now_millis(),
            )
            .map_err(|_| {
                ApiError::new(ApiErrorCode::InternalFault, "cannot establish a session")
            })?;

        // Also through `record_audit`, and also carrying the tenant. Appended
        // directly and without one, a successful sign-in was durable but
        // invisible in the audit view — the same defect as DI-051, in the one
        // record a reviewer looks for first.
        let _ = self.record_audit(
            AuditEvent::new(
                self.state.clock.wall_millis(),
                principal.as_str(),
                AuditAction::Login,
            )
            .with_tenant(tenant_for_audit.as_str())
            .with_source(peer_text(request.peer)),
        );

        let mut root = Object::new();
        root.push("return_path", Value::from(transaction.return_path.as_str()));
        root.push("csrf_token", Value::from(issued.csrf_token.as_str()));

        Ok(ApiResponse::ok(&Value::Object(root))
            .with_header(
                "Set-Cookie",
                issued.set_cookie_header(
                    Duration::from_millis(self.state.sessions.policy().absolute_millis).as_secs(),
                ),
            )
            .with_header("Set-Cookie", oidc::AuthorizationRequest::clear_cookie_header()))
    }

    /// Specification 22.4's break-glass sign-in.
    ///
    /// Four properties, each of which the specification names:
    ///
    /// - **Preprovisioned and offline.** The router holds a verifier, not the
    ///   token, so reading the secrets directory does not yield a way in.
    /// - **Time-limited.** The session's absolute lifetime is
    ///   `break_glass_ttl_secs`, independent of the ordinary session lifetime
    ///   and clamped to it.
    /// - **Reason-bound.** A reason is required and recorded. It is not a
    ///   formality: this is the record a review reads afterwards, and an
    ///   optional field would be empty exactly when it mattered.
    /// - **Alerting.** A `critical` log event and an audit record on success,
    ///   and on every failure.
    ///
    /// It is deliberately not tied to the identity provider in any way. The
    /// case this exists for is the provider being unreachable.
    fn break_glass(&self, request: &AdminRequest<'_>) -> Result<ApiResponse, ApiError> {
        let Some(policy) = &self.state.break_glass else {
            // Not "wrong token": a deployment that has not preprovisioned one
            // should not advertise that the endpoint is live.
            return Err(ApiError::new(
                ApiErrorCode::NotFound,
                "break-glass access is not configured",
            ));
        };

        let body = request.json(&Limits::SMALL).map_err(|_| {
            ApiError::new(ApiErrorCode::InvalidRequest, "the request body is not valid JSON")
        })?;
        let token = body
            .opt_field_str("token")
            .ok()
            .flatten()
            .unwrap_or_default();
        let reason = body
            .opt_field_str("reason")
            .ok()
            .flatten()
            .unwrap_or_default()
            .trim()
            .to_owned();

        // Checked before the token, so a caller cannot use a malformed reason
        // to learn whether a token was right.
        if reason.len() < MIN_BREAK_GLASS_REASON || reason.len() > MAX_BREAK_GLASS_REASON {
            self.audit_break_glass_failure(request, policy, "break_glass_reason_missing");
            return Err(ApiError::new(
                ApiErrorCode::InvalidRequest,
                "break-glass access requires a reason of 8 to 256 characters",
            ));
        }

        let presented = hypellm_crypto::sha256::sha256_parts(&[
            b"hypellm/break-glass/v1\0",
            token.as_bytes(),
        ]);
        if !hypellm_crypto::ct::eq(&presented, &policy.verifier) {
            self.audit_break_glass_failure(request, policy, "break_glass_token_invalid");
            // Loud on failure as well as on success: a wrong token here is
            // either an operator with the wrong copy or someone trying the
            // recovery path, and both are worth waking somebody for.
            self.state.telemetry.log(
                &hypellm_telemetry::Event::critical("auth.break_glass_refused")
                    .str_field(hypellm_telemetry::Field::Detail, "a break-glass token was refused"),
            );
            return Err(ApiError::new(
                ApiErrorCode::Unauthenticated,
                "break-glass authentication failed",
            ));
        }

        let config = self.state.config();
        let roles = management_roles_for(&config, &policy.principal, &policy.tenant);
        if roles.is_empty() {
            // Holding the token proves who you are, not what you may do. A
            // break-glass principal with no `role_binding` gets a session that
            // can do nothing, which is a confusing way to fail during an
            // incident — so say it instead.
            self.audit_break_glass_failure(request, policy, "break_glass_principal_unbound");
            return Err(ApiError::new(
                ApiErrorCode::Forbidden,
                "the break-glass principal has no role binding in this configuration",
            ));
        }

        let issued = self
            .state
            .sessions
            .issue_for(
                policy.principal.clone(),
                policy.tenant.clone(),
                None,
                None,
                roles,
                hypellm_auth::AuthMethod::BreakGlass,
                self.state.clock.now_millis(),
                policy.ttl_millis,
            )
            .map_err(|_| {
                ApiError::new(ApiErrorCode::InternalFault, "cannot establish a session")
            })?;

        // Through `record_audit`, not `append_audit`: the wrapper is what also
        // puts the record in the index the audit view reads. Appending directly
        // leaves the durable chain correct and the screen an operator watches
        // during the incident blank — the DI-051 defect, in a new place.
        //
        // Fails closed (specification 18.3, "security changes fail closed"): a
        // break-glass session that could not be recorded must not be issued,
        // because an unrecorded one is exactly what this mechanism exists to
        // make impossible.
        self.record_audit(
            AuditEvent::new(
                self.state.clock.wall_millis(),
                policy.principal.as_str(),
                AuditAction::BreakGlassOpened,
            )
            .with_reason(&reason)
            .with_tenant(policy.tenant.as_str())
            .with_source(peer_text(request.peer)),
        )?;
        self.state.telemetry.log(
            &hypellm_telemetry::Event::critical("auth.break_glass_opened")
                .str_field(hypellm_telemetry::Field::Detail, &reason),
        );

        // Truncating rather than rounding: a cookie that outlives the session
        // it names leaves the browser presenting a token the router has already
        // forgotten, which reads to an operator as a random sign-out.
        let seconds = Duration::from_millis(policy.ttl_millis).as_secs();
        let mut root = Object::new();
        root.push("csrf_token", Value::from(issued.csrf_token.as_str()));
        root.push("expires_in_seconds", Value::from(seconds));
        Ok(ApiResponse::ok(&Value::Object(root))
            .with_header("Set-Cookie", issued.set_cookie_header(seconds)))
    }

    /// Local username-and-password sign-in.
    ///
    /// **Not one of specification 9.2's four authentication methods.** It is a
    /// recorded deviation (`spec/deferred-issues.html`) that exists so a
    /// deployment can be operated before an identity provider and a verifier
    /// process have been set up, and it is the weakest way into the management
    /// plane. Everything below is an attempt to keep "weakest" from meaning
    /// "weak":
    ///
    /// - **Not advertised when it is not configured.** A router with no
    ///   `local_user` record answers 404, exactly as break-glass does, rather
    ///   than confirming the endpoint is live to whoever is probing it.
    /// - **Bounded before it is expensive.** The lockout is checked before the
    ///   hash is computed, so a locked account costs a map lookup, and the
    ///   number of verifications running at once is capped.
    /// - **One refusal for every way of being wrong.** An unknown username, a
    ///   wrong password and a malformed body all produce the same 401 with the
    ///   same message. The audit record distinguishes them; the response does
    ///   not.
    /// - **Recorded.** Success and failure both reach the audit chain, and the
    ///   session names `password` as its method so an investigation is not told
    ///   the identity provider vouched for someone it has never seen.
    fn password_sign_in(&self, request: &AdminRequest<'_>) -> Result<ApiResponse, ApiError> {
        let config = self.state.config();
        if config.local_users.is_empty() {
            return Err(ApiError::new(
                ApiErrorCode::NotFound,
                "password sign-in is not configured",
            ));
        }

        // One error for every failure below, built fresh at each use. Sharing
        // the text is the point: a caller must not be able to tell "no such
        // account" from "wrong password" by reading it.
        let refused = || {
            ApiError::new(
                ApiErrorCode::Unauthenticated,
                "the username or password is incorrect",
            )
        };

        let body = request.json(&Limits::SMALL).map_err(|_| {
            ApiError::new(
                ApiErrorCode::InvalidRequest,
                "the request body is not valid JSON",
            )
        })?;
        let username = body
            .opt_field_str("username")
            .ok()
            .flatten()
            .unwrap_or_default();
        let password = body
            .opt_field_str("password")
            .ok()
            .flatten()
            .unwrap_or_default();

        // Before the lookup, so an overlong name is neither compared nor
        // written to an audit record.
        if username.is_empty() || username.len() > hypellm_config::MAX_USERNAME_LEN {
            self.audit_password_failure(request, None, "password_username_invalid");
            return Err(refused());
        }

        let Some(user) = config.local_users.iter().find(|u| u.id == username) else {
            // No hashing here — see `PasswordThrottle`'s note on what this does
            // not hide.
            self.audit_password_failure(request, None, "password_unknown_user");
            return Err(refused());
        };

        let now = self.state.clock.now_millis();
        if self.passwords.locked(&user.id, now) {
            self.audit_password_failure(request, Some(user), "password_locked_out");
            return Err(ApiError::new(
                ApiErrorCode::TooManyRequests,
                "too many failed sign-in attempts for this account; try again shortly",
            ));
        }

        // Held for the whole verification and released on every path out,
        // including the error ones, because the guard owns the decrement.
        let Some(_slot) = self.passwords.enter() else {
            // Deliberately not counted as a failure for the account: this is
            // the router protecting itself, and letting it feed the lockout
            // would let one caller lock an operator out by being noisy.
            self.audit_password_failure(request, Some(user), "password_check_capacity");
            return Err(ApiError::new(
                ApiErrorCode::TooManyRequests,
                "the router is checking as many passwords as it will at once; try again shortly",
            ));
        };

        if !user.verifier.verify(password) {
            self.passwords.record_failure(&user.id, now);
            self.audit_password_failure(request, Some(user), "password_incorrect");
            return Err(refused());
        }

        let roles = management_roles_for(&config, &user.principal, &user.tenant);
        if roles.is_empty() {
            // Same refusal as break-glass, and the same reason: knowing the
            // password proves who you are, not what you may do. A session with
            // no role can reach no screen, which is a confusing way to fail.
            self.audit_password_failure(request, Some(user), "password_principal_unbound");
            return Err(ApiError::new(
                ApiErrorCode::Forbidden,
                "this local user has no role binding in this configuration",
            ));
        }

        // Only now, and only on the path that actually authenticated. Clearing
        // earlier would let a wrong password reset the counter.
        self.passwords.clear(&user.id);
        self.default_passwords
            .record(user.verifier.encode(), password == user.id);

        let issued = self
            .state
            .sessions
            .issue(
                user.principal.clone(),
                user.tenant.clone(),
                None,
                None,
                roles,
                hypellm_auth::AuthMethod::Password,
                now,
            )
            .map_err(|_| {
                ApiError::new(ApiErrorCode::InternalFault, "cannot establish a session")
            })?;

        // Through `record_audit` and carrying the tenant, so the sign-in is
        // visible in the audit view and not only in the durable chain — the
        // DI-051 defect, which both other sign-in paths were fixed for.
        let _ = self.record_audit(
            AuditEvent::new(
                self.state.clock.wall_millis(),
                user.principal.as_str(),
                AuditAction::Login,
            )
            .with_tenant(user.tenant.as_str())
            .with_source(peer_text(request.peer)),
        );

        let mut root = Object::new();
        root.push("csrf_token", Value::from(issued.csrf_token.as_str()));
        root.push(
            "expires_in_seconds",
            Value::from(
                Duration::from_millis(self.state.sessions.policy().absolute_millis).as_secs(),
            ),
        );
        Ok(ApiResponse::ok(&Value::Object(root)).with_header(
            "Set-Cookie",
            issued.set_cookie_header(
                Duration::from_millis(self.state.sessions.policy().absolute_millis).as_secs(),
            ),
        ))
    }

    /// A refused password attempt.
    ///
    /// The tenant is recorded when the account is known, for the reason
    /// `audit_break_glass_failure` states: the audit view filters by tenant, so
    /// a record written without one is invisible to every reviewer. An attempt
    /// on an unknown username has no tenant to attribute — it is recorded
    /// against `anonymous` and is visible to a reviewer of any tenant, which is
    /// the honest answer to "who was this".
    fn audit_password_failure(
        &self,
        request: &AdminRequest<'_>,
        user: Option<&hypellm_config::LocalUser>,
        reason: &str,
    ) {
        let now = self.state.clock.wall_millis();
        // Bounded, and on its own budget: this endpoint runs before any
        // session, so an unauthenticated caller decides how often it runs
        // (specification 3.2, and DI-044 for what an unbounded one costs).
        let (record, suppressed) = self.password_audits.admit(now);

        if let Some(count) = suppressed {
            let mut event = AuditEvent::new(now, "anonymous", AuditAction::LoginFailed)
                .with_outcome(AuditOutcome::Denied)
                .with_reason("further_failures_suppressed")
                .with_source(format!(
                    "{count} further password failures in the last window"
                ));
            if let Some(user) = user {
                event = event.with_tenant(user.tenant.as_str());
            }
            let _ = self.record_audit(event);
        }

        if record {
            // The principal, not the username: an audit record names a
            // principal everywhere else, and a reviewer correlating a sign-in
            // failure with what that principal did next needs the same key.
            let actor = user.map_or("anonymous", |u| u.principal.as_str());
            let mut event = AuditEvent::new(now, actor, AuditAction::LoginFailed)
                .with_outcome(AuditOutcome::Denied)
                .with_reason(reason)
                .with_source(peer_text(request.peer));
            if let Some(user) = user {
                event = event.with_tenant(user.tenant.as_str());
            }
            let _ = self.record_audit(event);
        }

        self.state.telemetry.count(
            hypellm_telemetry::names::AUTH_FAILURES,
            "Authentication failures.",
            &hypellm_telemetry::Labels::new()
                .with(hypellm_telemetry::LabelName::Listener, "admin")
                .with(hypellm_telemetry::LabelName::Reason, reason),
        );
    }

    /// A refused break-glass attempt.
    ///
    /// Distinct from `audit_login_failure` for one reason: the tenant is known
    /// here and unknown there. The audit view filters by tenant (Appendix B:
    /// "Management visibility never exceeds the caller's tenant"), so a record
    /// written without one is invisible to every reviewer — and an attempt on
    /// the emergency access path is exactly the record that must not be.
    fn audit_break_glass_failure(
        &self,
        request: &AdminRequest<'_>,
        policy: &BreakGlassPolicy,
        reason: &str,
    ) {
        // Bounded for the same reason as the sign-in path, and more sharply
        // motivated: `POST /admin/v1/auth/break-glass` runs before any session,
        // so an unauthenticated caller decides how often it runs. Filling the
        // durable log through it would make the router unbootable
        // (`Log::replay` refuses past `MAX_LOG_BYTES`) — disabling the
        // emergency recovery path exactly when it is needed. Specification
        // 22.4 calls this "the only endpoint that must keep working when the
        // identity provider does not".
        let now = self.state.clock.wall_millis();
        let (record, suppressed) = self.break_glass_audits.admit(now);

        if let Some(count) = suppressed {
            let _ = self.record_audit(
                AuditEvent::new(now, "anonymous", AuditAction::LoginFailed)
                    .with_outcome(AuditOutcome::Denied)
                    .with_reason("further_failures_suppressed")
                    .with_tenant(policy.tenant.as_str())
                    .with_source(format!(
                        "{count} further break-glass failures in the last window"
                    )),
            );
        }

        if record {
            let _ = self.record_audit(
                AuditEvent::new(now, "anonymous", AuditAction::LoginFailed)
                    .with_outcome(AuditOutcome::Denied)
                    .with_reason(reason)
                    .with_tenant(policy.tenant.as_str())
                    .with_source(peer_text(request.peer)),
            );
        }
        self.state.telemetry.count(
            hypellm_telemetry::names::AUTH_FAILURES,
            "Authentication failures.",
            &hypellm_telemetry::Labels::new()
                .with(hypellm_telemetry::LabelName::Listener, "admin")
                .with(hypellm_telemetry::LabelName::Reason, reason),
        );
    }

    fn audit_login_failure(&self, request: &AdminRequest<'_>, reason: &str) {
        let now = self.state.clock.wall_millis();
        // Bounded, because an unauthenticated caller decides how often this
        // runs (specification 3.2: no request may create an unbounded log
        // entry). The metric below is incremented unconditionally, so
        // suppressing the record never suppresses the signal.
        let (record, suppressed) = self.anonymous_audits.admit(now);

        if let Some(count) = suppressed {
            let _ = self.state.store.append_audit(
                AuditEvent::new(now, "anonymous", AuditAction::LoginFailed)
                    .with_outcome(AuditOutcome::Denied)
                    .with_reason("further_failures_suppressed")
                    .with_source(format!("{count} further sign-in failures in the last window")),
            );
        }

        if record {
            let _ = self.state.store.append_audit(
                AuditEvent::new(now, "anonymous", AuditAction::LoginFailed)
                    .with_outcome(AuditOutcome::Denied)
                    .with_reason(reason)
                    .with_source(peer_text(request.peer)),
            );
        }
        self.state.telemetry.count(
            hypellm_telemetry::names::AUTH_FAILURES,
            "Authentication failures.",
            &hypellm_telemetry::Labels::new()
                .with(hypellm_telemetry::LabelName::Listener, "admin")
                .with(hypellm_telemetry::LabelName::Reason, reason),
        );
    }

    // -- Read endpoints -----------------------------------------------------

    fn list_targets(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
    ) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::ReadSummary)?;
        let config = self.state.config();
        let page = Pagination::from_query(request.query);

        // Appendix B: "Management visibility never exceeds the caller's tenant
        // and permissions." A target is reachable by this caller only through
        // an alias their tenant is authorized for, so the listing is filtered by
        // exactly the authorization the data plane applies to `GET /v1/models`.
        let visible = visible_targets(&config, session);
        let targets: Vec<&hypellm_core::target::Target> = config
            .snapshot
            .targets
            .values()
            .filter(|target| visible.contains(&target.id))
            .collect();
        let (window, cursor) = page.apply(&targets, |t| t.id.as_str());

        let items: Vec<Value> = window
            .iter()
            .map(|target| self.render_target(target))
            .collect();
        Ok(ApiResponse::ok(&list_envelope(items, cursor)))
    }

    /// The part of a target that `If-Match` is compared against.
    ///
    /// Its configuration and its administrative state, and nothing else. The
    /// live counters belong in the listing but not in the tag: a precondition
    /// that goes stale because the target served a request would refuse the
    /// drain issued to relieve the load that made it stale.
    fn target_representation(&self, target: &hypellm_core::target::Target) -> Value {
        let mut object = Object::new();
        object.push("id", Value::from(target.id.as_str()));
        object.push("provider", Value::from(target.provider_id.as_str()));
        object.push("model", Value::from(target.native_model.as_str()));
        object.push("state", Value::from(self.effective_state(target).as_str()));
        object.push("local", Value::from(target.is_local));
        object.push("cost_class", Value::from(u64::from(target.cost_class.0)));
        object.push_opt(
            "residency",
            target.residency.as_ref().map(|r| Value::from(r.as_str())),
        );
        object.push(
            "quarantined",
            Value::from(self.state.health.is_quarantined(&target.id)),
        );
        object.push("capabilities", capabilities_value(&target.capabilities));
        Value::Object(object)
    }

    /// The entity tag a target's update will demand.
    fn target_etag(&self, target: &hypellm_core::target::Target) -> String {
        etag_for(&self.target_representation(target))
    }

    /// The administrative state now in force.
    ///
    /// The operator override lives in the health registry, not in the immutable
    /// policy snapshot, so a listing that reported `Target::admin_state` would
    /// show a target an operator had just drained as `enabled`.
    fn effective_state(&self, target: &hypellm_core::target::Target) -> TargetAdminState {
        self.state
            .health
            .admin_state(&target.id)
            .unwrap_or(target.admin_state)
    }

    /// A target's breaker state per operation, and the worst of them.
    ///
    /// "Worst" is `Open` over `HalfOpen` over `Closed`: an operator asking
    /// whether a target is healthy is asking whether *anything* about it is
    /// broken, and the safe direction to be wrong in is to say degraded when
    /// one operation is degraded. `targets_healthy` counts on the same rule, so
    /// the overview and the target list cannot disagree.
    fn breaker_states(
        &self,
        target: &TargetId,
        now: u64,
    ) -> (hypellm_core::health::BreakerState, Object) {
        use hypellm_core::health::BreakerState;

        let mut worst = BreakerState::Closed;
        let mut map = Object::new();
        for operation in Operation::all() {
            let state = self
                .state
                .health
                .entry(target, *operation)
                .breaker
                .state(now);
            map.push(operation.as_str(), Value::from(state.as_str()));
            worst = match (worst, state) {
                (BreakerState::Open, _) | (_, BreakerState::Open) => BreakerState::Open,
                (BreakerState::HalfOpen, _) | (_, BreakerState::HalfOpen) => {
                    BreakerState::HalfOpen
                }
                _ => BreakerState::Closed,
            };
        }
        (worst, map)
    }

    fn render_target(&self, target: &hypellm_core::target::Target) -> Value {
        let now = self.state.clock.now_millis();
        let health = self.state.health.entry(&target.id, Operation::Chat);
        let (worst_state, per_operation) = self.breaker_states(&target.id, now);

        let mut object = Object::new();
        object.push("id", Value::from(target.id.as_str()));
        object.push("provider", Value::from(target.provider_id.as_str()));
        object.push("model", Value::from(target.native_model.as_str()));
        object.push("state", Value::from(self.effective_state(target).as_str()));
        object.push("local", Value::from(target.is_local));
        object.push("cost_class", Value::from(u64::from(target.cost_class.0)));
        object.push_opt(
            "residency",
            target.residency.as_ref().map(|r| Value::from(r.as_str())),
        );
        // The *worst* state across operations, not the chat one. Health is
        // tracked per `(target, operation)`, and reading only chat reported a
        // target failing on embeddings or tokenize as `closed` — "the target is
        // fine" during exactly the outage this screen exists for. The
        // per-operation map is alongside it, so the summary is never the only
        // answer available.
        object.push("breaker_state", Value::from(worst_state.as_str()));
        object.push("breaker_state_by_operation", Value::Object(per_operation));
        object.push("in_flight", Value::from(u64::from(health.in_flight())));
        object.push("total_requests", Value::from(health.total_requests()));
        object.push("total_failures", Value::from(health.total_failures()));
        object.push(
            "quarantined",
            Value::from(self.state.health.is_quarantined(&target.id)),
        );
        // What the router's own liveness probe last saw, or null for a target
        // it does not probe (a remote family, a fleet-managed target, or the
        // probe switched off). Separate from `breaker_state`, which only
        // routed requests move.
        object.push(
            "probe",
            self.state
                .health
                .probe_status(&target.id)
                .map_or(Value::Null, |status| {
                    let mut probe = Object::new();
                    probe.push("state", Value::from(status.state.as_str()));
                    probe.push("last_ok", Value::from(status.last_ok));
                    probe.push("last_probe_at", Value::from(status.last_probe_wall_ms));
                    probe.push(
                        "consecutive_failures",
                        Value::from(u64::from(status.consecutive_failures)),
                    );
                    Value::Object(probe)
                }),
        );
        // Disclosed so a client can satisfy `If-Match` from a read, rather than
        // reimplementing the server's canonical-JSON digest or falling back to
        // `*` — which would defeat the concurrency control of 15.4.
        object.push("etag", Value::from(self.target_etag(target)));

        object.push("capabilities", capabilities_value(&target.capabilities));
        Value::Object(object)
    }

    /// `GET /admin/v1/machines` — each machine's memory: its capacity, what
    /// running work holds, which targets draw on it in which class, and the
    /// waiting line in admission order (`hypellm_core::machine`).
    ///
    /// Scoped like `/targets`: a machine is listed when it backs a target the
    /// caller can see, and only those targets appear in it. A waiter is shown
    /// by class, size and age, never by its key — that is a caller's request
    /// or job identifier.
    fn list_machines(&self, session: &Session) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::ReadSummary)?;
        let config = self.state.config();
        let visible = visible_targets(&config, session);
        let live: BTreeMap<String, hypellm_core::machine::MachineView> = self
            .state
            .admission
            .as_ref()
            .map(|admission| admission.machine_views().into_iter().collect())
            .unwrap_or_default();
        let items: Vec<Value> = config
            .machines
            .iter()
            .filter_map(|machine| {
                let targets: Vec<Value> = config
                    .target_memory
                    .iter()
                    .filter(|(id, memory)| memory.machine == machine.id && visible.contains(*id))
                    .map(|(id, memory)| {
                        let mut row = Object::new();
                        row.push("id", Value::from(id.as_str()));
                        row.push_opt(
                            "provider",
                            config
                                .snapshot
                                .targets
                                .get(id)
                                .map(|t| Value::from(t.provider_id.as_str())),
                        );
                        row.push("run_memory_bytes", Value::from(memory.bytes));
                        row.push_opt("class", memory.class.map(|c| Value::from(c.as_str())));
                        Value::Object(row)
                    })
                    .collect();
                if targets.is_empty() {
                    return None;
                }
                let mut object = Object::new();
                object.push("id", Value::from(machine.id.as_str()));
                object.push_opt("description", machine.description.as_deref().map(Value::from));
                object.push("memory_bytes", Value::from(machine.memory_bytes));
                object.push("targets", Value::Array(targets));
                match live.get(&machine.id) {
                    Some(view) => {
                        object.push("live", Value::from(true));
                        object.push("held_bytes", Value::from(view.held_bytes));
                        let holders: Vec<Value> = view
                            .holders
                            .iter()
                            .filter(|(target, _, _)| visible.contains(target))
                            .map(|(target, holds, bytes)| {
                                let mut row = Object::new();
                                row.push("target", Value::from(target.as_str()));
                                row.push("holds", Value::from(u64::from(*holds)));
                                row.push("bytes", Value::from(*bytes));
                                Value::Object(row)
                            })
                            .collect();
                        object.push("holders", Value::Array(holders));
                        let waiting: Vec<Value> = view
                            .waiting
                            .iter()
                            .map(|w| {
                                let mut row = Object::new();
                                row.push("class", Value::from(w.class.as_str()));
                                row.push("bytes", Value::from(w.bytes));
                                row.push("waited_ms", Value::from(w.waited_ms));
                                Value::Object(row)
                            })
                            .collect();
                        object.push("waiting", Value::Array(waiting));
                    }
                    // No data path attached, or a publication not yet applied:
                    // say so rather than report an idle machine.
                    None => object.push("live", Value::from(false)),
                }
                Some(Value::Object(object))
            })
            .collect();
        Ok(ApiResponse::ok(&list_envelope(items, None)))
    }

    fn list_providers(&self, session: &Session) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::ReadSummary)?;
        let config = self.state.config();

        // Appendix B: "Management visibility never exceeds the caller's tenant
        // and permissions." A provider is visible only if it backs a target the
        // caller's tenant can actually reach — the same derivation
        // `list_targets` uses and the same one `GET /v1/models` applies on the
        // data plane.
        //
        // This listing carries endpoint hostnames and credential *references*,
        // so an unscoped one told every tenant which providers the deployment
        // uses, where they live, and what their credentials are called. An
        // operator whose tenant is granted the alias still sees all of it; only
        // providers their tenant cannot reach at all are hidden, and an
        // operator who cannot reach a provider has nothing to operate on it
        // with.
        let visible = visible_targets(&config, session);
        let reachable: std::collections::BTreeSet<&hypellm_core::ids::ProviderId> = config
            .snapshot
            .targets
            .values()
            .filter(|target| visible.contains(&target.id))
            .map(|target| &target.provider_id)
            .collect();

        let items: Vec<Value> = config
            .snapshot
            .providers
            .values()
            .filter(|provider| reachable.contains(&provider.id))
            .map(|provider| {
                let mut object = Object::new();
                object.push("id", Value::from(provider.id.as_str()));
                object.push("family", Value::from(provider.family.as_str()));
                object.push("enabled", Value::from(provider.enabled));
                object.push("egress_profile", Value::from(provider.egress_profile.as_str()));
                // The credential *reference* is shown; the secret is not
                // reachable through any endpoint (specification 9.3).
                object.push_opt(
                    "credential_ref",
                    provider
                        .credential_ref
                        .as_ref()
                        .map(|c| Value::from(c.as_str())),
                );
                let endpoints: Vec<Value> = provider
                    .endpoints
                    .iter()
                    .map(|endpoint| {
                        let mut e = Object::new();
                        e.push("scheme", Value::from(endpoint.scheme.as_str()));
                        e.push("host", Value::from(endpoint.host.as_str()));
                        e.push("port", Value::from(u64::from(endpoint.port)));
                        e.push("base_path", Value::from(endpoint.base_path.as_str()));
                        Value::Object(e)
                    })
                    .collect();
                object.push("endpoints", Value::Array(endpoints));
                Value::Object(object)
            })
            .collect();
        Ok(ApiResponse::ok(&list_envelope(items, None)))
    }

    fn list_aliases(&self, session: &Session) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::ReadSummary)?;
        let config = self.state.config();

        // Scoped like the targets it names. An alias the caller's tenant holds
        // no grant for is not theirs to see, and listing it would also disclose
        // the target set behind it.
        let visible = visible_targets(&config, session);
        let items: Vec<Value> = config
            .snapshot
            .aliases
            .values()
            .filter(|alias| {
                alias
                    .permitted_targets
                    .iter()
                    .any(|target| visible.contains(target))
            })
            .map(|alias| {
                let mut object = Object::new();
                object.push("id", Value::from(alias.id.as_str()));
                object.push_opt(
                    "description",
                    alias.description.as_deref().map(Value::from),
                );
                object.push(
                    "family_failover",
                    Value::from(alias.allow_family_failover),
                );
                object.push(
                    "targets",
                    Value::Array(
                        alias
                            .permitted_targets
                            .iter()
                            .map(|t| Value::from(t.as_str()))
                            .collect(),
                    ),
                );
                Value::Object(object)
            })
            .collect();
        Ok(ApiResponse::ok(&list_envelope(items, None)))
    }

    fn overview(&self, session: &Session) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::ReadSummary)?;
        let config = self.state.config();
        let now = self.state.clock.now_millis();

        // Counted over what this caller can see, so the overview and the target
        // list agree. An unscoped count told a viewer in one tenant how large
        // the deployment is and how much of it is broken — neither of which is
        // theirs to know (Appendix B), and the `tenants` field below was
        // already narrowed for exactly that reason.
        let visible = visible_targets(&config, session);
        let reachable_providers: std::collections::BTreeSet<&hypellm_core::ids::ProviderId> = config
            .snapshot
            .targets
            .values()
            .filter(|target| visible.contains(&target.id))
            .map(|target| &target.provider_id)
            .collect();
        let visible_aliases = config
            .snapshot
            .aliases
            .values()
            .filter(|alias| {
                alias
                    .permitted_targets
                    .iter()
                    .any(|target| visible.contains(target))
            })
            .count();

        let mut healthy = 0u64;
        let mut degraded = 0u64;
        for id in config.snapshot.targets.keys().filter(|id| visible.contains(id)) {
            let (worst, _) = self.breaker_states(id, now);
            let probed_down = self
                .state
                .health
                .probe_status(id)
                .is_some_and(|p| p.state == hypellm_core::health::ProbeState::Unreachable);
            if worst == hypellm_core::health::BreakerState::Closed
                && !self.state.health.is_quarantined(id)
                && !probed_down
            {
                healthy += 1;
            } else {
                degraded += 1;
            }
        }

        let mut root = Object::new();
        root.push("config_version", Value::from(config.snapshot.version));
        root.push("config_digest", Value::from(config.digest_short()));
        root.push("targets_total", Value::from(visible.len()));
        root.push("targets_healthy", Value::from(healthy));
        root.push("targets_degraded", Value::from(degraded));
        root.push("aliases", Value::from(visible_aliases));
        root.push("providers", Value::from(reachable_providers.len()));
        // A session is scoped to exactly one tenant, so the router-wide count is
        // not the caller's to know: reporting it told a viewer in one tenant how
        // many others the router serves (Appendix B). When a platform-scope role
        // exists, that is where the true count belongs.
        root.push(
            "tenants",
            Value::from(u64::from(
                config.tenants.contains_key(&session.tenant),
            )),
        );
        // The chain is router-wide: its length counts every tenant's actions
        // and its head moves with them, so a viewer polling the two could
        // watch another tenant's activity (Appendix B). Only a caller who may
        // read the audit trail — and is shown the same two figures there, to
        // verify it — gets them here.
        if session.can(Permission::ReadAudit) {
            root.push(
                "audit_head",
                Value::from(
                    hypellm_crypto::Digest::from_bytes(self.state.store.audit_head()).short(),
                ),
            );
            root.push("audit_records", Value::from(self.state.store.audit_count()));
        }
        Ok(ApiResponse::ok(&Value::Object(root)))
    }

    /// `GET /admin/v1/traffic` — rate, latency, and capacity.
    ///
    /// Specification 15.3 names all three on the overview screen, and none of
    /// them is a figure the rest of the management API holds. `/overview` and
    /// `/targets` report counters that are cumulative since the router started;
    /// a rate needs a window, a latency needs a distribution, and a utilisation
    /// needs the limit as well as the occupancy. Those three sources are
    /// `TrafficWindow`, the same window's bucketed histograms, and the
    /// admission controller.
    ///
    /// Read-only in the strict sense: nothing here reserves, releases, rolls a
    /// budget period, or creates a scope. A management refresh that moved a
    /// tenant's budget boundary would be a mutation performed by looking.
    ///
    /// Scoped like every other read on this surface. The rate and latency
    /// figures are the caller's own tenant's; the capacity figures are the
    /// router's limits and the caller's visible targets, which is the same
    /// breadth `/targets` already reports per row.
    fn traffic(&self, session: &Session) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::ReadSummary)?;
        let now = self.state.clock.now_millis();

        let mut root = Object::new();
        root.push("slot_millis", Value::from(crate::traffic::SLOT_MILLIS));
        // Named, not implied. A p99 read off these buckets is an upper bound,
        // and a console that printed it as a measurement would be claiming a
        // precision specification 19.1 puts in `hypellm-bench` instead.
        root.push("latency_estimate", Value::from("bucket_upper_bound"));
        root.push(
            "largest_bucket_millis",
            Value::from(crate::traffic::largest_bucket_millis()),
        );

        // Both windows in one response rather than a client-chosen one: the
        // console wants "the last minute" and "the last five minutes" side by
        // side, and a free window parameter would be a request-shaped input to
        // a bounded structure for no gain.
        let mut windows = Vec::new();
        let mut attributed = true;
        for window_millis in [60_000_u64, crate::traffic::WINDOW_MILLIS] {
            match self
                .state
                .traffic
                .summary(&session.tenant, window_millis, now)
            {
                Some(summary) => windows.push(traffic_window_value(&summary)),
                // The tenant appeared after every ring was in use, so its
                // samples were dropped. Reporting the empty sum would be a
                // confident zero for a tenant that may be the busiest one here.
                None => attributed = false,
            }
        }
        if !attributed {
            windows.clear();
        }
        root.push("attributed", Value::from(attributed));
        root.push("windows", Value::Array(windows));
        root.push(
            "unattributed_samples",
            Value::from(self.state.traffic.unattributed_samples()),
        );

        root.push("capacity", self.capacity_value(session, now));
        let tenant_wide = self.require(session, Permission::ReadTenantUsage).is_ok();
        if tenant_wide || self.require(session, Permission::ReadOwnUsage).is_ok() {
            let principal = (!tenant_wide).then_some(&session.principal);
            let requests = self
                .state
                .traffic
                .in_flight
                .snapshot(&session.tenant, principal, now);
            let rows = requests
                .into_iter()
                .map(|request| {
                    let mut row = Object::new();
                    row.push("request_id", Value::from(request.id.to_hex()));
                    row.push("model", Value::from(request.model));
                    row.push("target", Value::from(request.target.as_str()));
                    if tenant_wide {
                        row.push("key_id", Value::from(request.key.as_str()));
                    }
                    row.push_opt(
                        "estimated_output_tokens_per_second",
                        request.output_tokens_per_second.map(Value::from),
                    );
                    Value::Object(row)
                })
                .collect();
            root.push("in_flight_requests", Value::Array(rows));
        }
        Ok(ApiResponse::ok(&Value::Object(root)))
    }

    /// The capacity half of `GET /admin/v1/traffic`.
    fn capacity_value(&self, session: &Session, now: u64) -> Value {
        let mut capacity = Object::new();
        let Some(admission) = self.state.admission.as_ref() else {
            // A deployment with no data path attached to this API. Saying so is
            // the point: a capacity panel full of zeros reads as a router with
            // nothing to do, which is the one thing it must never be mistaken
            // for.
            capacity.push("available", Value::from(false));
            capacity.push(
                "reason",
                Value::from(
                    "This router exposes no admission controller to the management API, \
                     so no limit or occupancy figure can be reported.",
                ),
            );
            return Value::Object(capacity);
        };
        capacity.push("available", Value::from(true));

        // Router-wide, and no narrower disclosure is possible: the global scope
        // is one counter shared by every tenant. It is the same breadth the
        // target rows on `/targets` already carry.
        capacity.push("global", scope_value(admission.global(), now));

        // The caller's own tenant. A scope only exists once the tenant has been
        // admitted, and this read deliberately does not create one, so a tenant
        // that has sent nothing yet is reported through the limits that would
        // apply to it.
        let tenant = match admission.configured_tenant_scope(&session.tenant) {
            Some(scope) => scope_value(&scope, now),
            None => prospective_scope_value(
                &format!("tenant:{}", session.tenant),
                admission.default_tenant_limits(),
            ),
        };
        capacity.push("tenant", tenant);

        let config = self.state.config();
        let visible = visible_targets(&config, session);
        let mut streams_total = 0i64;
        let mut targets = Vec::new();
        for target in config
            .snapshot
            .targets
            .values()
            .filter(|target| visible.contains(&target.id))
        {
            let mut row = Object::new();
            row.push("id", Value::from(target.id.as_str()));

            // Specification 17 lists active streams among the required signals,
            // and the gauge the pipeline maintains is the only place the router
            // holds it. Read back rather than recomputed, so the panel and the
            // exposition cannot disagree.
            let streams = self.state.telemetry.metrics.gauge_value(
                hypellm_telemetry::names::ACTIVE_STREAMS,
                &hypellm_telemetry::Labels::one(
                    hypellm_telemetry::LabelName::Target,
                    target.id.as_str(),
                ),
            );
            row.push_opt("active_streams", streams.map(Value::from));
            streams_total = streams_total.saturating_add(streams.unwrap_or(0));

            match admission.target_scope(&target.id) {
                // The scope's own occupancy, not the health registry's, because
                // this row pairs it with a limit and only one of the two
                // counters is the one that limit is enforced against. The health
                // counter is per `(target, operation)` and `/targets` reports
                // the chat one; a utilisation built from it would read as
                // under-occupied on a target serving embeddings.
                Some(scope) => {
                    let limits = scope.limits();
                    row.push("in_flight", Value::from(u64::from(scope.in_flight())));
                    row.push("queued", Value::from(u64::from(scope.queued())));
                    row.push(
                        "max_concurrency",
                        Value::from(u64::from(limits.max_concurrency)),
                    );
                    row.push("max_queued", Value::from(u64::from(limits.max_queued)));
                    row.push(
                        "requests_per_second",
                        Value::from(u64::from(limits.requests_per_second)),
                    );
                    row.push("admission_scope", Value::from(true));
                }
                // No scope admits against this target, so nothing is enforcing
                // its declared concurrency. The declaration is still what an
                // operator wrote and worth showing, and `admission_scope: false`
                // is what stops the pair being read as a limit in force.
                None => {
                    let health = self.state.health.entry(&target.id, Operation::Chat);
                    row.push("in_flight", Value::from(u64::from(health.in_flight())));
                    row.push(
                        "max_concurrency",
                        Value::from(u64::from(target.max_concurrency)),
                    );
                    row.push(
                        "requests_per_second",
                        Value::from(u64::from(target.max_requests_per_second)),
                    );
                    row.push("admission_scope", Value::from(false));
                }
            }
            targets.push(Value::Object(row));
        }
        capacity.push("targets", Value::Array(targets));
        capacity.push("active_streams", Value::from(streams_total));
        Value::Object(capacity)
    }

    fn decision(&self, session: &Session, raw_id: &str) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::ReadDecisionTraces)?;
        let request_id = RequestId::parse(raw_id).map_err(|_| {
            ApiError::new(ApiErrorCode::InvalidRequest, "malformed request identifier")
        })?;

        let stored = self
            .state
            .decisions
            .get(request_id, &session.tenant)
            .ok_or_else(|| ApiError::not_found("decision trace"))?;

        let trace = &stored.trace;
        let mut root = Object::new();
        root.push("request_id", Value::from(trace.request_id.to_string()));
        root.push("policy_digest", Value::from(trace.policy_digest.short()));
        root.push("pinned", Value::from(trace.pinned));
        root.push("routing_micros", Value::from(trace.routing_micros));
        root.push_opt(
            "chosen",
            trace.chosen.as_ref().map(|t| Value::from(t.as_str())),
        );
        root.push("explanation", Value::from(trace.explain()));

        root.push(
            "candidates",
            Value::Array(
                trace
                    .candidates
                    .iter()
                    .map(|candidate| {
                        let mut object = Object::new();
                        object.push("target", Value::from(candidate.target.as_str()));
                        object.push("rank", Value::from(u64::from(candidate.rank)));
                        object.push("score", Value::from(candidate.score()));
                        // Where the fleet stood in relation to this target when
                        // the decision was made. Without it the affinity total
                        // is unexplainable: an operator can see that one target
                        // scored higher and not that it was the only warm one.
                        object.push(
                            "residency",
                            Value::from(candidate.residency.as_str()),
                        );
                        // Why a lower score can come first.
                        object.push("slots_full", Value::from(candidate.slots_full));
                        let terms = &candidate.terms;
                        let mut breakdown = Object::new();
                        breakdown.push("priority_rank", Value::from(terms.priority_rank));
                        breakdown.push("policy_weight", Value::from(terms.policy_weight));
                        breakdown.push("health", Value::from(terms.health));
                        breakdown.push("latency", Value::from(terms.latency));
                        breakdown.push("queue", Value::from(terms.queue));
                        breakdown.push("cost", Value::from(terms.cost));
                        breakdown.push("locality", Value::from(terms.locality));
                        breakdown.push("affinity", Value::from(terms.affinity));
                        breakdown.push("jitter", Value::from(terms.jitter));
                        object.push("terms", Value::Object(breakdown));
                        Value::Object(object)
                    })
                    .collect(),
            ),
        );

        root.push(
            "exclusions",
            Value::Array(
                trace
                    .exclusions
                    .iter()
                    .map(|exclusion| {
                        let mut object = Object::new();
                        object.push("target", Value::from(exclusion.target.as_str()));
                        object.push("reason", Value::from(exclusion.reason.code()));
                        Value::Object(object)
                    })
                    .collect(),
            ),
        );

        root.push(
            "attempts",
            Value::Array(
                trace
                    .attempts
                    .iter()
                    .map(|attempt| {
                        let mut object = Object::new();
                        object.push("target", Value::from(attempt.target.as_str()));
                        object.push("sequence", Value::from(u64::from(attempt.sequence)));
                        object.push("outcome", Value::from(attempt.outcome.code()));
                        object.push_opt(
                            "error_class",
                            attempt
                                .outcome
                                .error_class()
                                .map(|c| Value::from(c.as_str())),
                        );
                        object.push_opt(
                            "first_byte_millis",
                            attempt.first_byte_millis.map(Value::from),
                        );
                        object.push("total_millis", Value::from(attempt.total_millis));
                        object.push_opt(
                            "upstream_status",
                            attempt.upstream_status.map(|s| Value::from(u64::from(s))),
                        );
                        object.push_opt(
                            "provider_code",
                            attempt.provider_code.as_deref().map(Value::from),
                        );
                        // Sizes and a shape, never the output (specification 10).
                        let tally = &attempt.output;
                        let mut output = Object::new();
                        output.push("deltas", Value::from(tally.deltas));
                        output.push("text_bytes", Value::from(tally.text_bytes));
                        output.push("reasoning_bytes", Value::from(tally.reasoning_bytes));
                        output.push(
                            "tool_argument_bytes",
                            Value::from(tally.tool_argument_bytes),
                        );
                        output.push("tool_calls", Value::from(u64::from(tally.tool_calls)));
                        output.push_opt(
                            "repeat_period",
                            tally.repeat_period.map(|p| Value::from(u64::from(p))),
                        );
                        output.push_opt(
                            "repeat_bytes",
                            tally.repeat_bytes.map(|b| Value::from(u64::from(b))),
                        );
                        object.push("output", Value::Object(output));
                        Value::Object(object)
                    })
                    .collect(),
            ),
        );

        Ok(ApiResponse::ok(&Value::Object(root)))
    }

    /// `GET /admin/v1/jobs` — the caller's tenant's unfinished jobs, running
    /// first, then queued in class and share order (orchestration §11.9).
    ///
    /// `read_tenant_usage`, because it shows who in the tenant is waiting for
    /// what. Never another tenant's jobs, and never a prompt.
    fn list_job_queue(&self, session: &Session) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::ReadTenantUsage)?;
        let Some(jobs) = self.state.jobs.as_ref() else {
            return Err(ApiError::new(
                ApiErrorCode::NotFound,
                "this router does not run jobs; set `settings job_workers`",
            ));
        };
        let now = self.state.clock.wall_millis();
        let items: Vec<Value> = jobs
            .queue(&session.tenant)
            .iter()
            .map(|job| job.to_json(now))
            .collect();
        let mut root = Object::new();
        root.push("tenant", Value::from(session.tenant.as_str()));
        root.push("items", Value::Array(items));
        Ok(ApiResponse::ok(&Value::Object(root)))
    }

    /// Usage totals visible to this caller.
    ///
    /// Specification 15.3: "Per **authorized scope**, model/alias, operation,
    /// status, cost class; no prompt bodies by default." The authorized scope
    /// is the whole distinction between the two usage permissions:
    /// `ReadTenantUsage` returns every principal in the tenant, `ReadOwnUsage`
    /// returns only the caller's own rows, and neither ever crosses a tenant
    /// boundary. The scope actually applied is reported in the response, so a
    /// viewer cannot mistake their own totals for the tenant's.
    fn list_usage(&self, session: &Session) -> Result<ApiResponse, ApiError> {
        let tenant_wide = self.require(session, Permission::ReadTenantUsage).is_ok();
        if !tenant_wide {
            self.require(session, Permission::ReadOwnUsage)?;
        }
        let filter = if tenant_wide {
            None
        } else {
            Some(&session.principal)
        };

        let config = self.state.config();
        let now = self.state.clock.wall_millis();
        let rows = self.state.usage.rows(&session.tenant, filter);
        let items: Vec<Value> = rows
            .iter()
            .map(|row| {
                let mut object = Object::new();
                object.push_opt(
                    "principal",
                    row.key.principal.as_ref().map(|p| Value::from(p.as_str())),
                );
                object.push_opt(
                    "alias",
                    row.key.alias.as_ref().map(|a| Value::from(a.as_str())),
                );
                object.push_opt(
                    "target",
                    row.key.target.as_ref().map(|t| Value::from(t.as_str())),
                );
                object.push("operation", Value::from(row.key.operation.as_str()));
                object.push("status", Value::from(row.key.status.as_str()));
                object.push("cost_class", Value::from(u64::from(row.key.cost_class)));
                object.push("requests", Value::from(row.totals.requests));
                object.push("input_tokens", Value::from(row.totals.input_tokens));
                object.push("output_tokens", Value::from(row.totals.output_tokens));
                object.push(
                    "cached_input_tokens",
                    Value::from(row.totals.cached_input_tokens),
                );
                object.push(
                    "reasoning_tokens",
                    Value::from(row.totals.reasoning_tokens),
                );
                // Specification 14 requires provider-reported and
                // router-estimated numbers to be distinguishable; a screen that
                // hid the difference would let an estimate read as a bill.
                object.push(
                    "estimated_requests",
                    Value::from(row.totals.estimated_requests),
                );
                object.push("aggregated", Value::from(row.key.is_overflow()));
                // Specification 25's price schedule, reported as an *estimate*
                // and never as an amount owed — a billing system is among the
                // things the specification says this router is not, and the
                // token counts feeding this are themselves sometimes router
                // estimates (`estimated_requests` above says how many). An
                // estimate multiplied by a price is
                // doubly an estimate, and a screen that presented it as a bill
                // would be the wrong artefact entirely.
                if let Some(price) = row.key.target.as_ref().and_then(|target| {
                    hypellm_config::price_in_effect(&config.prices, target, now)
                }) {
                    let mut cost = Object::new();
                    cost.push(
                        "estimated_minor_units",
                        Value::from(price.cost_minor_units(
                            row.totals.input_tokens,
                            row.totals.output_tokens,
                            row.totals.cached_input_tokens,
                        )),
                    );
                    cost.push("currency", Value::from(price.currency.as_str()));
                    object.push("estimated_cost", Value::Object(cost));
                }
                Value::Object(object)
            })
            .collect();

        let summary = self.state.usage.summary(&session.tenant, filter);
        let mut totals = Object::new();
        totals.push("requests", Value::from(summary.requests));
        totals.push("input_tokens", Value::from(summary.input_tokens));
        totals.push("output_tokens", Value::from(summary.output_tokens));
        totals.push(
            "cached_input_tokens",
            Value::from(summary.cached_input_tokens),
        );
        totals.push("reasoning_tokens", Value::from(summary.reasoning_tokens));
        totals.push(
            "estimated_requests",
            Value::from(summary.estimated_requests),
        );

        // Specification 22.3 step 20's usage-by-key. Only for a caller who may
        // read the whole tenant's usage: a per-key breakdown of a tenant is not
        // something a principal-scoped reader is entitled to, and would let one
        // service account enumerate the others' keys.
        let by_key: Vec<Value> = if tenant_wide {
            self.state
                .usage
                .keys(&session.tenant)
                .iter()
                .map(|(key, totals)| {
                    let mut object = Object::new();
                    object.push("key_id", Value::from(key.as_str()));
                    object.push("requests", Value::from(totals.requests));
                    object.push("input_tokens", Value::from(totals.input_tokens));
                    object.push("output_tokens", Value::from(totals.output_tokens));
                    object.push(
                        "estimated_requests",
                        Value::from(totals.estimated_requests),
                    );
                    Value::Object(object)
                })
                .collect()
        } else {
            Vec::new()
        };

        let mut envelope = Object::new();
        envelope.push("object", Value::from("list"));
        envelope.push("data", Value::Array(items));
        envelope.push("by_key", Value::Array(by_key));
        envelope.push(
            "scope",
            Value::from(if tenant_wide { "tenant" } else { "principal" }),
        );
        envelope.push("tenant", Value::from(session.tenant.as_str()));
        envelope.push("since", Value::from(self.state.usage.since_millis()));
        // When the series bound is reached some rows are folded into an
        // unattributed remainder. Saying so is the difference between an
        // incomplete breakdown and a wrong one.
        envelope.push("truncated", Value::from(self.state.usage.is_saturated()));
        envelope.push("totals", Value::Object(totals));
        Ok(ApiResponse::ok(&Value::Object(envelope)))
    }

    /// `GET /admin/v1/usage/principals?window=24h|7d|30d[&principal=…]`:
    /// each principal's totals over a window, and each of its keys'.
    ///
    /// The question this answers is the one asked before setting a limit —
    /// what did this principal, and each key it holds, actually use — so it is
    /// shaped for that: rows per principal and per key rather than the main
    /// view's full cross-product, over the last day, week or month at hourly
    /// granularity.
    ///
    /// Authorization is `list_usage`'s exactly. `ReadTenantUsage` sees every
    /// principal in the tenant and may filter to one; `ReadOwnUsage` sees only
    /// its own principal and that principal's keys, and a `principal=` naming
    /// anyone else answers with nothing rather than a refusal, which would
    /// confirm the name exists. A folded remainder is reported only to a
    /// tenant-wide reader, for `rows`' reason: it is nobody's in particular.
    fn usage_by_principal(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
    ) -> Result<ApiResponse, ApiError> {
        let tenant_wide = self.require(session, Permission::ReadTenantUsage).is_ok();
        if !tenant_wide {
            self.require(session, Permission::ReadOwnUsage)?;
        }
        let params = query_params(request.query);
        let window = param(&params, "window").unwrap_or_else(|| "24h".to_owned());
        let span_millis: u64 = match window.as_str() {
            "24h" => 24 * 3_600_000,
            "7d" => 7 * 24 * 3_600_000,
            "30d" => 30 * 24 * 3_600_000,
            _ => {
                return Err(ApiError::new(
                    ApiErrorCode::InvalidRequest,
                    "'window' must be one of 24h, 7d, 30d",
                ));
            }
        };
        // A filter is an identifier or nothing. One that does not parse can
        // name no principal, so it matches none rather than being an error
        // that echoes it.
        let requested = param(&params, "principal").filter(|p| !p.is_empty());
        let named = requested.as_deref().map(PrincipalId::new);
        let filter: Option<PrincipalId> = match (tenant_wide, named) {
            (true, None) => None,
            (true, Some(Ok(principal))) => Some(principal),
            (false, None) => Some(session.principal.clone()),
            (false, Some(Ok(principal))) if principal == session.principal => Some(principal),
            // Somebody else, or nothing parseable: an empty answer.
            (_, Some(_)) => None,
        };
        let matches_nothing = requested.is_some() && filter.is_none();

        let now = self.state.clock.wall_millis();
        let usage = if matches_nothing {
            crate::usage::WindowUsage {
                rows: Vec::new(),
                from_millis: now.saturating_sub(span_millis),
                truncated: false,
            }
        } else {
            self.state
                .usage
                .window(&session.tenant, filter.as_ref(), now.saturating_sub(span_millis))
        };

        let totals_value = |totals: &crate::usage::UsageTotals| {
            let mut object = Object::new();
            object.push("requests", Value::from(totals.requests));
            object.push("input_tokens", Value::from(totals.input_tokens));
            object.push("output_tokens", Value::from(totals.output_tokens));
            object.push("cached_input_tokens", Value::from(totals.cached_input_tokens));
            object.push("reasoning_tokens", Value::from(totals.reasoning_tokens));
            object.push("estimated_requests", Value::from(totals.estimated_requests));
            object.push("failed_requests", Value::from(totals.failed_requests));
            object.push("throttled_requests", Value::from(totals.throttled_requests));
            object
        };

        let mut principals: BTreeMap<PrincipalId, (crate::usage::UsageTotals, u64)> =
            BTreeMap::new();
        let mut unattributed = crate::usage::UsageTotals::default();
        let mut keys: Vec<Value> = Vec::new();
        for row in &usage.rows {
            let Some(principal) = &row.principal else {
                unattributed.merge_from(&row.totals);
                continue;
            };
            let entry = principals.entry(principal.clone()).or_default();
            entry.0.merge_from(&row.totals);
            let Some(key_id) = &row.key else {
                continue;
            };
            entry.1 = entry.1.saturating_add(1);
            let mut object = totals_value(&row.totals);
            object.push("key_id", Value::from(key_id.as_str()));
            object.push("principal", Value::from(principal.as_str()));
            // The record as it stands now, for the screen's label. A key in
            // this tenant's usage is this tenant's key; the filter is kept
            // anyway, so a store anomaly cannot surface another tenant's
            // description.
            let record = self
                .state
                .keys
                .get(key_id)
                .filter(|record| record.tenant == session.tenant);
            object.push_opt(
                "description",
                record
                    .as_ref()
                    .and_then(|record| record.description.as_deref())
                    .map(Value::from),
            );
            object.push(
                "revoked",
                Value::from(record.as_ref().is_some_and(|record| record.revoked)),
            );
            // Lifetime, not windowed: the ledger is cumulative by design.
            let view = self.state.budgets.view(key_id);
            let mut budget = Object::new();
            budget.push("token_limit", view.limit.map_or(Value::Null, Value::from));
            budget.push("consumed_tokens", Value::from(view.consumed));
            budget.push(
                "remaining_tokens",
                view.remaining().map_or(Value::Null, Value::from),
            );
            object.push("budget", Value::Object(budget));
            keys.push(Value::Object(object));
        }

        let principal_items: Vec<Value> = principals
            .iter()
            .map(|(principal, (totals, key_count))| {
                let mut object = totals_value(totals);
                object.push("principal", Value::from(principal.as_str()));
                object.push("keys", Value::from(*key_count));
                Value::Object(object)
            })
            .collect();

        let since = self.state.usage.since_millis();
        let mut envelope = Object::new();
        envelope.push("window", Value::from(window.as_str()));
        envelope.push("from", Value::from(usage.from_millis));
        envelope.push("until", Value::from(now));
        // Usage lives in memory: a window reaching back past the router's start
        // covers only what this process saw, and the screen must say so.
        envelope.push("counting_since", Value::from(since));
        envelope.push(
            "partial",
            Value::from(since == 0 || since > usage.from_millis),
        );
        envelope.push(
            "scope",
            Value::from(if tenant_wide { "tenant" } else { "principal" }),
        );
        envelope.push("tenant", Value::from(session.tenant.as_str()));
        envelope.push("principals", Value::Array(principal_items));
        envelope.push("keys", Value::Array(keys));
        envelope.push(
            "unattributed",
            if tenant_wide && unattributed.requests > 0 {
                Value::Object(totals_value(&unattributed))
            } else {
                Value::Null
            },
        );
        envelope.push("truncated", Value::from(tenant_wide && usage.truncated));
        Ok(ApiResponse::ok(&Value::Object(envelope)))
    }

    /// Specification 16's cursor-paginated authorized audit records, with
    /// specification 22.3 step 20's search.
    ///
    /// Reads the **durable chain** when the caller asks for a filter or a
    /// deeper page, and the in-memory ring otherwise. The ring is a bounded
    /// 2 048-record cache that starts empty on every restart: right for a
    /// screen showing recent activity, wrong for an investigation, which is
    /// exactly the case that needs to look further back than the ring holds and
    /// across the restart that may have been part of the incident.
    ///
    /// Filters are `actor`, `action`, `since`, and `until`. They are applied
    /// *after* the tenant filter, never instead of it — Appendix B:
    /// "Management visibility never exceeds the caller's tenant and
    /// permissions", and a search parameter that could widen that would be a
    /// cross-tenant read with a query string.
    fn list_audit(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
    ) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::ReadAudit)?;
        let page = Pagination::from_query(request.query);
        let filter = AuditFilter::from_query(request.query)?;

        // A filtered or explicitly deep read goes to the durable chain; the
        // default view stays on the hot ring.
        if filter.is_empty() && !filter.durable {
            let records = self
                .state
                .audit
                .recent_for_tenant(session.tenant.as_str(), usize::MAX);
            let keyed: Vec<(String, &crate::audit_index::IndexedAudit)> = records
                .iter()
                .map(|record| (record.sequence.to_string(), record))
                .collect();
            let (window, cursor) = page.apply(&keyed, |(key, _)| key.as_str());
            let items = window
                .iter()
                .map(|(_, record)| {
                    render_audit_row(
                        record.sequence,
                        &record.event,
                        record.link_short.as_str(),
                    )
                })
                .collect();
            return Ok(ApiResponse::ok(&self.audit_envelope(items, cursor)));
        }

        {
            let before = page
                .after
                .as_deref()
                .and_then(|cursor| cursor.parse::<u64>().ok());
            let (collected, next) = scan_audit(
                |cursor| {
                    self.state
                        .store
                        .audit_records(cursor, hypellm_store::MAX_AUDIT_PAGE)
                        .map_err(|_| {
                            ApiError::new(
                                ApiErrorCode::InternalFault,
                                "the durable audit chain could not be read",
                            )
                        })
                },
                before,
                AuditScan {
                    batch: hypellm_store::MAX_AUDIT_PAGE,
                    max_batches: MAX_AUDIT_SCAN_PAGES,
                    limit: page.limit,
                },
                |sequence, record: &hypellm_store::AuditRecord| {
                    (record.event.tenant.as_deref() == Some(session.tenant.as_str())
                        && filter.matches(&record.event))
                    .then(|| {
                        render_audit_row(
                            sequence,
                            &record.event,
                            &hypellm_crypto::Digest::from_bytes(record.link()).short(),
                        )
                    })
                },
            )?;
            let next = next.map(|c| c.to_string());
            Ok(ApiResponse::ok(&self.audit_envelope(collected, next)))
        }
    }

    /// Specification 11.2's export to immutable storage.
    ///
    /// Emits the durable chain — not the in-memory ring, which starts empty on
    /// every restart — together with every checkpoint that verifies under the
    /// store MAC key. The checkpoints are the point: `AuditRecord::link` is
    /// unkeyed SHA-256, so the chain proves *ordering and continuity* and the
    /// checkpoints are what prove authorship. An export of records without them
    /// would be a document anyone could produce.
    ///
    /// Tenant-scoped like every other management read (Appendix B). An operator
    /// exporting "the audit trail" gets their tenant's, and the envelope says
    /// so, because an export that silently omits records is worse evidence than
    /// one that states its scope.
    ///
    /// The export itself is audited. Specification 17 lists it as an audited
    /// action, and `AuditAction::AuditExported` has existed without a producer
    /// since the vocabulary was written.
    fn export_audit(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
    ) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::ExportAudit)?;
        let filter = AuditFilter::from_query(request.query)?;

        let mut records: Vec<Value> = Vec::new();
        let mut cursor: Option<u64> = None;
        let mut truncated = false;
        for page in 0.. {
            if page >= MAX_EXPORT_PAGES {
                truncated = true;
                break;
            }
            let batch = self
                .state
                .store
                .audit_records(cursor, hypellm_store::MAX_AUDIT_PAGE)
                .map_err(|_| {
                    ApiError::new(
                        ApiErrorCode::InternalFault,
                        "the durable audit chain could not be read",
                    )
                })?;
            if batch.is_empty() {
                break;
            }
            cursor = batch.last().map(|(sequence, _)| *sequence);
            for (sequence, record) in &batch {
                if record.event.tenant.as_deref() != Some(session.tenant.as_str()) {
                    continue;
                }
                if !filter.matches(&record.event) {
                    continue;
                }
                records.push(render_audit_row(
                    *sequence,
                    &record.event,
                    &hypellm_crypto::Digest::from_bytes(record.link()).short(),
                ));
            }
        }
        // Oldest first: an export is read as a history, not as a screen.
        records.reverse();

        let checkpoints: Vec<Value> = self
            .state
            .store
            .checkpoints()
            .map_err(|_| {
                ApiError::new(
                    ApiErrorCode::InternalFault,
                    "the audit checkpoints could not be read",
                )
            })?
            .iter()
            .map(|checkpoint| {
                let mut object = Object::new();
                object.push("sequence", Value::from(checkpoint.sequence));
                object.push(
                    "link",
                    Value::from(
                        hypellm_crypto::Digest::from_bytes(checkpoint.link).to_hex(),
                    ),
                );
                object.push(
                    "timestamp",
                    Value::from(hypellm_core::time::format_rfc3339(
                        checkpoint.timestamp_millis,
                    )),
                );
                object.push(
                    "mac",
                    Value::from(hypellm_crypto::Digest::from_bytes(checkpoint.mac).to_hex()),
                );
                Value::Object(object)
            })
            .collect();

        self.record_audit(
            AuditEvent::new(
                self.state.clock.wall_millis(),
                session.principal.as_str(),
                AuditAction::AuditExported,
            )
            .with_tenant(session.tenant.as_str())
            .with_reason(&format!("{} record(s)", records.len()))
            .with_source(peer_text(request.peer)),
        )?;

        let mut root = Object::new();
        root.push("object", Value::from("audit_export"));
        root.push("tenant", Value::from(session.tenant.as_str()));
        root.push("records", Value::Array(records));
        // Without these the export proves ordering and nothing else: the chain
        // link is unkeyed, so only a checkpoint carries a MAC.
        root.push("checkpoints", Value::Array(checkpoints));
        root.push(
            "chain_head",
            Value::from(
                hypellm_crypto::Digest::from_bytes(self.state.store.audit_head()).to_hex(),
            ),
        );
        root.push("chain_length", Value::from(self.state.store.audit_count()));
        // Stated rather than implied. An export that quietly stopped early is
        // evidence of the wrong thing.
        root.push("truncated", Value::from(truncated));
        Ok(ApiResponse::ok(&Value::Object(root)))
    }

    fn audit_envelope(&self, items: Vec<Value>, cursor: Option<String>) -> Value {
        let mut envelope = Object::new();
        envelope.push("object", Value::from("list"));
        envelope.push("data", Value::Array(items));
        envelope.push("has_more", Value::from(cursor.is_some()));
        envelope.push_opt("next_cursor", cursor.map(|c| Value::from(c.as_str())));
        envelope.push(
            "chain_head",
            Value::from(
                hypellm_crypto::Digest::from_bytes(self.state.store.audit_head()).to_hex(),
            ),
        );
        envelope.push("chain_length", Value::from(self.state.store.audit_count()));
        Value::Object(envelope)
    }

    // -- Targets ------------------------------------------------------------

    fn patch_target(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
        raw_id: &str,
    ) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::OperateTargets)?;
        let target_id = TargetId::new(raw_id).map_err(|_| ApiError::not_found("target"))?;

        let config = self.state.config();
        let target = config
            .snapshot
            .targets
            .get(&target_id)
            .ok_or_else(|| ApiError::not_found("target"))?;
        // Appendix B, and before the precondition: a target this caller's
        // tenant cannot reach is not theirs to drain or quarantine, and
        // answering 412 for it where an unknown id gets 404 would confirm it
        // exists.
        if !visible_targets(&config, session).contains(&target_id) {
            return Err(ApiError::not_found("target"));
        }

        if_match_satisfied(request.if_match(), &self.target_etag(target))?;

        let body = request.json(&Limits::SMALL)?;
        let desired = body.field_str("state").map_err(|_| {
            ApiError::new(
                ApiErrorCode::InvalidRequest,
                "a target update requires a 'state'",
            )
        })?;
        let reason = body.opt_field_str("reason").ok().flatten();

        let (action, audit_action) = match desired {
            "enabled" => (TargetAdminState::Enabled, AuditAction::TargetStateChanged),
            "draining" => (TargetAdminState::Draining, AuditAction::TargetStateChanged),
            "maintenance" => (
                TargetAdminState::Maintenance,
                AuditAction::TargetStateChanged,
            ),
            "quarantined" => (
                TargetAdminState::Quarantined,
                AuditAction::TargetQuarantined,
            ),
            "disabled" => (TargetAdminState::Disabled, AuditAction::TargetStateChanged),
            other => {
                return Err(ApiError::new(
                    ApiErrorCode::InvalidRequest,
                    format!("unknown target state '{}'", echo(other)),
                ));
            }
        };

        // Quarantine is a stronger action with its own permission and a
        // mandatory reason (specification 13).
        let quarantining = action == TargetAdminState::Quarantined;
        let until = if quarantining {
            self.require(session, Permission::QuarantineTargets)?;
            if reason.is_none_or(|r| r.trim().is_empty()) {
                return Err(ApiError::new(
                    ApiErrorCode::InvalidRequest,
                    "quarantining a target requires a reason",
                ));
            }
            // Bounded and saturating. The release profile sets
            // `overflow-checks = true` with `panic = "abort"`, so
            // `now + duration * 1000` on an unbounded `duration_seconds` is not
            // a wrong answer — it is a management request that kills the
            // process. Specification 3.2 also forbids any unbounded value
            // originating from a request.
            //
            // The ceiling is a quarter and not `u64::MAX`, because a
            // quarantine is an incident action with a "reason, actor,
            // expiry/review time" (specification 13). One that expires after
            // the heat death of the universe is an indefinite disable wearing
            // a quarantine's clothes, and it should be spelled `disabled`.
            const MAX_QUARANTINE_SECONDS: u64 = 90 * 24 * 60 * 60;

            let requested = body
                .opt_field_i64("duration_seconds")
                .ok()
                .flatten()
                .and_then(|v| u64::try_from(v).ok())
                .unwrap_or(3600);

            if requested > MAX_QUARANTINE_SECONDS {
                return Err(ApiError::new(
                    ApiErrorCode::InvalidRequest,
                    format!(
                        "duration_seconds must be at most {MAX_QUARANTINE_SECONDS}; \
                         use state=disabled for an indefinite removal"
                    ),
                ));
            }

            Some(
                self.state
                    .clock
                    .wall_millis()
                    .saturating_add(requested.saturating_mul(1000)),
            )
        } else {
            if target.admin_state == TargetAdminState::Quarantined
                || self.state.health.is_quarantined(&target_id)
            {
                // Lifting a quarantine is itself a quarantine-level action.
                self.require(session, Permission::QuarantineTargets)?;
            }
            None
        };

        // The durable record first, then the change. Specification 18.3 makes
        // security changes fail closed, and this handler answers a failed append
        // with "the action could not be recorded durably and was not applied" —
        // which was untrue while the override was applied first, leaving a
        // target out of rotation with no audit trail behind it.
        let mut event = AuditEvent::new(
            self.state.clock.wall_millis(),
            session.principal.as_str(),
            audit_action,
        )
        .with_object(target_id.as_str())
        .with_tenant(session.tenant.as_str());
        if let Some(reason) = reason {
            event = event.with_reason(reason);
        }
        self.record_audit(event)?;

        if let Some(until) = until {
            self.state.health.quarantine(&target_id, until);
        } else {
            if self.state.health.is_quarantined(&target_id) {
                self.state.health.release_quarantine(&target_id);
            }
            // Apply the state. This handler previously wrote an audit record
            // and returned `{"state": desired}` without changing anything for
            // drain, maintenance, and disable: the configured state lives in
            // the immutable policy snapshot, so an operator draining a target
            // was told it had worked while traffic kept arriving.
            self.state
                .health
                .set_admin_state(&target_id, Some(action));
        }

        let mut root = Object::new();
        root.push("id", Value::from(target_id.as_str()));
        // The state now in force, read back rather than echoed. If quarantine
        // outranked the requested state, the caller sees that.
        root.push("state", Value::from(self.effective_state(target).as_str()));
        root.push("requested", Value::from(desired));
        root.push(
            "quarantined",
            Value::from(self.state.health.is_quarantined(&target_id)),
        );
        // An operator override is runtime state, not configuration, and this
        // router keeps it in memory. Saying so beats letting a restart quietly
        // return a drained target to service.
        root.push("persists_across_restart", Value::from(false));
        // RFC 9110: the tag on a 200 to a PATCH is the tag of the resource's new
        // representation, so a read-modify-write loop can continue without
        // re-reading. Tagging the reply body instead handed the caller something
        // the server itself would refuse on the next update.
        let mut response = ApiResponse::ok(&Value::Object(root));
        response.etag = Some(self.target_etag(target));
        Ok(response)
    }

    // -- Policies -----------------------------------------------------------

    /// `GET /admin/v1/policies/active` — the active configuration bundle.
    ///
    /// The canonical text, its version, and its digest. Specification 25 settles
    /// state distribution as "single-writer versioned bundles; do not build
    /// consensus in v1", and this is the read side of that: a second router is
    /// brought to the same policy by taking this bundle, writing it to that
    /// node's configuration file, and confirming that
    /// `hypellm-router --check` prints the same digest. Nothing is replicated,
    /// no node elects another, and the operator remains the single writer.
    ///
    /// Gated on `EditPolicy` rather than `ReadSummary`. The canonical text is
    /// the whole configuration — every target, every binding, every
    /// `local_user` verifier — and it is already what a policy editor sees when
    /// they open a draft. A summary reader is not entitled to it.
    fn active_policy(&self, session: &Session) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::EditPolicy)?;
        let config = self.state.config();

        let mut root = Object::new();
        root.push("version", Value::from(config.snapshot.version));
        root.push("digest", Value::from(config.digest.to_hex()));
        // The bytes a second node writes to its own configuration file. The
        // digest above is over exactly these, so a node that reproduces the
        // digest is running the same policy — which is the whole guarantee this
        // endpoint offers, and it is checkable rather than asserted.
        root.push("canonical", Value::from(config.canonical.as_str()));
        root.push("records", active_records(&config.canonical));

        Ok(ApiResponse::ok(&Value::Object(root)).with_header("ETag", active_etag(&config)))
    }

    /// `POST /admin/v1/policies:edit` — record edits, as a validated draft.
    ///
    /// The structured sibling of `propose_target`: the dashboard's machine and
    /// priority screens describe *which records change*, and this renders them
    /// against the active configuration with `hypellm_config::edit`, which
    /// checks every field name against its schema and quotes every value. The
    /// output is a draft like any other — validated here so the screen can
    /// show errors at once, and published only through `:publish`, with the
    /// same approver rule. Nothing here activates anything.
    fn edit_policy(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
    ) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::EditPolicy)?;
        let body = request.json(&Limits::SMALL)?;
        let invalid = |message: String| ApiError::new(ApiErrorCode::InvalidRequest, message);

        let items = body
            .get("edits")
            .and_then(Value::as_array)
            .ok_or_else(|| invalid("an edit request requires an 'edits' array".to_owned()))?;
        if items.is_empty() || items.len() > hypellm_config::edit::MAX_EDITS {
            return Err(invalid(format!(
                "'edits' must hold between 1 and {} edits",
                hypellm_config::edit::MAX_EDITS
            )));
        }
        let mut edits = Vec::with_capacity(items.len());
        for (index, item) in items.iter().enumerate() {
            edits.push(parse_edit(item).map_err(|m| invalid(format!("edit {index}: {m}")))?);
        }

        let config = self.state.config();
        let applied = hypellm_config::edit::apply(&config.canonical, &edits)
            .map_err(|e| invalid(echo(&e.to_string())))?;
        if applied.changed == 0 {
            return Err(invalid("the edits change nothing".to_owned()));
        }

        let draft = self.state.drafts.create_by(
            applied.text,
            session.principal.clone(),
            session.accountable.clone(),
            session.tenant.clone(),
            self.state.clock.wall_millis(),
        );
        self.state
            .store
            .append(hypellm_store::RecordKind::PolicyDraft, &draft.to_payload())
            .map_err(|_| {
                self.state.drafts.close(&draft.id);
                ApiError::new(
                    ApiErrorCode::InternalFault,
                    "the draft could not be recorded durably and was not created",
                )
            })?;
        self.record_audit(
            AuditEvent::new(
                self.state.clock.wall_millis(),
                session.principal.as_str(),
                AuditAction::PolicyDrafted,
            )
            .with_object(draft.id.as_str())
            .with_tenant(session.tenant.as_str()),
        )?;

        let version = self.state.next_version.load(Ordering::SeqCst);
        let validated = self
            .state
            .drafts
            .validate(&draft.id, &session.tenant, version)
            .ok_or_else(|| ApiError::not_found("draft"))?;

        let mut root = Object::new();
        root.push("draft_id", Value::from(validated.id.as_str()));
        root.push("author", Value::from(validated.author.as_str()));
        root.push("valid", Value::from(validated.is_valid()));
        root.push_opt("digest", validated.digest.map(|d| Value::from(d.to_hex())));
        root.push("errors", config_errors(&validated.errors));
        root.push("changed", Value::from(applied.changed));
        // Stated so a client cannot read a created draft as an applied change.
        root.push("published", Value::from(false));
        Ok(ApiResponse::created(&Value::Object(root)))
    }

    fn list_drafts(&self, session: &Session) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::SimulatePolicy)
            .or_else(|_| self.require(session, Permission::EditPolicy))?;

        let items: Vec<Value> = self
            .state
            .drafts
            .list(&session.tenant)
            .iter()
            .map(|draft| {
                let mut object = Object::new();
                object.push("id", Value::from(draft.id.as_str()));
                object.push("author", Value::from(draft.author.as_str()));
                object.push("created_at", Value::from(draft.created_at_millis));
                object.push("validated", Value::from(draft.validated));
                object.push("valid", Value::from(draft.is_valid()));
                object.push_opt("digest", draft.digest.map(|d| Value::from(d.short())));
                object.push("error_count", Value::from(draft.errors.len()));
                Value::Object(object)
            })
            .collect();
        // The active configuration's tag, which publication and rollback are
        // checked against. `GET /policies/active` also carries it but needs
        // `EditPolicy`, which an approver lacks by design; without it here the
        // one role that publishes could only send `If-Match: *`, and a second
        // approver's publication in the meantime would be silently replaced.
        let mut response = ApiResponse::ok(&list_envelope(items, None));
        response.etag = Some(active_etag(&self.state.config()));
        Ok(response)
    }

    /// Propose a new target, as a policy draft.
    ///
    /// Specification 16 lists `POST /admin/v1/targets`, and for a long time this
    /// was simply absent (`DI-047`) because the obvious reading — create the
    /// target — would put a second mutation path next to the draft → validate →
    /// approve → activate discipline of specification 15.4, outside the
    /// separation-of-duties check. That would make routing changeable with one
    /// signature, which is the property that discipline exists to prevent.
    ///
    /// So this endpoint does not create a target. It renders the requested
    /// target as one `target` record, appends it to the **active**
    /// configuration text, and creates a draft of the result — returning the
    /// draft, not a target. Every downstream step is unchanged: the draft still
    /// has to validate, still needs a second approver, and still activates
    /// atomically. The convenience is in not hand-authoring a whole document to
    /// add one line; the control is untouched.
    ///
    /// It deliberately requires `EditPolicy` rather than `OperateTargets`. The
    /// permission has to match what the call actually does — author a policy
    /// change — or the endpoint becomes a way for an operator with only
    /// day-to-day target permissions to enter the policy workflow.
    fn propose_target(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
    ) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::EditPolicy)?;
        let body = request.json(&Limits::SMALL)?;

        let id = body.field_str("id").map_err(|_| {
            ApiError::new(
                ApiErrorCode::InvalidRequest,
                "a target proposal requires an 'id'",
            )
        })?;
        let provider = body.field_str("provider").map_err(|_| {
            ApiError::new(
                ApiErrorCode::InvalidRequest,
                "a target proposal requires a 'provider'",
            )
        })?;
        let model = body.field_str("model").map_err(|_| {
            ApiError::new(
                ApiErrorCode::InvalidRequest,
                "a target proposal requires a 'model'",
            )
        })?;

        // Rejected here rather than left to the draft validator, so the caller
        // gets the field name back. The identifier alphabet is also what stops
        // a value carrying a newline or a quote into the configuration text
        // below — a proposal must add one record, never several.
        for (field, value) in [("id", id), ("provider", provider), ("model", model)] {
            if !is_configuration_token(value) {
                return Err(ApiError::new(
                    ApiErrorCode::InvalidRequest,
                    format!(
                        "'{field}' is not a valid configuration token: '{}'",
                        echo(value)
                    ),
                ));
            }
        }

        let config = self.state.config();
        if config.snapshot.targets.contains_key(
            &TargetId::new(id).map_err(|_| {
                ApiError::new(ApiErrorCode::InvalidRequest, "'id' is not a target id")
            })?,
        ) {
            return Err(ApiError::new(
                ApiErrorCode::Conflict,
                "a target with that id already exists; edit it through a policy draft",
            ));
        }

        // Only the three required fields are rendered. Everything else a target
        // can declare — capabilities, limits, cost class — is deliberately left
        // to the draft the operator then edits: guessing a context window or a
        // capability set on their behalf would put a wrong number into routing
        // policy with their name on it.
        let mut text = config.canonical.clone();
        if !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&format!(
            "target id={id} provider={provider} model={model}\n"
        ));

        let draft = self.state.drafts.create_by(
            text,
            session.principal.clone(),
            session.accountable.clone(),
            session.tenant.clone(),
            self.state.clock.wall_millis(),
        );

        self.state
            .store
            .append(hypellm_store::RecordKind::PolicyDraft, &draft.to_payload())
            .map_err(|_| {
                self.state.drafts.close(&draft.id);
                ApiError::new(
                    ApiErrorCode::InternalFault,
                    "the draft could not be recorded durably and was not created",
                )
            })?;

        self.record_audit(
            AuditEvent::new(
                self.state.clock.wall_millis(),
                session.principal.as_str(),
                AuditAction::PolicyDrafted,
            )
            .with_object(draft.id.as_str())
            .with_tenant(session.tenant.as_str()),
        )?;

        let mut root = Object::new();
        root.push("draft_id", Value::from(draft.id.as_str()));
        root.push("author", Value::from(draft.author.as_str()));
        root.push("validated", Value::from(false));
        // Named explicitly so a client cannot mistake this for target creation:
        // nothing routes to the proposed target until the draft is approved and
        // activated.
        root.push("target_created", Value::from(false));
        Ok(ApiResponse::created(&Value::Object(root)))
    }

    fn create_draft(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
    ) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::EditPolicy)?;
        let body = request.json(&Limits::DEFAULT)?;
        let text = body.field_str("configuration").map_err(|_| {
            ApiError::new(
                ApiErrorCode::InvalidRequest,
                "a draft requires a 'configuration' field",
            )
        })?;

        let draft = self.state.drafts.create_by(
            text.to_owned(),
            session.principal.clone(),
            session.accountable.clone(),
            session.tenant.clone(),
            self.state.clock.wall_millis(),
        );

        // Durable, so a restart does not lose a draft awaiting a second
        // approver — which during an incident means re-authoring a whole
        // configuration under pressure (specification 15.3's workflow only
        // works if its state survives).
        //
        // Fails closed: a draft reported as created but lost on restart is
        // worse than one that visibly failed to create, because the operator
        // walks away believing it exists.
        self.state
            .store
            .append(hypellm_store::RecordKind::PolicyDraft, &draft.to_payload())
            .map_err(|_| {
                self.state.drafts.close(&draft.id);
                ApiError::new(
                    ApiErrorCode::InternalFault,
                    "the draft could not be recorded durably and was not created",
                )
            })?;

        self.record_audit(
            AuditEvent::new(
                self.state.clock.wall_millis(),
                session.principal.as_str(),
                AuditAction::PolicyDrafted,
            )
            .with_object(draft.id.as_str())
            .with_tenant(session.tenant.as_str()),
        )?;

        let mut root = Object::new();
        root.push("id", Value::from(draft.id.as_str()));
        root.push("author", Value::from(draft.author.as_str()));
        root.push("validated", Value::from(false));
        Ok(ApiResponse::created(&Value::Object(root)))
    }

    fn validate_draft(&self, session: &Session, draft_id: &str) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::EditPolicy)
            .or_else(|_| self.require(session, Permission::SimulatePolicy))?;

        let version = self.state.next_version.load(Ordering::SeqCst);
        let draft = self
            .state
            .drafts
            .validate(draft_id, &session.tenant, version)
            .ok_or_else(|| ApiError::not_found("draft"))?;

        self.record_audit(
            AuditEvent::new(
                self.state.clock.wall_millis(),
                session.principal.as_str(),
                AuditAction::PolicyValidated,
            )
            .with_object(draft_id)
            .with_tenant(session.tenant.as_str())
            .with_outcome(if draft.is_valid() {
                AuditOutcome::Success
            } else {
                AuditOutcome::Failed
            }),
        )?;

        let mut root = Object::new();
        root.push("id", Value::from(draft.id.as_str()));
        root.push("valid", Value::from(draft.is_valid()));
        root.push_opt("digest", draft.digest.map(|d| Value::from(d.to_hex())));
        root.push(
            "errors",
            Value::Array(
                draft
                    .errors
                    .iter()
                    .map(|error| {
                        let mut object = Object::new();
                        object.push("code", Value::from(error.code));
                        object.push("message", Value::from(error.message.as_str()));
                        object.push("line", Value::from(u64::from(error.position.line)));
                        object.push("column", Value::from(u64::from(error.position.column)));
                        Value::Object(object)
                    })
                    .collect(),
            ),
        );
        Ok(ApiResponse::ok(&Value::Object(root)))
    }

    /// Simulate a draft against a scenario.
    ///
    /// Specification 15.4: "Draft policy simulation accepts a sanitized request
    /// descriptor and principal selector, returning exclusions and scores
    /// **without provider invocation**." The simulation runs the production
    /// routing function over ideal live state, so what it reports is what the
    /// router would decide — not a reimplementation that can drift.
    fn simulate_draft(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
        draft_id: &str,
    ) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::SimulatePolicy)?;
        let draft = self
            .state
            .drafts
            .get(draft_id, &session.tenant)
            .ok_or_else(|| ApiError::not_found("draft"))?;

        let version = self.state.next_version.load(Ordering::SeqCst);
        let config = hypellm_config::load(&draft.text, version).map_err(|errors| {
            ApiError::new(ApiErrorCode::ValidationFailed, "the draft did not validate").with_details(
                errors
                    .iter()
                    .map(|e| ApiErrorDetail {
                        code: e.code.to_owned(),
                        location: e.position.to_string(),
                        message: e.message.clone(),
                    })
                    .collect(),
            )
        })?;

        let mut root = self.simulate(request, session, &config)?;
        root.push("draft", Value::from(draft.id.as_str()));
        Ok(ApiResponse::ok(&Value::Object(root)))
    }

    /// Simulate against the **active** configuration.
    ///
    /// Specification 22.1 step 11 asks an operator to "simulate critical aliases
    /// to confirm permitted fallback and capacity" — during an incident, about
    /// what is running. Requiring a draft made that impossible: an operator
    /// would have had to author a draft of the configuration already live to ask
    /// a question about it.
    fn simulate_active(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
    ) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::SimulatePolicy)?;
        let config = self.state.config();
        let mut root = self.simulate(request, session, &config)?;
        root.push("active_version", Value::from(config.snapshot.version));
        Ok(ApiResponse::ok(&Value::Object(root)))
    }

    /// One routing simulation, against `config`.
    ///
    /// `live=true` routes against the real `HealthRegistry` — breakers,
    /// quarantines, operator overrides, observed failure rates, and remaining
    /// capacity — instead of `IdealLiveState`, which reports everything healthy.
    ///
    /// The distinction is the whole point of specification 22.1 step 11. Ideal
    /// answers "does policy permit this", which is what you want when reviewing
    /// a draft: a target that happens to be breaking right now should not make a
    /// policy look wrong. Live answers "would this work at this moment", which is
    /// what you want during an incident, and which the ideal answer cannot give.
    ///
    /// Neither reserves capacity or contacts a provider (specification 15.4:
    /// "without provider invocation"). A live simulation *reads* admission and
    /// health state; it does not consume any, so simulating cannot itself cause
    /// the rejection it is investigating.
    ///
    /// The response says which mode ran. An operator reading "no eligible
    /// target" needs to know whether that was policy or weather.
    fn simulate(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
        config: &ValidatedConfig,
    ) -> Result<Object, ApiError> {
        let body = request.json(&Limits::SMALL)?;
        let scenario = build_scenario(&body, session, &config.snapshot)?;
        let live_mode = query_params(request.query)
            .iter()
            .any(|(k, v)| k == "live" && v == "true");

        let groups: Vec<hypellm_core::ids::GroupId> = body
            .opt_field_array("groups")
            .ok()
            .flatten()
            .map(|items| {
                items
                    .iter()
                    .filter_map(|v| v.as_str())
                    .filter_map(|s| hypellm_core::ids::GroupId::new(s).ok())
                    .collect()
            })
            .unwrap_or_default();

        let attempted = Vec::new();
        let context = RoutingContext {
            principal: &scenario.principal,
            groups: &groups,
            tenant: &scenario.tenant,
            attempted: &attempted,
            now_millis: 0,
            key: None,
        };

        let ideal = hypellm_core::policy::IdealLiveState;
        let live: &dyn hypellm_core::policy::LiveState = if live_mode {
            self.state.health.as_ref()
        } else {
            &ideal
        };
        let outcome = config.snapshot.route(&context, &scenario.request, live);

        let mut root = Object::new();
        root.push("policy_digest", Value::from(config.digest.to_hex()));
        // Stated, not implied: "no eligible target" means something different
        // in each mode, and an operator has to know which they asked for.
        root.push(
            "live_state",
            Value::from(if live_mode { "live" } else { "ideal" }),
        );
        root.push("pinned", Value::from(outcome.pinned));
        root.push(
            "chosen",
            outcome
                .candidates
                .first()
                .map_or(Value::Null, |c| Value::from(c.target.as_str())),
        );
        root.push(
            "candidates",
            Value::Array(
                outcome
                    .candidates
                    .iter()
                    .map(|candidate| {
                        let mut object = Object::new();
                        object.push("target", Value::from(candidate.target.as_str()));
                        object.push("rank", Value::from(u64::from(candidate.rank)));
                        object.push("score", Value::from(candidate.score()));
                        // Where the fleet stood in relation to this target when
                        // the decision was made. Without it the affinity total
                        // is unexplainable: an operator can see that one target
                        // scored higher and not that it was the only warm one.
                        object.push(
                            "residency",
                            Value::from(candidate.residency.as_str()),
                        );
                        // Why a lower score can come first.
                        object.push("slots_full", Value::from(candidate.slots_full));
                        Value::Object(object)
                    })
                    .collect(),
            ),
        );
        root.push(
            "exclusions",
            Value::Array(
                outcome
                    .exclusions
                    .iter()
                    .map(|exclusion| {
                        let mut object = Object::new();
                        object.push("target", Value::from(exclusion.target.as_str()));
                        object.push("reason", Value::from(exclusion.reason.code()));
                        Value::Object(object)
                    })
                    .collect(),
            ),
        );
        Ok(root)
    }

    /// Restore the previously active configuration.
    ///
    /// Specification 15.3 requires the routing-policy screen to offer rollback,
    /// and specification 17 lists it as an audited action —
    /// `AuditAction::PolicyRolledBack` has existed since the audit vocabulary
    /// was written and had no producer. `Activatable::rollback` retains eight
    /// versions and was likewise implemented and uncalled.
    ///
    /// **It requires only `PublishPolicy`, not a second approver**, and that is
    /// the deliberate decision this entry asked for. Publication needs two
    /// people because it changes policy to something nobody has reviewed;
    /// rollback restores a configuration that was *already* published under
    /// that rule, so the second signature has already been given. Requiring one
    /// again would mean the recovery path is unavailable precisely when an
    /// incident has one operator awake — which is how a bad publication stays
    /// live.
    ///
    /// A rollback is itself an activation: durable frame first, then the
    /// pointer swap, in that order, for the same reason `publish_draft` does
    /// it.
    ///
    /// The previous configuration's *text* is re-loaded under a new version
    /// number rather than its object being swapped back in. Two different
    /// configurations must never share a version: `If-Match` ETags are derived
    /// from it, `/health/ready` and the overview report it, and an operator
    /// watching that number through an incident needs a change to be visible.
    /// Reinstating the old object would make the counter go backwards and give
    /// the restored configuration a version an auditor has already seen
    /// attached to different content.
    fn rollback_policy(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
    ) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::PublishPolicy)?;

        let active = self.state.config();
        if_match_satisfied(request.if_match(), &active_etag(&active))?;

        let reason = request
            .json(&Limits::SMALL)
            .ok()
            .and_then(|body| {
                body.opt_field_str("reason")
                    .ok()
                    .flatten()
                    .map(str::to_owned)
            })
            .unwrap_or_default();
        let reason = reason.trim();
        if reason.len() < MIN_ROLLBACK_REASON || reason.len() > MAX_BREAK_GLASS_REASON {
            return Err(ApiError::new(
                ApiErrorCode::InvalidRequest,
                "a rollback requires a reason of 8 to 256 characters",
            ));
        }

        // Peek before committing: rolling back with no retained version must be
        // a refusal, not a silent no-op that reports success.
        let Some(previous) = self.state.config.previous() else {
            return Err(ApiError::new(
                ApiErrorCode::ValidationFailed,
                "there is no previous configuration to roll back to",
            ));
        };
        if previous.snapshot.version == active.snapshot.version {
            return Err(ApiError::new(
                ApiErrorCode::ValidationFailed,
                "the previous configuration is the active one",
            ));
        }

        let version = self.state.next_version.fetch_add(1, Ordering::SeqCst);
        let restored_from = previous.snapshot.version;

        // Re-loaded rather than swapped back in, so the restored configuration
        // carries a new version. It built once; if it does not build now, the
        // configuration grammar changed underneath a retained version and
        // refusing is the only safe answer.
        let restored = hypellm_config::load(&previous.canonical, version).map_err(|_| {
            ApiError::new(
                ApiErrorCode::InternalFault,
                "the previous configuration no longer builds and cannot be restored",
            )
        })?;
        let digest = restored.digest;

        // Audit first, then the activation frame, then the swap. The reverse
        // left a restored configuration in force behind a reply saying it
        // "was not applied" whenever the audit append failed.
        let event = AuditEvent::new(
            self.state.clock.wall_millis(),
            session.principal.as_str(),
            AuditAction::PolicyRolledBack,
        )
        .with_object(digest.short())
        .with_tenant(session.tenant.as_str())
        .with_reason(reason);
        self.record_audit(event.clone())?;

        if self
            .state
            .store
            .append(
                hypellm_store::RecordKind::ConfigActivation,
                restored.canonical.as_bytes(),
            )
            .is_err()
        {
            self.record_abandoned(event, "the activation frame could not be written");
            return Err(ApiError::new(
                ApiErrorCode::InternalFault,
                "the rollback could not be recorded durably and was not applied",
            ));
        }

        let plan = restored.admission_plan();
        self.state.config.activate(restored);
        self.apply_admission(&plan);
        let activated = active_etag(&self.state.config());
        // Loud, because a rollback is an incident action by definition.
        self.state.telemetry.log(
            &hypellm_telemetry::Event::critical("policy.rolled_back")
                .str_field(hypellm_telemetry::Field::Detail, reason)
                .str_field(hypellm_telemetry::Field::ConfigDigest, &digest.short()),
        );

        let mut root = Object::new();
        root.push("version", Value::from(version));
        root.push("digest", Value::from(digest.to_hex()));
        root.push("restored_from_version", Value::from(restored_from));
        let mut response = ApiResponse::ok(&Value::Object(root));
        response.etag = Some(activated);
        Ok(response)
    }

    /// Turn anonymous inference access on or off.
    ///
    /// **The configuration document does not decide this and cannot.**
    /// `anonymous_enabled` is not a settings key — a document naming it fails
    /// to load as an unknown field — so editing a file and restarting cannot
    /// open the router. What the document declares is the *subject*:
    /// `anonymous_principal`, `anonymous_tenant` and `anonymous_scopes`, which
    /// are inert on their own and say who an anonymous caller would be if one
    /// were ever served. This endpoint is the only thing that decides whether
    /// one is.
    ///
    /// The state is therefore not part of the configuration snapshot. It is an
    /// `AtomicBool` shared with the inference listener plus a
    /// `RecordKind::AnonymousAccess` frame, and the ordering between them is
    /// the one that matters: **the frame is written first**. A router that
    /// answered "enabled", served open traffic, and forgot on restart would be
    /// a screen lying about a security control. The reverse — a frame written
    /// and the flag not flipped — is refused-by-default and self-corrects on
    /// the next start.
    ///
    /// The frame is MAC-protected, because it decides authorization. An
    /// unprotected one could be appended by anything able to write the state
    /// directory, and the router would open itself on the next start believing
    /// an operator had asked for it.
    ///
    /// `ManageSettings` gates it, not `ManageCredentials`, even though the
    /// control is rendered on the credentials screen. The two are not
    /// interchangeable: `credential_manager` exists to rotate provider
    /// secrets, and letting it disable authentication fleet-wide would make it
    /// the most powerful role in the model by accident.
    ///
    /// A reason is required and recorded, for the reason a rollback requires
    /// one: the audit entry that matters is not "it changed" but "why".
    fn set_anonymous_access(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
    ) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::ManageSettings)?;

        let body = request.json(&Limits::SMALL)?;
        let enabled = body
            .opt_field_bool("enabled")
            .ok()
            .flatten()
            .ok_or_else(|| {
                ApiError::new(
                    ApiErrorCode::InvalidRequest,
                    "`enabled` is required and must be a boolean",
                )
            })?;
        let reason = body
            .opt_field_str("reason")
            .ok()
            .flatten()
            .unwrap_or_default()
            .trim()
            .to_owned();
        if reason.len() < MIN_ROLLBACK_REASON || reason.len() > MAX_BREAK_GLASS_REASON {
            return Err(ApiError::new(
                ApiErrorCode::InvalidRequest,
                "changing anonymous access requires a reason of 8 to 256 characters",
            ));
        }

        // Switching *on* needs a subject to switch on to. The document's own
        // validation has already established that a declared subject is
        // complete and resolvable; what it cannot establish is that one was
        // declared at all, because declaring none is the ordinary case.
        let config = self.state.config();
        if enabled
            && (config.settings.anonymous_principal.is_none()
                || config.settings.anonymous_tenant.is_none())
        {
            return Err(ApiError::new(
                ApiErrorCode::ValidationFailed,
                "this router declares no anonymous subject, so there is nobody to serve \
                 an uncredentialed request as. Set anonymous_principal and \
                 anonymous_tenant in the configuration first — they decide who, not \
                 whether",
            ));
        }

        // A no-op is refused rather than recorded. Writing a frame and an audit
        // entry for a change that changes nothing puts something in the chain
        // an investigator has to rule out.
        let current = self
            .state
            .anonymous_access
            .load(std::sync::atomic::Ordering::SeqCst);
        if current == enabled {
            return Err(ApiError::new(
                ApiErrorCode::ValidationFailed,
                if enabled {
                    "anonymous access is already enabled"
                } else {
                    "anonymous access is already disabled"
                },
            ));
        }

        // Audit, then the durable frame, then in force. The payload is the
        // state and who set it; the reason lives in the audit chain, which is
        // where a reason belongs and is hash-chained. Auditing after the flag
        // flipped meant a failed append answered "not applied" about a router
        // that was already serving (or refusing) anonymous traffic.
        let event = AuditEvent::new(
            self.state.clock.wall_millis(),
            session.principal.as_str(),
            AuditAction::SettingsChanged,
        )
        .with_object(if enabled {
            "anonymous_access_enabled"
        } else {
            "anonymous_access_disabled"
        })
        .with_tenant(session.tenant.as_str())
        .with_reason(&reason);
        self.record_audit(event.clone())?;

        let mut record = Object::new();
        record.push("enabled", Value::from(enabled));
        record.push("at", Value::from(self.state.clock.wall_millis()));
        record.push("by", Value::from(session.principal.as_str()));
        if self
            .state
            .store
            .append(
                hypellm_store::RecordKind::AnonymousAccess,
                wire_json::to_string(&Value::Object(record)).as_bytes(),
            )
            .is_err()
        {
            self.record_abandoned(event, "the state frame could not be written");
            return Err(ApiError::new(
                ApiErrorCode::InternalFault,
                "the change could not be recorded durably and was not applied",
            ));
        }

        self.state
            .anonymous_access
            .store(enabled, std::sync::atomic::Ordering::SeqCst);

        // Critical in both directions. Enabling it is self-evidently critical;
        // disabling it closes a window in which unattributed requests were
        // served, and an investigator reconstructing that window needs both
        // edges at the same severity to find them.
        self.state.telemetry.log(
            &hypellm_telemetry::Event::critical(if enabled {
                "settings.anonymous_access_enabled"
            } else {
                "settings.anonymous_access_disabled"
            })
            .str_field(hypellm_telemetry::Field::Detail, &reason),
        );

        let mut root = Object::new();
        root.push("enabled", Value::from(enabled));
        Ok(ApiResponse::ok(&Value::Object(root)))
    }

    fn publish_draft(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
        draft_id: &str,
    ) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::PublishPolicy)?;

        let active = self.state.config();
        let current = active_etag(&active);
        if_match_satisfied(request.if_match(), &current)?;

        // The version is *reserved*, not consumed, until the draft is known to
        // build. Incrementing first meant a publish refused for self-approval or
        // a draft that does not validate still burned a number, leaving the
        // `ConfigActivation` frames on disk with gaps an auditor cannot account
        // for — and any approver able to widen the gap at will.
        let version = self.state.next_version.load(Ordering::SeqCst);
        let config = self
            .state
            .drafts
            .prepare_publish_by(draft_id, &session.actors(), &session.tenant, version)
            .map_err(|refusal| match refusal {
                PublishRefusal::NoSuchDraft => ApiError::not_found("draft"),
                PublishRefusal::SelfApproval => {
                    ApiError::new(ApiErrorCode::Forbidden, refusal.message())
                }
                other => ApiError::new(ApiErrorCode::ValidationFailed, other.message()),
            })?;
        // Claim the number now that it will be used. A concurrent publish that
        // got there first invalidates this attempt's version, so it is refused
        // rather than activated under a number somebody else is already using.
        self.state
            .next_version
            .compare_exchange(version, version + 1, Ordering::SeqCst, Ordering::SeqCst)
            .map_err(|_| {
                ApiError::new(
                    ApiErrorCode::PreconditionFailed,
                    "another publication completed while this one was being prepared; \
                     re-read the active configuration and retry",
                )
            })?;

        let digest = config.digest;

        // Audit, then the durable activation frame, then the pointer swap.
        // Auditing last left a published configuration in force behind a reply
        // saying it "was not applied" whenever the append failed. If either
        // write fails, the reserved number is handed back so a refused publish
        // leaves no gap in the activation frames.
        let release_version = || {
            let _ = self.state.next_version.compare_exchange(
                version + 1,
                version,
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
        };
        let event = AuditEvent::new(
            self.state.clock.wall_millis(),
            session.principal.as_str(),
            AuditAction::PolicyPublished,
        )
        .with_object(draft_id)
        .with_tenant(session.tenant.as_str())
        .with_reason(&format!("digest {}", digest.short()));
        if let Err(error) = self.record_audit(event.clone()) {
            release_version();
            return Err(error);
        }

        // Durable first, then the pointer swap. A crash between the two leaves
        // the record of an activation that did not take effect, which an
        // operator can see; the reverse would leave a running configuration
        // with no record of who published it.
        if self
            .state
            .store
            .append(
                hypellm_store::RecordKind::ConfigActivation,
                config.canonical.as_bytes(),
            )
            .is_err()
        {
            self.record_abandoned(event, "the activation frame could not be written");
            release_version();
            return Err(ApiError::new(
                ApiErrorCode::InternalFault,
                "the activation could not be recorded durably and was not applied",
            ));
        }

        // The draft is spent. Recording that keeps replay from restoring a
        // draft that has already been published — which would present a
        // reviewed-and-activated configuration as though it were still awaiting
        // approval.
        let _ = self.state.store.append(
            hypellm_store::RecordKind::PolicyDraftClosed,
            draft_id.as_bytes(),
        );
        self.state.drafts.close(draft_id);

        let plan = config.admission_plan();
        self.state.config.activate(config);
        self.apply_admission(&plan);
        // The tag of what is now active — which is what the next publish will be
        // compared against. Tagging the reply body instead handed the approver
        // something the server would refuse with 412, forcing every real client
        // back to `If-Match: *` and silently defeating the concurrency control.
        let activated = active_etag(&self.state.config());

        let mut root = Object::new();
        root.push("version", Value::from(version));
        root.push("digest", Value::from(digest.to_hex()));
        root.push("draft", Value::from(draft_id));
        let mut response = ApiResponse::ok(&Value::Object(root));
        response.etag = Some(activated);
        Ok(response)
    }

    // -- Keys ---------------------------------------------------------------

    fn list_keys(&self, session: &Session) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::ManageKeys)?;
        let tenant_payment = self.tenant_payment(&session.tenant);
        let items: Vec<Value> = self
            .state
            .keys
            .list()
            .iter()
            .filter(|record| record.tenant == session.tenant)
            .map(|record| self.key_value(record, tenant_payment.as_ref()))
            .collect();
        Ok(ApiResponse::ok(&list_envelope(items, None)))
    }

    /// One key as the listing and the expiry endpoint render it.
    fn key_value(
        &self,
        record: &hypellm_auth::KeyRecord,
        tenant_payment: Option<&hypellm_core::budget::PaymentInstructions>,
    ) -> Value {
        let mut object = Object::new();
        object.push("id", Value::from(record.id.as_str()));
        object.push("principal", Value::from(record.principal.as_str()));
        object.push("tenant", Value::from(record.tenant.as_str()));
        object.push("revoked", Value::from(record.revoked));
        object.push("created_at", Value::from(record.created_at_millis));
        object.push_opt("expires_at", record.expires_at_millis.map(Value::from));
        object.push_opt(
            "description",
            record.description.as_deref().map(Value::from),
        );
        object.push(
            "scopes",
            Value::Array(
                record
                    .scopes
                    .iter()
                    .map(|s| Value::from(s.as_str()))
                    .collect(),
            ),
        );
        // Null when the key is unrestricted, so a listing distinguishes
        // "usable from anywhere" from "restricted to nothing" — which
        // an empty array would not.
        object.push(
            "source_networks",
            render_source_restriction(&record.source),
        );
        object.push(
            "budget",
            crate::budget::budget_value(
                &record.id,
                &self.state.budgets.view(&record.id),
                tenant_payment,
            ),
        );
        // Null fields narrow nothing; see `restrictions_value`.
        object.push("restrictions", restrictions_value(&record.restrictions));
        // The tag the expiry and restriction endpoints require in `If-Match`.
        object.push("etag", Value::from(key_etag(record)));
        // The verifier is never returned: it is not the secret, but it
        // is key-derived material with no reason to leave the process.
        Value::Object(object)
    }

    /// Refuse a management-scoped key whose roles the caller does not hold
    /// outside break-glass.
    ///
    /// The roles are resolved for `principal` in the caller's tenant, as the
    /// key will resolve them. Used at creation and again when an expiry is
    /// extended or removed: keeping a key alive longer is granting its
    /// authority again, and a caller who could not mint the key must not be
    /// able to prolong it either.
    fn refuse_widened_management_key(
        &self,
        session: &Session,
        principal: &PrincipalId,
        scopes: &[hypellm_auth::Scope],
    ) -> Result<(), ApiError> {
        let management = scopes.iter().any(|scope| {
            matches!(
                scope,
                hypellm_auth::Scope::ManagementRead | hypellm_auth::Scope::ManagementWrite
            )
        });
        if !management {
            return Ok(());
        }
        let config = self.state.config();
        let held: Vec<hypellm_core::rbac::Role> = session
            .roles
            .iter()
            .copied()
            .filter(|role| !role.is_break_glass())
            .collect();
        let widened = management_roles_for(&config, principal, &session.tenant)
            .into_iter()
            .any(|role| !held.contains(&role));
        if widened {
            return Err(ApiError::new(
                ApiErrorCode::Forbidden,
                "a management key may not carry a role its creator does not hold \
                 outside break-glass",
            ));
        }
        Ok(())
    }

    /// The latest wall-clock time a key may expire at when `session` is a
    /// break-glass session: the session's own end.
    fn break_glass_key_bound(&self, session: &Session) -> u64 {
        let now = self.state.clock.now_millis();
        self.state
            .clock
            .wall_millis()
            .saturating_add(session.absolute_expiry_millis.saturating_sub(now))
    }

    /// Whether a key this session mints or edits must expire with the session.
    ///
    /// True when the session's `ManageKeys` is break-glass authority: it was
    /// opened with the offline break-glass token, or no role it holds other
    /// than `break_glass_admin` grants the permission. A `key_manager` holds
    /// key authority in its own right, so its keys' lifetimes are its own to
    /// choose — even when the same principal also holds break-glass, as the
    /// local profile's `user:admin` does.
    fn keys_capped_to_session(session: &Session) -> bool {
        session.method == hypellm_auth::AuthMethod::BreakGlass
            || !session
                .roles
                .iter()
                .any(|role| !role.is_break_glass() && role.grants(Permission::ManageKeys))
    }

    fn create_key(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
    ) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::ManageKeys)?;
        let body = request.json(&Limits::SMALL)?;

        let principal_text = body.field_str("principal").map_err(|_| {
            ApiError::new(ApiErrorCode::InvalidRequest, "a key requires a 'principal'")
        })?;
        let principal = PrincipalId::new(principal_text).map_err(|_| {
            ApiError::new(ApiErrorCode::InvalidRequest, "the principal is not a valid identifier")
        })?;

        let mut scopes = Vec::new();
        for raw in body.opt_field_array("scopes").ok().flatten().unwrap_or(&[]) {
            let text = raw.as_str().unwrap_or("");
            let scope = hypellm_auth::Scope::parse(text).ok_or_else(|| {
                // The valid set rather than the offending value. `echo` keeps
                // 32 characters, which is a typo for most fields and, here, was
                // long enough to return a pasted secret whole: the management
                // fuzz target caught exactly that once its seeds shifted.
                let _ = text;
                ApiError::new(
                    ApiErrorCode::InvalidRequest,
                    format!(
                        "unknown scope; expected one of {}",
                        hypellm_auth::Scope::all()
                            .iter()
                            .map(|scope| scope.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                )
            })?;
            scopes.push(scope);
        }
        if scopes.is_empty() {
            return Err(ApiError::new(
                ApiErrorCode::InvalidRequest,
                "a key requires at least one scope",
            ));
        }

        let expires_at = body
            .opt_field_i64("expires_at")
            .ok()
            .flatten()
            .and_then(|v| u64::try_from(v).ok());

        // A key must not carry more authority than the person minting it.
        // `ManageKeys` belongs to break-glass and `key_manager`, so without
        // this the recovery path could mint a management key for any principal —
        // including an editor and an approver, and then review its own change
        // — and the result would outlive the incident indefinitely.
        //
        // 1. A management-scoped key's roles (resolved in this tenant, as the
        //    key will be) must be a subset of the minter's roles *other than*
        //    `break_glass_admin`. Break-glass authority is the offline token
        //    and a short lifetime; it is not transferable into a string.
        self.refuse_widened_management_key(session, &principal, &scopes)?;

        // 2. A key minted on break-glass authority expires with the session
        //    that minted it. An absent expiry takes that bound; a later one is
        //    refused rather than silently shortened.
        let expires_at = if Self::keys_capped_to_session(session) {
            let bound = self.break_glass_key_bound(session);
            match expires_at {
                None => Some(bound),
                Some(requested) if requested <= bound => Some(requested),
                Some(_) => {
                    return Err(ApiError::new(
                        ApiErrorCode::InvalidRequest,
                        format!(
                            "a key created under break-glass must expire by {bound}, \
                             when the break-glass session does"
                        ),
                    ));
                }
            }
        } else {
            expires_at
        };

        // Specification 9.2's source-constrained keys. `KeyStore` has enforced
        // this since it existed — `verify` checks it, and a restricted key with
        // an unknown peer address fails closed — but `create_key` always passed
        // `Any`, so there was no way to create one through the API and
        // specification 22.3's least-privilege replacement could not be built.
        let source = parse_source_restriction(&body)?;

        // Specification 12.1: a budget may be set "at creation". Parsed before
        // the key exists, so a malformed one creates nothing.
        let initial_budget = match (parse_token_limit(&body)?, parse_payment_override(&body)?) {
            (None, None) => None,
            budget => Some(budget),
        };

        // A key may be minted already narrowed, with exactly the body and the
        // ceiling check `PUT /keys/{id}/restrictions` applies. Parsed before
        // the key exists, like the budget, so a malformed or out-of-ceiling
        // restriction creates nothing. All four fields null is no narrowing,
        // and writes no frame.
        let initial_restrictions = match body.get("restrictions") {
            None | Some(Value::Null) => None,
            Some(value) if value.as_object().is_some() => {
                Some(self.parse_key_restrictions(value, &principal, &session.tenant)?)
            }
            Some(_) => {
                return Err(ApiError::new(
                    ApiErrorCode::ValidationFailed,
                    "'restrictions' must be an object naming models, targets, hosts and \
                     priority, or null",
                ));
            }
        }
        .filter(|restrictions| *restrictions != Default::default());

        let new_key = self
            .state
            .keys
            .create_by(
                session.tenant.clone(),
                principal.clone(),
                scopes,
                expires_at,
                source,
                body.opt_field_str("description")
                    .ok()
                    .flatten()
                    .map(str::to_owned),
                self.state.clock.wall_millis(),
                // Who is accountable for the key, for separation of duty. A
                // key cannot mint keys, so the minter is always a person.
                Some(
                    session
                        .accountable
                        .clone()
                        .unwrap_or_else(|| session.principal.clone()),
                ),
            )
            .map_err(|_| ApiError::new(ApiErrorCode::InternalFault, "cannot create a key"))?;

        let key_id = new_key.id().clone();
        // Narrowed in memory before anything else happens, so there is no
        // moment — even one in which nobody yet holds the secret — when the
        // running router has this key wider than it was asked for.
        if let Some(restrictions) = &initial_restrictions {
            self.state.keys.set_restrictions(&key_id, restrictions.clone());
        }

        // `KeyStore::create` has already made the key usable in memory, so
        // every refusal below revokes it again before answering: "not
        // created" has to be true of the running router, not only of disk.
        //
        // Audit first, then the durable record, and only then the secret. A
        // key returned to a caller but absent from the log would stop working
        // at the next restart; one live without an audit record is the thing
        // the chain exists to prevent.
        let event = AuditEvent::new(
            self.state.clock.wall_millis(),
            session.principal.as_str(),
            AuditAction::KeyCreated,
        )
        .with_object(key_id.as_str())
        .with_tenant(session.tenant.as_str());
        let mut reasons = Vec::new();
        if let Some((limit, _)) = &initial_budget {
            reasons.push(format!(
                "initial token_limit {}",
                limit.map_or_else(|| "unlimited".to_owned(), |limit| limit.to_string())
            ));
        }
        if let Some(restrictions) = &initial_restrictions {
            reasons.push(format!(
                "initial restrictions {}",
                describe_restriction(restrictions)
            ));
        }
        let event = if reasons.is_empty() {
            event
        } else {
            event.with_reason(&reasons.join("; "))
        };
        if let Err(error) = self.record_audit(event.clone()) {
            self.state.keys.revoke(&key_id);
            return Err(error);
        }
        // The budget before the key record. A budget for a key that never
        // became durable is inert; a durable key whose limit failed to commit
        // would be an unlimited key somebody had asked to be limited.
        if let Some((limit, payment)) = initial_budget {
            if self
                .state
                .budgets
                .set(&key_id, &session.tenant, None, limit, payment)
                .is_err()
            {
                self.state.keys.revoke(&key_id);
                self.record_abandoned(event, "the key's budget could not be written durably");
                return Err(ApiError::new(
                    ApiErrorCode::InternalFault,
                    "the key's budget could not be recorded durably and the key was not created",
                ));
            }
        }
        // The restriction before the key record, for the budget's reason: a
        // restriction frame for a key that never became durable is inert —
        // replay holds it until the key's own record arrives, and none does —
        // while a durable key whose restriction failed to commit would be an
        // unrestricted key somebody had asked to be narrowed.
        //
        // Embedding the restriction in the key record instead would make the
        // two one frame, but a router from before restrictions existed reads
        // that record without the field and would serve the key unrestricted.
        // A separate `ApiKeyRestriction` frame is a protected kind such a
        // router refuses to start on: it fails closed, not open.
        if let Some(restrictions) = &initial_restrictions {
            let change = hypellm_auth::RestrictionChange {
                id: key_id.clone(),
                restrictions: restrictions.clone(),
            };
            if self
                .state
                .store
                .append(
                    hypellm_store::RecordKind::ApiKeyRestriction,
                    &change.to_payload(),
                )
                .is_err()
            {
                self.state.keys.revoke(&key_id);
                self.record_abandoned(
                    event,
                    "the key's restrictions could not be written durably",
                );
                return Err(ApiError::new(
                    ApiErrorCode::InternalFault,
                    "the key's restrictions could not be recorded durably and the key was not \
                     created",
                ));
            }
        }
        if self
            .state
            .store
            .append(
                hypellm_store::RecordKind::ApiKey,
                &new_key.record.to_payload(),
            )
            .is_err()
        {
            self.state.keys.revoke(&key_id);
            self.record_abandoned(event, "the key could not be written durably");
            return Err(ApiError::new(
                ApiErrorCode::InternalFault,
                "the key could not be recorded durably and was not created",
            ));
        }

        // Specification 9.2 and 15.3: displayed once, never retrievable again.
        let scopes: Vec<Value> = new_key
            .record
            .scopes
            .iter()
            .map(|scope| Value::from(scope.as_str()))
            .collect();
        let secret = new_key.into_secret();
        let mut root = Object::new();
        root.push("id", Value::from(key_id.as_str()));
        root.push("principal", Value::from(principal.as_str()));
        root.push("scopes", Value::Array(scopes));
        root.push_opt("expires_at", expires_at.map(Value::from));
        root.push("secret", Value::from(secret.as_str()));
        root.push(
            "restrictions",
            restrictions_value(&initial_restrictions.unwrap_or_default()),
        );
        root.push(
            "budget",
            crate::budget::budget_value(
                &key_id,
                &self.state.budgets.view(&key_id),
                self.tenant_payment(&session.tenant).as_ref(),
            ),
        );
        root.push(
            "notice",
            Value::from("this secret is shown once and cannot be retrieved again"),
        );
        Ok(ApiResponse::created(&Value::Object(root)))
    }

    /// Revoke a key.
    ///
    /// # Why this mutation carries no `If-Match`
    ///
    /// Specification 15.4 requires "If-Match on mutation", and this is a
    /// mutation of an existing resource, so the exemption is deliberate rather
    /// than an oversight.
    ///
    /// `If-Match` exists to prevent a lost update: two writers each read a
    /// resource, each modify it, and the second silently discards the first's
    /// change. Revocation has no such failure mode. It is monotonic — there is
    /// no un-revoke — and idempotent, so two concurrent revocations converge on
    /// the state both callers wanted. There is nothing to lose.
    ///
    /// What a precondition *would* cost is real. Specification 22.3 says
    /// "revoke key id immediately; revocation bypasses configuration
    /// publication delay": this runs during a credential compromise. Demanding
    /// a fresh `ETag` first adds a round trip to an incident, and a `412` from
    /// a concurrent revoke would refuse the one operation that should never be
    /// refused — leaving a leaked key live because two responders reached for
    /// it at once.
    fn revoke_key(&self, session: &Session, raw_id: &str) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::ManageKeys)?;
        let key_id = hypellm_core::ids::KeyId::new(raw_id)
            .map_err(|_| ApiError::not_found("key"))?;

        let record = self
            .state
            .keys
            .get(&key_id)
            .filter(|record| record.tenant == session.tenant)
            .ok_or_else(|| ApiError::not_found("key"))?;

        // Specification 22.3: "Revoke key id immediately; revocation bypasses
        // configuration publication delay."
        //
        // Durable first. The in-memory revocation is instant either way, but a
        // revocation that never reached the log would be undone by a restart —
        // resurrecting a key that was revoked precisely because it leaked.
        self.state
            .store
            .append(
                hypellm_store::RecordKind::ApiKeyRevocation,
                key_id.as_str().as_bytes(),
            )
            .map_err(|_| {
                ApiError::new(
                    ApiErrorCode::InternalFault,
                    "the revocation could not be recorded durably and was not applied",
                )
            })?;

        self.state.keys.revoke(&key_id);

        self.record_audit(
            AuditEvent::new(
                self.state.clock.wall_millis(),
                session.principal.as_str(),
                AuditAction::KeyRevoked,
            )
            .with_object(key_id.as_str())
            .with_tenant(record.tenant.as_str()),
        )?;

        Ok(ApiResponse::no_content())
    }

    /// `PUT /admin/v1/keys/{id}/expiry`: extend, shorten or remove a key's
    /// expiry. The body is `{"expires_at": <milliseconds> | null}`.
    ///
    /// Unlike revocation this carries `If-Match`: two administrators setting
    /// different expiries is exactly the lost update the precondition exists
    /// for. An expired key may be given a later expiry, which brings it back;
    /// a revoked one may not, because there is no un-revoke.
    ///
    /// The change is its own record kind, never a re-appended key record. A
    /// revocation can land between this handler's read and its append, and a
    /// replayed full record would carry the `revoked: false` read before it.
    fn set_key_expiry(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
        raw_id: &str,
    ) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::ManageKeys)?;
        let key_id = hypellm_core::ids::KeyId::new(raw_id)
            .map_err(|_| ApiError::not_found("key"))?;
        let record = self
            .state
            .keys
            .get(&key_id)
            .filter(|record| record.tenant == session.tenant)
            .ok_or_else(|| ApiError::not_found("key"))?;
        if_match_satisfied(request.if_match(), &key_etag(&record))?;

        if record.revoked {
            return Err(ApiError::new(
                ApiErrorCode::Conflict,
                "the key is revoked; a revoked key cannot be given a new expiry",
            ));
        }

        let body = request.json(&Limits::SMALL)?;
        let expires_at = match body.get("expires_at") {
            None => {
                return Err(ApiError::new(
                    ApiErrorCode::InvalidRequest,
                    "an expiry change requires 'expires_at': milliseconds since the epoch, \
                     or null for no expiry",
                ));
            }
            Some(Value::Null) => None,
            Some(value) => Some(value.as_u64().ok_or_else(|| {
                ApiError::new(
                    ApiErrorCode::ValidationFailed,
                    "'expires_at' must be a non-negative integer of milliseconds, or null",
                )
            })?),
        };
        let wall = self.state.clock.wall_millis();
        if expires_at.is_some_and(|at| at <= wall) {
            return Err(ApiError::new(
                ApiErrorCode::ValidationFailed,
                "that expiry is now or in the past; to stop a key working, revoke it",
            ));
        }

        self.refuse_widened_management_key(session, &record.principal, &record.scopes)?;

        // Break-glass authority may not leave behind a key that outlives it —
        // the same bound creation applies, and for the same reason.
        if Self::keys_capped_to_session(session) {
            let bound = self.break_glass_key_bound(session);
            if expires_at.is_none_or(|at| at > bound) {
                return Err(ApiError::new(
                    ApiErrorCode::InvalidRequest,
                    format!(
                        "under break-glass a key's expiry may be set no later than {bound}, \
                         when the break-glass session ends"
                    ),
                ));
            }
        }

        let describe = |at: Option<u64>| at.map_or_else(|| "none".to_owned(), |at| at.to_string());
        let event = AuditEvent::new(
            wall,
            session.principal.as_str(),
            AuditAction::KeyExpiryChanged,
        )
        .with_object(key_id.as_str())
        .with_tenant(session.tenant.as_str())
        .with_request_id(request.request_id.as_str())
        .with_reason(&format!(
            "expires_at {} -> {}",
            describe(record.expires_at_millis),
            describe(expires_at)
        ));
        self.record_audit(event.clone())?;

        let change = hypellm_auth::ExpiryChange {
            id: key_id.clone(),
            expires_at_millis: expires_at,
        };
        if self
            .state
            .store
            .append(hypellm_store::RecordKind::ApiKeyExpiry, &change.to_payload())
            .is_err()
        {
            self.record_abandoned(event, "the expiry change could not be written durably");
            return Err(ApiError::new(
                ApiErrorCode::InternalFault,
                "the expiry change could not be recorded durably and was not applied",
            ));
        }
        self.state.keys.set_expiry(&key_id, expires_at);

        let updated = self
            .state
            .keys
            .get(&key_id)
            .ok_or_else(|| ApiError::not_found("key"))?;
        let mut response = ApiResponse::ok(
            &self.key_value(&updated, self.tenant_payment(&session.tenant).as_ref()),
        );
        response.etag = Some(key_etag(&updated));
        Ok(response)
    }

    /// `PUT /admin/v1/keys/{id}/scopes`: replace a key's scopes.
    /// The body is `{"scopes": ["inference", ...]}`.
    fn set_key_scopes(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
        raw_id: &str,
    ) -> Result<ApiResponse, ApiError> {
        let (key_id, record) = self.managed_key(session, raw_id)?;
        if_match_satisfied(request.if_match(), &key_etag(&record))?;

        if record.revoked {
            return Err(ApiError::new(
                ApiErrorCode::Conflict,
                "the key is revoked; a revoked key's scopes cannot be changed",
            ));
        }

        let body = request.json(&Limits::SMALL)?;
        let scopes = parse_scopes(&body)?;
        self.refuse_widened_management_key(session, &record.principal, &scopes)?;

        let describe = |s: &[hypellm_auth::Scope]| {
            s.iter()
                .map(|scope| scope.as_str())
                .collect::<Vec<_>>()
                .join(",")
        };
        let wall = self.state.clock.wall_millis();
        let event = AuditEvent::new(
            wall,
            session.principal.as_str(),
            AuditAction::KeyScopesChanged,
        )
        .with_object(key_id.as_str())
        .with_tenant(session.tenant.as_str())
        .with_request_id(request.request_id.as_str())
        .with_reason(&format!(
            "scopes [{}] -> [{}]",
            describe(&record.scopes),
            describe(&scopes)
        ));
        self.record_audit(event.clone())?;

        let change = hypellm_auth::ScopesChange {
            id: key_id.clone(),
            scopes: scopes.clone(),
        };
        if self
            .state
            .store
            .append(hypellm_store::RecordKind::ApiKeyScopes, &change.to_payload())
            .is_err()
        {
            self.record_abandoned(event, "the scopes change could not be written durably");
            return Err(ApiError::new(
                ApiErrorCode::InternalFault,
                "the scopes change could not be recorded durably and was not applied",
            ));
        }
        self.state.keys.set_scopes(&key_id, scopes);

        let updated = self
            .state
            .keys
            .get(&key_id)
            .ok_or_else(|| ApiError::not_found("key"))?;
        let mut response = ApiResponse::ok(
            &self.key_value(&updated, self.tenant_payment(&session.tenant).as_ref()),
        );
        response.etag = Some(key_etag(&updated));
        Ok(response)
    }

    /// Resolve a key the caller may manage, in the caller's tenant.
    fn managed_key(
        &self,
        session: &Session,
        raw_id: &str,
    ) -> Result<(hypellm_core::ids::KeyId, hypellm_auth::KeyRecord), ApiError> {
        self.require(session, Permission::ManageKeys)?;
        let key_id = hypellm_core::ids::KeyId::new(raw_id)
            .map_err(|_| ApiError::not_found("key"))?;
        let record = self
            .state
            .keys
            .get(&key_id)
            .filter(|record| record.tenant == session.tenant)
            .ok_or_else(|| ApiError::not_found("key"))?;
        Ok((key_id, record))
    }

    /// `GET /admin/v1/keys/{id}/restrictions`: the key's restrictions beside
    /// the ceiling they narrow — what its principal may use under the active
    /// configuration — and how many other live keys share that principal.
    ///
    /// The ceiling is what the Keys screen offers as choices. It is
    /// recomputed from the active configuration on every read, as enforcement
    /// is on every request.
    fn key_restrictions(&self, session: &Session, raw_id: &str) -> Result<ApiResponse, ApiError> {
        let (key_id, record) = self.managed_key(session, raw_id)?;
        let limits = self.ceiling_value(&record.principal, &record.tenant);

        let shared = self
            .state
            .keys
            .list()
            .iter()
            .filter(|other| {
                other.id != key_id
                    && !other.revoked
                    && other.tenant == record.tenant
                    && other.principal == record.principal
            })
            .count();

        let mut root = Object::new();
        root.push("id", Value::from(key_id.as_str()));
        root.push("principal", Value::from(record.principal.as_str()));
        root.push("restrictions", restrictions_value(&record.restrictions));
        root.push("ceiling", limits);
        root.push(
            "keys_sharing_principal",
            Value::from(u64::try_from(shared).unwrap_or(u64::MAX)),
        );
        let mut response = ApiResponse::ok(&Value::Object(root));
        response.etag = Some(key_etag(&record));
        Ok(response)
    }

    /// What `principal` may use in `tenant` under the active configuration,
    /// as the restriction editors offer it: aliases with their targets,
    /// targets with their provider and slave, fleet slaves, and queue class.
    fn ceiling_value(&self, principal: &PrincipalId, tenant: &TenantId) -> Value {
        let config = self.state.config();
        let ceiling = principal_ceiling(&config, principal, tenant);

        let mut models = Vec::new();
        for (alias, targets) in &ceiling.alias_targets {
            let mut entry = Object::new();
            entry.push("id", Value::from(alias.as_str()));
            entry.push_opt(
                "description",
                config
                    .snapshot
                    .aliases
                    .get(alias)
                    .and_then(|a| a.description.as_deref())
                    .map(Value::from),
            );
            entry.push(
                "targets",
                Value::Array(targets.iter().map(|t| Value::from(t.as_str())).collect()),
            );
            models.push(Value::Object(entry));
        }
        let targets: Vec<Value> = ceiling
            .targets
            .iter()
            .map(|target| {
                let mut entry = Object::new();
                entry.push("id", Value::from(target.as_str()));
                entry.push_opt(
                    "provider",
                    config
                        .snapshot
                        .targets
                        .get(target)
                        .map(|t| Value::from(t.provider_id.as_str())),
                );
                entry.push_opt(
                    "host",
                    config
                        .snapshot
                        .fleet_placement
                        .get(target)
                        .map(|h| Value::from(h.as_str())),
                );
                Value::Object(entry)
            })
            .collect();

        let mut limits = Object::new();
        limits.push("models", Value::Array(models));
        limits.push("targets", Value::Array(targets));
        limits.push(
            "hosts",
            Value::Array(ceiling.hosts.iter().map(|h| Value::from(h.as_str())).collect()),
        );
        limits.push("priority", Value::from(ceiling.class.as_str()));
        Value::Object(limits)
    }

    /// `GET /admin/v1/keys:ceiling?principal=<id>`: the ceiling a key minted
    /// for `principal` in the caller's tenant could be narrowed within, for
    /// the create form, which has no key yet to read it from. The same
    /// information `GET /keys/{id}/restrictions` gives for an existing key,
    /// to the same permission.
    fn principal_key_ceiling(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
    ) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::ManageKeys)?;
        let params = query_params(request.query);
        let principal = param(&params, "principal")
            .and_then(|raw| PrincipalId::new(&raw).ok())
            .ok_or_else(|| {
                ApiError::new(
                    ApiErrorCode::InvalidRequest,
                    "'principal' must name a valid principal identifier",
                )
            })?;
        let shared = self
            .state
            .keys
            .list()
            .iter()
            .filter(|key| !key.revoked && key.tenant == session.tenant && key.principal == principal)
            .count();
        let mut root = Object::new();
        root.push("principal", Value::from(principal.as_str()));
        root.push("ceiling", self.ceiling_value(&principal, &session.tenant));
        root.push(
            "keys_sharing_principal",
            Value::from(u64::try_from(shared).unwrap_or(u64::MAX)),
        );
        Ok(ApiResponse::ok(&Value::Object(root)))
    }

    /// Read a restriction body — all four of `models`, `targets`, `hosts` and
    /// `priority` — and check it against the ceiling the active configuration
    /// gives `principal` in `tenant`.
    ///
    /// Shared by `PUT /keys/{id}/restrictions` and by key creation, so a key
    /// minted narrowed is held to exactly what narrowing it later would be.
    fn parse_key_restrictions(
        &self,
        body: &Value,
        principal: &PrincipalId,
        tenant: &TenantId,
    ) -> Result<hypellm_core::key_restriction::KeyRestriction, ApiError> {
        use hypellm_core::ids::{AliasId, HostId};
        let models = restriction_list(&body, "models", |s| AliasId::new(s).ok())?;
        let targets = restriction_list(&body, "targets", |s| TargetId::new(s).ok())?;
        let hosts = restriction_list(&body, "hosts", |s| HostId::new(s).ok())?;
        let priority = match body.get("priority") {
            None => {
                return Err(ApiError::new(
                    ApiErrorCode::InvalidRequest,
                    "a restriction change requires 'priority': interactive, standard, batch,                      or null to keep the principal's",
                ));
            }
            Some(Value::Null) => None,
            Some(value) => Some(
                value
                    .as_str()
                    .and_then(hypellm_core::admission::PriorityClass::parse)
                    .ok_or_else(|| {
                        ApiError::new(
                            ApiErrorCode::ValidationFailed,
                            "'priority' must be interactive, standard, batch, or null",
                        )
                    })?,
            ),
        };

        let config = self.state.config();
        let ceiling = principal_ceiling(&config, principal, tenant);
        // A name the configuration declares is the operator's own and safe to
        // repeat. One it does not is caller input, refused without echoing it:
        // an identifier-shaped string is as likely a pasted key as a typo.
        let outside = |what: &str, name: &str, exists: bool| {
            ApiError::new(
                ApiErrorCode::ValidationFailed,
                if exists {
                    format!(
                        "{what} '{name}' is outside what principal '{}' may use; a key can                          only narrow its principal's access",
                        principal
                    )
                } else {
                    format!("an entry names a {what} the active configuration does not declare")
                },
            )
        };
        for alias in models.iter().flatten() {
            if !ceiling.models.contains(alias) {
                return Err(outside(
                    "alias",
                    alias.as_str(),
                    config.snapshot.aliases.contains_key(alias),
                ));
            }
        }
        for target in targets.iter().flatten() {
            if !ceiling.targets.contains(target) {
                return Err(outside(
                    "target",
                    target.as_str(),
                    config.snapshot.targets.contains_key(target),
                ));
            }
        }
        for host in hosts.iter().flatten() {
            if !ceiling.hosts.contains(host) {
                return Err(outside("slave", host.as_str(), config.fleet.hosts.contains_key(host)));
            }
        }
        // `PriorityClass` orders interactive first, so a smaller value is a
        // higher priority than the principal holds.
        if priority.is_some_and(|class| class < ceiling.class) {
            return Err(ApiError::new(
                ApiErrorCode::ValidationFailed,
                format!(
                    "principal '{}' queues at '{}'; a key may lower its priority but not                      raise it",
                    principal,
                    ceiling.class.as_str()
                ),
            ));
        }

        let restrictions = hypellm_core::key_restriction::KeyRestriction {
            models,
            targets,
            hosts,
            priority,
        };
        Ok(restrictions)
    }

    /// `PUT /admin/v1/keys/{id}/restrictions`: replace a key's restrictions
    /// whole. The body names all four of `models`, `targets`, `hosts` and
    /// `priority`; `null` narrows nothing.
    ///
    /// A key's restrictions are a subset of its principal's access, so every
    /// entry is checked against the ceiling the active configuration gives the
    /// principal and refused if it lies outside. That check is a courtesy to
    /// the operator, not the guarantee: routing intersects the restriction
    /// with the live policy on every request, so a later publication that
    /// shrinks the principal's access shrinks the key's with it.
    ///
    /// No second person is involved, unlike a policy change, because nothing
    /// here can widen what the principal's policy allows. Lifting a
    /// restriction returns the key to that policy and no further.
    fn set_key_restrictions(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
        raw_id: &str,
    ) -> Result<ApiResponse, ApiError> {
        let (key_id, record) = self.managed_key(session, raw_id)?;
        if_match_satisfied(request.if_match(), &key_etag(&record))?;
        if record.revoked {
            return Err(ApiError::new(
                ApiErrorCode::Conflict,
                "the key is revoked; a revoked key cannot be given restrictions",
            ));
        }

        let body = request.json(&Limits::SMALL)?;
        if body.as_object().is_none() {
            return Err(ApiError::new(
                ApiErrorCode::InvalidRequest,
                "a restriction change is a JSON object",
            ));
        }
        let restrictions =
            self.parse_key_restrictions(&body, &record.principal, &record.tenant)?;
        let event = AuditEvent::new(
            self.state.clock.wall_millis(),
            session.principal.as_str(),
            AuditAction::KeyRestrictionsChanged,
        )
        .with_object(key_id.as_str())
        .with_tenant(session.tenant.as_str())
        .with_request_id(request.request_id.as_str())
        .with_reason(&format!(
            "{} -> {}",
            describe_restriction(&record.restrictions),
            describe_restriction(&restrictions)
        ));
        self.record_audit(event.clone())?;

        let change = hypellm_auth::RestrictionChange {
            id: key_id.clone(),
            restrictions: restrictions.clone(),
        };
        if self
            .state
            .store
            .append(
                hypellm_store::RecordKind::ApiKeyRestriction,
                &change.to_payload(),
            )
            .is_err()
        {
            self.record_abandoned(event, "the restriction change could not be written durably");
            return Err(ApiError::new(
                ApiErrorCode::InternalFault,
                "the restriction change could not be recorded durably and was not applied",
            ));
        }
        self.state.keys.set_restrictions(&key_id, restrictions);

        let updated = self
            .state
            .keys
            .get(&key_id)
            .ok_or_else(|| ApiError::not_found("key"))?;
        let mut response = ApiResponse::ok(
            &self.key_value(&updated, self.tenant_payment(&session.tenant).as_ref()),
        );
        response.etag = Some(key_etag(&updated));
        Ok(response)
    }

    // -- Key budgets -------------------------------------------------------

    /// The tenant's default payment instructions, from the active
    /// configuration.
    fn tenant_payment(&self, tenant: &TenantId) -> Option<hypellm_core::budget::PaymentInstructions> {
        self.state
            .config()
            .tenants
            .get(tenant)
            .and_then(|tenant| tenant.payment.clone())
    }

    /// Authorize a budget call and resolve the key it names.
    ///
    /// Specification 12.3: `ManageKeyBudgets`, within the caller's tenant. A
    /// key in another tenant is indistinguishable from one that does not
    /// exist. A revoked or expired key still resolves — its consumption
    /// remains readable, and crediting it restores nothing, because the
    /// budget is not what refuses it.
    fn budget_key(
        &self,
        session: &Session,
        raw_id: &str,
    ) -> Result<hypellm_core::ids::KeyId, ApiError> {
        self.require(session, Permission::ManageKeyBudgets)?;
        let key_id =
            hypellm_core::ids::KeyId::new(raw_id).map_err(|_| ApiError::not_found("key"))?;
        self.state
            .keys
            .get(&key_id)
            .filter(|record| record.tenant == session.tenant)
            .ok_or_else(|| ApiError::not_found("key"))?;
        Ok(key_id)
    }

    fn budget_response(
        &self,
        session: &Session,
        key_id: &hypellm_core::ids::KeyId,
        view: &hypellm_core::budget::BudgetView,
    ) -> ApiResponse {
        let mut response = ApiResponse::ok(&crate::budget::budget_value(
            key_id,
            view,
            self.tenant_payment(&session.tenant).as_ref(),
        ));
        response.etag = Some(crate::budget::budget_etag(key_id, view));
        response
    }

    /// `GET /admin/v1/keys/{id}/budget`.
    fn key_budget(&self, session: &Session, raw_id: &str) -> Result<ApiResponse, ApiError> {
        let key_id = self.budget_key(session, raw_id)?;
        let view = self.state.budgets.view(&key_id);
        Ok(self.budget_response(session, &key_id, &view))
    }

    /// `PUT /admin/v1/keys/{id}/budget`: the absolute limit and the payment
    /// override. Consumption and in-flight reservations are left alone.
    fn set_key_budget(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
        raw_id: &str,
    ) -> Result<ApiResponse, ApiError> {
        let key_id = self.budget_key(session, raw_id)?;
        let before = self.state.budgets.view(&key_id);
        if_match_satisfied(request.if_match(), &crate::budget::budget_etag(&key_id, &before))?;
        let expected = (request.if_match().map(str::trim) != Some("*")).then_some(before.revision);

        let body = request.json(&Limits::SMALL)?;
        if body.as_object().is_none() {
            return Err(ApiError::new(
                ApiErrorCode::InvalidRequest,
                "a budget is a JSON object",
            ));
        }
        let limit = parse_token_limit(&body)?;
        let payment = parse_payment_override(&body)?;

        let event = AuditEvent::new(
            self.state.clock.wall_millis(),
            session.principal.as_str(),
            AuditAction::KeyBudgetSet,
        )
        .with_object(key_id.as_str())
        .with_tenant(session.tenant.as_str())
        .with_request_id(request.request_id.as_str())
        .with_reason(&format!(
            "token_limit {} -> {}; payment override {}",
            describe_limit(before.limit),
            describe_limit(limit),
            if payment.is_some() { "set" } else { "inherited" },
        ));
        self.record_audit(event.clone())?;

        match self
            .state
            .budgets
            .set(&key_id, &session.tenant, expected, limit, payment)
        {
            Ok(view) => Ok(self.budget_response(session, &key_id, &view)),
            Err(error) => {
                self.record_abandoned(event, budget_failure(&error));
                Err(budget_error(&error))
            }
        }
    }

    /// `POST /admin/v1/keys/{id}/budget:credit`: add tokens to a finite limit,
    /// once per `Idempotency-Key`.
    ///
    /// The order of the checks is the contract. A replay is recognised before
    /// the `If-Match` comparison, because the caller retrying a payment
    /// notification still holds the tag it had the first time and
    /// specification 12.3 says that replay succeeds; but the header must be
    /// *present* either way, so a client cannot learn to omit it.
    fn credit_key_budget(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
        raw_id: &str,
    ) -> Result<ApiResponse, ApiError> {
        let key_id = self.budget_key(session, raw_id)?;
        let before = self.state.budgets.view(&key_id);
        if request.if_match().is_none() {
            // The same 428 every other guarded mutation answers.
            if_match_satisfied(None, "")?;
        }
        let idempotency_key = request
            .idempotency_key()
            .map(str::trim)
            .filter(|key| crate::budget::valid_idempotency_key(key))
            .ok_or_else(|| {
                ApiError::new(
                    ApiErrorCode::InvalidRequest,
                    "a credit requires an Idempotency-Key header of 1 to 128 printable ASCII \
                     characters identifying the external payment or credit operation",
                )
            })?;

        let body = request.json(&Limits::SMALL)?;
        let tokens = body
            .get("tokens")
            .and_then(Value::as_u64)
            .filter(|tokens| *tokens > 0 && *tokens <= hypellm_core::budget::MAX_TOKENS)
            .ok_or_else(|| {
                ApiError::new(
                    ApiErrorCode::ValidationFailed,
                    "'tokens' must be a positive integer",
                )
            })?;
        let reason = match body.get("reason") {
            None | Some(Value::Null) => None,
            Some(value) => Some(
                value
                    .as_str()
                    .filter(|reason| crate::budget::valid_reason(reason))
                    .ok_or_else(|| {
                        ApiError::new(
                            ApiErrorCode::ValidationFailed,
                            "'reason' must be 1 to 256 bytes of plain text",
                        )
                    })?,
            ),
        };
        // The normalized body: what the operation *was*, independent of key
        // order, whitespace and fields this endpoint does not read.
        let mut normalized = Object::new();
        normalized.push("tokens", Value::from(tokens));
        normalized.push_opt("reason", reason.map(Value::from));
        let digest = etag_for(&Value::Object(normalized));

        let respond = |outcome: &hypellm_core::budget::CreditOutcome| {
            let mut root = Object::new();
            root.push("receipt", crate::budget::receipt_value(&outcome.receipt));
            root.push(
                "budget",
                crate::budget::budget_value(
                    &key_id,
                    &outcome.view,
                    self.tenant_payment(&session.tenant).as_ref(),
                ),
            );
            root.push("replayed", Value::from(outcome.replayed));
            let mut response = ApiResponse::ok(&Value::Object(root));
            response.etag = Some(crate::budget::budget_etag(&key_id, &outcome.view));
            response
        };

        if let Some(receipt) = self.state.budgets.receipt(&key_id, idempotency_key) {
            if receipt.request_digest != digest {
                return Err(budget_error(
                    &hypellm_core::budget::BudgetMutationError::IdempotencyConflict,
                ));
            }
            return Ok(respond(&hypellm_core::budget::CreditOutcome {
                receipt,
                view: before,
                replayed: true,
            }));
        }

        if_match_satisfied(request.if_match(), &crate::budget::budget_etag(&key_id, &before))?;
        let expected = (request.if_match().map(str::trim) != Some("*")).then_some(before.revision);

        // Refused before the audit record rather than after it: neither is a
        // change that was attempted and failed, they are requests that could
        // never have been applied.
        let limit = before.limit.ok_or_else(|| {
            budget_error(&hypellm_core::budget::BudgetMutationError::Unlimited)
        })?;
        let limit_after = limit
            .checked_add(tokens)
            .filter(|limit| *limit <= hypellm_core::budget::MAX_TOKENS)
            .ok_or_else(|| budget_error(&hypellm_core::budget::BudgetMutationError::Overflow))?;

        let actor = session.principal.as_str();
        let event = AuditEvent::new(
            self.state.clock.wall_millis(),
            actor,
            AuditAction::KeyBudgetCredited,
        )
        .with_object(key_id.as_str())
        .with_tenant(session.tenant.as_str())
        .with_request_id(request.request_id.as_str())
        .with_reason(&format!(
            "credited {tokens}; token_limit {limit} -> {limit_after}; operation {idempotency_key}{}",
            reason.map_or_else(String::new, |reason| format!("; {reason}")),
        ));
        self.record_audit(event.clone())?;

        match self.state.budgets.credit(
            &key_id,
            &session.tenant,
            expected,
            tokens,
            idempotency_key,
            &digest,
            reason,
            actor,
            self.state.clock.wall_millis(),
        ) {
            Ok(outcome) => {
                if outcome.replayed {
                    // A concurrent request with the same key won the race
                    // between the receipt lookup above and here.
                    self.record_abandoned(event, "the credit had already been applied");
                }
                Ok(respond(&outcome))
            }
            Err(error) => {
                self.record_abandoned(event, budget_failure(&error));
                Err(budget_error(&error))
            }
        }
    }

    // -- Credentials --------------------------------------------------------

    /// The users-and-access view.
    ///
    /// Specification 15.3: "Google-linked identities, service principals,
    /// roles, status, sessions." Everything is scoped to the caller's tenant
    /// (Appendix B), and nothing here is a credential: an identity shows its
    /// issuer and subject, a service principal shows its key identifier — which
    /// is the key's public prefix — and a session shows its digest, never the
    /// cookie token, which is not stored at all.
    fn list_access(&self, session: &Session) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::ManagePrincipals)?;
        let config = self.state.config();

        // Google-linked identities bound to a principal in this tenant.
        let identities: Vec<Value> = config
            .identities
            .iter()
            .filter(|identity| identity.tenant == session.tenant)
            .map(|identity| {
                let mut object = Object::new();
                object.push("issuer", Value::from(identity.issuer.as_str()));
                object.push("subject", Value::from(identity.subject.as_str()));
                object.push("principal", Value::from(identity.principal.as_str()));
                object.push_opt(
                    "description",
                    identity.description.as_deref().map(Value::from),
                );
                object.push(
                    "roles",
                    Value::Array(roles_for(&config, &identity.principal)),
                );
                Value::Object(object)
            })
            .collect();

        // Service principals: the API keys this tenant holds. The secret is
        // never here — only the identifier, which is the key's prefix.
        let mut service_principals: Vec<Value> = self
            .state
            .keys
            .list()
            .iter()
            .filter(|record| record.tenant == session.tenant)
            .map(|record| {
                let mut object = Object::new();
                object.push("key_id", Value::from(record.id.as_str()));
                object.push("principal", Value::from(record.principal.as_str()));
                object.push(
                    "scopes",
                    Value::Array(
                        record
                            .scopes
                            .iter()
                            .map(|s| Value::from(s.as_str()))
                            .collect(),
                    ),
                );
                object.push(
                    "status",
                    Value::from(if record.revoked { "revoked" } else { "active" }),
                );
                object.push("created_at", Value::from(record.created_at_millis));
                object.push_opt("expires_at", record.expires_at_millis.map(Value::from));
                object.push_opt("description", record.description.as_deref().map(Value::from));
                Value::Object(object)
            })
            .collect();
        service_principals.sort_by(|a, b| {
            a.get("key_id")
                .and_then(Value::as_str)
                .cmp(&b.get("key_id").and_then(Value::as_str))
        });

        // Groups, so an operator can see what a group binding will match.
        let groups: Vec<Value> = config
            .groups
            .iter()
            .filter(|group| group.tenant == session.tenant)
            .map(|group| {
                let mut object = Object::new();
                object.push("id", Value::from(group.id.as_str()));
                object.push(
                    "members",
                    Value::Array(
                        group
                            .members
                            .iter()
                            .map(|m| Value::from(m.as_str()))
                            .collect(),
                    ),
                );
                object.push_opt("description", group.description.as_deref().map(Value::from));
                Value::Object(object)
            })
            .collect();

        // Live sessions. The digest identifies a session for revocation
        // without being usable as one.
        let sessions: Vec<Value> = self
            .state
            .sessions
            .sessions_for_tenant(&session.tenant, self.state.clock.now_millis())
            .iter()
            .map(|live| {
                let mut object = Object::new();
                object.push("id", Value::from(live.digest.short()));
                object.push("principal", Value::from(live.principal.as_str()));
                object.push("auth_method", Value::from(live.method.as_str()));
                // An attribute, shown for recognition. Not the identity key.
                object.push_opt("email", live.email.as_deref().map(Value::from));
                object.push(
                    "roles",
                    Value::Array(live.roles.iter().map(|r| Value::from(r.as_str())).collect()),
                );
                object.push("created_at", Value::from(live.created_at_millis));
                object.push("last_seen", Value::from(live.last_seen_millis));
                object.push("expires_at", Value::from(live.absolute_expiry_millis));
                object.push("is_current", Value::from(live.digest == session.digest));
                Value::Object(object)
            })
            .collect();

        let mut root = Object::new();
        root.push("object", Value::from("access"));
        root.push("tenant", Value::from(session.tenant.as_str()));
        root.push("identities", Value::Array(identities));
        root.push("service_principals", Value::Array(service_principals));
        root.push("groups", Value::Array(groups));
        root.push("sessions", Value::Array(sessions));
        Ok(ApiResponse::ok(&Value::Object(root)))
    }

    /// The settings view.
    ///
    /// Specification 15.3: "OIDC, retention, CORS/origins, break-glass, safe
    /// deployment parameters."
    ///
    /// Read-only, and deliberately partial. Settings are configuration, and
    /// configuration changes through a policy draft and a publish — there is no
    /// write path here, and offering one would bypass the review specification
    /// 15.4 requires for activation.
    ///
    /// **What is deliberately absent**: `oidc_verifier_socket`,
    /// `tls_helper_socket`, `control_socket`, and `state_dir`. None is a
    /// secret, but each names a local attack surface, and the screen exists to
    /// answer "is sign-in configured", not "where do I find the socket that
    /// stops the router".
    fn settings_view(&self, session: &Session) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::ManageSettings)?;
        let config = self.state.config();
        let settings = &config.settings;

        let mut oidc = Object::new();
        oidc.push("configured", Value::from(self.state.oidc_config.is_some()));
        oidc.push_opt("issuer", settings.oidc_issuer.as_deref().map(Value::from));
        oidc.push_opt(
            "client_id",
            settings.oidc_client_id.as_deref().map(Value::from),
        );
        oidc.push_opt(
            "redirect_uri",
            settings.oidc_redirect_uri.as_deref().map(Value::from),
        );
        oidc.push(
            "hosted_domains",
            Value::Array(
                settings
                    .oidc_hosted_domains
                    .iter()
                    .map(|d| Value::from(d.as_str()))
                    .collect(),
            ),
        );
        // Whether a verifier is wired, not where it lives.
        oidc.push(
            "verifier_configured",
            Value::from(settings.oidc_verifier_socket.is_some()),
        );
        // How many local password accounts exist, and no more than that. The
        // usernames are not listed: this screen answers "can anyone sign in
        // without the identity provider", which a count answers, and a list
        // would be a set of names to try against `POST /auth/password`.
        oidc.push(
            "local_accounts",
            Value::from(u64::try_from(config.local_users.len()).unwrap_or(u64::MAX)),
        );

        let mut sessions = Object::new();
        sessions.push("idle_seconds", Value::from(settings.session_idle_secs));
        sessions.push(
            "absolute_seconds",
            Value::from(settings.session_absolute_secs),
        );

        let mut deployment = Object::new();
        deployment.push("max_body_bytes", Value::from(settings.max_body_bytes));
        deployment.push(
            "max_head_bytes",
            Value::from(u64::from(settings.max_head_bytes)),
        );
        deployment.push(
            "default_deadline_ms",
            Value::from(settings.default_deadline_ms),
        );
        deployment.push("max_attempts", Value::from(u64::from(settings.max_attempts)));
        deployment.push("retry_budget_ms", Value::from(settings.retry_budget_ms));
        deployment.push(
            "slow_client_timeout_ms",
            Value::from(settings.slow_client_timeout_ms),
        );
        deployment.push(
            "keepalive_interval_ms",
            Value::from(settings.keepalive_interval_ms),
        );
        deployment.push(
            "weighted_tie_break",
            Value::from(settings.weighted_tie_break),
        );
        deployment.push(
            "max_failure_percent",
            Value::from(u64::from(settings.max_failure_percent)),
        );
        deployment.push(
            "allow_generic_adapter",
            Value::from(settings.allow_generic_adapter),
        );
        deployment.push(
            "outbound_tls_configured",
            Value::from(settings.tls_helper_socket.is_some()),
        );
        // Whether, not where: this endpoint discloses no local path, and an
        // operator asking "will `--backup` work" needs only the first.
        deployment.push(
            "backup_configured",
            Value::from(settings.backup_dir.is_some()),
        );

        // Retention is per-tenant, so the caller sees its own.
        let mut retention = Object::new();
        if let Some(tenant) = config.tenants.get(&session.tenant) {
            retention.push("days", Value::from(u64::from(tenant.retention_days)));
            // Sent beside the window rather than left to the screen to know:
            // an operator reading "30 days" has to be told that nothing here
            // deletes anything at 30 days, or the number reads as a control.
            retention.push("days_enforced", Value::from(false));
            retention.push_opt(
                "residency",
                tenant.residency.as_ref().map(|r| Value::from(r.as_str())),
            );
            retention.push_opt(
                "max_cost_class",
                tenant.max_cost_class.map(|c| Value::from(u64::from(c.0))),
            );
        }
        // Always `false`: `capture_bodies=true` does not load. Reported anyway,
        // because "no prompt capture" is a fact an operator comes to this
        // screen to confirm, and an absent field reads as an unanswered
        // question rather than as an answer.
        retention.push(
            "prompt_capture_enabled",
            Value::from(settings.capture_bodies),
        );

        let mut break_glass = Object::new();
        // Two separate facts, and conflating them is what made this block wrong
        // before: the *mechanism* exists unconditionally — `break_glass` below
        // implements specification 22.4's sign-in, and the admin sign-in screen
        // offers it — while whether *this* router can answer it depends on a
        // preprovisioned verifier that a deployment may simply not have.
        //
        // Reporting the second here rather than from the endpoint is
        // deliberate. This view is behind `manage_settings`, so an
        // administrator is told; `break_glass` itself still answers an
        // unauthenticated probe with the same `not_found` whether or not a
        // token exists, which is the property that keeps it from advertising a
        // live recovery path to a caller who has not proved anything.
        let configured = self.state.break_glass.as_ref();
        break_glass.push("role_available", Value::from(true));
        break_glass.push("local_authentication_implemented", Value::from(true));
        break_glass.push("configured", Value::from(configured.is_some()));
        if let Some(policy) = configured {
            // A deployment-wide parameter like the other bounds on this screen,
            // and the one an operator needs before starting work they cannot
            // finish inside the window. The principal and tenant are *not*
            // reported: they may belong to a tenant that is not the caller's,
            // and management visibility never exceeds the caller's tenant
            // (Appendix B).
            break_glass.push(
                "session_ttl_seconds",
                Value::from(Duration::from_millis(policy.ttl_millis).as_secs()),
            );
        }
        break_glass.push(
            "note",
            Value::from(if configured.is_some() {
                "break-glass sign-in is preprovisioned on this router and reachable \
                 from the sign-in screen; every session is time-limited, requires a \
                 recorded reason, and raises a critical alert on sign-in and sign-out"
            } else {
                "no break-glass token is preprovisioned on this router, so the \
                 recovery path cannot be used; with no identity provider configured \
                 there is no way into the management plane at all"
            }),
        );

        // Anonymous inference access. Reported as its own object rather than a
        // deployment row for the reason `prompt_capture_enabled` gets a banner:
        // an enabled value here means a documented security default has been
        // turned off, and a table row is not enough weight for that.
        //
        // The principal and tenant are named because an operator's first
        // question is "served as whom", and both are already this caller's own
        // configuration — `manage_settings` gates this endpoint, and the values
        // are in the config text the policy view already serves.
        let mut anonymous = Object::new();
        let anonymous_on = self
            .state
            .anonymous_access
            .load(std::sync::atomic::Ordering::SeqCst);
        anonymous.push("enabled", Value::from(anonymous_on));
        // The subject is reported whether or not it is in use, because "can
        // this be switched on, and as whom" is the question this screen is
        // asked, and a blank panel would answer neither.
        anonymous.push_opt(
            "principal",
            settings.anonymous_principal.as_deref().map(Value::from),
        );
        anonymous.push_opt(
            "tenant",
            settings.anonymous_tenant.as_deref().map(Value::from),
        );
        anonymous.push(
            "available",
            Value::from(
                settings.anonymous_principal.is_some() && settings.anonymous_tenant.is_some(),
            ),
        );
        if anonymous_on {
            anonymous.push_opt(
                "principal",
                settings.anonymous_principal.as_deref().map(Value::from),
            );
            anonymous.push_opt(
                "tenant",
                settings.anonymous_tenant.as_deref().map(Value::from),
            );
            anonymous.push(
                "scopes",
                Value::Array(
                    settings
                        .anonymous_scopes
                        .iter()
                        .map(|s| Value::from(s.as_str()))
                        .collect(),
                ),
            );
        }
        anonymous.push(
            "note",
            Value::from(if anonymous_on {
                "requests to the inference listener that present no credential are served \
                 as the principal above. Anyone who can reach that listener can spend \
                 this fleet's capacity, and no key can be revoked to stop them"
            } else {
                "every request to the inference listener must present a valid API key"
            }),
        );

        let mut root = Object::new();
        root.push("object", Value::from("settings"));
        root.push("tenant", Value::from(session.tenant.as_str()));
        root.push("read_only", Value::from(true));
        root.push(
            "note",
            Value::from(
                "settings are configuration; change them through a policy draft and \
                 publish so the change is reviewed and recorded",
            ),
        );
        root.push("oidc", Value::Object(oidc));
        root.push(
            "cors_origins",
            Value::Array(
                settings
                    .cors_origins
                    .iter()
                    .map(|o| Value::from(o.as_str()))
                    .collect(),
            ),
        );
        root.push("sessions", Value::Object(sessions));
        root.push("retention", Value::Object(retention));
        root.push("break_glass", Value::Object(break_glass));
        root.push("anonymous", Value::Object(anonymous));
        root.push("deployment", Value::Object(deployment));
        root.push("config_version", Value::from(config.snapshot.version));
        root.push("config_digest", Value::from(config.digest_short()));
        // The active configuration's ETag, so a caller that goes on to change
        // a setting can present it as `If-Match`. `set_anonymous_access`
        // requires one, and without this the only way to obtain it would be to
        // read a different endpoint and hope it had not moved in between.
        let mut response = ApiResponse::ok(&Value::Object(root));
        response.etag = Some(active_etag(&config));
        Ok(response)
    }

    fn list_credentials(&self, session: &Session) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::ManageCredentials)?;
        let config = self.state.config();
        // Read once for the whole listing rather than per credential: this
        // replays the log.
        let rotations = self.last_rotations();
        let now = self.state.clock.wall_millis();

        let items: Vec<Value> = config
            .credentials
            .iter()
            .map(|credential| {
                let Value::Object(mut object) = self.credential_representation(credential)
                else {
                    return Value::Null;
                };
                // `rotates_after_days` was declared, displayed, and enforced by
                // nothing — an operator could set 30 and never learn that a
                // credential was two years old (`DI-011`). The router does not
                // *force* a rotation, because cutting off a working credential
                // on a timer would turn a policy into an outage; it reports the
                // fact and lets an operator act on it.
                let rotated = rotations.get(credential.id.as_str()).copied();
                object.push_opt(
                    "last_rotated",
                    rotated.map(|at| Value::from(hypellm_core::time::format_rfc3339(at))),
                );
                object.push(
                    "overdue",
                    Value::from(is_rotation_overdue(
                        rotated,
                        credential.rotates_after_days,
                        now,
                    )),
                );
                // Specification 22.2 step 16's overlap window, reported. True
                // only once the superseded secret has actually served a
                // request, which means the provider is refusing the rotated
                // one — a different and far more urgent fact than "a rotation
                // happened recently".
                object.push(
                    "rotation_unaccepted",
                    Value::from(
                        self.state
                            .credentials
                            .as_ref()
                            .is_some_and(|sink| sink.rotation_unaccepted(&credential.id, now)),
                    ),
                );
                // Disclosed so a rotation's `If-Match` can be satisfied from a
                // read rather than from `*`.
                object.push("etag", Value::from(self.credential_etag(credential)));
                Value::Object(object)
            })
            .collect();
        Ok(ApiResponse::ok(&list_envelope(items, None)))
    }

    /// When each credential was last created or rotated, from the audit chain.
    ///
    /// Derived rather than stored, because the audit chain already records it
    /// and a second copy could disagree with the first — and the chain is the
    /// one that has integrity protection.
    fn last_rotations(&self) -> std::collections::BTreeMap<String, u64> {
        let mut newest: std::collections::BTreeMap<String, u64> =
            std::collections::BTreeMap::new();
        let Ok(records) = self.state.store.audit_records(None, hypellm_store::MAX_AUDIT_PAGE)
        else {
            return newest;
        };
        for (_, record) in records {
            if !matches!(
                record.event.action,
                AuditAction::CredentialRotated | AuditAction::CredentialCreated
            ) {
                continue;
            }
            let Some(object) = record.event.object.as_deref() else {
                continue;
            };
            let at = record.event.timestamp_millis;
            newest
                .entry(object.to_owned())
                .and_modify(|existing| *existing = (*existing).max(at))
                .or_insert(at);
        }
        newest
    }

    /// What a credential's `If-Match` is compared against.
    ///
    /// Its declared metadata plus whether a secret is held. The secret itself is
    /// write-only (specification 9.3), so no read can observe its value and no
    /// tag can cover it: the precondition therefore catches a credential whose
    /// *declaration* moved under the caller, and the first store of a secret,
    /// but two rotations racing in the same window still both hold a tag that
    /// matches. Recorded here rather than papered over.
    fn credential_representation(
        &self,
        credential: &hypellm_config::CredentialMeta,
    ) -> Value {
        let mut object = Object::new();
        object.push("id", Value::from(credential.id.as_str()));
        object.push_opt(
            "description",
            credential.description.as_deref().map(Value::from),
        );
        object.push(
            "rotates_after_days",
            Value::from(u64::from(credential.rotates_after_days)),
        );
        object.push(
            "scope",
            Value::Array(
                credential
                    .scope
                    .iter()
                    .map(|s| Value::from(s.as_str()))
                    .collect(),
            ),
        );
        object.push(
            "has_secret",
            Value::from(
                self.state
                    .credentials
                    .as_ref()
                    .is_some_and(|sink| sink.contains(&credential.id)),
            ),
        );
        // There is no `secret` field, here or anywhere: specification 9.3 says a
        // credential manager "cannot read secret back", and no permission exists
        // that would authorize it.
        Value::Object(object)
    }

    fn credential_etag(&self, credential: &hypellm_config::CredentialMeta) -> String {
        etag_for(&self.credential_representation(credential))
    }

    fn create_credential(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
    ) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::ManageCredentials)?;
        let body = request.json(&Limits::SMALL)?;
        let id = body.field_str("id").map_err(|_| {
            ApiError::new(ApiErrorCode::InvalidRequest, "a credential requires an 'id'")
        })?;
        // The secret is accepted write-only and handed to the platform secret
        // facility; it is never echoed back and never stored in configuration.
        let secret = body.field_str("secret").map_err(|_| {
            ApiError::new(
                ApiErrorCode::InvalidRequest,
                "a credential requires a 'secret'",
            )
        })?;

        // Creation must not be a rotation in disguise. Without this, a typo in
        // an `id` silently overwrote the live secret of an existing credential
        // and answered 201: the rotation path's not-found guard was skipped, and
        // the overwrite was recorded as `CredentialCreated`, so an auditor
        // reviewing rotations never saw it.
        let reference = CredentialRef::new(id).map_err(|_| {
            ApiError::new(
                ApiErrorCode::InvalidRequest,
                "the credential reference is not a valid identifier",
            )
        })?;
        let declared = self
            .state
            .config()
            .credentials
            .iter()
            .any(|credential| credential.id == reference);
        let stored = self
            .state
            .credentials
            .as_ref()
            .is_some_and(|sink| sink.contains(&reference));
        if declared || stored {
            return Err(ApiError::new(
                ApiErrorCode::Conflict,
                "a credential with this reference already exists; \
                 rotate it if you meant to replace its secret",
            ));
        }

        // Stored before the audit record and before the response. This handler
        // previously validated the secret's presence, discarded it, and replied
        // `stored: true` — an operator following the rotation runbook would
        // have been told the credential was in place while the router still
        // held the old one.
        let reference = self.store_credential(id, secret)?;

        self.record_audit(
            AuditEvent::new(
                self.state.clock.wall_millis(),
                session.principal.as_str(),
                AuditAction::CredentialCreated,
            )
            .with_object(reference.as_str())
            .with_tenant(session.tenant.as_str()),
        )?;

        let mut root = Object::new();
        root.push("id", Value::from(reference.as_str()));
        root.push("stored", Value::from(true));
        Ok(ApiResponse::created(&Value::Object(root)))
    }

    /// Validate a credential reference and persist its secret.
    ///
    /// Shared by create and rotate: both must fail closed when the deployment
    /// has nowhere to put a secret, rather than reporting success.
    fn store_credential(&self, id: &str, secret: &str) -> Result<CredentialRef, ApiError> {
        let reference = CredentialRef::new(id).map_err(|_| {
            ApiError::new(
                ApiErrorCode::InvalidRequest,
                "the credential reference is not a valid identifier",
            )
        })?;

        if secret.is_empty() {
            return Err(ApiError::new(
                ApiErrorCode::InvalidRequest,
                "the credential secret must not be empty",
            ));
        }

        let Some(sink) = &self.state.credentials else {
            return Err(ApiError::new(
                ApiErrorCode::InternalFault,
                "this router has no credential store configured, so the secret was not stored",
            ));
        };

        sink.store(&reference, secret.as_bytes().to_vec())
            .map_err(|detail| {
                ApiError::new(
                    ApiErrorCode::InternalFault,
                    format!("the credential could not be stored durably: {detail}"),
                )
            })?;

        Ok(reference)
    }

    /// Specification 22.2 step 15's low-cost probe.
    ///
    /// The gap this closes is not that a rotation might fail — it is *how* a
    /// failed one presents. An upstream authentication failure reaches the
    /// client as `internal_fault` and does not trip a breaker, so a bad
    /// rotation looks like a quiet per-request 500 and is discovered by users
    /// rather than by the operator who caused it. There is also no dual-accept
    /// window (`DI-021`), so there is no fallback to the old secret.
    ///
    /// Gated on `ManageCredentials`: a probe issues a real upstream request
    /// with the tenant's credential, and being able to make the router spend a
    /// provider call is the same authority as being able to change what it
    /// spends.
    fn probe_credential(
        &self,
        session: &Session,
        id: &str,
    ) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::ManageCredentials)?;

        let reference = CredentialRef::new(id).map_err(|_| ApiError::not_found("credential"))?;
        let config = self.state.config();
        if !config
            .credentials
            .iter()
            .any(|declared| declared.id == reference)
        {
            return Err(ApiError::not_found("credential"));
        }

        let Some(sink) = self.state.credentials.as_ref() else {
            return Err(ApiError::new(
                ApiErrorCode::NotFound,
                "this deployment has no data path to probe with",
            ));
        };
        let Some(outcome) = sink.probe(&reference) else {
            // Not a pass. A credential no target uses cannot be validated, and
            // reporting success would be the most misleading answer available.
            return Err(ApiError::new(
                ApiErrorCode::ValidationFailed,
                "no enabled target uses this credential, so it cannot be probed",
            ));
        };

        let _ = self.record_audit(
            AuditEvent::new(
                self.state.clock.wall_millis(),
                session.principal.as_str(),
                AuditAction::CredentialProbed,
            )
            .with_object(reference.as_str())
            .with_tenant(session.tenant.as_str())
            .with_outcome(if outcome.ok {
                AuditOutcome::Success
            } else {
                AuditOutcome::Denied
            }),
        );

        let mut root = Object::new();
        root.push("id", Value::from(reference.as_str()));
        root.push("ok", Value::from(outcome.ok));
        root.push("target", Value::from(outcome.target.as_str()));
        root.push("elapsed_ms", Value::from(outcome.millis));
        root.push_opt("class", outcome.class.as_deref().map(Value::from));
        root.push_opt(
            "provider_code",
            outcome.provider_code.as_deref().map(Value::from),
        );
        Ok(ApiResponse::ok(&Value::Object(root)))
    }

    fn rotate_credential(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
        id: &str,
    ) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::ManageCredentials)?;
        let body = request.json(&Limits::SMALL)?;
        let secret = body.field_str("secret").map_err(|_| {
            ApiError::new(
                ApiErrorCode::InvalidRequest,
                "a rotation requires the new 'secret'",
            )
        })?;

        // Rotating something that was never configured is almost always a typo
        // in the reference, and silently creating it would leave the operator
        // believing they had rotated a credential the router still holds under
        // another name.
        let reference = CredentialRef::new(id).map_err(|_| ApiError::not_found("credential"))?;
        let config = self.state.config();
        let declared = config
            .credentials
            .iter()
            .find(|declared| declared.id == reference)
            .ok_or_else(|| ApiError::not_found("credential"))?;

        // Specification 15.4 requires `If-Match` on mutation, and this is the
        // mutation where losing the race is worst: two operators rotating in the
        // same window both got 200, and the loser had no way to learn that the
        // provider account they cut over to is not the one the router holds.
        if_match_satisfied(request.if_match(), &self.credential_etag(declared))?;

        // The refusals that need no I/O come first, so a rotation that was
        // never going to be attempted leaves nothing in the chain.
        if secret.is_empty() {
            return Err(ApiError::new(
                ApiErrorCode::InvalidRequest,
                "the credential secret must not be empty",
            ));
        }
        if self.state.credentials.is_none() {
            return Err(ApiError::new(
                ApiErrorCode::InternalFault,
                "this router has no credential store configured, so the secret was not stored",
            ));
        }

        // Audit first, then the secret. Recording after the store meant a
        // failed append answered "not applied" while the new secret was
        // already carrying traffic.
        let event = AuditEvent::new(
            self.state.clock.wall_millis(),
            session.principal.as_str(),
            AuditAction::CredentialRotated,
        )
        .with_object(reference.as_str())
        .with_tenant(session.tenant.as_str());
        self.record_audit(event.clone())?;

        let reference = match self.store_credential(id, secret) {
            Ok(reference) => reference,
            Err(error) => {
                self.record_abandoned(event, "the secret could not be stored");
                return Err(error);
            }
        };

        // Specification 22.2 step 17. Done after the store, so a drained
        // connection always corresponds to a rotation that actually happened.
        let drained = self
            .state
            .credentials
            .as_ref()
            .map_or(0, |sink| sink.drain_connections(&reference));

        let mut root = Object::new();
        root.push("id", Value::from(reference.as_str()));
        root.push("rotated", Value::from(true));
        root.push(
            "connections_drained",
            Value::from(u64::try_from(drained).unwrap_or(u64::MAX)),
        );
        // Specification 22.2 step 16's bounded overlap. The new secret is live
        // immediately; the superseded one stays usable for this long *only* if
        // the provider refuses the new one, and any such use is reported.
        root.push(
            "overlap_seconds",
            Value::from(
                Duration::from_millis(hypellm_core::OVERLAP_HINT_MILLIS).as_secs(),
            ),
        );
        root.push(
            "note",
            Value::from(
                "the new secret is live immediately. If the provider refuses it, the \
                 superseded one carries requests for the overlap window and the \
                 credential is flagged `rotation_unaccepted` — probe now rather than \
                 waiting for the window to close",
            ),
        );
        Ok(ApiResponse::ok(&Value::Object(root)))
    }

    // -- Fleet --------------------------------------------------------------

    /// The configured fleet, or the reason there is nothing to show.
    fn fleet(&self) -> Result<&Arc<dyn crate::fleet::FleetControl>, ApiError> {
        self.state.fleet.get().ok_or_else(|| {
            // Enabled but not running is a different fact from not configured,
            // and the one an operator who just published a fleet needs told.
            if self.state.config().fleet.is_active() {
                ApiError::new(
                    ApiErrorCode::NotFound,
                    "fleet orchestration is enabled in the active configuration but is not \
                     running yet; it starts within one housekeeping interval, and only if \
                     the router holds a fleet.key",
                )
            } else {
                ApiError::new(
                    ApiErrorCode::NotFound,
                    "fleet orchestration is not configured on this router",
                )
            }
        })
    }

    /// Refuse a deployment whose target the caller's tenant cannot reach.
    ///
    /// The same rule `patch_target` applies, for the same reason: starting,
    /// stopping, or pinning a deployment changes what serves another tenant's
    /// traffic, and a `404` for an unknown deployment beside a `409` for an
    /// invisible one would disclose that it exists. Checked before the fleet
    /// is asked anything, so an invisible deployment never reaches it.
    fn require_visible_deployment(
        &self,
        session: &Session,
        deployment: &str,
    ) -> Result<(), ApiError> {
        let snapshot = self.fleet()?.snapshot();
        let config = self.state.config();
        let visible = snapshot
            .config
            .deployments
            .values()
            .find(|declared| declared.id.as_str() == deployment)
            .is_some_and(|declared| visible_targets(&config, session).contains(&declared.target));
        if visible {
            Ok(())
        } else {
            Err(ApiError::not_found("deployment"))
        }
    }

    fn fleet_overview(&self, session: &Session) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::ReadFleet)?;
        let visible = visible_targets(&self.state.config(), session);
        Ok(ApiResponse::ok(&crate::fleet::render_fleet(
            self.fleet()?.as_ref(),
            &visible,
        )))
    }

    fn fleet_activations(&self, session: &Session) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::ReadFleet)?;
        let visible = visible_targets(&self.state.config(), session);
        Ok(ApiResponse::ok(&crate::fleet::render_activations(
            self.fleet()?.as_ref(),
            &visible,
        )))
    }

    /// `GET /admin/v1/fleet/access` — who may use which slave and model.
    ///
    /// `ReadFleet` for the matrix and the grants; the principal list is added
    /// only for a caller who also holds `EditPolicy`, the permission needed to
    /// turn what this shows into a draft. Answers from configuration, so it
    /// works with no fleet runtime running.
    fn fleet_access(&self, session: &Session) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::ReadFleet)?;
        let config = self.state.config();
        let visible = visible_targets(&config, session);
        let key_principals: Vec<hypellm_core::ids::PrincipalId> = self
            .state
            .keys
            .list()
            .into_iter()
            .filter(|record| record.tenant == session.tenant && !record.revoked)
            .map(|record| record.principal)
            .collect();
        let principals =
            crate::fleet_access::tenant_principals(&config, &session.tenant, key_principals);
        let may_author = self.require(session, Permission::EditPolicy).is_ok();
        Ok(ApiResponse::ok(&crate::fleet_access::render_access(
            &config,
            &session.tenant,
            &visible,
            may_author.then_some(&principals),
            &principals,
        )))
    }

    /// `POST /admin/v1/fleet:simulate` — what would you do, and why.
    ///
    /// Requires only `SimulatePolicy`, the permission that already governs
    /// asking the router a hypothetical. It has no side effects by
    /// construction: the planner is a pure function of a snapshot.
    fn fleet_simulate(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
    ) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::SimulatePolicy)?;
        let fleet = self.fleet()?;
        let body = request.json(&Limits::SMALL)?;
        let target = body.field_str("target").map_err(|_| {
            ApiError::new(
                ApiErrorCode::InvalidRequest,
                "a simulation requires a 'target'",
            )
        })?;
        let patience_ms = body
            .opt_field_i64("patience_ms")
            .ok()
            .flatten()
            .and_then(|v| u64::try_from(v).ok())
            .unwrap_or(120_000);
        // Only a target the caller's tenant can reach, and the same 404 as an
        // unknown one: a plan names hosts and residency.
        let visible = visible_targets(&self.state.config(), session);
        if !TargetId::new(target).is_ok_and(|id| visible.contains(&id)) {
            return Err(ApiError::not_found("target"));
        }
        let outcome = fleet
            .simulate(target, patience_ms)
            .map_err(crate::fleet::control_error)?;
        let shown = crate::fleet::visible_deployments(fleet.as_ref(), &visible);
        Ok(ApiResponse::ok(&crate::fleet::render_plan(&outcome, &shown)))
    }

    // -- Enrollment (specification 26.8) --------------------------------------

    /// `GET /admin/v1/fleet/enrollments`.
    ///
    /// Not filtered by tenant, unlike the fleet views: an enrollment names a
    /// machine that serves no tenant yet, and the people who decide whether it
    /// joins the fleet are the people who run the fleet.
    fn list_enrollments(&self, session: &Session) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::FleetEnroll)
            .or_else(|_| self.require(session, Permission::ReadFleet))?;
        let now = self.state.clock.wall_millis();
        let items = self
            .state
            .enrollments
            .list()
            .iter()
            .map(|e| crate::enroll::enrollment_value(e, now))
            .collect();
        let mut root = Object::new();
        root.push("items", Value::Array(items));
        root.push(
            "configured",
            Value::from(self.state.config().settings.fleet_enroll_url.is_some()),
        );
        root.push(
            "kit_version",
            Value::from(hypellm_fleet::enroll::HOST_KIT_VERSION),
        );
        Ok(ApiResponse::ok(&Value::Object(root)))
    }

    /// `POST /admin/v1/fleet/enrollments` — mint a one-time token.
    ///
    /// The token is in this response and nowhere else: the registry holds its
    /// digest, the audit record names the enrollment, and a lost token is
    /// replaced by rejecting the enrollment and minting another.
    fn issue_enrollment(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
    ) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::FleetEnroll)?;
        let config = self.state.config();
        let Some(origin) = config.settings.fleet_enroll_url.clone() else {
            return Err(ApiError::new(
                ApiErrorCode::Conflict,
                "enrollment is not configured; set settings fleet_enroll_url to the https \
                 origin new machines can reach",
            ));
        };
        let body = request.json(&Limits::SMALL)?;
        let invalid = |m: &str| ApiError::new(ApiErrorCode::InvalidRequest, m.to_owned());
        let host = body
            .get("host")
            .and_then(Value::as_str)
            .filter(|h| is_configuration_token(h) && !h.contains('/'))
            .and_then(|h| hypellm_core::ids::HostId::new(h).ok())
            .ok_or_else(|| invalid("'host' must be a host identifier ([A-Za-z0-9._:-])"))?;
        let agent = body
            .get("agent")
            .and_then(Value::as_str)
            .and_then(|a| hypellm_core::ids::AgentId::new(a).ok())
            .ok_or_else(|| invalid("'agent' must name a configured fleet_agent"))?;
        let ttl_seconds = match body.get("ttl_seconds") {
            None | Some(Value::Null) => hypellm_fleet::enroll::DEFAULT_TTL_SECS,
            Some(v) => v
                .as_u64()
                .filter(|t| {
                    (hypellm_fleet::enroll::MIN_TTL_SECS..=hypellm_fleet::enroll::MAX_TTL_SECS)
                        .contains(t)
                })
                .ok_or_else(|| invalid("'ttl_seconds' must be between 60 and 86400"))?,
        };

        match config.fleet.agents.get(&agent) {
            None => return Err(invalid("'agent' must name a configured fleet_agent")),
            Some(declared) if declared.ssh_public_key.is_none() => {
                return Err(ApiError::new(
                    ApiErrorCode::Conflict,
                    "that fleet_agent declares no ssh_public_key, so a new machine would have \
                     no key to trust; add one to its record first",
                ));
            }
            Some(_) => {}
        }
        if config.fleet.hosts.contains_key(&host) {
            return Err(ApiError::new(
                ApiErrorCode::Conflict,
                "a host with that identifier is already configured",
            ));
        }

        let random = |what: &str| {
            ApiError::new(
                ApiErrorCode::InternalFault,
                format!("no randomness was available for the {what}; nothing was issued"),
            )
        };
        let token = hypellm_crypto::hex::encode(
            &hypellm_crypto::random::secret_256().map_err(|_| random("token"))?,
        );
        let id = hypellm_crypto::hex::encode(
            &hypellm_crypto::random::bytes::<8>().map_err(|_| random("identifier"))?,
        );
        let now = self.state.clock.wall_millis();
        let event = self
            .fleet_event(session, AuditAction::FleetEnrollmentIssued, &id)
            .with_reason(&format!("host {host} via agent {agent}"));
        self.record_audit(event.clone())?;
        let enrollment = match self.state.enrollments.issue(
            hypellm_fleet::enroll::NewEnrollment {
                id,
                host,
                agent,
                token_digest: hypellm_fleet::enroll::token_digest(&token),
                issued_by: session.principal.as_str().to_owned(),
                ttl_ms: ttl_seconds.saturating_mul(1000),
            },
            now,
        ) {
            Ok(enrollment) => enrollment,
            Err(error) => {
                self.record_abandoned(event, error.code());
                return Err(crate::enroll::enroll_error(error));
            }
        };

        let mut root = Object::new();
        root.push("id", Value::from(enrollment.id.as_str()));
        root.push("host", Value::from(enrollment.host.as_str()));
        root.push("agent", Value::from(enrollment.agent.as_str()));
        root.push("token", Value::from(token.as_str()));
        root.push("expires_at", Value::from(enrollment.expires_at_ms));
        root.push(
            "command",
            Value::from(crate::enroll::install_command(&origin, &token)),
        );
        root.push(
            "kit_version",
            Value::from(hypellm_fleet::enroll::HOST_KIT_VERSION),
        );
        Ok(ApiResponse::created(&Value::Object(root)))
    }

    /// `POST /admin/v1/fleet/enrollments/{id}:approve`.
    ///
    /// Approval drafts the slave's `host` and `accelerator` records; it does
    /// not publish them. The slave stays out of routing — and out of the
    /// agent's allowlist — until a second person publishes that draft, which
    /// is the same separation of duties every other configuration change
    /// keeps.
    fn approve_enrollment(&self, session: &Session, id: &str) -> Result<ApiResponse, ApiError> {
        use hypellm_config::edit::{Edit, Identity};
        self.require(session, Permission::FleetEnroll)?;
        self.require(session, Permission::EditPolicy)
            .map_err(|_| {
                ApiError::new(
                    ApiErrorCode::Forbidden,
                    "approving an enrollment drafts configuration, which needs edit_policy too",
                )
            })?;
        let now = self.state.clock.wall_millis();
        let enrollment = self
            .state
            .enrollments
            .get(id)
            .ok_or_else(|| ApiError::not_found("enrollment"))?;
        if enrollment.state_at(now) != hypellm_fleet::enroll::EnrollmentState::Registered {
            return Err(crate::enroll::enroll_error(
                hypellm_fleet::enroll::EnrollError::WrongState,
            ));
        }
        let Some(registration) = enrollment.registration.as_ref() else {
            return Err(crate::enroll::enroll_error(
                hypellm_fleet::enroll::EnrollError::WrongState,
            ));
        };
        let config = self.state.config();
        if config.fleet.hosts.contains_key(&enrollment.host) {
            return Err(ApiError::new(
                ApiErrorCode::Conflict,
                "a host with that identifier is already configured",
            ));
        }

        let edits: Vec<Edit> = hypellm_fleet::enroll::drafted_records(&enrollment, registration)
            .into_iter()
            .map(|(kind, record, fields)| Edit::Set {
                kind: kind.to_owned(),
                identity: Identity::Id(record),
                fields: fields.into_iter().map(|(k, v)| (k, Some(v))).collect(),
            })
            .collect();
        let applied = hypellm_config::edit::apply(&config.canonical, &edits).map_err(|e| {
            ApiError::new(ApiErrorCode::Conflict, echo(&e.to_string()))
        })?;

        let event = self.fleet_event(session, AuditAction::FleetEnrollmentApproved, id);
        self.record_audit(event.clone())?;
        let draft = self.state.drafts.create_by(
            applied.text,
            session.principal.clone(),
            session.accountable.clone(),
            session.tenant.clone(),
            now,
        );
        if self
            .state
            .store
            .append(hypellm_store::RecordKind::PolicyDraft, &draft.to_payload())
            .is_err()
        {
            self.state.drafts.close(&draft.id);
            self.record_abandoned(event, "the draft could not be recorded durably");
            return Err(ApiError::new(
                ApiErrorCode::InternalFault,
                "the draft could not be recorded durably; the enrollment was not approved",
            ));
        }
        if let Err(error) =
            self.state
                .enrollments
                .approve(id, session.principal.as_str(), now, draft.id.clone())
        {
            // The draft would add a machine nobody approved. Close it, and say
            // so durably, so replay does not bring it back.
            let _ = self.state.store.append(
                hypellm_store::RecordKind::PolicyDraftClosed,
                draft.id.as_bytes(),
            );
            self.state.drafts.close(&draft.id);
            self.record_abandoned(event, error.code());
            return Err(crate::enroll::enroll_error(error));
        }
        let _ = self.record_audit(
            AuditEvent::new(now, session.principal.as_str(), AuditAction::PolicyDrafted)
                .with_object(draft.id.as_str())
                .with_tenant(session.tenant.as_str())
                .with_reason(&format!("enrollment {id}")),
        );

        let mut root = Object::new();
        root.push("id", Value::from(id));
        root.push("state", Value::from("approved"));
        root.push("draft_id", Value::from(draft.id.as_str()));
        root.push("changed", Value::from(applied.changed));
        // Stated so a client cannot read an approval as the machine joining.
        root.push("published", Value::from(false));
        Ok(ApiResponse::ok(&Value::Object(root)))
    }

    /// `POST .../{id}:reject` and `.../{id}:revoke`.
    fn decide_enrollment(
        &self,
        session: &Session,
        id: &str,
        revoke: bool,
    ) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::FleetEnroll)?;
        if self.state.enrollments.get(id).is_none() {
            return Err(ApiError::not_found("enrollment"));
        }
        let action = if revoke {
            AuditAction::FleetEnrollmentRevoked
        } else {
            AuditAction::FleetEnrollmentRejected
        };
        let event = self.fleet_event(session, action, id);
        self.record_audit(event.clone())?;
        let now = self.state.clock.wall_millis();
        let actor = session.principal.as_str();
        let result = if revoke {
            self.state.enrollments.revoke(id, actor, now)
        } else {
            self.state.enrollments.reject(id, actor, now)
        };
        match result {
            Ok(enrollment) => Ok(ApiResponse::ok(&crate::enroll::enrollment_value(
                &enrollment,
                now,
            ))),
            Err(error) => {
                self.record_abandoned(event, error.code());
                Err(crate::enroll::enroll_error(error))
            }
        }
    }

    fn fleet_activate(&self, session: &Session, deployment: &str) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::FleetActivate)?;
        self.require_visible_deployment(session, deployment)?;
        let activation = self
            .fleet()?
            .activate(deployment)
            .map_err(crate::fleet::control_error)?;
        // A fleet action is an instruction to an external agent that cannot be
        // taken back, and whether it is accepted (dwell, cooldown, budget) is
        // only known by asking — so the record follows the action rather than
        // preceding it. The reply to a failed append says exactly that, rather
        // than claiming the action was not applied.
        self.record_audit_after_effect(self.fleet_event(
            session,
            AuditAction::FleetActivate,
            deployment,
        ))?;
        Ok(crate::fleet::render_accepted(&activation))
    }

    fn fleet_deactivate(
        &self,
        session: &Session,
        deployment: &str,
    ) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::FleetActivate)?;
        self.require_visible_deployment(session, deployment)?;
        let activation = self
            .fleet()?
            .deactivate(deployment)
            .map_err(crate::fleet::control_error)?;
        self.record_audit_after_effect(self.fleet_event(
            session,
            AuditAction::FleetDeactivate,
            deployment,
        ))?;
        Ok(crate::fleet::render_accepted(&activation))
    }

    fn fleet_fetch(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
        artifact: &str,
    ) -> Result<ApiResponse, ApiError> {
        // The one permission on which a single action can cost the fleet hours
        // of bandwidth and hundreds of gigabytes of disk, so it is separate
        // from activation and requires a fresh authentication.
        self.require(session, Permission::FleetFetch)?;
        let body = request.json(&Limits::SMALL)?;
        let host = body.field_str("host").map_err(|_| {
            ApiError::new(
                ApiErrorCode::InvalidRequest,
                "a fetch requires the 'host' to place the artifact on",
            )
        })?;
        let activation = self
            .fleet()?
            .fetch(artifact, host)
            .map_err(crate::fleet::control_error)?;
        self.record_audit_after_effect(self.fleet_event(
            session,
            AuditAction::FleetFetch,
            artifact,
        ))?;
        Ok(crate::fleet::render_accepted(&activation))
    }

    /// Copy an artifact from a host holding a verified copy to another
    /// (specification 26.12).
    ///
    /// The same permission as a fetch, for the same reason: it commits a host
    /// to gigabytes of disk and the fleet to the bandwidth of moving them.
    fn fleet_copy(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
        artifact: &str,
    ) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::FleetFetch)?;
        let body = request.json(&Limits::SMALL)?;
        let (Ok(from), Ok(to)) = (body.field_str("from"), body.field_str("to")) else {
            return Err(ApiError::new(
                ApiErrorCode::InvalidRequest,
                "a copy requires 'from', the host holding a verified copy, and 'to'",
            ));
        };
        let activation = self
            .fleet()?
            .copy(artifact, from, to)
            .map_err(crate::fleet::control_error)?;
        self.record_audit_after_effect(self.fleet_event(
            session,
            AuditAction::FleetCopy,
            artifact,
        ))?;
        Ok(crate::fleet::render_accepted(&activation))
    }

    fn patch_deployment(
        &self,
        request: &AdminRequest<'_>,
        session: &Session,
        deployment: &str,
    ) -> Result<ApiResponse, ApiError> {
        self.require(session, Permission::OperateTargets)?;
        self.require_visible_deployment(session, deployment)?;
        // Specification 15.4, "If-Match on mutation", after the visibility
        // check so a precondition answer is never an existence oracle. Two
        // operators pinning and unpinning the same deployment from stale
        // screens would otherwise each silently undo the other.
        let current = self
            .fleet()?
            .snapshot()
            .config
            .deployments
            .values()
            .find(|declared| declared.id.as_str() == deployment)
            .map(crate::fleet::deployment_etag)
            .ok_or_else(|| ApiError::not_found("deployment"))?;
        if_match_satisfied(request.if_match(), &current)?;
        let body = request.json(&Limits::SMALL)?;
        let patch = crate::fleet::DeploymentPatch {
            pinned: body.opt_field_bool("pinned").ok().flatten(),
            evictable: body.opt_field_bool("evictable").ok().flatten(),
            autostart: body.opt_field_bool("autostart").ok().flatten(),
        };
        if patch.is_empty() {
            return Err(ApiError::new(
                ApiErrorCode::InvalidRequest,
                "a deployment patch must set at least one of pinned, evictable, or autostart",
            ));
        }
        self.fleet()?
            .patch(deployment, patch)
            .map_err(crate::fleet::control_error)?;
        self.record_audit_after_effect(self.fleet_event(
            session,
            AuditAction::TargetStateChanged,
            deployment,
        ))?;
        let visible = visible_targets(&self.state.config(), session);
        Ok(ApiResponse::ok(&crate::fleet::render_fleet(
            self.fleet()?.as_ref(),
            &visible,
        )))
    }

    fn fleet_event(&self, session: &Session, action: AuditAction, object: &str) -> AuditEvent {
        AuditEvent {
            timestamp_millis: self.state.clock.wall_millis(),
            actor: session.principal.as_str().to_owned(),
            tenant: Some(session.tenant.as_str().to_owned()),
            action,
            object: Some(object.to_owned()),
            outcome: AuditOutcome::Success,
            reason: None,
            request_id: None,
            source: None,
        }
    }

    // -- Helpers ------------------------------------------------------------

    fn require(&self, session: &Session, permission: Permission) -> Result<(), ApiError> {
        // Before the role check, because the answer does not depend on the
        // caller's bindings and must not change when they do.
        if session.method == hypellm_auth::AuthMethod::ApiKey && !Self::key_may_hold(permission) {
            return Err(ApiError::new(
                ApiErrorCode::Forbidden,
                "an API key may not perform this action; sign in as an operator",
            ));
        }
        self.state
            .sessions
            .authorize(session, permission, self.state.clock.now_millis())
            .map_err(session_error)
    }

    /// Append an audit record that **precedes** the change it describes.
    ///
    /// Specification 18.3: "security changes fail closed". Every caller of
    /// this applies its change only after it returns `Ok`, which is what makes
    /// the refusal's wording true.
    fn record_audit(&self, event: AuditEvent) -> Result<(), ApiError> {
        self.append_audit_event(
            event,
            "the action could not be recorded durably and was not applied",
        )
    }

    /// Append an audit record for a change that has **already** taken effect.
    ///
    /// Only for an action that cannot be recorded first — one whose acceptance
    /// is decided by something outside this process. A failed append is still
    /// an error, but it must not say "not applied": an operator told that
    /// retries an action that already happened. It is also logged critically,
    /// because a live change with no audit record is exactly what the chain is
    /// meant to make impossible.
    fn record_audit_after_effect(&self, event: AuditEvent) -> Result<(), ApiError> {
        let action = event.action;
        self.append_audit_event(
            event,
            "the action WAS applied, but its audit record could not be written \
             durably; do not retry it — check the current state and the storage",
        )
        .inspect_err(|_| {
            self.state.telemetry.log(
                &hypellm_telemetry::Event::critical("audit.append_failed_after_effect")
                    .str_field(hypellm_telemetry::Field::Detail, action.as_str()),
            );
        })
    }

    /// Record that a change whose intent was already audited did not happen.
    ///
    /// Best effort: the intent record is durable, and this one exists so that
    /// the chain does not read as though an abandoned change took effect. If it
    /// cannot be written either, the refusal the caller returns is still true.
    /// Hand an activated configuration's quotas — limits and queue classes —
    /// to the admission controller.
    ///
    /// Without this a published quota changed nothing until the next restart
    /// while the Policies screen reported it active. The controller
    /// reconfigures its scopes in place (`AdmissionController::apply`), so
    /// what each has admitted and spent carries over.
    fn apply_admission(&self, plan: &hypellm_core::admission::AdmissionPlan) {
        if let Some(admission) = self.state.admission.as_ref() {
            admission.apply(plan);
        }
    }

    fn record_abandoned(&self, mut event: AuditEvent, why: &str) {
        event.timestamp_millis = self.state.clock.wall_millis();
        let event = event
            .with_outcome(AuditOutcome::Failed)
            .with_reason(&format!("not applied: {why}"));
        let _ = self.append_audit_event(event, "");
    }

    fn append_audit_event(&self, event: AuditEvent, failure: &str) -> Result<(), ApiError> {
        let appended = self
            .state
            .store
            .append_audit(event.clone())
            .map_err(|_| ApiError::new(ApiErrorCode::InternalFault, failure.to_owned()))?;
        // The event that was appended, not a reconstruction of it. Indexing a
        // synthesized placeholder left the durable chain correct and the screen
        // an operator watches blank: the placeholder carried no tenant, and the
        // audit view filters on exactly that.
        self.state
            .audit
            .push_event(appended.sequence, event, appended.link);
        Ok(())
    }
}

/// A parsed simulation scenario.
struct Scenario {
    principal: PrincipalId,
    tenant: TenantId,
    request: hypellm_core::canonical::CanonicalRequest,
}

/// The admission-queue class of every tenant and principal quota, keyed as
/// `AdmissionController::set_class` keys them at startup.
fn build_scenario(
    body: &Value,
    session: &Session,
    snapshot: &hypellm_core::policy::PolicySnapshot,
) -> Result<Scenario, ApiError> {
    use hypellm_core::canonical::{
        CanonicalRequest, ClientProtocol, Message, RequestLimits, Role, RoutingHints, Sampling,
        StreamOptions,
    };

    let principal = body
        .opt_field_str("principal")
        .ok()
        .flatten()
        .map_or_else(
            || Ok(session.principal.clone()),
            |text| {
                PrincipalId::new(text).map_err(|_| {
                    ApiError::new(
                        ApiErrorCode::InvalidRequest,
                        "the principal selector is not a valid identifier",
                    )
                })
            },
        )?;

    // The tenant is the caller's own: specification 15.4 keeps management
    // visibility within the caller's tenant, and simulating another tenant's
    // policy would disclose it.
    let tenant = session.tenant.clone();

    let alias_text = body.field_str("model").map_err(|_| {
        ApiError::new(
            ApiErrorCode::InvalidRequest,
            "a simulation requires a 'model'",
        )
    })?;
    let alias = hypellm_core::ids::AliasId::new(alias_text).map_err(|_| {
        ApiError::new(ApiErrorCode::InvalidRequest, "the model is not a valid alias")
    })?;

    let operation = body
        .opt_field_str("operation")
        .ok()
        .flatten()
        .and_then(Operation::parse)
        .unwrap_or(Operation::Chat);

    // The descriptor is sanitized: a size, not a prompt. Specification 15.4
    // says "sanitized request descriptor", and a simulation endpoint that
    // accepted prompt text would be a way to get prompts into the management
    // plane's logs.
    //
    // The size is bounded by what any target in this policy could actually
    // serve. Specification 3.2 forbids an unbounded buffer originating from a
    // request, and this one was `input_tokens * 2` bytes with no ceiling: a
    // sixty-byte body could ask the management plane for eight gigabytes.
    let ceiling = simulation_token_ceiling(snapshot);
    let input_tokens = body
        .opt_field_i64("input_tokens")
        .ok()
        .flatten()
        .map_or(Ok(1000), |value| {
            u32::try_from(value)
                .ok()
                .filter(|tokens| *tokens <= ceiling)
                .ok_or_else(|| {
                    ApiError::new(
                        ApiErrorCode::InvalidRequest,
                        format!(
                            "'input_tokens' must be between 0 and {ceiling},                              which is twice the largest context window this policy declares"
                        ),
                    )
                })
        })?;
    let filler = "x".repeat(usize::try_from(input_tokens).unwrap_or(1000).saturating_mul(2));

    Ok(Scenario {
        principal: principal.clone(),
        tenant: tenant.clone(),
        request: CanonicalRequest {
            request_id: RequestId::from_u128(0),
            tenant,
            principal,
            protocol: ClientProtocol::Native,
            operation,
            requested_model: alias,
            messages: vec![Message::text(Role::User, filler)],
            inputs: Vec::new(),
            tools: Vec::new(),
            tool_choice: None,
            response_format: None,
            sampling: Sampling::default(),
            // An unrecognised tier is dropped rather than rejected: a
            // simulation is an operator exploring, and refusing the whole
            // request over a typo in an optional field would be unhelpful.
            // The tier that reaches routing is the one that would reach it in
            // production, which is what makes the simulation worth running.
            reasoning_effort: body
                .opt_field_str("reasoning_effort")
                .ok()
                .flatten()
                .and_then(hypellm_core::canonical::ReasoningEffort::parse)
                .unwrap_or_default(),
            limits: RequestLimits {
                max_output_tokens: body
                    .opt_field_i64("max_output_tokens")
                    .ok()
                    .flatten()
                    .and_then(|v| u32::try_from(v).ok()),
                deadline: hypellm_core::time::Deadline::at(u64::MAX),
                max_cost_class: None,
                min_quality_class: body
                    .opt_field_i64("min_quality")
                    .ok()
                    .flatten()
                    .and_then(|v| u8::try_from(v).ok())
                    .map(hypellm_core::canonical::QualityClass::new),
                residency: body
                    .opt_field_str("residency")
                    .ok()
                    .flatten()
                    .map(hypellm_core::canonical::Residency::new),
            },
            stream: StreamOptions {
                enabled: body
                    .opt_field_bool("stream")
                    .ok()
                    .flatten()
                    .unwrap_or(false),
                include_usage: false,
            },
            hints: RoutingHints {
                require_local: body
                    .opt_field_bool("require_local")
                    .ok()
                    .flatten()
                    .unwrap_or(false),
                ..RoutingHints::default()
            },
            // A simulation asks no gate, so it carries no token to ask with.
            delegation: Default::default(),
        },
    })
}

/// The targets this caller's tenant can reach.
///
/// A target is reachable only through an alias, and an alias only through a
/// grant, so the set is exactly the union of the permitted targets of the
/// aliases [`PolicySnapshot::visible_aliases`] returns — the same authorization
/// the data plane applies to `GET /v1/models`. Every operation is considered,
/// because an alias authorized for embeddings alone is still an alias this
/// tenant uses.
fn visible_targets(
    config: &ValidatedConfig,
    session: &Session,
) -> std::collections::BTreeSet<TargetId> {
    let groups: Vec<hypellm_core::ids::GroupId> = Vec::new();
    let attempted: Vec<TargetId> = Vec::new();
    let context = RoutingContext {
        principal: &session.principal,
        groups: &groups,
        tenant: &session.tenant,
        attempted: &attempted,
        now_millis: 0,
        key: None,
    };

    let mut visible = std::collections::BTreeSet::new();
    for operation in Operation::all() {
        for alias in config.snapshot.visible_aliases(&context, *operation) {
            visible.extend(alias.permitted_targets.iter().cloned());
        }
    }
    visible
}

/// One window of the rolling traffic summary, as JSON.
///
/// Counts and a covered span, not a rate. The division is left to the reader
/// deliberately: `covered_millis` is the only correct denominator and it varies
/// with how long the router has been up, so publishing a precomputed rate
/// alongside the counts would create a second figure that can disagree with the
/// first. One measurement, stated once.
fn traffic_window_value(summary: &crate::traffic::TrafficSummary) -> Value {
    let mut object = Object::new();
    object.push("window_millis", Value::from(summary.window_millis));
    object.push("covered_millis", Value::from(summary.covered_millis));
    object.push("complete", Value::from(summary.complete));
    object.push("requests", Value::from(summary.requests));
    object.push("successes", Value::from(summary.successes()));
    object.push("client_errors", Value::from(summary.client_errors));
    object.push("throttled", Value::from(summary.throttled));
    object.push("server_errors", Value::from(summary.server_errors));
    object.push("input_tokens", Value::from(summary.input_tokens));
    object.push("output_tokens", Value::from(summary.output_tokens));
    object.push("router_latency", latency_value(&summary.router));
    object.push("upstream_latency", latency_value(&summary.upstream));
    Value::Object(object)
}

/// A bucketed latency distribution, as JSON.
///
/// A quantile that falls in the overflow bucket is rendered `null` rather than
/// as the largest bound: the bucket has no upper bound, and printing 120000
/// there would turn "longer than two minutes" into "two minutes".
/// `above_largest_bucket` is how the reader tells that case from "no samples".
fn latency_value(latency: &crate::traffic::LatencySummary) -> Value {
    let mut object = Object::new();
    object.push("samples", Value::from(latency.samples));
    object.push_opt("mean_millis", latency.mean_millis.map(Value::from));
    object.push_opt("p50_millis", latency.p50_millis.map(Value::from));
    object.push_opt("p90_millis", latency.p90_millis.map(Value::from));
    object.push_opt("p99_millis", latency.p99_millis.map(Value::from));
    object.push(
        "above_largest_bucket",
        Value::from(latency.above_largest_bucket),
    );
    Value::Object(object)
}

/// One admission scope's occupancy and limits.
///
/// `acquired` and `released` are the conservation pair from Appendix B — "every
/// reservation is released exactly once on all success, error, timeout, and
/// cancellation paths". Exposed because a leak is otherwise invisible until the
/// scope stops admitting: an idle router whose two counters differ has lost a
/// reservation, and that is a thing an operator should be able to see without a
/// debugger.
fn scope_value(scope: &hypellm_core::admission::Scope, now: u64) -> Value {
    let limits = scope.limits();
    let mut object = Object::new();
    object.push("name", Value::from(scope.name.as_str()));
    object.push("exists", Value::from(true));
    object.push("in_flight", Value::from(u64::from(scope.in_flight())));
    object.push("queued", Value::from(u64::from(scope.queued())));
    let (acquired, released) = scope.conservation();
    object.push("acquired", Value::from(acquired));
    object.push("released", Value::from(released));
    object.push("spent_minor_units", Value::from(scope.observed_spend(now)));
    push_limits(&mut object, limits);
    Value::Object(object)
}

/// The limits a scope that does not exist yet would be created with.
///
/// A tenant that has sent no request has no scope, and this read does not make
/// one — creating a scope on a dashboard refresh would start its budget period
/// at whenever somebody looked. `exists: false` says the occupancy figures are
/// absent because there is nothing to occupy, not because they were withheld.
fn prospective_scope_value(
    name: &str,
    limits: hypellm_core::admission::ScopeLimits,
) -> Value {
    let mut object = Object::new();
    object.push("name", Value::from(name));
    object.push("exists", Value::from(false));
    push_limits(&mut object, limits);
    Value::Object(object)
}

/// The limit fields shared by both scope renderings.
///
/// Zero means unlimited throughout [`hypellm_core::admission::ScopeLimits`], and
/// it is rendered as zero rather than as `null` so that the wire type of a limit
/// never changes with its value. The console is what turns zero into "no limit";
/// a client that treated it as a ceiling of zero would be reading a field this
/// crate has never used that way.
fn push_limits(object: &mut Object, limits: hypellm_core::admission::ScopeLimits) {
    object.push(
        "max_concurrency",
        Value::from(u64::from(limits.max_concurrency)),
    );
    object.push("max_queued", Value::from(u64::from(limits.max_queued)));
    object.push(
        "requests_per_second",
        Value::from(u64::from(limits.requests_per_second)),
    );
    object.push("request_burst", Value::from(u64::from(limits.request_burst)));
    object.push("tokens_per_minute", Value::from(limits.tokens_per_minute));
    object.push("budget_minor_units", Value::from(limits.budget_minor_units));
    object.push(
        "budget_period",
        Value::from(limits.budget_period.as_str()),
    );
}

/// A target's declared capabilities, as the API spells them.
fn capabilities_value(capabilities: &hypellm_core::target::Capabilities) -> Value {
    let mut caps = Object::new();
    caps.push("streaming", Value::from(capabilities.streaming));
    caps.push("tools", Value::from(capabilities.tools));
    caps.push("json_mode", Value::from(capabilities.json_mode));
    caps.push(
        "structured_output",
        Value::from(capabilities.structured_output),
    );
    caps.push("logprobs", Value::from(capabilities.logprobs));
    caps.push(
        "max_context_tokens",
        Value::from(u64::from(capabilities.max_context_tokens)),
    );
    caps.push(
        "max_output_tokens",
        Value::from(u64::from(capabilities.max_output_tokens)),
    );
    caps.push(
        "operations",
        Value::Array(
            capabilities
                .operations
                .iter()
                .map(|o| Value::from(o.as_str()))
                .collect(),
        ),
    );
    Value::Object(caps)
}

/// The largest descriptor size a simulation may ask for.
///
/// Twice the largest context window the policy declares: enough headroom to
/// simulate a request that no target can serve — which is a routing outcome an
/// approver needs to be able to reproduce — and nothing beyond it. The floor
/// keeps a policy with no targets from clamping every simulation to zero.
fn simulation_token_ceiling(snapshot: &hypellm_core::policy::PolicySnapshot) -> u32 {
    snapshot
        .targets
        .values()
        .map(|target| target.capabilities.max_context_tokens)
        .max()
        .unwrap_or(0)
        .saturating_mul(2)
        .max(4096)
}

/// Resolve a verified external identity to a local principal.
///
/// Specification 9.1: the stable identity is the `(iss, sub)` pair, and
/// authorization is "by local role binding, never by email domain".
///
/// The lookup is an explicit `identity` configuration record. Two earlier
/// attempts at this were wrong in ways worth recording, because both looked
/// reasonable:
///
/// - Treating the identity key as the principal identifier. `"{iss}|{sub}"`
///   contains `|` and `/`, which `PrincipalId` rejects, so *every* sign-in
///   failed with "this identity is not bound to a principal" — the router
///   could not be signed into at all.
/// - Taking the tenant from `config.tenants.keys().next()`. That is the first
///   tenant in map order, so in any multi-tenant deployment every operator
///   landed in whichever tenant sorted first, holding their real roles against
///   somebody else's data.
///
/// Roles still come from `role_binding` records naming the resolved principal.
/// An identity bound to a principal with no roles signs in with no permissions
/// rather than being refused: that is a legible state an administrator can see
/// and fix, where a refusal looks like a broken integration.
/// The roles bound to a principal, as JSON.
fn roles_for(config: &ValidatedConfig, principal: &PrincipalId) -> Vec<Value> {
    config
        .roles
        .iter()
        .filter_map(|role| match &role.subject {
            hypellm_config::RoleSubject::Principal(p) if p == principal => {
                Some(Value::from(role.role.as_str()))
            }
            _ => None,
        })
        .collect()
}

/// The management roles bound to a principal, as it acts in `tenant`.
///
/// Shared by identity resolution, password and break-glass sign-in, key
/// callers, and per-request session re-resolution, so none of them can drift
/// into disagreeing about what a `role_binding` means.
///
/// `role_binding` names a principal but no tenant, so the tenant comes from
/// where the configuration places that principal: its `identity` and
/// `local_user` records and the groups it belongs to. A principal placed in
/// some tenant holds its roles **only there**. Matching on principal alone
/// meant that a key minted in tenant B for tenant A's administrator carried
/// that administrator's roles into tenant B. A principal the configuration
/// places nowhere — a service principal known only by its bindings — is not
/// narrowed, since there is no tenant to narrow it to; the key's own tenant
/// then bounds what it can see.
fn management_roles_for(
    config: &ValidatedConfig,
    principal: &PrincipalId,
    tenant: &TenantId,
) -> Vec<hypellm_core::rbac::Role> {
    let placements: Vec<&TenantId> = config
        .identities
        .iter()
        .filter(|identity| identity.principal == *principal)
        .map(|identity| &identity.tenant)
        .chain(
            config
                .local_users
                .iter()
                .filter(|user| user.principal == *principal)
                .map(|user| &user.tenant),
        )
        .chain(
            config
                .groups
                .iter()
                .filter(|group| group.members.contains(principal))
                .map(|group| &group.tenant),
        )
        .collect();
    if !placements.is_empty() && !placements.contains(&tenant) {
        return Vec::new();
    }
    config
        .roles
        .iter()
        .filter_map(|role| match &role.subject {
            hypellm_config::RoleSubject::Principal(p) if p == principal => Some(role.role),
            _ => None,
        })
        .collect()
}

/// A session's roles, resolved afresh against `config`.
///
/// `None` when the record that authenticated the session no longer maps to
/// the same principal in the same tenant — the `identity` or `local_user` was
/// removed or re-pointed — in which case the session must end: the thing it
/// was proof of has been withdrawn.
///
/// Break-glass sessions are not re-resolved and never reach here. Their
/// authority is the offline token and a short lifetime (specification 22.4),
/// and a recovery path that a bad publication could revoke would fail exactly
/// when it is needed.
fn resolve_session_roles(
    config: &ValidatedConfig,
    session: &Session,
) -> Option<Vec<hypellm_core::rbac::Role>> {
    let placed = match session.method {
        hypellm_auth::AuthMethod::Oidc => {
            let subject = session.subject.as_deref()?;
            config.identities.iter().any(|identity| {
                identity.principal == session.principal
                    && identity.tenant == session.tenant
                    && subject.strip_prefix(identity.issuer.as_str())
                        .and_then(|rest| rest.strip_prefix('|'))
                        == Some(identity.subject.as_str())
            })
        }
        hypellm_auth::AuthMethod::Password => config
            .local_users
            .iter()
            .any(|user| user.principal == session.principal && user.tenant == session.tenant),
        // Any other method reaching the session store is resolved by binding
        // alone, which is still re-read from the active configuration.
        _ => true,
    };
    placed.then(|| management_roles_for(config, &session.principal, &session.tenant))
}

/// A claim value, bounded, for inclusion in an error message.
///
/// The value is signature-verified before it reaches here, so this is not a
/// sanitizer — `wire_json` escapes the string and the admin application builds
/// text nodes rather than markup, so neither a quote nor a tag can escape its
/// context. It is a length bound: specification 3.2 admits no unbounded,
/// caller-influenced string in a response, and `sub` is only short because
/// Google chooses to make it so.
fn bounded_claim(value: &str) -> String {
    const MAX: usize = 128;
    match value.char_indices().nth(MAX) {
        None => value.to_owned(),
        Some((index, _)) => {
            let mut bounded = value[..index].to_owned();
            bounded.push('\u{2026}');
            bounded
        }
    }
}

fn resolve_identity(
    config: &ValidatedConfig,
    issuer: &str,
    subject: &str,
) -> Option<(PrincipalId, TenantId, Vec<hypellm_core::rbac::Role>)> {
    let binding = config
        .identities
        .iter()
        .find(|identity| identity.issuer == issuer && identity.subject == subject)?;

    let roles = management_roles_for(config, &binding.principal, &binding.tenant);

    Some((
        binding.principal.clone(),
        binding.tenant.clone(),
        roles,
    ))
}


fn active_etag(config: &ValidatedConfig) -> String {
    let mut object = Object::new();
    object.push("version", Value::from(config.snapshot.version));
    object.push("digest", Value::from(config.digest.to_hex()));
    etag_for(&Value::Object(object))
}

fn session_error(rejection: SessionRejection) -> ApiError {
    let code = match rejection {
        SessionRejection::PermissionDenied => ApiErrorCode::Forbidden,
        SessionRejection::ReauthenticationRequired => ApiErrorCode::ReauthenticationRequired,
        SessionRejection::CsrfMismatch => ApiErrorCode::CsrfRequired,
        SessionRejection::OriginNotPermitted => ApiErrorCode::OriginNotPermitted,
        _ => ApiErrorCode::Unauthenticated,
    };
    let message = match code {
        ApiErrorCode::Forbidden => "the session does not hold the permission this action requires",
        ApiErrorCode::ReauthenticationRequired => {
            "this action requires a recent authentication; sign in again"
        }
        ApiErrorCode::CsrfRequired => "a valid CSRF token is required for this request",
        ApiErrorCode::OriginNotPermitted => {
            "this origin is not permitted to call the management API"
        }
        _ => "a valid session is required",
    };
    ApiError::new(code, message)
}

fn describe_limit(limit: Option<u64>) -> String {
    limit.map_or_else(|| "unlimited".to_owned(), |limit| limit.to_string())
}

/// `token_limit` from a request body: absent or `null` is unlimited
/// (specification 12.1), anything else must be a non-negative integer the
/// ledger can represent.
fn parse_token_limit(body: &Value) -> Result<Option<u64>, ApiError> {
    match body.get("token_limit") {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .filter(|limit| *limit <= hypellm_core::budget::MAX_TOKENS)
            .map(Some)
            .ok_or_else(|| {
                ApiError::new(
                    ApiErrorCode::ValidationFailed,
                    "'token_limit' must be null or a non-negative integer",
                )
            }),
    }
}

/// `payment_required` from a request body: absent or `null` inherits the
/// tenant default.
fn parse_payment_override(
    body: &Value,
) -> Result<Option<hypellm_core::budget::PaymentInstructions>, ApiError> {
    let invalid = |message: &str| ApiError::new(ApiErrorCode::ValidationFailed, message.to_owned());
    let object = match body.get("payment_required") {
        None | Some(Value::Null) => return Ok(None),
        Some(value) => value.as_object().ok_or_else(|| {
            invalid("'payment_required' must be null or an object with 'message' and 'payment_url'")
        })?,
    };
    let text = |name: &str| match object.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_str()
            .map(Some)
            .ok_or_else(|| invalid("payment instructions are strings")),
    };
    hypellm_core::budget::PaymentInstructions::new(text("message")?, text("payment_url")?)
        .map_err(|error| invalid(error.describe()))
}

/// Why a budget change was not applied, for the audit trail.
const fn budget_failure(error: &hypellm_core::budget::BudgetMutationError) -> &'static str {
    use hypellm_core::budget::BudgetMutationError as E;
    match error {
        E::RevisionChanged => "the budget changed since it was read",
        E::Unlimited => "the budget is unlimited",
        E::InvalidAmount => "the amount is invalid",
        E::Overflow => "the limit would overflow",
        E::IdempotencyConflict => "the idempotency key was reused with different content",
        E::Unavailable => "the budget could not be written durably",
    }
}

fn budget_error(error: &hypellm_core::budget::BudgetMutationError) -> ApiError {
    use hypellm_core::budget::BudgetMutationError as E;
    match error {
        E::RevisionChanged => ApiError::new(
            ApiErrorCode::PreconditionFailed,
            "the resource changed since it was read; re-read it and retry",
        ),
        // Specification 12.3: "An unlimited budget is a validation error, not
        // an implicit conversion."
        E::Unlimited => ApiError::new(
            ApiErrorCode::ValidationFailed,
            "the key's budget is unlimited; set a finite token_limit before crediting it",
        ),
        E::InvalidAmount => ApiError::new(
            ApiErrorCode::ValidationFailed,
            "the token amount is not a valid quantity",
        ),
        E::Overflow => ApiError::new(
            ApiErrorCode::ValidationFailed,
            "the credit would raise the limit beyond the largest representable budget",
        ),
        E::IdempotencyConflict => ApiError::new(
            ApiErrorCode::IdempotencyConflict,
            "this Idempotency-Key was already used for a different credit",
        ),
        E::Unavailable => ApiError::new(
            ApiErrorCode::InternalFault,
            "the budget could not be recorded durably and was not changed",
        ),
    }
}

/// Split `/admin/v1/keys/{id}/budget` or `…/budget:credit` into the key
/// identifier and whether it is the credit action.
///
/// The identifier is returned as written; the handler validates it, and
/// answers 404 for one that is not a key the caller's tenant owns.
fn budget_route(path: &str) -> Option<(&str, bool)> {
    let rest = path.strip_prefix("/admin/v1/keys/")?;
    let (id, credit) = match rest.strip_suffix("/budget:credit") {
        Some(id) => (id, true),
        None => (rest.strip_suffix("/budget")?, false),
    };
    (!id.is_empty() && !id.contains('/') && id.len() <= 256).then_some((id, credit))
}

/// The key identifier in `/admin/v1/keys/{id}/expiry`, as written.
fn expiry_route(path: &str) -> Option<&str> {
    let id = path.strip_prefix("/admin/v1/keys/")?.strip_suffix("/expiry")?;
    (!id.is_empty() && !id.contains('/') && id.len() <= 256).then_some(id)
}

fn scopes_route(path: &str) -> Option<&str> {
    let id = path.strip_prefix("/admin/v1/keys/")?.strip_suffix("/scopes")?;
    (!id.is_empty() && !id.contains('/') && id.len() <= 256).then_some(id)
}

fn parse_scopes(body: &Value) -> Result<Vec<hypellm_auth::Scope>, ApiError> {
    let mut scopes = Vec::new();
    for raw in body.opt_field_array("scopes").ok().flatten().unwrap_or(&[]) {
        let text = raw.as_str().unwrap_or("");
        let scope = hypellm_auth::Scope::parse(text).ok_or_else(|| {
            let _ = text;
            ApiError::new(
                ApiErrorCode::InvalidRequest,
                format!(
                    "unknown scope; expected one of {}",
                    hypellm_auth::Scope::all()
                        .iter()
                        .map(|scope| scope.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )
        })?;
        scopes.push(scope);
    }
    if scopes.is_empty() {
        return Err(ApiError::new(
            ApiErrorCode::InvalidRequest,
            "a key requires at least one scope",
        ));
    }
    Ok(scopes)
}

fn restrictions_route(path: &str) -> Option<&str> {
    let id = path.strip_prefix("/admin/v1/keys/")?.strip_suffix("/restrictions")?;
    (!id.is_empty() && !id.contains('/') && id.len() <= 256).then_some(id)
}

/// A key's `ETag`: over what the expiry and restriction changes read and
/// write.
///
/// One tag for both, so an expiry edit and a restriction edit made from two
/// stale screens cannot each overwrite the other's view. `revoked` is in it so
/// that a tag read before a revocation no longer matches after one, and the
/// caller re-reads before deciding anything.
fn key_etag(record: &hypellm_auth::KeyRecord) -> String {
    let mut object = Object::new();
    object.push("id", Value::from(record.id.as_str()));
    object.push(
        "expires_at",
        record.expires_at_millis.map_or(Value::Null, Value::from),
    );
    object.push(
        "scopes",
        Value::Array(
            record
                .scopes
                .iter()
                .map(|s| Value::from(s.as_str()))
                .collect(),
        ),
    );
    object.push("revoked", Value::from(record.revoked));
    object.push("restrictions", restrictions_value(&record.restrictions));
    etag_for(&Value::Object(object))
}

/// A key restriction as the management API renders it: each field `null`
/// when it narrows nothing, an array of identifiers or a class name when it
/// does.
fn restrictions_value(restriction: &hypellm_core::key_restriction::KeyRestriction) -> Value {
    fn list<T: AsRef<str>>(items: Option<&std::collections::BTreeSet<T>>) -> Value {
        items.map_or(Value::Null, |items| {
            Value::Array(items.iter().map(|item| Value::from(item.as_ref())).collect())
        })
    }
    let mut object = Object::new();
    object.push("models", list(restriction.models.as_ref()));
    object.push("targets", list(restriction.targets.as_ref()));
    object.push("hosts", list(restriction.hosts.as_ref()));
    object.push(
        "priority",
        restriction
            .priority
            .map_or(Value::Null, |class| Value::from(class.as_str())),
    );
    Value::Object(object)
}

/// For the audit reason: `*` for a field that narrows nothing.
fn describe_restriction(restriction: &hypellm_core::key_restriction::KeyRestriction) -> String {
    fn list<T: AsRef<str>>(items: Option<&std::collections::BTreeSet<T>>) -> String {
        items.map_or_else(
            || "*".to_owned(),
            |items| {
                let names: Vec<&str> = items.iter().map(AsRef::as_ref).collect();
                format!("[{}]", names.join(","))
            },
        )
    }
    format!(
        "models {}; targets {}; hosts {}; priority {}",
        list(restriction.models.as_ref()),
        list(restriction.targets.as_ref()),
        list(restriction.hosts.as_ref()),
        restriction.priority.map_or("inherit", |class| class.as_str()),
    )
}

/// What a principal may use under the active configuration: the ceiling a
/// key held by that principal is narrowed within.
struct PrincipalCeiling {
    /// Aliases the principal is granted for at least one operation.
    models: Vec<hypellm_core::ids::AliasId>,
    /// For each of those aliases, the targets its fleet grants let it be
    /// served by, in alias order.
    alias_targets: Vec<(hypellm_core::ids::AliasId, Vec<TargetId>)>,
    /// Every target in `alias_targets`.
    targets: std::collections::BTreeSet<TargetId>,
    /// The fleet slaves those targets are placed on.
    hosts: std::collections::BTreeSet<hypellm_core::ids::HostId>,
    /// The principal's admission class: its own quota's, else its tenant's,
    /// else `standard` — the order `AdmissionController::class_for` uses.
    class: hypellm_core::admission::PriorityClass,
}

fn principal_ceiling(
    config: &ValidatedConfig,
    principal: &PrincipalId,
    tenant: &TenantId,
) -> PrincipalCeiling {
    let snapshot = &config.snapshot;
    let groups: Vec<hypellm_core::ids::GroupId> = config
        .groups
        .iter()
        .filter(|group| group.tenant == *tenant && group.members.contains(principal))
        .map(|group| group.id.clone())
        .collect();
    let context = RoutingContext {
        principal,
        groups: &groups,
        tenant,
        attempted: &[],
        now_millis: 0,
        key: None,
    };
    let mut ceiling = PrincipalCeiling {
        models: Vec::new(),
        alias_targets: Vec::new(),
        targets: std::collections::BTreeSet::new(),
        hosts: std::collections::BTreeSet::new(),
        class: hypellm_core::admission::PriorityClass::Standard,
    };
    for alias in snapshot.aliases.values() {
        let granted = hypellm_core::canonical::Operation::all()
            .iter()
            .any(|operation| snapshot.authorizes(&context, &alias.id, *operation));
        if !granted {
            continue;
        }
        let targets: Vec<TargetId> = alias
            .permitted_targets
            .iter()
            .filter(|target| snapshot.fleet_access_permits(&context, &alias.id, target))
            .cloned()
            .collect();
        for target in &targets {
            if let Some(host) = snapshot.fleet_placement.get(target) {
                ceiling.hosts.insert(host.clone());
            }
            ceiling.targets.insert(target.clone());
        }
        ceiling.models.push(alias.id.clone());
        ceiling.alias_targets.push((alias.id.clone(), targets));
    }
    let classes = config.admission_plan().classes;
    ceiling.class = classes
        .get(&format!("principal:{principal}"))
        .or_else(|| classes.get(&format!("tenant:{tenant}")))
        .copied()
        .unwrap_or_default();
    ceiling
}

/// Read one allowlist field of a restriction body.
///
/// `null` is "narrow nothing". An array must be non-empty: a list that allows
/// nothing is a key that can do nothing, and the way to say that is to revoke
/// it. Entries the router does not recognise are refused by position, never
/// echoed — an unrecognised value is as likely a pasted secret as a typo.
fn restriction_list<T: Ord>(
    body: &Value,
    field: &str,
    parse: impl Fn(&str) -> Option<T>,
) -> Result<Option<std::collections::BTreeSet<T>>, ApiError> {
    let invalid = |detail: String| ApiError::new(ApiErrorCode::ValidationFailed, detail);
    match body.get(field) {
        None => Err(ApiError::new(
            ApiErrorCode::InvalidRequest,
            format!(
                "a restriction change requires '{field}': a list, or null to narrow nothing"
            ),
        )),
        Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => {
            if items.is_empty() {
                return Err(invalid(format!(
                    "'{field}' is empty, which would allow nothing; to stop a key working,                      revoke it"
                )));
            }
            if items.len() > hypellm_core::key_restriction::MAX_RESTRICTION_ENTRIES {
                return Err(invalid(format!(
                    "'{field}' may hold at most {} entries",
                    hypellm_core::key_restriction::MAX_RESTRICTION_ENTRIES
                )));
            }
            let mut set = std::collections::BTreeSet::new();
            for (index, item) in items.iter().enumerate() {
                let parsed = item.as_str().and_then(&parse).ok_or_else(|| {
                    invalid(format!("'{field}' entry {index} is not a valid identifier"))
                })?;
                set.insert(parsed);
            }
            Ok(Some(set))
        }
        Some(_) => Err(invalid(format!("'{field}' must be a list or null"))),
    }
}

fn suffix(path: &str, prefix: &str) -> Result<String, ApiError> {
    let rest = path
        .strip_prefix(prefix)
        .ok_or_else(|| ApiError::new(ApiErrorCode::NotFound, "no such endpoint"))?;
    if rest.is_empty() || rest.contains('/') || rest.len() > 256 {
        return Err(ApiError::new(ApiErrorCode::NotFound, "no such endpoint"));
    }
    Ok(rest.to_owned())
}

fn query_params(query: Option<&str>) -> Vec<(String, String)> {
    let Some(query) = query else {
        return Vec::new();
    };
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(k, v)| (k.to_owned(), percent_decode(v)))
        .collect()
}

fn param(params: &[(String, String)], name: &str) -> Option<String> {
    params
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.clone())
}

/// Decode one `%XX` escape.
///
/// The pair is decoded from bytes rather than from a `str` sub-slice: a
/// two-byte window of a UTF-8 string is not necessarily a character boundary
/// (`%€` puts one in the middle of a three-byte character), and slicing a
/// `str` there panics. Any window that is not two valid hexadecimal ASCII
/// digits — including one that is not valid UTF-8 at all — yields `None`, and
/// the caller then treats the `%` as a literal byte.
/// Two hexadecimal digits, and nothing else.
///
/// `u8::from_str_radix` accepts a leading sign, so `%+1` decoded to `0x01` —
/// a filter value that decoded differently here from anywhere else it might
/// be compared. RFC 3986 section 2.1 says exactly two hex digits.
fn percent_pair(pair: &[u8]) -> Option<u8> {
    let [high, low] = pair else {
        return None;
    };
    let digit = |byte: u8| char::from(byte).to_digit(16).and_then(|d| u8::try_from(d).ok());
    Some(digit(*high)? * 16 + digit(*low)?)
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&byte) = bytes.get(i) {
        match byte {
            b'%' => match bytes.get(i + 1..i + 3).and_then(percent_pair) {
                Some(decoded) => {
                    out.push(decoded);
                    i += 3;
                }
                None => {
                    out.push(byte);
                    i += 1;
                }
            },
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Every record of the active configuration, for the dashboard's forms.
///
/// `local_user` records are left out: they carry password verifiers, and a
/// screen that edits hosts has no use for them. The full canonical text above
/// is still there for a policy editor, as it always was.
fn active_records(canonical: &str) -> Value {
    let Ok(document) = hypellm_config::parse(canonical, &hypellm_config::ParseLimits::DEFAULT)
    else {
        return Value::Array(Vec::new());
    };
    Value::Array(
        document
            .records
            .iter()
            .filter(|r| r.kind != "local_user")
            .map(|r| {
                let mut fields = Object::new();
                for (k, v) in &r.fields {
                    fields.push(k.as_str(), Value::from(v.as_str()));
                }
                let mut record = Object::new();
                record.push("kind", Value::from(r.kind.as_str()));
                record.push("fields", Value::Object(fields));
                Value::Object(record)
            })
            .collect(),
    )
}

/// Validation errors in the shape `:validate` answers with.
fn config_errors(errors: &[hypellm_config::ConfigError]) -> Value {
    Value::Array(
        errors
            .iter()
            .map(|error| {
                let mut object = Object::new();
                object.push("code", Value::from(error.code));
                object.push("message", Value::from(error.message.as_str()));
                object.push("line", Value::from(u64::from(error.position.line)));
                object.push("column", Value::from(u64::from(error.position.column)));
                Value::Object(object)
            })
            .collect(),
    )
}

/// One `{"op", "kind", "id"|"scope", "fields"}` object.
fn parse_edit(item: &Value) -> Result<hypellm_config::edit::Edit, String> {
    use hypellm_config::edit::{Edit, Identity};
    let op = item.get("op").and_then(Value::as_str).ok_or("'op' is required")?;
    let kind = item
        .get("kind")
        .and_then(Value::as_str)
        .ok_or("'kind' is required")?
        .to_owned();
    let identity = match (
        item.get("id").and_then(Value::as_str),
        item.get("scope").and_then(Value::as_str),
    ) {
        (Some(id), None) => Identity::Id(id.to_owned()),
        (None, Some(scope)) => Identity::Scope(scope.to_owned()),
        (None, None) => Identity::Singleton,
        (Some(_), Some(_)) => return Err("give 'id' or 'scope', not both".to_owned()),
    };
    match op {
        "remove" => Ok(Edit::Remove { kind, identity }),
        "set" => {
            let mut fields = Vec::new();
            if let Some(object) = item.get("fields") {
                let object = object.as_object().ok_or("'fields' must be an object")?;
                for (name, value) in object.iter() {
                    fields.push((name.to_owned(), field_text(name, value)?));
                }
            }
            Ok(Edit::Set { kind, identity, fields })
        }
        other => Err(format!("unknown op '{}'; expected set or remove", echo(other))),
    }
}

/// A JSON field value as configuration text. `null` removes the field.
fn field_text(name: &str, value: &Value) -> Result<Option<String>, String> {
    let item_text = |v: &Value| -> Result<String, String> {
        match v {
            Value::String(s) if !s.contains(',') => Ok(s.clone()),
            Value::String(_) => Err(format!("an item of '{}' may not contain a comma", echo(name))),
            _ => Err(format!("items of '{}' must be strings", echo(name))),
        }
    };
    match value {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s.clone())),
        Value::Bool(b) => Ok(Some(b.to_string())),
        Value::Number(n) => n
            .as_i64()
            .map(|i| Some(i.to_string()))
            .ok_or_else(|| format!("'{}' must be an integer", echo(name))),
        Value::Array(items) => {
            let parts: Result<Vec<String>, String> = items.iter().map(item_text).collect();
            Ok(Some(parts?.join(",")))
        }
        Value::Object(_) => Err(format!("'{}' may not be an object", echo(name))),
    }
}

fn peer_text(peer: Option<IpAddr>) -> String {
    peer.map_or_else(|| "unknown".to_owned(), |addr| addr.to_string())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_password_throttle_bounds_concurrent_verifications() {
        // Not reachable from the HTTP suite, which is single-threaded: it takes
        // two live permits to observe the bound at all. What it protects is the
        // CPU — a PBKDF2 verification is ~100 ms of work, and this endpoint
        // runs before any session, so without a ceiling an unauthenticated
        // caller owns every core the process has (specification 3.2).
        use super::{MAX_CONCURRENT_PASSWORD_CHECKS, PasswordThrottle};

        let throttle = PasswordThrottle::new();
        let held: Vec<_> = (0..MAX_CONCURRENT_PASSWORD_CHECKS)
            .map(|n| {
                throttle
                    .enter()
                    .unwrap_or_else(|| panic!("permit {n} must be available"))
            })
            .collect();
        assert!(
            throttle.enter().is_none(),
            "the bound must refuse the next verification, not queue it"
        );

        // Released on drop, on every path out of the handler including the
        // error ones. A permit that leaked would make the endpoint answer 429
        // for the rest of the process's life.
        drop(held);
        assert!(
            throttle.enter().is_some(),
            "permits must be returned when the verification ends"
        );
    }

    #[test]
    fn the_password_throttle_locks_and_releases_one_account_at_a_time() {
        use super::{
            MAX_PASSWORD_FAILURES, PASSWORD_LOCKOUT_WINDOW_MILLIS, PasswordThrottle,
        };

        let throttle = PasswordThrottle::new();
        assert!(!throttle.locked("admin", 0));

        for _ in 0..MAX_PASSWORD_FAILURES {
            throttle.record_failure("admin", 0);
        }
        assert!(throttle.locked("admin", 0));
        assert!(
            !throttle.locked("someone-else", 0),
            "the counter is per account, not global"
        );

        // The window is a window, not a permanent state: five typos must not
        // cost the management plane until a restart.
        assert!(!throttle.locked("admin", PASSWORD_LOCKOUT_WINDOW_MILLIS));

        // And a fresh window starts empty rather than resuming at five.
        throttle.record_failure("admin", PASSWORD_LOCKOUT_WINDOW_MILLIS);
        assert!(!throttle.locked("admin", PASSWORD_LOCKOUT_WINDOW_MILLIS));
    }

    #[test]
    fn the_anonymous_audit_budget_bounds_records_and_reports_what_it_dropped() {
        use super::{
            ANONYMOUS_AUDIT_WINDOW_MILLIS, AnonymousAuditBudget,
            MAX_ANONYMOUS_AUDITS_PER_WINDOW,
        };

        let budget = AnonymousAuditBudget::new();

        // The first failures in a window are recorded individually, so an
        // operator debugging their own sign-in sees their own attempts.
        for n in 0..MAX_ANONYMOUS_AUDITS_PER_WINDOW {
            let (record, rolled) = budget.admit(1_000);
            assert!(record, "attempt {n} in the first window was suppressed");
            assert_eq!(rolled, None);
        }

        // Past the budget, nothing more becomes durable.
        for _ in 0..10_000 {
            let (record, rolled) = budget.admit(1_000);
            assert!(!record, "the budget did not bound the window");
            assert_eq!(rolled, None);
        }

        // The next window reports what the last one dropped, exactly once.
        let later = 1_000 + ANONYMOUS_AUDIT_WINDOW_MILLIS;
        let (record, rolled) = budget.admit(later);
        assert!(record, "the new window must start recording again");
        assert_eq!(
            rolled,
            Some(10_000),
            "the summary must say how many were suppressed"
        );

        // And only once: a second call in the same window must not repeat it,
        // or the audit trail overstates what happened.
        let (_, rolled_again) = budget.admit(later);
        assert_eq!(rolled_again, None);
    }

    #[test]
    fn a_window_with_nothing_suppressed_writes_no_summary() {
        use super::{ANONYMOUS_AUDIT_WINDOW_MILLIS, AnonymousAuditBudget};

        // The ordinary case — a few failed sign-ins over a quiet week — must
        // not add a record saying nothing happened. An audit trail padded with
        // empty summaries is one people stop reading.
        let budget = AnonymousAuditBudget::new();
        assert_eq!(budget.admit(1_000), (true, None));
        assert_eq!(
            budget.admit(1_000 + ANONYMOUS_AUDIT_WINDOW_MILLIS),
            (true, None)
        );
    }

    #[test]
    fn a_sustained_flood_cannot_wrap_the_suppressed_count() {
        use super::{
            ANONYMOUS_AUDIT_WINDOW_MILLIS, AnonymousAuditBudget,
            MAX_ANONYMOUS_AUDITS_PER_WINDOW,
        };

        // Saturating rather than wrapping: a count that wrapped would report a
        // handful of suppressed attempts during the largest flood, which is
        // worse than no number at all.
        let budget = AnonymousAuditBudget::new();
        for _ in 0..MAX_ANONYMOUS_AUDITS_PER_WINDOW {
            let _ = budget.admit(1_000);
        }
        budget
            .suppressed
            .store(u32::MAX - 1, std::sync::atomic::Ordering::SeqCst);
        for _ in 0..100 {
            let _ = budget.admit(1_000);
        }
        let (_, rolled) = budget.admit(1_000 + ANONYMOUS_AUDIT_WINDOW_MILLIS);
        assert_eq!(rolled, Some(u32::MAX));
    }

    #[test]
    fn a_rotation_interval_is_only_overdue_once_a_rotation_is_known() {
        use super::is_rotation_overdue;
        const DAY: u64 = 24 * 60 * 60 * 1000;

        // Inside the window.
        assert!(!is_rotation_overdue(Some(0), 30, 29 * DAY));
        // Past it.
        assert!(is_rotation_overdue(Some(0), 30, 31 * DAY));

        // Zero means "no rotation policy", not "overdue immediately".
        assert!(!is_rotation_overdue(Some(0), 0, 10_000 * DAY));

        // No recorded rotation is *not* overdue. The audit chain is bounded and
        // starts whenever this deployment began recording, so "never rotated"
        // and "rotated before the window this router can see" are
        // indistinguishable — and marking every credential overdue on the first
        // read would train an operator to ignore the field.
        assert!(!is_rotation_overdue(None, 30, 10_000 * DAY));
    }


    use super::{echo, percent_decode, query_params};

    #[test]
    fn an_echoed_value_keeps_a_typo_and_loses_a_secret() {
        // The point of echoing at all: a genuine mistake comes back readable.
        assert_eq!(echo("inferance"), "inferance");
        assert_eq!(echo("draning"), "draning");

        // The point of bounding it: a mis-pasted key does not. Found by the
        // management-API fuzz target, which planted a secret in the body and
        // read it back out of a 400 response verbatim.
        let secret = "sk-live-0123456789abcdef0123456789abcdef0123456789";
        let echoed = echo(secret);
        assert!(!echoed.contains("0123456789abcdef0123456789abcdef"));
        assert!(echoed.ends_with('…'), "truncation must be visible: {echoed}");
        assert!(echoed.chars().count() <= 33);

        // And it cannot carry structure into the message it lands in.
        for hostile in ["a\"b", "a\nb", "a\u{7}b", "{\"x\":1}"] {
            let echoed = echo(hostile);
            assert!(!echoed.contains('"'));
            assert!(!echoed.contains('\n'));
            assert!(!echoed.contains('{'));
        }
    }

    #[test]
    fn percent_decode_handles_a_multi_byte_char_after_the_escape() {
        // The regression this locks in: the decoder used to slice the `str`
        // over a two-byte window after only checking the byte length, so a
        // multi-byte character straight after `%` put the slice end inside a
        // character and panicked. Decoding the window as bytes cannot.
        assert_eq!(percent_decode("%\u{20ac}"), "%\u{20ac}");
        assert_eq!(percent_decode("a%\u{20ac}b"), "a%\u{20ac}b");
        assert_eq!(percent_decode("%\u{e9}"), "%\u{e9}");
        // A truncated escape at the very end of the input.
        assert_eq!(percent_decode("%"), "%");
        assert_eq!(percent_decode("%4"), "%4");
    }

    use super::{AuditScan, scan_audit};
    use crate::response::ApiError;
    use wire_json::Value;

    /// A chain of `len` records, sequences 1..=len, fetched newest first in
    /// batches of `batch`, as `Store::audit_records` does.
    fn chain(len: u64, batch: usize) -> impl FnMut(Option<u64>) -> Result<Vec<(u64, bool)>, ApiError> {
        move |before| {
            let top = before.map_or(len, |b| b.saturating_sub(1));
            Ok((1..=top).rev().take(batch).map(|s| (s, s % 7 == 0)).collect())
        }
    }

    fn keep_marked(sequence: u64, marked: &bool) -> Option<Value> {
        marked.then(|| Value::from(sequence))
    }

    #[test]
    fn an_audit_scan_that_runs_out_of_budget_says_more_remain_and_resumes() {
        // Two batches of four per request; only every seventh record matches.
        // The first request examines 8 records, finds one, and must hand back
        // a cursor rather than claim the history is complete.
        let bounds = AuditScan { batch: 4, max_batches: 2, limit: 3 };
        let mut seen = Vec::new();
        let mut cursor = None;
        let mut requests = 0;
        loop {
            requests += 1;
            let (rows, next) = scan_audit(chain(40, 4), cursor, bounds, keep_marked).unwrap();
            seen.extend(rows.iter().filter_map(Value::as_u64));
            if requests == 1 {
                assert_eq!(seen, vec![35], "the first request examines 40..=33");
                assert_eq!(next, Some(33), "and must say where it stopped");
            }
            match next {
                Some(c) => cursor = Some(c),
                None => break,
            }
            assert!(requests < 20);
        }
        assert_eq!(seen, vec![35, 28, 21, 14, 7], "every match, once, newest first");
    }

    #[test]
    fn an_audit_page_filled_mid_batch_resumes_after_its_last_row() {
        // One batch holds all 40 records; a page of 2 fills at 28. The next
        // page must start below 28, not below the end of the batch.
        let bounds = AuditScan { batch: 500, max_batches: 20, limit: 2 };
        let (rows, next) = scan_audit(chain(40, 500), None, bounds, keep_marked).unwrap();
        assert_eq!(rows.iter().filter_map(Value::as_u64).collect::<Vec<_>>(), vec![35, 28]);
        assert_eq!(next, Some(28));
        let (rows, next) = scan_audit(chain(40, 500), next, bounds, keep_marked).unwrap();
        assert_eq!(rows.iter().filter_map(Value::as_u64).collect::<Vec<_>>(), vec![21, 14]);
        let (rows, next) = scan_audit(chain(40, 500), next, bounds, keep_marked).unwrap();
        assert_eq!(rows.iter().filter_map(Value::as_u64).collect::<Vec<_>>(), vec![7]);
        assert_eq!(next, None, "the short batch was the chain's end");
    }

    #[test]
    fn percent_decode_still_decodes_ordinary_escapes() {
        assert_eq!(percent_decode("a%2Fb"), "a/b");
        assert_eq!(percent_decode("a%2fb"), "a/b");
        assert_eq!(percent_decode("a+b"), "a b");
        assert_eq!(percent_decode("plain"), "plain");
        assert_eq!(percent_decode(""), "");
        // Not hexadecimal: the `%` stays literal and decoding resumes after it.
        assert_eq!(percent_decode("%zz"), "%zz");
        // A sign is not a hex digit. `u8::from_str_radix` accepts a leading
        // `+`, which once decoded this to 0x01; the `%` now stays literal and
        // the `+` is then a space, as it would be anywhere else.
        assert_eq!(percent_decode("%+1"), "% 1");
        assert_eq!(percent_decode("%-1"), "%-1");
    }

    #[test]
    fn query_params_decodes_values_only() {
        let params = query_params(Some("a=1%2F2&b=x+y&c=%\u{20ac}"));
        assert_eq!(
            params,
            vec![
                ("a".to_owned(), "1/2".to_owned()),
                ("b".to_owned(), "x y".to_owned()),
                ("c".to_owned(), "%\u{20ac}".to_owned()),
            ]
        );
        assert!(query_params(None).is_empty());
    }
}
