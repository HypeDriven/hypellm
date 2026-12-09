//! The inference listener's request routing.
//!
//! Specification 8 fixes the endpoint set:
//!
//! | Endpoint | Requirement |
//! |---|---|
//! | `POST /v1/chat/completions` | MUST |
//! | `POST /v1/responses` | MUST for new integrations |
//! | `POST /v1/embeddings` | SHOULD |
//! | `GET /v1/models` | MUST, authorized aliases only |
//! | `GET /v1/model-availability` | Native extension, cached status for the same aliases |
//! | `POST /v1/messages` | SHOULD, Anthropic profile |
//! | `GET /health/live`, `/health/ready` | MUST, no sensitive provider detail |
//! | `POST /v1/tokenize` | MAY |
//!
//! Paths are matched **exactly**, against the undecoded path. There is no
//! prefix matching and no normalisation step, because a router that decodes
//! `%2f` before matching can be walked into an endpoint the caller did not
//! name.

use hypellm_auth::{Principal, Scope, apikey};
use hypellm_core::canonical::{CanonicalRequest, ClientProtocol, Operation};
use hypellm_core::error::{ErrorCode, RouterError};
use hypellm_core::event::{CanonicalEvent, FinishReason};
use hypellm_core::health::{BreakerState, HealthRegistry, ProbeState};
use hypellm_core::ids::{GroupId, RequestId};
use hypellm_core::policy::RoutingContext;
use hypellm_core::target::{AdminState, Target};
use hypellm_core::time::{Clock, Deadline};
use hypellm_crypto::random;
use hypellm_fleet::state::FleetSnapshot;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use wire_http1::{Method, RequestHead, ResponseBuilder};
use wire_json::{Limits as JsonLimits, Object, Value};

use crate::dispatch::{AccumulatingSink, EventSink, SinkClosed, WaitStatus};
use crate::pipeline;
use crate::protocol::{ParseContext, anthropic, openai, rerank};
use crate::server::{ClientWriter, Disposition, Handler};
use crate::state::RouterState;

/// Wall-clock time as whole seconds since the Unix epoch.
///
/// The OpenAI-shaped `created` field is expressed in seconds while the clock
/// reports milliseconds; discarding the sub-second part is the conversion, not
/// a loss of precision that matters to the wire format.
#[allow(
    clippy::integer_division,
    reason = "milliseconds to whole seconds is the intended truncation"
)]
pub(crate) fn wall_seconds(clock: &dyn Clock) -> u64 {
    clock.wall_millis() / 1000
}

// Leave the normal execution allowance after a machine has recovered. Applied
// once at HTTP admission; pipeline callers' explicit deadlines stay unchanged.
/// How long a job may take, queueing included: the larger of the job
/// retention and the ordinary request deadline.
fn job_patience(config: &hypellm_config::ValidatedConfig) -> Duration {
    Duration::from_millis(
        config
            .settings
            .job_retention_ms
            .max(config.settings.default_deadline_ms),
    )
}

/// Whether the client asked for `Prefer: respond-async` (RFC 7240). The
/// header may list several preferences, each possibly with parameters.
fn prefers_async(head: &RequestHead) -> bool {
    head.headers.get("prefer").is_some_and(|value| {
        value.split(',').any(|preference| {
            preference
                .split(';')
                .next()
                .is_some_and(|token| token.trim().eq_ignore_ascii_case("respond-async"))
        })
    })
}

/// The delegated end-user token a caller sent for the LoRA serving gate.
///
/// Carried to the gate and nowhere else: adapters build upstream headers from
/// nothing, so no client header is ever forwarded, and the token is never
/// logged. Refused when repeated, because two tokens would leave it to the
/// router to pick whose authority a request carries, and when larger than the
/// gate accepts, so an oversized one fails here rather than as a gate outage.
fn delegation(head: &RequestHead) -> Result<hypellm_core::canonical::Delegation, RouterError> {
    const HEADER: &str = "x-sg-on-behalf-of";
    match head.headers.count(HEADER) {
        0 => Ok(hypellm_core::canonical::Delegation::default()),
        1 => {
            let token = head.headers.get(HEADER).unwrap_or_default().trim();
            if token.len() > hypellm_net::lora_gate::MAX_TOKEN_BYTES {
                return Err(RouterError::invalid_request(&format!(
                    "X-SG-On-Behalf-Of is longer than {} bytes",
                    hypellm_net::lora_gate::MAX_TOKEN_BYTES
                )));
            }
            Ok(hypellm_core::canonical::Delegation::new(token.as_bytes().to_vec()))
        }
        _ => Err(RouterError::invalid_request(
            "X-SG-On-Behalf-Of may be sent at most once",
        )),
    }
}

/// Route a retired alias name (`alias … formerly=`) as the alias that
/// replaced it. Done once, straight after parsing, so authorization, routing,
/// usage and logs all see the current name and never the retired one.
fn redirect_alias(config: &hypellm_config::ValidatedConfig, request: &mut CanonicalRequest) {
    if let Some(current) = config.alias_redirects.get(&request.requested_model) {
        request.requested_model = current.clone();
    }
}

fn allow_recovery(config: &hypellm_config::ValidatedConfig, request: &mut CanonicalRequest) {
    let wait =
        u64::try_from(pipeline::recovery_budget(config, request).as_millis()).unwrap_or(u64::MAX);
    request.limits.deadline =
        Deadline::at(request.limits.deadline.as_millis().saturating_add(wait));
}

/// The inference listener.
#[derive(Debug)]
pub struct InferenceHandler {
    state: Arc<RouterState>,
}

impl InferenceHandler {
    /// Create a handler over shared state.
    #[must_use]
    pub const fn new(state: Arc<RouterState>) -> Self {
        Self { state }
    }
}

impl Handler for InferenceHandler {
    fn handle(
        &self,
        head: &RequestHead,
        body: &[u8],
        writer: &mut ClientWriter,
    ) -> io::Result<Disposition> {
        let started = self.state.clock.now_millis();

        // Health comes first: it must answer even when the configuration is
        // broken or every provider is down.
        //
        // Metrics are deliberately *not* here. Specification 17's exposition
        // lists target identifiers, queue depths, breaker states, auth failure
        // counts, and the active configuration version — an operational map of
        // the deployment, and specification 3 separates the data path from the
        // management path precisely so that an inference caller cannot read it.
        // The exposition lives on the management listener, and on the
        // dedicated `metrics_listen` address when one is configured.
        match (&head.method, head.path.as_str()) {
            (Method::Get, "/health/live") => return liveness(writer),
            (Method::Get, "/health/ready") => return readiness(&self.state, writer),
            _ => {}
        }

        // Specification 17 requires request ids for correlation: the decision
        // trace, the audit record, and `X-Request-Id` all key on this. Falling
        // back to zero — which is what this did — assigns every request the
        // same id, so correlation collapses and nothing says so.
        //
        // Fails closed instead. Every other consumer of entropy already does:
        // session tokens, API key secrets, and OIDC state all refuse rather
        // than weaken, so a router that cannot read entropy is already unable
        // to authenticate anyone. Serving inference with unusable identity
        // would be the one path that pretended otherwise.
        let Ok(value) = random::u128_value() else {
            self.state.telemetry.log(
                &hypellm_telemetry::Event::critical("router.entropy_unavailable").str_field(
                    hypellm_telemetry::Field::Detail,
                    "no request identifier could be generated; refusing rather than \
                     serving requests that cannot be correlated",
                ),
            );
            self.state.telemetry.count(
                hypellm_telemetry::names::ENTROPY_FAILURES,
                "Requests refused because no entropy was available.",
                &hypellm_telemetry::Labels::one(
                    hypellm_telemetry::LabelName::Listener,
                    "inference",
                ),
            );
            return respond_error(
                writer,
                &RouterError::new(
                    ErrorCode::InternalFault,
                    "the router cannot generate a request identifier",
                ),
                None,
                protocol_for(&head.path),
            );
        };
        let request_id = RequestId::from_u128(value);

        // `Peer::ip()` is `None` for a Unix socket, so a key carrying a source
        // restriction fails closed over one: the restriction cannot be
        // evaluated, so it is not satisfied. A key pinned to a network must not
        // become unrestricted by arriving through a different transport.
        let principal = match authenticate(&self.state, head, writer.peer().ip()) {
            Ok(principal) => principal,
            Err(error) => {
                return respond_error(writer, &error, Some(request_id), protocol_for(&head.path));
            }
        };

        match (&head.method, head.path.as_str()) {
            (Method::Get, "/v1/models") => {
                list_models(&self.state, &principal, writer, ModelList::Catalog)
            }
            (Method::Get, "/v1/model-availability") => {
                list_models(&self.state, &principal, writer, ModelList::Availability)
            }
            (Method::Post, "/v1/chat/completions") => self.inference(
                head,
                body,
                writer,
                &principal,
                request_id,
                Operation::Chat,
                started,
            ),
            (Method::Post, "/v1/responses") => self.inference(
                head,
                body,
                writer,
                &principal,
                request_id,
                Operation::Responses,
                started,
            ),
            (Method::Post, "/v1/embeddings") => self.inference(
                head,
                body,
                writer,
                &principal,
                request_id,
                Operation::Embeddings,
                started,
            ),
            (Method::Post, "/v1/messages") => self.inference(
                head,
                body,
                writer,
                &principal,
                request_id,
                Operation::Chat,
                started,
            ),
            (Method::Post, "/v1/rerank") => self.inference(
                head,
                body,
                writer,
                &principal,
                request_id,
                Operation::Rerank,
                started,
            ),
            (Method::Post, "/v1/tokenize") => self.inference(
                head,
                body,
                writer,
                &principal,
                request_id,
                Operation::Tokenize,
                started,
            ),
            (Method::Post, "/v1/jobs") => {
                self.submit_job(head, body, writer, &principal, request_id, started)
            }
            (Method::Get, "/v1/jobs") => self.list_jobs(writer, &principal, request_id),
            (_, path) if path.starts_with("/v1/jobs/") => {
                self.job_endpoint(&head.method, path, writer, &principal, request_id)
            }
            (Method::Options, _) => no_content(writer),
            (_, path) if is_known_path(path) => {
                let error = RouterError::new(
                    ErrorCode::InvalidRequest,
                    "the method is not allowed for this endpoint",
                );
                respond_error(writer, &error, Some(request_id), protocol_for(path))
            }
            (_, path) => {
                let error = RouterError::new(ErrorCode::InvalidRequest, "no such endpoint");
                respond_error(writer, &error, Some(request_id), protocol_for(path))
            }
        }
    }
}

impl InferenceHandler {
    #[allow(clippy::too_many_arguments, reason = "one handler entry point")]
    fn inference(
        &self,
        head: &RequestHead,
        body: &[u8],
        writer: &mut ClientWriter,
        principal: &Principal,
        request_id: RequestId,
        operation: Operation,
        started: u64,
    ) -> io::Result<Disposition> {
        let state = &self.state;
        let config = state.config();
        let protocol = protocol_for(&head.path);

        // The scope check happens before parsing, so an unauthorized caller
        // never has their body examined.
        let scope = Scope::for_operation(operation);
        if !principal.has_scope(scope) {
            let error = RouterError::new(
                ErrorCode::Forbidden,
                "the credential is not permitted to perform this operation",
            );
            return respond_error(writer, &error, Some(request_id), protocol);
        }

        let deadline = Deadline::after(
            state.clock.as_ref(),
            Duration::from_millis(config.settings.default_deadline_ms),
        );
        // Residency and the cost ceiling are compliance constraints, so they
        // come from the tenant record rather than from the request body. Before
        // this, both were hardcoded to `None` in every parser, which left the
        // residency and cost-ceiling filters of specification 6.2 unable to
        // exclude anything at all — a target in the wrong region was eligible
        // for an EU tenant.
        let tenant_config = config.tenants.get(&principal.tenant);

        let context = ParseContext {
            request_id,
            tenant: principal.tenant.clone(),
            principal: principal.id.clone(),
            deadline,
            // Hints are an operator-granted capability; a plain inference key
            // does not carry it (specification 5.1).
            hints_permitted: principal
                .permissions()
                .has(hypellm_core::rbac::Permission::OperateTargets),
            residency: tenant_config.and_then(|t| t.residency.clone()),
            max_cost_class: tenant_config.and_then(|t| t.max_cost_class),
            min_quality_class: tenant_config.and_then(|t| t.min_quality_class),
            document_limits: crate::protocol::DocumentLimits {
                max_documents: config.settings.max_documents_per_request,
                max_document_bytes: config.settings.max_document_bytes,
                max_inline_bytes: config.settings.max_inline_document_bytes,
            },
        };

        let limits = JsonLimits::DEFAULT
            .with_max_input_bytes(usize::try_from(config.settings.max_body_bytes).unwrap_or(usize::MAX));

        let parsed = match protocol {
            ClientProtocol::AnthropicMessages => {
                anthropic::parse_messages_request(body, &context, &limits)
            }
            ClientProtocol::OpenAiEmbeddings => {
                openai::parse_embeddings_request(body, &context, &limits)
            }
            ClientProtocol::OpenAiResponses => {
                openai::parse_responses_request(body, &context, &limits)
            }
            ClientProtocol::Rerank => rerank::parse_rerank_request(body, &context, &limits),
            _ => openai::parse_chat_request(body, &context, &limits),
        };

        let recovery_wait = head
            .headers
            .get("x-hypellm-recovery-wait")
            .is_none_or(|value| value.trim() != "0");
        let mut request = match parsed {
            Ok(mut request) => {
                request.operation = operation;
                redirect_alias(&config, &mut request);
                if recovery_wait {
                    allow_recovery(&config, &mut request);
                }
                request
            }
            Err(error) => return respond_error(writer, &error, Some(request_id), protocol),
        };
        match delegation(head) {
            Ok(token) => request.delegation = token,
            Err(error) => return respond_error(writer, &error, Some(request_id), protocol),
        }

        // After parsing, before routing: the count and size bounds are a
        // property of the request rather than of the dialect it arrived in, so
        // they are checked once here instead of in each parser.
        if let Err(error) =
            crate::protocol::enforce_document_limits(&request, &context.document_limits)
        {
            return respond_error(writer, &error, Some(request_id), protocol);
        }

        // `Prefer: respond-async` (RFC 7240) turns a buffered chat completion
        // into a job: the caller gets `202` and the job's `Location` at once,
        // rather than holding a connection through a long admission queue. A
        // preference, so a router without jobs, a stream, or another dialect
        // answers synchronously as before.
        if protocol == ClientProtocol::OpenAiChat
            && !request.stream.enabled
            && prefers_async(head)
            && let Some(jobs) = state.jobs()
        {
            request.limits.deadline = Deadline::after(state.clock.as_ref(), job_patience(&config));
            if recovery_wait {
                allow_recovery(&config, &mut request);
            }
            return self.accept_job(
                writer, principal, request_id, protocol, &config, jobs, request, None, true,
            );
        }

        if request.stream.enabled {
            // Opt-in, because honouring it can change how a failure is
            // delivered: see `StreamSink::wait_status`.
            let report_status = head
                .headers
                .get("x-hypellm-status")
                .is_some_and(|value| value.trim() == "1");
            self.stream(&request, principal, writer, started, recovery_wait, report_status)
        } else {
            // Read from the body rather than carried on the canonical request:
            // neither `top_n` nor `return_documents` is a routing input, and a
            // field that reached the router core could eventually influence a
            // decision. They only shape what is printed.
            let render = if request.protocol == ClientProtocol::Rerank {
                rerank::RenderOptions::from_body(body, &limits)
            } else {
                rerank::RenderOptions::default()
            };
            self.buffered(&request, principal, writer, started, recovery_wait, render)
        }
    }

    // -- Jobs (specification-extension 11) ---------------------------------

    /// `POST /v1/jobs` — accept long-running work and release the connection.
    ///
    /// The body is an ordinary chat request. What makes it a job is the
    /// endpoint, not a different dialect: a caller that wants the same
    /// generation synchronously posts the same body to
    /// `/v1/chat/completions`, and gets the same answer by holding the socket.
    fn submit_job(
        &self,
        head: &RequestHead,
        body: &[u8],
        writer: &mut ClientWriter,
        principal: &Principal,
        request_id: RequestId,
        _started: u64,
    ) -> io::Result<Disposition> {
        let state = &self.state;
        let protocol = ClientProtocol::OpenAiChat;

        let Some(jobs) = state.jobs() else {
            let error = RouterError::new(
                ErrorCode::InvalidRequest,
                "this router does not run jobs; set `settings job_workers`",
            );
            return respond_error(writer, &error, Some(request_id), protocol);
        };

        // The same scope an interactive generation needs. A job is not a
        // separate privilege — it is the same work, waited for differently.
        if !principal.has_scope(Scope::Inference) {
            let error = RouterError::new(
                ErrorCode::Forbidden,
                "the credential is not permitted to perform this operation",
            );
            return respond_error(writer, &error, Some(request_id), protocol);
        }

        let config = state.config();
        let tenant_config = config.tenants.get(&principal.tenant);
        // A job's patience is what makes an eviction- or fetch-requiring target
        // legitimately eligible (specification-extension 7.3): the caller is
        // not holding a socket, so minutes are affordable. It is still a
        // configured ceiling rather than a caller's number.
        let patience = job_patience(&config);
        let context = ParseContext {
            request_id,
            tenant: principal.tenant.clone(),
            principal: principal.id.clone(),
            deadline: Deadline::after(state.clock.as_ref(), patience),
            hints_permitted: principal
                .permissions()
                .has(hypellm_core::rbac::Permission::OperateTargets),
            residency: tenant_config.and_then(|t| t.residency.clone()),
            max_cost_class: tenant_config.and_then(|t| t.max_cost_class),
            min_quality_class: tenant_config.and_then(|t| t.min_quality_class),
            document_limits: crate::protocol::DocumentLimits {
                max_documents: config.settings.max_documents_per_request,
                max_document_bytes: config.settings.max_document_bytes,
                max_inline_bytes: config.settings.max_inline_document_bytes,
            },
        };
        let limits = JsonLimits::DEFAULT.with_max_input_bytes(
            usize::try_from(config.settings.max_body_bytes).unwrap_or(usize::MAX),
        );

        // A body naming a `verb` is an artifact job for a shim (orchestration
        // §11.5); any other is a chat job, as it always was.
        let parsed = wire_json::parse(body, &limits).ok();
        let artifact = match parsed.as_ref().filter(|v| crate::protocol::job::is_artifact_body(v)) {
            None => None,
            Some(value) => match crate::protocol::job::parse_artifact_request(value, &context) {
                Ok(parsed) => Some(parsed),
                Err(error) => return respond_error(writer, &error, Some(request_id), protocol),
            },
        };
        if let Some((mut request, spec, asked)) = artifact {
            redirect_alias(&config, &mut request);
            if !jobs.runs_artifacts() {
                let error = RouterError::new(
                    ErrorCode::InvalidRequest,
                    "this router does not run artifact jobs",
                );
                return respond_error(writer, &error, Some(request_id), protocol);
            }
            // Refused here only when the caller can already see the alias:
            // for one they cannot, "it serves another verb" would confirm it
            // exists, so routing answers `model_not_found` as for any other.
            let restriction = crate::pipeline::key_restriction(state, principal.key_id.as_ref());
            let attempted = Vec::new();
            let routing = hypellm_core::policy::RoutingContext {
                principal: &principal.id,
                groups: &principal.groups,
                tenant: &principal.tenant,
                attempted: &attempted,
                now_millis: 0,
                key: restriction.as_ref(),
            };
            if let Some(alias) = config
                .snapshot
                .servable_aliases(&routing, Operation::Job)
                .into_iter()
                .find(|alias| alias.id == request.requested_model)
            {
                if alias.capability != Some(spec.verb) {
                    let error = RouterError::invalid_request(&format!(
                        "this model does not serve {}",
                        spec.verb.as_str()
                    ))
                    .with_param("verb");
                    return respond_error(writer, &error, Some(request_id), protocol);
                }
            }
            let mut request = request;
            allow_recovery(&config, &mut request);
            if let Some(asked) = asked {
                // The caller may wait less than the configured ceiling, never
                // more.
                request.limits.deadline = request.limits.deadline.min(Deadline::after(
                    state.clock.as_ref(),
                    Duration::from_millis(asked),
                ));
            }
            return self.accept_job(
                writer,
                principal,
                request_id,
                protocol,
                &config,
                jobs,
                request,
                Some(spec),
                false,
            );
        }

        let mut request = match openai::parse_chat_request(body, &context, &limits) {
            Ok(request) => request,
            Err(error) => return respond_error(writer, &error, Some(request_id), protocol),
        };
        match delegation(head) {
            Ok(token) => request.delegation = token,
            Err(error) => return respond_error(writer, &error, Some(request_id), protocol),
        }
        request.operation = Operation::Chat;
        redirect_alias(&config, &mut request);
        allow_recovery(&config, &mut request);
        // A job's result is collected whole from `/result`. Streaming it to a
        // connection that has already been released is not a thing that can
        // happen, so the flag is cleared rather than honoured — leaving it set
        // would make the worker render SSE nobody can read.
        request.stream.enabled = false;

        if let Err(error) =
            crate::protocol::enforce_document_limits(&request, &context.document_limits)
        {
            return respond_error(writer, &error, Some(request_id), protocol);
        }
        let _ = head;

        self.accept_job(writer, principal, request_id, protocol, &config, jobs, request, None, false)
    }

    /// Queue a parsed job and answer `202`, or say why not.
    #[allow(
        clippy::too_many_arguments,
        reason = "the one submission both job dialects share; a struct would only rename the arguments"
    )]
    fn accept_job(
        &self,
        writer: &mut ClientWriter,
        principal: &Principal,
        request_id: RequestId,
        protocol: ClientProtocol,
        config: &hypellm_config::ValidatedConfig,
        jobs: &crate::jobs::JobStore,
        request: CanonicalRequest,
        artifact: Option<crate::protocol::job::ArtifactSpec>,
        preference_applied: bool,
    ) -> io::Result<Disposition> {
        let state = &self.state;
        // Stamped now, as admission would resolve it for this caller: a policy
        // published while the job waits applies to later submissions.
        let priority = crate::pipeline::priority_class(state, &request, principal.key_id.as_ref());
        let alias = request.requested_model.clone();
        let parked = crate::jobs::park(state, &alias, priority);
        let (tenant_cap, principal_cap) = config.job_caps(&request.tenant, &request.principal);
        let terms = crate::jobs::SubmitTerms {
            class: priority,
            parked,
            tenant_cap: Some(tenant_cap),
            principal_cap,
            artifact,
        };
        match jobs.submit(
            request,
            principal.groups.clone(),
            principal.permissions(),
            principal.key_id.clone(),
            terms,
            state.clock.wall_millis(),
            state.clock.now_millis(),
        ) {
            Ok(view) => {
                let payload = wire_json::to_string(&crate::jobs::job_body(&view));
                let location = format!("/v1/jobs/{}", view.id.as_str());
                let mut builder = ResponseBuilder::new(202)
                    .header("Content-Type", "application/json")
                    .and_then(|b| b.header("X-Request-Id", &request_id.to_string()))
                    .and_then(|b| b.header("Location", &location))
                    .map_err(|_| io::Error::other("response head"))?
                    .header_lossy(MODEL_HEADER, &view.model);
                if preference_applied {
                    builder = builder
                        .header("Preference-Applied", "respond-async")
                        .map_err(|_| io::Error::other("response head"))?;
                }
                let head = builder
                    .finish_with_length(payload.len())
                    .map_err(|_| io::Error::other("response head"))?;
                writer.write(&head)?;
                writer.write(payload.as_bytes())?;
                writer.flush()?;
                Ok(Disposition::KeepAlive)
            }
            Err(refusal) => {
                crate::jobs::release_parked(state, &alias, priority, parked);
                let error = match refusal {
                    crate::jobs::SubmitRefusal::NoEntropy => RouterError::new(
                        ErrorCode::InternalFault,
                        "the router cannot generate a job identifier",
                    ),
                    crate::jobs::SubmitRefusal::ShuttingDown => RouterError::new(
                        ErrorCode::CapacityExhausted,
                        "the router is shutting down and is not accepting new jobs",
                    ),
                    // Both bounds report as rate limits rather than as faults:
                    // the caller's request is well formed and will succeed
                    // later, which is exactly what 429 means.
                    crate::jobs::SubmitRefusal::TenantAtCapacity => RouterError::new(
                        ErrorCode::RateLimited,
                        "this tenant already holds as many jobs as this router will keep",
                    ),
                    crate::jobs::SubmitRefusal::PrincipalAtCapacity => RouterError::new(
                        ErrorCode::RateLimited,
                        "this caller already holds as many jobs as its quota allows",
                    ),
                    crate::jobs::SubmitRefusal::QueueFull => RouterError::new(
                        ErrorCode::RateLimited,
                        "the job queue is full",
                    ),
                };
                respond_error(writer, &error, Some(request_id), protocol)
            }
        }
    }

    /// `GET /v1/jobs` — this tenant's jobs, newest first.
    fn list_jobs(
        &self,
        writer: &mut ClientWriter,
        principal: &Principal,
        request_id: RequestId,
    ) -> io::Result<Disposition> {
        let state = &self.state;
        let Some(jobs) = state.jobs() else {
            let error = RouterError::new(ErrorCode::InvalidRequest, "this router does not run jobs");
            return respond_error(writer, &error, Some(request_id), ClientProtocol::OpenAiChat);
        };
        if !principal.has_scope(Scope::Inference) {
            let error = RouterError::new(
                ErrorCode::Forbidden,
                "the credential is not permitted to perform this operation",
            );
            return respond_error(writer, &error, Some(request_id), ClientProtocol::OpenAiChat);
        }

        let limit = usize::try_from(jobs.limits().max_per_tenant).unwrap_or(usize::MAX);
        let views = jobs.list(&principal.tenant, limit, state.clock.now_millis());
        let mut root = wire_json::Object::new();
        root.push(
            "data",
            wire_json::Value::Array(views.iter().map(crate::jobs::job_body).collect()),
        );
        let payload = wire_json::to_string(&wire_json::Value::Object(root));
        // A list names many jobs, so no one model: the header is left off.
        write_json(writer, 200, &payload, request_id, None)?;
        Ok(Disposition::KeepAlive)
    }

    /// The `/v1/jobs/{id}` family.
    ///
    /// Every path here reports a job belonging to another tenant as **absent**,
    /// not forbidden. Appendix B bounds visibility to the caller's tenant, and
    /// a `403` would confirm that a guessed identifier names a real job.
    fn job_endpoint(
        &self,
        method: &Method,
        path: &str,
        writer: &mut ClientWriter,
        principal: &Principal,
        request_id: RequestId,
    ) -> io::Result<Disposition> {
        let state = &self.state;
        let protocol = ClientProtocol::OpenAiChat;
        let not_found = || RouterError::new(ErrorCode::JobNotFound, "no such job");

        let Some(jobs) = state.jobs() else {
            return respond_error(writer, &not_found(), Some(request_id), protocol);
        };
        if !principal.has_scope(Scope::Inference) {
            let error = RouterError::new(
                ErrorCode::Forbidden,
                "the credential is not permitted to perform this operation",
            );
            return respond_error(writer, &error, Some(request_id), protocol);
        }

        let rest = path.strip_prefix("/v1/jobs/").unwrap_or_default();
        let (raw_id, suffix) = match rest.split_once('/') {
            Some((id, tail)) => (id, tail),
            None => (rest, ""),
        };
        let Some(id) = crate::jobs::JobId::parse(raw_id) else {
            return respond_error(writer, &not_found(), Some(request_id), protocol);
        };
        let now = state.clock.now_millis();

        match (method, suffix) {
            (Method::Get, "") => match jobs.get(&id, &principal.tenant, now) {
                Some(view) => {
                    let payload = wire_json::to_string(&crate::jobs::job_body(&view));
                    write_json(writer, 200, &payload, request_id, Some(&view.model))?;
                    Ok(Disposition::KeepAlive)
                }
                None => respond_error(writer, &not_found(), Some(request_id), protocol),
            },
            (Method::Get, part) if part.starts_with("result/") => {
                // A named part of an artifact job. The name was validated as
                // an identifier when the shim's status was parsed; this one
                // only selects among those, so an unknown name is not found.
                let name = part.strip_prefix("result/").unwrap_or_default();
                let model = jobs.get(&id, &principal.tenant, now).map(|view| view.model);
                match jobs.part(&id, &principal.tenant, Some(name), now) {
                    Some((part, file)) => {
                        write_part(writer, &part, file, request_id, model.as_deref())
                    }
                    None => respond_error(writer, &not_found(), Some(request_id), protocol),
                }
            }
            (Method::Get, "result") => {
                let Some(view) = jobs.get(&id, &principal.tenant, now) else {
                    return respond_error(writer, &not_found(), Some(request_id), protocol);
                };
                if let Some((part, file)) = jobs.part(&id, &principal.tenant, None, now) {
                    return write_part(writer, &part, file, request_id, Some(&view.model));
                }
                match jobs.result(&id, &principal.tenant, now) {
                    Some(bytes) => {
                        let payload = String::from_utf8(bytes).unwrap_or_default();
                        write_json(writer, 200, &payload, request_id, Some(&view.model))?;
                        Ok(Disposition::KeepAlive)
                    }
                    // A job that has not finished is not an error and must not
                    // read as one: `409` says "ask again", and the state in the
                    // body says what to wait for.
                    None => {
                        let error = if view.state.is_terminal() {
                            RouterError::new(
                                ErrorCode::JobNotFound,
                                "this job produced no result",
                            )
                        } else {
                            RouterError::new(
                                ErrorCode::JobNotReady,
                                "this job has not finished",
                            )
                        };
                        respond_error(writer, &error, Some(request_id), protocol)
                    }
                }
            }
            (Method::Delete, "") => match jobs.cancel(
                &id,
                &principal.tenant,
                state.clock.wall_millis(),
                now,
            ) {
                Some(view) => {
                    let payload = wire_json::to_string(&crate::jobs::job_body(&view));
                    write_json(writer, 200, &payload, request_id, Some(&view.model))?;
                    Ok(Disposition::KeepAlive)
                }
                None => respond_error(writer, &not_found(), Some(request_id), protocol),
            },
            (Method::Get, "events") => self.job_events(&id, writer, principal, request_id),
            (Method::Options, _) => no_content(writer),
            _ => {
                let error =
                    RouterError::new(ErrorCode::InvalidRequest, "no such job endpoint");
                respond_error(writer, &error, Some(request_id), protocol)
            }
        }
    }

    /// `GET /v1/jobs/{id}/events` — a bounded progress stream.
    ///
    /// One SSE event per observed state change, then `done`. It is bounded in
    /// both directions that matter: it ends when the job reaches a terminal
    /// state, and it ends anyway at the router's slow-client write timeout, so
    /// a client that opens one and stops reading occupies its connection worker
    /// no longer than any other stream would.
    ///
    /// Resumption is by *state*, not by replay: a client that reconnects
    /// receives the job's current state immediately and then further changes.
    /// There is no event log to resume from and deliberately none — a job's
    /// history is bounded by its revision counter, and storing the intermediate
    /// states so a reconnecting client could replay them would be retention the
    /// caller never asked for.
    fn job_events(
        &self,
        id: &crate::jobs::JobId,
        writer: &mut ClientWriter,
        principal: &Principal,
        request_id: RequestId,
    ) -> io::Result<Disposition> {
        let state = &self.state;
        let protocol = ClientProtocol::OpenAiChat;
        let Some(jobs) = state.jobs() else {
            let error = RouterError::new(ErrorCode::JobNotFound, "no such job");
            return respond_error(writer, &error, Some(request_id), protocol);
        };
        let Some(mut view) = jobs.get(id, &principal.tenant, state.clock.now_millis()) else {
            let error = RouterError::new(ErrorCode::JobNotFound, "no such job");
            return respond_error(writer, &error, Some(request_id), protocol);
        };

        let head = ResponseBuilder::new(200)
            .header("Content-Type", "text/event-stream")
            .and_then(|b| b.header("Cache-Control", "no-store"))
            .and_then(|b| b.header("X-Request-Id", &request_id.to_string()))
            .map(|b| b.header_lossy(MODEL_HEADER, &view.model))
            .and_then(ResponseBuilder::finish_streaming)
            .map_err(|_| io::Error::other("response head"))?;
        writer.write(&head)?;
        writer.flush()?;

        let mut revision = jobs.revision(id, &principal.tenant).unwrap_or(0);
        loop {
            let payload = wire_json::to_string(&crate::jobs::job_body(&view));
            writer.write(format!("event: state\ndata: {payload}\n\n").as_bytes())?;
            writer.flush()?;
            if view.state.is_terminal() {
                writer.write(b"event: done\ndata: {}\n\n")?;
                writer.flush()?;
                return Ok(Disposition::KeepAlive);
            }

            // Poll rather than a condvar per stream: a waiter per connection is
            // a per-request synchronisation object, and the interval is what
            // bounds how often this thread wakes.
            state.clock.sleep(Duration::from_millis(JOB_EVENT_POLL_MS));

            match jobs.get(id, &principal.tenant, state.clock.now_millis()) {
                Some(next) => {
                    let next_revision = jobs.revision(id, &principal.tenant).unwrap_or(revision);
                    if next_revision == revision {
                        continue;
                    }
                    revision = next_revision;
                    view = next;
                }
                // Swept while the stream was open. Ending the stream is the
                // only honest answer: there is nothing left to report on.
                None => {
                    writer.write(b"event: done\ndata: {}\n\n")?;
                    writer.flush()?;
                    return Ok(Disposition::KeepAlive);
                }
            }
        }
    }

    fn buffered(
        &self,
        request: &CanonicalRequest,
        principal: &Principal,
        writer: &mut ClientWriter,
        started: u64,
        recovery_wait: bool,
        render: rerank::RenderOptions,
    ) -> io::Result<Disposition> {
        let state = &self.state;
        let mut sink = AccumulatingSink::default();
        let outcome = pipeline::execute_for_key_with_recovery(
            state,
            request,
            &principal.groups,
            principal.permissions(),
            principal.key_id.as_ref(),
            &mut sink,
            recovery_wait,
        );
        let total = state.clock.now_millis().saturating_sub(started);
        // The key, not just the principal: specification 22.3 step 20 searches
        // usage by *key*, and one principal can hold several.
        pipeline::record_completion(state, request, &outcome, total, principal.key_id.as_ref());

        if let Some(error) = &outcome.error {
            return respond_error_with_recovery(
                writer,
                error,
                Some(request.request_id),
                request.protocol,
                outcome.recovery_waited,
            );
        }

        let payload = match request.protocol {
            ClientProtocol::AnthropicMessages => {
                match anthropic::try_render_message_response(request, &sink.accumulator) {
                    Ok(payload) => payload,
                    // Nothing has been written yet, so an unrepresentable
                    // upstream reply is still a clean error rather than a 200
                    // carrying a substituted body.
                    Err(error) => {
                        return respond_error_with_recovery(
                            writer,
                            &error,
                            Some(request.request_id),
                            request.protocol,
                            outcome.recovery_waited,
                        );
                    }
                }
            }
            ClientProtocol::OpenAiEmbeddings => {
                openai::render_embeddings_response(request, &sink.accumulator)
            }
            // The Responses dialect reports typed `output` items and a
            // `status`, not `choices` and a `finish_reason`; rendering a chat
            // body here would hand the caller a shape their SDK cannot read.
            ClientProtocol::OpenAiResponses => openai::render_responses_response(
                request,
                &sink.accumulator,
                wall_seconds(state.clock.as_ref()),
            ),
            ClientProtocol::Rerank => {
                rerank::render_rerank_response(request, &sink.accumulator, render)
            }
            _ => openai::render_chat_response(
                request,
                &sink.accumulator,
                wall_seconds(state.clock.as_ref()),
            ),
        };

        let model = served_model(state, &outcome);
        let bytes_before = writer.bytes_written();
        write_json_with_recovery(
            writer,
            200,
            &payload,
            request.request_id,
            outcome.recovery_waited,
            model.as_deref(),
        )?;
        state.admission.record_output_bytes(
            writer.bytes_written().saturating_sub(bytes_before),
            state.clock.now_millis(),
        );
        Ok(Disposition::KeepAlive)
    }

    fn stream(
        &self,
        request: &CanonicalRequest,
        principal: &Principal,
        writer: &mut ClientWriter,
        started: u64,
        recovery_wait: bool,
        report_status: bool,
    ) -> io::Result<Disposition> {
        let state = &self.state;

        // The head is withheld until a target is about to be sent to, so it
        // can name that target's model (`X-HypeLLM-Model`). A finite key
        // budget withholds it until admission besides (specification 12.1).
        // Recovery withholds it until output: otherwise an outage could not be
        // answered with a real 503, and a recovered stream could not carry the
        // held marker.
        let bytes_before = writer.bytes_written();
        let budgeted = principal
            .key_id
            .as_ref()
            .is_some_and(|key| state.budgets.view(key).limit.is_some());
        let defer_for_recovery =
            !recovery_wait || !pipeline::recovery_budget(&state.config(), request).is_zero();

        let mut sink = StreamSink::new(
            request.clone(),
            writer,
            wall_seconds(state.clock.as_ref()),
            state.clock.as_ref(),
            true,
            defer_for_recovery,
        );
        sink.report_status = report_status;
        sink.awaiting_admission = budgeted;
        let outcome = pipeline::execute_for_key_with_recovery(
            state,
            request,
            &principal.groups,
            principal.permissions(),
            principal.key_id.as_ref(),
            &mut sink,
            recovery_wait,
        );
        let total = state.clock.now_millis().saturating_sub(started);
        // The key, not just the principal: specification 22.3 step 20 searches
        // usage by *key*, and one principal can hold several.
        pipeline::record_completion(state, request, &outcome, total, principal.key_id.as_ref());

        if let Some(error) = &outcome.error {
            if sink.pending_head {
                // Nothing has been written, so this is still an ordinary HTTP
                // error rather than a 200 carrying an error event.
                return respond_error(
                    sink.writer,
                    error,
                    Some(request.request_id),
                    request.protocol,
                );
            }
            // Specification 14: "Emit protocol-supported error event if
            // possible, then close. Never append failover output."
            sink.emit_error(error);
        } else {
            sink.finish();
        }
        sink.flush();

        // Observed once at the end rather than per write: a stream is many
        // small writes, and a metric call on each would cost more than the
        // thing it measures. Labelled by operation only — specification 7.1
        // forbids a per-request or per-principal series here.
        state.telemetry.metrics.histogram_observe(
            hypellm_telemetry::names::STREAM_BACKPRESSURE_MS,
            "Time a stream spent blocked writing to the client.",
            &hypellm_telemetry::Labels::one(
                hypellm_telemetry::LabelName::Operation,
                request.operation.as_str(),
            ),
            sink.blocked_millis,
        );

        // The output half of specification 12's Global byte rates (`DI-053`).
        // Counted at the writer, which knows exactly how many bytes reached the
        // client, and charged *after* the fact: the size of a completion is not
        // known until it exists, so this throttles subsequent requests. Cutting
        // the current response to satisfy a rate limit would corrupt it.
        state.admission.record_output_bytes(
            sink.writer.bytes_written().saturating_sub(bytes_before),
            state.clock.now_millis(),
        );

        // A stream always closes the connection: the response had no length,
        // so there is no framing that lets another request follow.
        Ok(Disposition::Close)
    }
}

/// Writes canonical events to the client as SSE frames.
struct StreamSink<'a> {
    request: CanonicalRequest,
    writer: &'a mut ClientWriter,
    created: u64,
    /// Clock used to measure how long writes to the client block.
    clock: &'a dyn Clock,
    /// Cumulative milliseconds spent inside a blocking write to the client.
    ///
    /// Specification 14 asks for explicit high/low watermarks that pause
    /// upstream reads. The blocking model produces that behaviour without a
    /// tunable — the connection thread stops reading upstream precisely because
    /// it is stuck here — so there is no watermark to set. There is, though,
    /// something to measure: this is the quantity a watermark would have
    /// controlled, and without it "the client is slow" and "the provider is
    /// slow" look identical from outside (`DI-037`).
    blocked_millis: u64,
    buffer: String,
    anthropic: anthropic::StreamRenderer,
    responses: openai::ResponsesStreamState,
    saw_output: bool,
    closed: bool,
    /// Whether the response head has not been written yet.
    pending_head: bool,
    /// Keep the head and keepalives back until output or a recovery hold.
    defer_for_recovery: bool,
    /// Whether the head must carry the recovery-held marker.
    recovery_held: bool,
    /// Whether the client asked for wait-status comments (`X-HypeLLM-Status: 1`).
    report_status: bool,
    /// Whether the head must stay closed until admission: a finite key budget
    /// reserves before headers are sent (specification 12.1), so no status
    /// may open it before then.
    awaiting_admission: bool,
    /// The last status written, so an unchanged one is not repeated.
    last_status: Option<WaitStatus>,
    /// The native model of the target last dispatched to, for the head.
    model: Option<String>,
}

impl<'a> StreamSink<'a> {
    fn new(
        request: CanonicalRequest,
        writer: &'a mut ClientWriter,
        created: u64,
        clock: &'a dyn Clock,
        pending_head: bool,
        defer_for_recovery: bool,
    ) -> Self {
        Self {
            request,
            writer,
            created,
            clock,
            blocked_millis: 0,
            buffer: String::with_capacity(4096),
            anthropic: anthropic::StreamRenderer::new(),
            responses: openai::ResponsesStreamState::new(),
            saw_output: false,
            closed: false,
            pending_head,
            defer_for_recovery,
            recovery_held: false,
            report_status: false,
            awaiting_admission: false,
            last_status: None,
            model: None,
        }
    }

    /// Write the withheld head, if there is one.
    fn open(&mut self) -> Result<(), SinkClosed> {
        if !self.pending_head {
            return Ok(());
        }
        let Ok(head) = stream_response_head(
            self.request.request_id,
            self.recovery_held,
            self.report_status,
            self.model.as_deref(),
        ) else {
            self.closed = true;
            return Err(SinkClosed);
        };
        if self
            .writer
            .write(&head)
            .and_then(|()| self.writer.flush())
            .is_err()
        {
            self.closed = true;
            return Err(SinkClosed);
        }
        self.pending_head = false;
        Ok(())
    }

    fn is_anthropic(&self) -> bool {
        self.request.protocol == ClientProtocol::AnthropicMessages
    }

    /// Whether the caller speaks the Responses dialect, whose stream is named
    /// events terminated by `response.completed` — and which has no `[DONE]`
    /// sentinel, so emitting one would leave a client's reader waiting.
    fn is_responses(&self) -> bool {
        self.request.protocol == ClientProtocol::OpenAiResponses
    }

    fn push(&mut self, bytes: &str) -> Result<(), SinkClosed> {
        if self.closed {
            return Err(SinkClosed);
        }
        self.open()?;
        // Written straight through rather than accumulated: a stream that is
        // buffered until the end is not a stream, and specification 14 forbids
        // buffering a completion.
        //
        // Timed around the write because this is where backpressure lives: the
        // socket buffer fills, `write` blocks, and this thread stops reading
        // upstream. That is the pause specification 14's high watermark would
        // trigger, arrived at structurally instead of by configuration.
        let before = self.clock.now_millis();
        let result = self
            .writer
            .write(bytes.as_bytes())
            .and_then(|()| self.writer.flush());
        self.blocked_millis = self
            .blocked_millis
            .saturating_add(self.clock.now_millis().saturating_sub(before));
        match result {
            Ok(()) => Ok(()),
            Err(_) => {
                self.closed = true;
                Err(SinkClosed)
            }
        }
    }

    fn emit_error(&mut self, error: &RouterError) {
        if self.closed {
            return;
        }
        self.buffer.clear();
        if self.is_anthropic() {
            let frames = self
                .anthropic
                .render(&self.request, &CanonicalEvent::Error(error.clone()));
            for frame in frames {
                wire_sse::encode_event(&mut self.buffer, &frame.event, &frame.data);
            }
        } else if self.is_responses() {
            // This dialect has a named `error` event, so the error is delivered
            // as one rather than as an untyped `data:` payload.
            for frame in self.responses.error(error) {
                wire_sse::encode_event(&mut self.buffer, &frame.event, &frame.data);
            }
        } else {
            // The OpenAI streaming profile has no error frame, so the error is
            // delivered as a `data:` payload the SDKs surface, followed by the
            // terminator so the client's loop ends cleanly.
            let payload = openai::render_error(error, Some(self.request.request_id));
            wire_sse::encode_data(&mut self.buffer, &payload);
            wire_sse::encode_done(&mut self.buffer);
        }
        let text = core::mem::take(&mut self.buffer);
        let _ = self.push(&text);
    }

    fn finish(&mut self) {
        if self.closed {
            return;
        }
        self.buffer.clear();
        if self.is_anthropic() {
            for frame in self.anthropic.finish(FinishReason::Stop) {
                wire_sse::encode_event(&mut self.buffer, &frame.event, &frame.data);
            }
        } else if self.is_responses() {
            // The terminal frame is `response.completed`, not `[DONE]`.
            let frames = self
                .responses
                .finish(&self.request, FinishReason::Stop, self.created);
            for frame in frames {
                wire_sse::encode_event(&mut self.buffer, &frame.event, &frame.data);
            }
        } else {
            wire_sse::encode_done(&mut self.buffer);
        }
        let text = core::mem::take(&mut self.buffer);
        let _ = self.push(&text);
    }

    fn flush(&mut self) {
        let _ = self.writer.flush();
    }
}

impl EventSink for StreamSink<'_> {
    /// Specification 14's keepalive: an SSE comment, which every conforming
    /// client ignores and every idle-timeout intermediary counts as traffic.
    ///
    /// Sent only while the stream is genuinely idle, so it cannot interleave
    /// with a partially written event. It carries no semantic content, so it is
    /// also safe before the first token — which is exactly when it is needed,
    /// since that is the longest silence a stream has.
    fn keepalive(&mut self) -> Result<(), SinkClosed> {
        if self.closed {
            return Err(SinkClosed);
        }
        if self.defer_for_recovery && !self.recovery_held {
            return Ok(());
        }
        // Nor does a keepalive open the head before a target is chosen: the
        // head would go out without the model it is waiting to name.
        if self.pending_head && self.model.is_none() && !self.recovery_held {
            return Ok(());
        }
        let mut comment = String::new();
        wire_sse::encode_keepalive(&mut comment);
        self.push(&comment)
    }

    fn admitted(&mut self) {
        self.awaiting_admission = false;
    }

    /// Records the model the head will name. The head itself opens with the
    /// first event or keepalive, so a failover before either names the target
    /// that answered. Once open it cannot change: an opt-in wait status or a
    /// recovery hold that opened it earlier leaves the header off, and a
    /// failover after a keepalive leaves it naming the first target.
    fn dispatching(&mut self, model: &str) {
        if self.pending_head {
            self.model = Some(model.to_owned());
        }
    }

    fn recovery_wait(&mut self) {
        self.recovery_held = true;
        self.defer_for_recovery = false;
        let _ = self.open();
    }

    /// A `: hypellm-status {...}` comment, for a client that asked for one.
    ///
    /// A comment rather than an event, because every SSE client ignores
    /// comments and not every one ignores an event name it does not know.
    /// Written only on a change, and never after semantic output: once a
    /// token has been sent the wait is over by definition.
    ///
    /// When the head is still withheld for recovery, a status opens it. That
    /// is the cost of the opt-in: a failure after the wait then arrives as an
    /// in-stream error rather than a 429 or 503, because a 200 has been sent.
    /// A head withheld for a key budget stays withheld until admission.
    fn wait_status(&mut self, status: WaitStatus) {
        if !self.report_status || self.closed || self.saw_output {
            return;
        }
        if self.last_status == Some(status) {
            return;
        }
        // "Ready" only clears a wait the client was told about.
        if status == WaitStatus::Ready && self.last_status.is_none_or(|s| s == WaitStatus::Ready) {
            return;
        }
        if self.pending_head {
            if self.awaiting_admission {
                return;
            }
            self.defer_for_recovery = false;
        }
        // A blank line on both sides, so a client that splits the stream into
        // blocks finds the status alone in one, whatever it follows (a
        // keepalive ends in a single newline). A blank line with no data
        // before it dispatches no event.
        let mut comment = String::from("\n");
        wire_sse::encode_comment(&mut comment, &format!(" hypellm-status {}", status.to_json()));
        comment.push('\n');
        if self.push(&comment).is_ok() {
            self.last_status = Some(status);
        }
    }

    fn deliver(&mut self, event: &CanonicalEvent) -> Result<(), SinkClosed> {
        self.defer_for_recovery = false;
        if event.is_semantic_output() {
            self.saw_output = true;
        }
        self.buffer.clear();

        if self.is_anthropic() {
            let frames = self.anthropic.render(&self.request, event);
            for frame in frames {
                wire_sse::encode_event(&mut self.buffer, &frame.event, &frame.data);
            }
        } else if self.is_responses() {
            let frames = openai::render_responses_chunk(
                &mut self.responses,
                &self.request,
                event,
                self.created,
            );
            for frame in frames {
                wire_sse::encode_event(&mut self.buffer, &frame.event, &frame.data);
            }
        } else if let Some(chunk) = openai::render_chat_chunk(&self.request, event, self.created) {
            wire_sse::encode_data(&mut self.buffer, &chunk);
        }

        if self.buffer.is_empty() {
            return Ok(());
        }
        let text = core::mem::take(&mut self.buffer);
        self.push(&text)
    }
}

/// Which client dialect a path speaks.
fn protocol_for(path: &str) -> ClientProtocol {
    match path {
        "/v1/messages" => ClientProtocol::AnthropicMessages,
        "/v1/embeddings" => ClientProtocol::OpenAiEmbeddings,
        "/v1/responses" => ClientProtocol::OpenAiResponses,
        "/v1/chat/completions" => ClientProtocol::OpenAiChat,
        "/v1/rerank" => ClientProtocol::Rerank,
        _ => ClientProtocol::Native,
    }
}

/// Whether the path is one the router serves, for 405 versus 404.
/// How often a job events stream re-reads its job.
///
/// A poll interval rather than a condvar per stream: one waiter per open
/// connection is a per-request synchronisation object, which specification 3.2
/// does not admit. Half a second is fast enough that a state change is not
/// noticeably late and slow enough that a hundred open streams cost nothing.
const JOB_EVENT_POLL_MS: u64 = 500;

fn is_known_path(path: &str) -> bool {
    matches!(
        path,
        "/v1/chat/completions"
            | "/v1/responses"
            | "/v1/embeddings"
            | "/v1/messages"
            | "/v1/models"
            | "/v1/model-availability"
            | "/v1/rerank"
            | "/v1/tokenize"
            | "/v1/jobs"
            | "/health/live"
            | "/health/ready"
    )
}

/// The anonymous principal to serve an uncredentialed request as, if any.
///
/// Two independent conditions, and they come from two different places on
/// purpose:
///
/// - **Whether** anonymous access is on is runtime state, not configuration —
///   the `AtomicBool` that `POST /admin/v1/settings/anonymous` sets and a
///   `RecordKind::AnonymousAccess` frame restores at startup. A configuration
///   file cannot switch it on; `anonymous_enabled` is not a settings key.
/// - **Who** it is comes from the document, which validated at load that a
///   declared subject names a resolvable principal and tenant and holds no
///   management scope. Nothing here re-decides any of that.
///
/// `None` — the default, and the state of any router that has never been told
/// otherwise — means an uncredentialed request is refused, which is
/// specification 9.2's behaviour.
///
/// Groups come from `group` records exactly as they do for a key-authenticated
/// caller. An anonymous principal named by a `group` gets that group's routing
/// policy, which is the point of naming it.
fn anonymous_principal(state: &RouterState) -> Option<Principal> {
    if !state
        .anonymous_access
        .load(std::sync::atomic::Ordering::Relaxed)
    {
        return None;
    }
    let config = state.config();
    let settings = &config.settings;
    let id = hypellm_core::ids::PrincipalId::new(settings.anonymous_principal.as_deref()?).ok()?;
    let tenant = hypellm_core::ids::TenantId::new(settings.anonymous_tenant.as_deref()?).ok()?;
    let scopes = settings
        .anonymous_scopes
        .iter()
        .filter_map(|s| Scope::parse(s))
        .collect();
    let groups = groups_for(state, &tenant, &id);
    Some(Principal::anonymous(id, tenant, scopes, groups))
}

/// Authenticate a request.
///
/// Accepts `Authorization: Bearer` and, for the Anthropic profile, `x-api-key`.
/// Both resolve to the same key store: the header a harness happens to use is a
/// transport detail, not a separate credential type.
fn authenticate(
    state: &RouterState,
    head: &RequestHead,
    peer: Option<std::net::IpAddr>,
) -> Result<Principal, RouterError> {
    // Header *presence* and credential *usability* are two different questions,
    // and anonymous access turns on the difference. `bearer_token` returns
    // `None` for `Bearer ` and for any scheme it does not recognise, so folding
    // the two together would make a caller who presented a malformed
    // credential indistinguishable from one who presented none — and serve it
    // anonymously instead of telling it the credential is broken.
    let authorization = head.headers.get("authorization");
    let api_key_header = head.headers.get("x-api-key");
    let presented = authorization
        .and_then(apikey::bearer_token)
        .or(api_key_header);

    let Some(presented) = presented else {
        // Nothing usable was presented. Anonymous access is reachable only
        // when nothing was presented *at all*: a revoked or expired key is
        // well-formed and fails verification below, and a malformed one is
        // caught by the header check here. Either way the caller is refused
        // rather than quietly downgraded, which is the whole safety property
        // of the setting — `a_rejected_key_is_not_downgraded_to_anonymous` in
        // `tests/anonymous.rs` covers both shapes and fails if this is
        // loosened to "no usable credential".
        if authorization.is_none() && api_key_header.is_none() {
            if let Some(principal) = anonymous_principal(state) {
                return Ok(principal);
            }
        }
        state.telemetry.count(
            hypellm_telemetry::names::AUTH_FAILURES,
            "Authentication failures.",
            &hypellm_telemetry::Labels::one(hypellm_telemetry::LabelName::Listener, "inference"),
        );
        return Err(hypellm_auth::AuthFailure::NoCredential.to_router_error());
    };

    let record = state
        .keys
        .verify(presented, peer, state.clock.wall_millis())
        .map_err(|rejection| {
            state.telemetry.count(
                hypellm_telemetry::names::AUTH_FAILURES,
                "Authentication failures.",
                &hypellm_telemetry::Labels::new()
                    .with(hypellm_telemetry::LabelName::Listener, "inference")
                    .with(hypellm_telemetry::LabelName::Reason, rejection.code()),
            );
            hypellm_auth::AuthFailure::Key(rejection).to_router_error()
        })?;

    // Groups come from configuration, never from a token claim
    // (specification 25). Roles come from the same place and for a stronger
    // reason: a role copied onto the key record at creation would keep
    // authorising after the binding that granted it was withdrawn, and nothing
    // would go back and reissue the key.
    let groups = groups_for(state, &record.tenant, &record.principal);
    let roles = roles_for(state, &record.principal);
    Ok(Principal::from_key(&record, groups, roles))
}

/// The management roles bound to `principal` in the active configuration.
///
/// The one authority on what a principal may do, shared with the management
/// plane so a key and a session for the same principal cannot disagree.
pub fn roles_for(
    state: &RouterState,
    principal: &hypellm_core::ids::PrincipalId,
) -> Vec<hypellm_core::rbac::Role> {
    let config = state.config();
    config
        .roles
        .iter()
        .filter_map(|binding| match &binding.subject {
            hypellm_config::RoleSubject::Principal(p) if p == principal => Some(binding.role),
            _ => None,
        })
        .collect()
}

/// The groups `principal` actually belongs to, within its own tenant.
///
/// Specification 25 settles the source: "Local role bindings or separately
/// provisioned directory sync; do not infer Google group membership from email
/// domain." Membership comes from `group` records and nowhere else — never from
/// a token claim, and never from the shape of an identifier.
///
/// The tenant filter matters because specification 6.1 places group bindings at
/// precedence 3 and 4, above tenant defaults. Returning a group the principal
/// does not belong to hands it another subject's routing policy; returning one
/// from another tenant breaks isolation outright.
fn groups_for(
    state: &RouterState,
    tenant: &hypellm_core::ids::TenantId,
    principal: &hypellm_core::ids::PrincipalId,
) -> Vec<GroupId> {
    let config = state.config();
    config
        .groups
        .iter()
        .filter(|group| group.tenant == *tenant && group.members.contains(principal))
        .map(|group| group.id.clone())
        .collect()
}

enum ModelList {
    Catalog,
    Availability,
}

fn list_models(
    state: &RouterState,
    principal: &Principal,
    writer: &mut ClientWriter,
    list: ModelList,
) -> io::Result<Disposition> {
    if !principal.has_scope(Scope::Models) && !principal.has_scope(Scope::Inference) {
        let error = RouterError::new(
            ErrorCode::Forbidden,
            "the credential is not permitted to list models",
        );
        return respond_error(writer, &error, None, ClientProtocol::OpenAiChat);
    }

    let config = state.config();
    let attempted = Vec::new();
    let restriction = pipeline::key_restriction(state, principal.key_id.as_ref());
    let context = RoutingContext {
        principal: &principal.id,
        groups: &principal.groups,
        tenant: &principal.tenant,
        attempted: &attempted,
        now_millis: 0,
        key: restriction.as_ref(),
    };

    // Appendix B: "The models endpoint reveals only authorized aliases." An
    // alias the caller's fleet grants put out of reach on every slave is not
    // one they are authorized to be served by, and neither is one the key it
    // asked with is narrowed away from.
    //
    // An explicit adapter alias is listed nowhere: whether this caller may be
    // served it is the LoRA serving gate's decision, made per request with the
    // caller's delegated token, and a listing has neither.
    let visible: Vec<_> = config
        .snapshot
        .servable_aliases(&context, Operation::Chat)
        .into_iter()
        .filter(|alias| {
            config
                .gates
                .get(&alias.id)
                .is_none_or(|gate| gate.mode != hypellm_config::GateMode::Explicit)
        })
        .collect();
    let (payload, no_store) = match list {
        ModelList::Catalog => {
            let entries: Vec<_> = visible
                .iter()
                .map(|alias| (alias.id.as_str(), alias.description.as_deref()))
                .collect();
            (
                openai::render_models(&entries, wall_seconds(state.clock.as_ref())),
                false,
            )
        }
        ModelList::Availability => {
            // Read the last observation. Computing a request's fleet view
            // would record demand and plan work the caller did not request.
            let fleet = state.fleet().map(|fleet| fleet.snapshot());
            let now_ms = state.clock.now_millis();
            let data = visible
                .iter()
                .map(|alias| {
                    let status = config
                        .snapshot
                        .chat_discovery_targets(&context, alias)
                        .into_iter()
                        // An auto alias's adapters are not everyone's, so its
                        // availability is its base model's.
                        .filter(|target| !config.adapter_targets.contains(&target.id))
                        .map(|target| {
                            model_target_availability(
                                state.health.as_ref(),
                                config.snapshot.fleet_placement.contains_key(&target.id),
                                fleet.as_deref(),
                                target,
                                now_ms,
                            )
                        })
                        .max()
                        .unwrap_or(ModelAvailability::Unavailable);
                    let mut item = Object::new();
                    item.push("id", Value::from(alias.id.as_str()));
                    item.push("status", Value::from(status.as_str()));
                    Value::Object(item)
                })
                .collect();
            let mut root = Object::new();
            root.push("data", Value::Array(data));
            (wire_json::to_string(&Value::Object(root)), true)
        }
    };
    write_json_plain(writer, 200, &payload, no_store)?;
    Ok(Disposition::KeepAlive)
}

/// Ordered by how strongly one target can make the alias usable.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ModelAvailability {
    Unavailable,
    Unknown,
    Reachable,
}

impl ModelAvailability {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::Unknown => "unknown",
            Self::Reachable => "reachable",
        }
    }
}

fn model_target_availability(
    health: &HealthRegistry,
    fleet_managed: bool,
    fleet: Option<&FleetSnapshot>,
    target: &Target,
    now_ms: u64,
) -> ModelAvailability {
    use ModelAvailability::{Reachable, Unavailable, Unknown};

    if health.admin_state(&target.id).unwrap_or(target.admin_state) != AdminState::Enabled {
        return Unavailable;
    }
    let breaker = health.observed_breaker_state(&target.id, now_ms);
    let probe = health.probe_status(&target.id);
    if breaker == BreakerState::Open
        || probe.is_some_and(|probe| probe.state == ProbeState::Unreachable)
    {
        return Unavailable;
    }

    let positive_observation = if fleet_managed {
        let Some((fleet, deployment)) = fleet.and_then(|fleet| {
            fleet
                .config
                .deployment_for_target(&target.id)
                .map(|deployment| (fleet, deployment))
        }) else {
            return Unknown;
        };
        if !fleet.digest_agreed {
            return Unavailable;
        }
        let max_age_ms = fleet
            .config
            .host_of(deployment)
            .and_then(|host| fleet.config.agents.get(&host.agent))
            .map_or(30_000, |agent| agent.observation_max_age_ms);
        if !fleet.belief_is_fresh(now_ms, max_age_ms) {
            return Unknown;
        }
        if !fleet.state_of(&deployment.id).is_serving() {
            return Unavailable;
        }
        true
    } else {
        probe.map_or_else(
            || health.has_observed_success(&target.id, Operation::Chat),
            |probe| probe.last_ok,
        )
    };

    if positive_observation && breaker == BreakerState::Closed {
        Reachable
    } else {
        Unknown
    }
}

/// Liveness: is the process running and its event loop responsive.
///
/// Specification 17: "Liveness is process/event-loop". It deliberately does not
/// consult configuration or providers — a liveness probe that fails on a
/// provider outage causes the orchestrator to restart a healthy router.
pub(crate) fn liveness(writer: &mut ClientWriter) -> io::Result<Disposition> {
    write_json_plain(writer, 200, r#"{"status":"ok"}"#, false)?;
    Ok(Disposition::KeepAlive)
}

/// Readiness: is the router able to serve.
///
/// Specification 17: "readiness requires loaded valid config and required local
/// services, **not every provider healthy**."
/// Readiness on the *data* listener: the status and nothing else.
///
/// Specification 8 requires health endpoints to expose "no sensitive provider
/// detail", and specification 17 defines readiness as "loaded valid config and
/// required local services". A load balancer needs the verdict; it does not
/// need to know which configuration produced it.
///
/// This used to return `config_version` and `config_digest` to any
/// unauthenticated caller who could reach the inference port, which is enough to
/// fingerprint the active configuration and to watch for the moment it changes.
/// No target, provider, or credential was disclosed — the metrics exposition,
/// which does carry those, was correctly moved off this listener — but a
/// deployment's change cadence is not a thing to publish either.
///
/// The detailed form is still available to an authenticated caller on the
/// management listener, which is where an operator asks the question.
fn readiness(state: &RouterState, writer: &mut ClientWriter) -> io::Result<Disposition> {
    let config = state.config();
    let ready = config.snapshot.version > 0 && !config.snapshot.targets.is_empty();
    let payload = format!(
        r#"{{"status":"{}"}}"#,
        if ready { "ready" } else { "not_ready" }
    );
    write_json_plain(writer, if ready { 200 } else { 503 }, &payload, false)?;
    Ok(Disposition::KeepAlive)
}

/// Write the specification 17 text exposition.
///
/// Public within the crate so the management listener and the dedicated
/// metrics listener share one implementation; the data plane does not serve it.
pub(crate) fn metrics(
    state: &RouterState,
    writer: &mut ClientWriter,
) -> io::Result<Disposition> {
    let body = state.telemetry.exposition();
    let head = ResponseBuilder::new(200)
        .header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
        .and_then(|b| b.finish_with_length(body.len()))
        .map_err(|_| io::Error::other("response head"))?;
    writer.write(&head)?;
    writer.write(body.as_bytes())?;
    writer.flush()?;
    Ok(Disposition::KeepAlive)
}

fn no_content(writer: &mut ClientWriter) -> io::Result<Disposition> {
    let head = ResponseBuilder::new(204)
        .finish_no_body()
        .map_err(|_| io::Error::other("response head"))?;
    writer.write(&head)?;
    writer.flush()?;
    Ok(Disposition::KeepAlive)
}

fn respond_error(
    writer: &mut ClientWriter,
    error: &RouterError,
    request_id: Option<RequestId>,
    protocol: ClientProtocol,
) -> io::Result<Disposition> {
    respond_error_with_recovery(writer, error, request_id, protocol, false)
}

fn respond_error_with_recovery(
    writer: &mut ClientWriter,
    error: &RouterError,
    request_id: Option<RequestId>,
    protocol: ClientProtocol,
    recovery_held: bool,
) -> io::Result<Disposition> {
    let payload = match protocol {
        ClientProtocol::AnthropicMessages => anthropic::render_error(error, request_id),
        _ => openai::render_error(error, request_id),
    };

    let mut builder = ResponseBuilder::new(error.status())
        .header("Content-Type", "application/json")
        .map_err(|_| io::Error::other("response head"))?;
    if recovery_held {
        builder = builder
            .header("X-HypeLLM-Recovery", "held")
            .map_err(|_| io::Error::other("response head"))?;
    }
    if let Some(secs) = error.retry_after_secs {
        builder = builder
            .header("Retry-After", &secs.to_string())
            .map_err(|_| io::Error::other("response head"))?;
    }
    if let Some(id) = request_id {
        builder = builder
            .header("X-Request-Id", &id.to_string())
            .map_err(|_| io::Error::other("response head"))?;
    }
    // An authentication failure tells the client which scheme to use, and
    // nothing else.
    if error.code == ErrorCode::Unauthenticated {
        builder = builder
            .header("WWW-Authenticate", "Bearer")
            .map_err(|_| io::Error::other("response head"))?;
    }

    // Specification 12.2. The answer changes the moment a credit lands, and
    // the payment directions are not for a shared cache to keep.
    if error.code == ErrorCode::TokenBudgetExhausted {
        builder = builder
            .header("Cache-Control", "no-store")
            .map_err(|_| io::Error::other("response head"))?;
    }

    let head = builder
        .finish_with_length(payload.len())
        .map_err(|_| io::Error::other("response head"))?;
    writer.write(&head)?;
    writer.write(payload.as_bytes())?;
    writer.flush()?;
    Ok(Disposition::KeepAlive)
}

fn stream_response_head(
    request_id: RequestId,
    recovery_held: bool,
    report_status: bool,
    model: Option<&str>,
) -> io::Result<Vec<u8>> {
    let mut builder = ResponseBuilder::new(200)
        .header("Content-Type", "text/event-stream")
        .and_then(|b| b.header("Cache-Control", "no-store"))
        .and_then(|b| b.header("X-Accel-Buffering", "no"))
        .and_then(|b| b.header("X-Request-Id", &request_id.to_string()))
        .map_err(|_| io::Error::other("response head"))?;
    if recovery_held {
        builder = builder
            .header("X-HypeLLM-Recovery", "held")
            .map_err(|_| io::Error::other("response head"))?;
    }
    if report_status {
        builder = builder
            .header("X-HypeLLM-Status", "1")
            .map_err(|_| io::Error::other("response head"))?;
    }
    if let Some(model) = model {
        builder = builder.header_lossy(MODEL_HEADER, model);
    }
    builder
        .finish_streaming()
        .map_err(|_| io::Error::other("response head"))
}

/// Names the model a response came from: the serving target's native model,
/// or for a job that has not run, the alias it was submitted for. Absent from
/// errors and from responses that name no single model.
pub(crate) const MODEL_HEADER: &str = "X-HypeLLM-Model";

/// The native model of the target that served a successful outcome.
fn served_model(state: &RouterState, outcome: &pipeline::Outcome) -> Option<String> {
    let target = outcome.trace.chosen.as_ref()?;
    state
        .config()
        .snapshot
        .targets
        .get(target)
        .map(|t| t.native_model.clone())
}

fn write_json(
    writer: &mut ClientWriter,
    status: u16,
    payload: &str,
    request_id: RequestId,
    model: Option<&str>,
) -> io::Result<()> {
    write_json_with_recovery(writer, status, payload, request_id, false, model)
}

fn write_json_with_recovery(
    writer: &mut ClientWriter,
    status: u16,
    payload: &str,
    request_id: RequestId,
    recovery_held: bool,
    model: Option<&str>,
) -> io::Result<()> {
    let mut builder = ResponseBuilder::new(status)
        .header("Content-Type", "application/json")
        .and_then(|b| b.header("X-Request-Id", &request_id.to_string()))
        .map_err(|_| io::Error::other("response head"))?;
    if recovery_held {
        builder = builder
            .header("X-HypeLLM-Recovery", "held")
            .map_err(|_| io::Error::other("response head"))?;
    }
    if let Some(model) = model {
        builder = builder.header_lossy(MODEL_HEADER, model);
    }
    let head = builder
        .finish_with_length(payload.len())
        .map_err(|_| io::Error::other("response head"))?;
    writer.write(&head)?;
    writer.write(payload.as_bytes())?;
    writer.flush()
}

/// Serve one spooled part of an artifact job.
///
/// Its media type is from the protocol's closed set, none of it scriptable,
/// and it is sent with `nosniff` and as an attachment besides: a result is
/// bytes a service produced from a caller's prompt, and nothing here should
/// let a browser treat it as a page (orchestration §11.7).
fn write_part(
    writer: &mut ClientWriter,
    part: &crate::spool::SpooledPart,
    mut file: std::fs::File,
    request_id: RequestId,
    model: Option<&str>,
) -> io::Result<Disposition> {
    use std::io::Read;
    let length = usize::try_from(part.bytes).map_err(|_| io::Error::other("part length"))?;
    let disposition = format!("attachment; filename=\"{}\"", part.name.as_str());
    let head = ResponseBuilder::new(200)
        .header("Content-Type", part.media_type.as_str())
        .and_then(|b| b.header("Content-Disposition", &disposition))
        .and_then(|b| b.header("X-Content-Type-Options", "nosniff"))
        .and_then(|b| b.header("X-Request-Id", &request_id.to_string()))
        .map(|b| match model {
            Some(model) => b.header_lossy(MODEL_HEADER, model),
            None => b,
        })
        .and_then(|b| b.finish_with_length(length))
        .map_err(|_| io::Error::other("response head"))?;
    writer.write(&head)?;
    let mut buffer = vec![0_u8; 64 * 1024];
    let mut remaining = part.bytes;
    while remaining > 0 {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            // Shorter on disk than when it was spooled: the head has promised
            // a length the body cannot keep, so the connection is closed
            // rather than reused with its framing broken.
            return Ok(Disposition::Close);
        }
        let read_bytes = u64::try_from(read).unwrap_or(u64::MAX).min(remaining);
        let take = usize::try_from(read_bytes).unwrap_or(read);
        writer.write(buffer.get(..take).unwrap_or_default())?;
        remaining = remaining.saturating_sub(read_bytes);
    }
    writer.flush()?;
    Ok(Disposition::KeepAlive)
}

fn write_json_plain(
    writer: &mut ClientWriter,
    status: u16,
    payload: &str,
    no_store: bool,
) -> io::Result<()> {
    let head = ResponseBuilder::new(status)
        .header("Content-Type", "application/json")
        .and_then(|builder| {
            if no_store {
                builder.header("Cache-Control", "private, no-store")
            } else {
                Ok(builder)
            }
        })
        .and_then(|b| b.finish_with_length(payload.len()))
        .map_err(|_| io::Error::other("response head"))?;
    writer.write(&head)?;
    writer.write(payload.as_bytes())?;
    writer.flush()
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

    #[test]
    fn machine_outages_leave_the_normal_execution_allowance_after_recovery() {
        let text = crate::testing::default_config_text(8000)
            .replace("egress=local", "egress=local machine=box");
        let config = hypellm_config::load(
            &format!("{text}\nmachine id=box memory_bytes=1000000000000\n"),
            1,
        )
        .expect("valid machine configuration");
        let mut request = hypellm_adapters::testing::request_fixture();
        request.requested_model = hypellm_core::ids::AliasId::new("test-alias").expect("valid alias");
        request.limits.deadline = Deadline::at(120_000);
        allow_recovery(&config, &mut request);
        assert_eq!(request.limits.deadline.as_millis(), 1_020_000);

        // A caller's shorter artifact-job patience still caps the allowance.
        let caller = Deadline::at(60_000);
        assert_eq!(request.limits.deadline.min(caller).as_millis(), 60_000);
    }

    #[test]
    fn model_availability_reports_open_and_half_open_from_the_cached_breaker() {
        use hypellm_core::health::BreakerConfig;
        use hypellm_core::time::TestClock;
        let config = hypellm_config::load(&crate::testing::default_config_text(8000), 1).unwrap();
        let target = config.snapshot.targets.values().next().unwrap();
        let clock = Arc::new(TestClock::new());
        let breaker_config = BreakerConfig {
            min_samples: 1,
            ..BreakerConfig::DEFAULT
        };
        let health = HealthRegistry::new(clock, breaker_config);
        let observation = health.entry(&target.id, Operation::Chat);
        health.record_probe(&target.id, true);
        observation.breaker.record(false, 0);

        assert_eq!(
            model_target_availability(&health, false, None, target, 0).as_str(),
            "unavailable"
        );
        assert_eq!(
            model_target_availability(
                &health,
                false,
                None,
                target,
                breaker_config.base_cooldown_millis
            )
            .as_str(),
            "unknown"
        );
        // Discovery did not apply the half-open transition or take its slot.
        assert_eq!(observation.breaker.state(0), BreakerState::Open);
        assert!(
            observation
                .breaker
                .admit(breaker_config.base_cooldown_millis)
                .is_some()
        );
    }

    #[test]
    fn model_availability_uses_fresh_serving_fleet_evidence() {
        use hypellm_core::health::BreakerConfig;
        use hypellm_core::time::TestClock;
        use hypellm_fleet::state::{DeploymentObservation, ObservedState};
        let text = crate::testing::default_config_text(8000)
            + "\
fleet_agent id=local socket=\"/run/hypellm/fleet.sock\"
host id=spark agent=local arch=aarch64
accelerator id=spark-gpu0 host=spark kind=cuda memory_bytes=100000000000
deployment id=test target=local:model accelerator=spark-gpu0 memory_bytes=1000\n";
        let config = hypellm_config::load(&text, 1).unwrap();
        let target = config.snapshot.targets.values().next().unwrap();
        let deployment = config
            .fleet
            .deployment_for_target(&target.id)
            .unwrap()
            .id
            .clone();
        let mut fleet = FleetSnapshot {
            config: config.fleet,
            ..FleetSnapshot::empty()
        };
        let health = HealthRegistry::new(Arc::new(TestClock::new()), BreakerConfig::DEFAULT);
        assert_eq!(
            model_target_availability(&health, true, Some(&fleet), target, 0).as_str(),
            "unknown"
        );

        fleet.observed = true;
        assert_eq!(
            model_target_availability(&health, true, Some(&fleet), target, 0).as_str(),
            "unavailable"
        );
        fleet.inventory.deployments.insert(
            deployment.clone(),
            DeploymentObservation {
                deployment,
                state: ObservedState::Ready,
                observed_memory_bytes: 1_000,
                state_age_ms: 0,
                inflight: 0,
            },
        );
        assert_eq!(
            model_target_availability(&health, true, Some(&fleet), target, 0).as_str(),
            "reachable"
        );
        assert_eq!(
            model_target_availability(&health, true, Some(&fleet), target, 60_001).as_str(),
            "unknown"
        );
    }

    /// A configuration with two groups in one tenant and a third in another,
    /// so that both the membership filter and the tenant filter are exercised.
    const GROUPS: &str = "\
tenant id=acme
tenant id=other
provider id=p family=openai scheme=https host=api.example egress=remote
credential id=c scope=p
target id=p:m provider=p model=m operations=chat context=1000 max_output=100
alias id=a targets=p:m
group id=engineering tenant=acme members=svc:test,user:9
group id=finance tenant=acme members=user:9
group id=engineering-other tenant=other members=svc:test
";

    fn groups_of(principal: &str, tenant: &str) -> Vec<String> {
        // The upstream is never called; `router_with_config` only needs one to
        // exist, and `FakeUpstream` requires at least one canned response.
        let upstream = crate::testing::FakeUpstream::start_sequence(vec![
            crate::testing::CannedResponse::json(200, "{}"),
        ]);
        let router = crate::testing::router_with_config(&upstream, GROUPS);
        let tenant = hypellm_core::ids::TenantId::new(tenant).expect("tenant");
        let principal = hypellm_core::ids::PrincipalId::new(principal).expect("principal");
        groups_for(&router.state, &tenant, &principal)
            .iter()
            .map(|g| g.as_str().to_owned())
            .collect()
    }

    #[test]
    fn a_principal_belongs_only_to_the_groups_that_list_it() {
        // Before this was fixed, `groups_for` returned every group named in any
        // role binding, so every authenticated principal was a member of every
        // group — and specification 6.1 places group bindings above tenant
        // defaults, so one subject's policy applied to all of them.
        assert_eq!(groups_of("svc:test", "acme"), vec!["engineering"]);
    }

    #[test]
    fn a_principal_does_not_belong_to_a_group_that_omits_it() {
        // `finance` lists user:9 only.
        assert!(!groups_of("svc:test", "acme").contains(&"finance".to_owned()));
        assert_eq!(groups_of("user:9", "acme"), vec!["engineering", "finance"]);
    }

    #[test]
    fn group_membership_does_not_cross_tenants() {
        // `engineering-other` lists svc:test, but belongs to tenant `other`.
        // Reading it while acting for `acme` would hand one tenant another's
        // routing policy.
        assert_eq!(groups_of("svc:test", "acme"), vec!["engineering"]);
        assert_eq!(groups_of("svc:test", "other"), vec!["engineering-other"]);
    }

    #[test]
    fn an_unknown_principal_belongs_to_no_group() {
        assert!(groups_of("user:nobody", "acme").is_empty());
    }

    #[test]
    fn paths_map_to_their_dialect() {
        assert_eq!(
            protocol_for("/v1/messages"),
            ClientProtocol::AnthropicMessages
        );
        assert_eq!(
            protocol_for("/v1/chat/completions"),
            ClientProtocol::OpenAiChat
        );
        assert_eq!(
            protocol_for("/v1/embeddings"),
            ClientProtocol::OpenAiEmbeddings
        );
        assert_eq!(
            protocol_for("/v1/responses"),
            ClientProtocol::OpenAiResponses
        );
        assert_eq!(protocol_for("/anything"), ClientProtocol::Native);
    }

    #[test]
    fn the_specification_8_endpoints_are_all_known() {
        for path in [
            "/v1/chat/completions",
            "/v1/responses",
            "/v1/embeddings",
            "/v1/models",
            "/v1/model-availability",
            "/v1/messages",
            "/health/live",
            "/health/ready",
            "/v1/tokenize",
        ] {
            assert!(is_known_path(path), "{path} must be a known endpoint");
        }
    }

    #[test]
    fn path_matching_is_exact_and_undecoded() {
        // A router that normalises before matching can be walked somewhere the
        // caller did not name.
        assert!(!is_known_path("/v1/chat/completions/"));
        assert!(!is_known_path("/v1/chat/completions/../models"));
        assert!(!is_known_path("/V1/CHAT/COMPLETIONS"));
        assert!(!is_known_path("//v1/chat/completions"));
        assert!(!is_known_path("/v1/%63hat/completions"));
        assert!(!is_known_path("/v1/chat/completions?x=1"));
        assert!(!is_known_path(""));
    }

    #[test]
    fn operations_map_to_the_scope_they_need() {
        assert_eq!(Scope::for_operation(Operation::Chat), Scope::Inference);
        assert_eq!(
            Scope::for_operation(Operation::Embeddings),
            Scope::Embeddings
        );
        assert_eq!(Scope::for_operation(Operation::Tokenize), Scope::Tokenize);
    }
}
