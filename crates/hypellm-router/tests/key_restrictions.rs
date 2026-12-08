//! Per-key restrictions on the inference listener.
//!
//! A key narrows what its principal may use and can never widen it. These
//! tests hold the data plane to that: a restricted alias answers exactly as an
//! ungranted one, a restricted target is never dialled however well it ranks,
//! and a key's priority class lowers its principal's but never raises it.
//!
//! The restriction is written straight into the key store here; the
//! management endpoint that writes it is tested in `hypellm-admin-api`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use hypellm_core::admission::PriorityClass;
use hypellm_core::ids::{AliasId, KeyId, TargetId};
use hypellm_core::key_restriction::KeyRestriction;
use hypellm_core::time::Clock;
use hypellm_router::routes::InferenceHandler;
use hypellm_router::server::{Server, ServerConfig};
use hypellm_router::testing::{CannedResponse, FakeUpstream, TestRouter, router_with_config};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;
use wire_json::{Limits, parse_str};

struct Harness {
    address: SocketAddr,
    shutdown: hypellm_router::server::ShutdownHandle,
    thread: Option<std::thread::JoinHandle<()>>,
    router: TestRouter,
}

impl Harness {
    fn start(router: TestRouter) -> Self {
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
        }
    }

    /// The test key's record identifier: `hypellmk_<id>_<secret>`.
    fn key_id(&self) -> KeyId {
        key_id_of(&self.router.api_key)
    }

    fn restrict(&self, restriction: KeyRestriction) {
        assert!(self.router.state.keys.set_restrictions(&self.key_id(), restriction));
    }

    fn request(&self, method: &str, path: &str, body: &str) -> Response {
        send(self.address, &self.router.api_key, method, path, body)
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

fn key_id_of(secret: &str) -> KeyId {
    KeyId::new(secret.split('_').nth(1).expect("key id")).expect("key id")
}

struct Response {
    status: u16,
    body: String,
}

impl Response {
    fn json(&self) -> wire_json::Value {
        parse_str(&self.body, &Limits::DEFAULT)
            .unwrap_or_else(|e| panic!("body is not JSON ({e}): {}", self.body))
    }

    /// The error object with its per-request identifier removed, so two
    /// refusals can be compared byte for byte.
    fn error_shape(&self) -> String {
        let json = self.json();
        let error = json.get("error").expect("an error object");
        let mut fields: Vec<String> = error
            .as_object()
            .expect("object")
            .iter()
            .filter(|(name, _)| *name != "request_id")
            .map(|(name, value)| format!("{name}={}", wire_json::to_string(value)))
            .collect();
        fields.sort();
        fields.join(";")
    }
}

fn send(address: SocketAddr, key: &str, method: &str, path: &str, body: &str) -> Response {
    let mut stream = TcpStream::connect(address).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: router.test\r\nContent-Type: application/json\r\n\
         Connection: close\r\nAuthorization: Bearer {key}\r\nContent-Length: {}\r\n\r\n{body}",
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
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    Response { status, body }
}

fn ok_response(content: &str) -> CannedResponse {
    CannedResponse::json(
        200,
        &format!(
            r#"{{"id":"c","model":"m","choices":[{{"index":0,"message":{{"role":"assistant","content":"{content}"}},"finish_reason":"stop"}}],"usage":{{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}}}"#
        ),
    )
}

fn chat(model: &str, content: &str) -> String {
    format!(r#"{{"model":"{model}","messages":[{{"role":"user","content":"{content}"}}]}}"#)
}

fn alias(s: &str) -> AliasId {
    AliasId::new(s).unwrap()
}

/// Three aliases on one upstream. `agent` and `chat` are granted to the
/// tenant; `hidden` is granted to nobody, which is what a restricted alias
/// must be indistinguishable from.
fn three_aliases(port: u16) -> String {
    format!(
        "\
settings default_deadline_ms=5000 retry_budget_ms=5000 max_attempts=3
tenant id=acme
provider id=local family=openai scheme=http host=127.0.0.1 port={port} base_path=/v1 egress=local
target id=local:model provider=local model=test-model local=true operations=chat \\
       streaming=true context=100000 max_output=8192
alias id=agent targets=local:model
alias id=chat targets=local:model
alias id=hidden targets=local:model
grant scope=tenant:acme model=agent allow=true
grant scope=tenant:acme model=chat allow=true
binding id=default scope=tenant:acme model=* prefer=local:model
"
    )
}

#[test]
fn a_restricted_alias_is_refused_exactly_as_an_ungranted_one_and_is_not_listed() {
    let upstream = FakeUpstream::start(ok_response("served"));
    let harness = Harness::start(router_with_config(
        &upstream,
        &three_aliases(upstream.address.port()),
    ));

    // Before: the principal's ceiling lets the key use both granted aliases.
    assert_eq!(harness.request("POST", "/v1/chat/completions", &chat("chat", "x")).status, 200);

    harness.restrict(KeyRestriction {
        models: Some([alias("agent")].into_iter().collect()),
        ..KeyRestriction::default()
    });
    let served_before = upstream.served();

    let restricted = harness.request("POST", "/v1/chat/completions", &chat("chat", "x"));
    let ungranted = harness.request("POST", "/v1/chat/completions", &chat("hidden", "x"));
    assert_eq!(restricted.status, ungranted.status, "{}", restricted.body);
    assert_eq!(
        restricted.error_shape(),
        ungranted.error_shape(),
        "a restricted alias must not be distinguishable from one the principal has no grant for"
    );
    assert_eq!(restricted.status, 404, "{}", restricted.body);
    assert_eq!(upstream.served(), served_before, "a restricted alias reached the provider");

    // The alias it keeps still works.
    assert_eq!(harness.request("POST", "/v1/chat/completions", &chat("agent", "x")).status, 200);

    // And the listing shows what the key can call, not what its principal can.
    let listed = harness.request("GET", "/v1/models", "");
    let ids: Vec<String> = listed
        .json()
        .field_array("data")
        .unwrap()
        .iter()
        .map(|m| m.field_str("id").unwrap().to_owned())
        .collect();
    assert_eq!(ids, vec!["agent".to_owned()]);
}

#[test]
fn a_restriction_cannot_reach_an_alias_its_principal_is_not_granted() {
    // Naming an ungranted alias in the key's list adds nothing: the grant is
    // still required, so the key's set is always a subset.
    let upstream = FakeUpstream::start(ok_response("served"));
    let harness = Harness::start(router_with_config(
        &upstream,
        &three_aliases(upstream.address.port()),
    ));
    harness.restrict(KeyRestriction {
        models: Some([alias("agent"), alias("hidden")].into_iter().collect()),
        ..KeyRestriction::default()
    });
    assert_eq!(harness.request("POST", "/v1/chat/completions", &chat("hidden", "x")).status, 404);
    assert_eq!(upstream.served(), 0);
}

#[test]
fn a_key_limited_to_one_target_is_never_served_by_a_better_ranked_one() {
    // Adversarial: the target the key is kept off is preferred by the binding,
    // local, and cheaper — everything that would make routing pick it.
    let preferred = FakeUpstream::start(ok_response("preferred"));
    let allowed = FakeUpstream::start(ok_response("allowed"));
    let config = format!(
        "\
settings default_deadline_ms=5000 retry_budget_ms=5000 max_attempts=3
tenant id=acme
provider id=near family=openai scheme=http host=127.0.0.1 port={near} base_path=/v1 egress=local
provider id=far family=openai scheme=http host=127.0.0.1 port={far} base_path=/v1 egress=local
target id=near:model provider=near model=test-model local=true operations=chat \\
       streaming=true context=100000 max_output=8192 cost=0
target id=far:model provider=far model=test-model local=true operations=chat \\
       streaming=true context=100000 max_output=8192 cost=9
alias id=agent targets=near:model,far:model family_failover=true
grant scope=tenant:acme model=* allow=true
binding id=default scope=tenant:acme model=* prefer=near:model,far:model
",
        near = preferred.address.port(),
        far = allowed.address.port(),
    );
    let harness = Harness::start(router_with_config(&preferred, &config));

    let open = harness.request("POST", "/v1/chat/completions", &chat("agent", "x"));
    assert_eq!(open.status, 200, "{}", open.body);
    assert_eq!(preferred.served(), 1, "the fixture must prefer the near target");

    harness.restrict(KeyRestriction {
        targets: Some([TargetId::new("far:model").unwrap()].into_iter().collect()),
        ..KeyRestriction::default()
    });
    // The near target has already served chat. Its positive evidence cannot
    // make the alias reachable to this key while the far target is unobserved.
    let availability = harness.request("GET", "/v1/model-availability", "");
    assert_eq!(availability.status, 200);
    let json = availability.json();
    assert_eq!(
        json.field_array("data").unwrap()[0]
            .field_str("status")
            .unwrap(),
        "unknown"
    );
    for _ in 0..3 {
        let response = harness.request("POST", "/v1/chat/completions", &chat("agent", "x"));
        assert_eq!(response.status, 200, "{}", response.body);
    }
    assert_eq!(preferred.served(), 1, "a restricted target was dialled");
    assert_eq!(allowed.served(), 3);
    let availability = harness.request("GET", "/v1/model-availability", "");
    assert_eq!(availability.status, 200);
    let json = availability.json();
    assert_eq!(
        json.field_array("data").unwrap()[0]
            .field_str("status")
            .unwrap(),
        "reachable"
    );

    // Restricted to a target the alias does not have: nothing remains, and it
    // answers as an alias the key cannot see, which is what `/v1/models`
    // now says it is.
    harness.restrict(KeyRestriction {
        targets: Some([TargetId::new("elsewhere:model").unwrap()].into_iter().collect()),
        ..KeyRestriction::default()
    });
    let none = harness.request("POST", "/v1/chat/completions", &chat("agent", "x"));
    assert_eq!(none.status, 404, "{}", none.body);
    assert!(
        harness
            .request("GET", "/v1/models", "")
            .json()
            .field_array("data")
            .unwrap()
            .is_empty()
    );
    let availability = harness.request("GET", "/v1/model-availability", "");
    assert_eq!(availability.status, 200);
    assert!(availability.json().field_array("data").unwrap().is_empty());
    assert_eq!(preferred.served() + allowed.served(), 4);
}

#[test]
fn a_batch_key_queues_behind_a_standard_one_from_the_same_principal() {
    // One slot, a queue. The first request holds the slot; a batch-restricted
    // key queues next, then an unrestricted key of the same principal. When
    // the slot frees, the standard request must go first. Without the cap the
    // two queue at the principal's class and FIFO serves the batch one first.
    let upstream = FakeUpstream::start(ok_response("ok").after(Duration::from_millis(300)));
    let port = upstream.address.port();
    let config = format!(
        "\
settings default_deadline_ms=10000 retry_budget_ms=10000 max_attempts=1
tenant id=acme
provider id=local family=openai scheme=http host=127.0.0.1 port={port} base_path=/v1 egress=local
target id=local:model provider=local model=test-model local=true operations=chat \\
       streaming=true context=100000 max_output=8192 concurrency=1
alias id=agent targets=local:model
grant scope=tenant:acme model=* allow=true
binding id=default scope=tenant:acme model=* prefer=local:model
quota scope=target:local:model concurrency=1 queued=4
"
    );
    let harness = Harness::start(router_with_config(&upstream, &config));

    let standard_key = harness
        .router
        .state
        .keys
        .create(
            hypellm_core::ids::TenantId::new("acme").unwrap(),
            hypellm_core::ids::PrincipalId::new("svc:test").unwrap(),
            vec![hypellm_auth::Scope::Inference],
            None,
            hypellm_auth::SourceRestriction::Any,
            None,
            harness.router.state.clock.wall_millis(),
        )
        .unwrap()
        .into_secret();
    harness.restrict(KeyRestriction {
        priority: Some(PriorityClass::Batch),
        ..KeyRestriction::default()
    });

    let address = harness.address;
    let spawn = |key: String, content: &'static str| {
        std::thread::spawn(move || {
            send(address, &key, "POST", "/v1/chat/completions", &chat("agent", content))
        })
    };
    let hold = spawn(standard_key.clone(), "hold");
    std::thread::sleep(Duration::from_millis(80));
    let batch = spawn(harness.router.api_key.clone(), "batch");
    std::thread::sleep(Duration::from_millis(80));
    let standard = spawn(standard_key, "standard");

    for handle in [hold, batch, standard] {
        let response = handle.join().expect("thread");
        assert_eq!(response.status, 200, "{}", response.body);
    }
    let order: Vec<&str> = upstream
        .received()
        .iter()
        .map(|raw| {
            let text = String::from_utf8_lossy(raw);
            ["hold", "batch", "standard"]
                .into_iter()
                .find(|marker| text.contains(&format!("\"{marker}\"")))
                .unwrap_or("?")
        })
        .collect();
    assert_eq!(order, vec!["hold", "standard", "batch"]);
}

/// Mint a key through the management API, as the Keys screen does, and return
/// its one-time secret.
fn mint_through_the_management_api(router: &TestRouter, body: &str) -> (u16, String) {
    use hypellm_core::rbac::Role;
    let api = hypellm_admin_api::AdminApi::new(Arc::new(hypellm_router::admin::admin_state_from(
        &router.state,
        hypellm_admin_api::CorsPolicy::with_origins(Vec::new()),
        None,
        None,
        b"oidc-key-for-tests",
        &[],
    )));
    let state = &router.state;
    let issued = state
        .sessions
        .issue(
            hypellm_core::ids::PrincipalId::new("user:keys").unwrap(),
            hypellm_core::ids::TenantId::new("acme").unwrap(),
            None,
            None,
            vec![Role::KeyManager],
            hypellm_auth::AuthMethod::Password,
            state.clock.now_millis(),
        )
        .expect("session");
    let version = state.config().snapshot.version;
    state
        .sessions
        .refresh_roles(&issued.session.digest, vec![Role::KeyManager], version)
        .expect("session");
    let mut headers = wire_http1::Headers::default();
    headers
        .append(
            "cookie",
            &format!("{}={}", hypellm_auth::session::COOKIE_NAME, issued.token),
        )
        .unwrap();
    headers
        .append(hypellm_auth::session::CSRF_HEADER, &issued.csrf_token)
        .unwrap();
    headers.append("content-type", "application/json").unwrap();
    let request = hypellm_admin_api::AdminRequest {
        method: &wire_http1::Method::Post,
        path: "/admin/v1/keys",
        query: None,
        headers: &headers,
        body: body.as_bytes(),
        peer: None,
        request_id: "0".repeat(32),
    };
    match api.handle(&request) {
        Ok(response) => {
            let json = parse_str(&response.body, &Limits::DEFAULT).expect("json");
            (response.status, json.field_str("secret").unwrap_or_default().to_owned())
        }
        Err(error) => (error.status(), String::new()),
    }
}

#[test]
fn a_key_minted_narrowed_is_narrowed_from_its_first_request() {
    // The gap this closes: a key minted unrestricted and narrowed afterwards
    // could be used, between the two, as widely as its principal allows.
    let upstream = FakeUpstream::start(ok_response("served"));
    let harness = Harness::start(router_with_config(
        &upstream,
        &three_aliases(upstream.address.port()),
    ));
    let (status, secret) = mint_through_the_management_api(
        &harness.router,
        r#"{"principal":"svc:test","scopes":["inference","models"],
            "restrictions":{"models":["agent"],"targets":null,"hosts":null,"priority":null}}"#,
    );
    assert_eq!(status, 201);

    // The very first request the new key makes.
    let first = send(harness.address, &secret, "POST", "/v1/chat/completions", &chat("chat", "x"));
    assert_eq!(first.status, 404, "{}", first.body);
    let listed = send(harness.address, &secret, "GET", "/v1/models", "");
    let ids: Vec<String> = listed
        .json()
        .field_array("data")
        .unwrap()
        .iter()
        .map(|m| m.field_str("id").unwrap().to_owned())
        .collect();
    assert_eq!(ids, vec!["agent".to_owned()]);
    let kept = send(harness.address, &secret, "POST", "/v1/chat/completions", &chat("agent", "x"));
    assert_eq!(kept.status, 200, "{}", kept.body);
}

#[test]
fn a_jobs_class_is_its_principals_lowered_by_its_key_and_never_raised() {
    // Orchestration §11.9: the job queue resolves a caller's class exactly as
    // admission does. The test key's principal is configured `batch`; a key
    // that asks for `interactive` must not lift it, and a key narrowed to
    // `batch` must lower a principal that is `standard`.
    let upstream = FakeUpstream::start(ok_response("ok"));
    let config = format!(
        "{}quota scope=principal:svc:test class=batch\n",
        three_aliases(upstream.address.port())
    );
    let harness = Harness::start(router_with_config(&upstream, &config));
    let class_of = |key: &str| {
        let response = send(harness.address, key, "POST", "/v1/jobs", &chat("agent", "x"));
        assert_eq!(response.status, 202, "{}", response.body);
        response
            .json()
            .get("class")
            .and_then(wire_json::Value::as_str)
            .expect("a job reports its class")
            .to_owned()
    };

    harness.restrict(KeyRestriction {
        priority: Some(PriorityClass::Interactive),
        ..KeyRestriction::default()
    });
    assert_eq!(class_of(&harness.router.api_key), "batch", "a key raised its principal's class");

    let other = harness
        .router
        .state
        .keys
        .create(
            hypellm_core::ids::TenantId::new("acme").unwrap(),
            hypellm_core::ids::PrincipalId::new("svc:other").unwrap(),
            vec![hypellm_auth::Scope::Inference],
            None,
            hypellm_auth::SourceRestriction::Any,
            None,
            harness.router.state.clock.wall_millis(),
        )
        .unwrap()
        .into_secret();
    assert_eq!(class_of(&other), "standard");
    assert!(harness.router.state.keys.set_restrictions(
        &key_id_of(&other),
        KeyRestriction {
            priority: Some(PriorityClass::Batch),
            ..KeyRestriction::default()
        },
    ));
    assert_eq!(class_of(&other), "batch", "a batch key did not lower its job");
}

// -- One key per model family --------------------------------------------
//
// Two families behind the same aliases, each on a GPU an autoscaler starts when
// that target's demand series move. A key limited to one family must never
// move the other's, or a user of one model starts the other's machine.
//
// Adversarial throughout: the family the key is kept off sorts first by target
// id and is preferred by the binding, so anything that falls back to either
// order charges the wrong machine.

const KEPT_OFF: [&str; 2] = ["a-inkling:model", "a-inkling:semif"];
const KEPT: [&str; 2] = ["z-qwen:model", "z-qwen:semif"];

/// The chat and the rerank request, each with the alias and the one kept
/// target that serves it.
fn family_requests() -> [(&'static str, &'static str, &'static str, String); 2] {
    [
        ("/v1/chat/completions", "agent", KEPT[0], chat("agent", "x")),
        (
            "/v1/rerank",
            "decide",
            KEPT[1],
            r#"{"model":"decide","query":"which?","documents":["one","two","three"]}"#.to_owned(),
        ),
    ]
}

/// The two families' scorer replies differ only in the model they report.
fn score_response(model: &str) -> CannedResponse {
    CannedResponse::json(
        200,
        &format!(
            r#"{{"id":"row-1","option_ids":["0","1","2"],"probabilities":[0.1,0.8,0.1],
                "option_logits":[22.3,27.7,20.9],"input_tokens":131,
                "model":{{"source":"{model}","gguf":{{"file":"{model}.gguf"}}}},
                "forward_seconds":0.48}}"#
        ),
    )
}

struct Families {
    harness: Harness,
    inkling: FakeUpstream,
    qwen: FakeUpstream,
}

/// A router with every target of both families probed unreachable.
fn two_cold_families(path: &str) -> Families {
    let reply = |name: &str| {
        if path == "/v1/rerank" {
            score_response(name)
        } else {
            ok_response(name)
        }
    };
    let inkling = FakeUpstream::start(reply("inkling"));
    let qwen = FakeUpstream::start(reply("qwen"));
    let family = |id: &str, port: u16| {
        format!(
            "\
provider id={id} family=llamacpp scheme=http host=127.0.0.1 port={port} base_path=/v1 egress=local recovery_wait_ms=8000
provider id={id}-semif family=semif scheme=http host=127.0.0.1 port={port} egress=local recovery_wait_ms=8000
target id={id}:model provider={id} model={id} local=true operations=chat \\
       streaming=true context=100000 max_output=8192
target id={id}:semif provider={id}-semif model={id} local=true operations=rerank \\
       capabilities=rerank streaming=false context=4096 max_output=1
"
        )
    };
    let config = format!(
        "\
settings default_deadline_ms=9000 retry_budget_ms=9000 max_attempts=3
tenant id=acme
{}{}\
alias id=agent targets=a-inkling:model,z-qwen:model family_failover=true
alias id=decide capability=rerank targets=a-inkling:semif,z-qwen:semif
grant scope=tenant:acme model=* allow=true
binding id=chat scope=tenant:acme model=agent prefer=a-inkling:model,z-qwen:model
binding id=decide scope=tenant:acme model=decide prefer=a-inkling:semif,z-qwen:semif
",
        family("a-inkling", inkling.address.port()),
        family("z-qwen", qwen.address.port()),
    );
    let families = Families {
        harness: Harness::start(router_with_config(&inkling, &config)),
        inkling,
        qwen,
    };
    for target in KEPT_OFF.iter().chain(&KEPT) {
        families.probe(target, false);
    }
    families
}

impl Families {
    /// Two probes, which is what moves a target between reachable and not.
    fn probe(&self, target: &str, ok: bool) {
        let target = TargetId::new(target).unwrap();
        for _ in 0..2 {
            self.harness.router.state.health.record_probe(&target, ok);
        }
    }

    fn keep_to_qwen(&self) {
        self.harness.restrict(KeyRestriction {
            targets: Some(KEPT.iter().map(|t| TargetId::new(*t).unwrap()).collect()),
            ..KeyRestriction::default()
        });
    }

    fn waiting(&self, alias: &str, target: &str) -> i64 {
        use hypellm_telemetry::{LabelName, Labels, names};
        let labels = Labels::new()
            .with(LabelName::Reason, "recovery")
            .with(LabelName::Alias, alias)
            .with(LabelName::Target, target);
        self.harness
            .router
            .state
            .telemetry
            .metrics
            .gauge_value(names::PENDING_REQUESTS, &labels)
            .unwrap_or(0)
    }

    /// Poll until a request is counted as waiting on `target`.
    fn until_waiting(&self, alias: &str, target: &str) {
        let until = std::time::Instant::now() + Duration::from_secs(5);
        while self.waiting(alias, target) == 0 {
            assert!(
                std::time::Instant::now() < until,
                "no request was ever counted as waiting on {target}"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// No series an autoscaler starts a machine on names a kept-off target.
    ///
    /// A series that exists at zero fails too: the gauge returns to zero when
    /// the wait ends, so existing at all is the evidence it once moved.
    fn assert_kept_off_untouched(&self) {
        let exposition = self.harness.router.state.telemetry.metrics.exposition();
        for line in exposition.lines().filter(|line| {
            [
                "hypellm_pending_requests",
                "hypellm_queue_depth",
                "hypellm_active_streams",
                "hypellm_upstream_",
            ]
            .iter()
            .any(|name| line.starts_with(name))
        }) {
            for target in KEPT_OFF {
                assert!(!line.contains(target), "the other family's series moved: {line}");
            }
        }
        assert_eq!(self.inkling.served(), 0, "the other family was dialled");
    }

    /// Start the request, see it held on the kept target alone, bring that
    /// target back, and return the answer.
    fn hold_then_wake(&self, path: &str, alias: &str, target: &str, body: &str) -> Response {
        std::thread::scope(|scope| {
            let request = scope.spawn(|| self.harness.request("POST", path, body));
            self.until_waiting(alias, target);
            // Several retry rounds, so a later round charging the other
            // family would be seen.
            std::thread::sleep(Duration::from_millis(1_200));
            assert!(!request.is_finished(), "{path} was answered instead of held");
            assert_eq!(self.waiting(alias, target), 1, "{path}");
            self.assert_kept_off_untouched();
            self.probe(target, true);
            request.join().expect("request thread")
        })
    }
}

#[test]
fn with_both_families_cold_a_restricted_key_waits_on_its_own_and_wakes_no_other() {
    for (path, alias, target, body) in family_requests() {
        let families = two_cold_families(path);
        families.keep_to_qwen();

        let response = families.hold_then_wake(path, alias, target, &body);
        assert_eq!(response.status, 200, "{path}: {}", response.body);
        assert!(response.body.contains("qwen"), "{path}: {}", response.body);
        if path == "/v1/rerank" {
            assert_eq!(
                response.json().get("hypellm").unwrap().field_str("native_model").unwrap(),
                "qwen.gguf",
                "per-model thresholds need the model that scored it"
            );
        }
        assert_eq!(families.qwen.served(), 1, "{path}");
        assert_eq!(families.waiting(alias, target), 0, "{path}: the wait was not released");
        families.assert_kept_off_untouched();
    }
}

#[test]
fn a_restricted_key_waits_for_its_cold_family_while_the_other_is_warm() {
    for (path, alias, target, body) in family_requests() {
        let families = two_cold_families(path);
        for kept_off in KEPT_OFF {
            families.probe(kept_off, true);
        }
        families.keep_to_qwen();

        let response = families.hold_then_wake(path, alias, target, &body);
        assert_eq!(response.status, 200, "{path}: {}", response.body);
        assert!(response.body.contains("qwen"), "{path}: {}", response.body);
        families.assert_kept_off_untouched();
    }
}

#[test]
fn without_a_restriction_both_families_cold_charges_the_first_by_target_id() {
    // The control for the two tests above: the same fixture, the same
    // requests, no restriction. It is also why every key that can reach an
    // alias with two families has to be restricted.
    for (path, alias, _, body) in family_requests() {
        let families = two_cold_families(path);
        let first = if alias == "agent" { KEPT_OFF[0] } else { KEPT_OFF[1] };
        std::thread::scope(|scope| {
            let request = scope.spawn(|| families.harness.request("POST", path, &body));
            families.until_waiting(alias, first);
            families.probe(first, true);
            assert_eq!(request.join().expect("request thread").status, 200, "{path}");
        });
        assert_eq!(families.inkling.served(), 1, "{path}");
        assert_eq!(families.qwen.served(), 0, "{path}");
    }
}
