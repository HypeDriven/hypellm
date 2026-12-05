//! Artifact jobs through a job shim, end to end (orchestration §11.3–§11.5):
//! a real router and job workers, `POST /v1/jobs` over a socket, and a
//! simulated shim speaking the protocol on another.
//!
//! Each test names the property it would catch the absence of. The shim is
//! scripted to be adversarial where the property is about what a shim can do
//! to the router: a part longer than it said, a type other than it said.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "specification 18.2 permits these in tests"
)]

use hypellm_adapters::job::ProviderJobId;
use hypellm_core::admission::PriorityClass;
use hypellm_core::canonical::Operation;
use hypellm_core::ids::{AliasId, PrincipalId, RequestId, TargetId, TenantId};
use hypellm_core::time::Clock;
use hypellm_router::job_resume::{Marker, Markers};
use hypellm_router::routes::InferenceHandler;
use hypellm_router::server::{Server, ServerConfig};
use hypellm_router::testing::{
    FakeUpstream, CannedResponse, ShimPart, ShimScript, SimulatedShim, TestRouter, router_with_config,
};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};
use wire_json::{Limits, Value, parse};

const PNG: &str = "iVBORw0KGgo=";

fn config(shim: u16) -> String {
    format!(
        "\
settings state_dir=/tmp/hypellm-test default_deadline_ms=60000 retry_budget_ms=60000 \\
         max_attempts=1 job_retention_ms=60000 max_job_part_bytes=134217728
tenant id=acme
credential id=cred_shim
provider id=trellis family=job scheme=http host=127.0.0.1 port={shim} egress=local credential=cred_shim
target id=trellis:img3d provider=trellis model=trellis local=true operations=job \\
       capabilities=image-to-3d concurrency=1
alias id=mesh capability=image-to-3d targets=trellis:img3d
grant scope=tenant:acme model=* allow=true
binding id=default scope=tenant:acme model=* prefer=trellis:img3d
"
    )
}

struct Harness {
    address: SocketAddr,
    shutdown: hypellm_router::server::ShutdownHandle,
    thread: Option<std::thread::JoinHandle<()>>,
    workers: Vec<std::thread::JoinHandle<()>>,
    router: TestRouter,
    shim: SimulatedShim,
    _upstream: FakeUpstream,
}

impl Harness {
    fn start(script: ShimScript) -> Self {
        Self::start_with(script, config)
    }

    /// As [`Harness::start`], with the configuration built from the shim's
    /// port by `text`.
    fn start_with(script: ShimScript, text: impl Fn(u16) -> String) -> Self {
        let shim = SimulatedShim::start(script);
        let upstream = FakeUpstream::start(CannedResponse::json(200, "{}"));
        let router = router_with_config(&upstream, &text(shim.address.port()));
        let clock: Arc<dyn Clock> = Arc::clone(&router.state.clock);
        let server = Server::bind("127.0.0.1:0", ServerConfig::inference(), clock).unwrap();
        let address = server.local_addr().unwrap();
        let shutdown = server.shutdown_handle();
        let handler = Arc::new(InferenceHandler::new(Arc::clone(&router.state)));
        let thread = std::thread::spawn(move || {
            let _ = server.serve(handler);
        });
        let workers = (0..2)
            .map(|_| {
                let state = Arc::clone(&router.state);
                std::thread::spawn(move || hypellm_router::jobs::worker_loop(&state))
            })
            .collect();
        Self {
            address,
            shutdown,
            thread: Some(thread),
            workers,
            router,
            shim,
            _upstream: upstream,
        }
    }

    fn call(&self, method: &str, path: &str, body: &str) -> Response {
        request(self.address, &self.router.api_key, method, path, body)
    }

    fn submit(&self, body: &str) -> String {
        let response = self.call("POST", "/v1/jobs", body);
        assert_eq!(response.status, 202, "{}", response.text());
        response.json().get("job_id").and_then(Value::as_str).unwrap().to_owned()
    }

    fn wait_terminal(&self, job: &str) -> Value {
        let until = Instant::now() + Duration::from_secs(30);
        loop {
            let view = self.call("GET", &format!("/v1/jobs/{job}"), "").json();
            let state = view.get("state").and_then(Value::as_str).unwrap_or_default().to_owned();
            if matches!(state.as_str(), "succeeded" | "failed" | "cancelled") {
                return view;
            }
            assert!(Instant::now() < until, "job stuck in {state}");
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    fn spool_dir(&self, job: &str) -> std::path::PathBuf {
        self.router.dir.path().join("jobs").join(job)
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        if let Some(jobs) = self.router.state.jobs() {
            jobs.shutdown();
        }
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
        self.shutdown.shutdown();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct Response {
    status: u16,
    head: String,
    body: Vec<u8>,
}

impl Response {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn json(&self) -> Value {
        parse(&self.body, &Limits::DEFAULT).unwrap_or_else(|_| panic!("not JSON: {}", self.text()))
    }

    fn header(&self, name: &str) -> Option<String> {
        self.head.lines().find_map(|line| {
            let (n, v) = line.split_once(':')?;
            n.trim().eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
        })
    }
}

fn request(address: SocketAddr, key: &str, method: &str, path: &str, body: &str) -> Response {
    let raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: router.test\r\nContent-Type: application/json\r\n\
         Connection: close\r\nAuthorization: Bearer {key}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let mut stream = TcpStream::connect(address).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    stream.write_all(raw.as_bytes()).unwrap();
    let mut bytes = Vec::new();
    let _ = stream.read_to_end(&mut bytes);
    let split = bytes.windows(4).position(|w| w == b"\r\n\r\n").expect("a response head");
    let head = String::from_utf8_lossy(&bytes[..split]).into_owned();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    Response {
        status,
        head,
        body: bytes[split + 4..].to_vec(),
    }
}

fn mesh_job() -> String {
    format!(
        r#"{{"model":"mesh","verb":"image-to-3d","prompt":"a chair",
            "params":{{"seed":7}},
            "inputs":[{{"name":"image","media_type":"image/png","data":"{PNG}"}}]}}"#
    )
}

#[test]
fn an_artifact_job_reaches_its_shim_and_its_parts_are_served_as_attachments() {
    let glb = b"glTF-binary-mesh-bytes".to_vec();
    let ply = vec![7_u8; 4096];
    let h = Harness::start(ShimScript::succeeding(vec![
        ShimPart::honest("mesh", "model/gltf-binary", &glb),
        ShimPart::honest("points", "application/octet-stream", &ply),
    ]));
    let submitted = h.call("POST", "/v1/jobs", &mesh_job());
    assert_eq!(submitted.status, 202, "{}", submitted.text());
    // The alias until it has run; the shim target's native model after.
    assert_eq!(submitted.header("x-hypellm-model").as_deref(), Some("mesh"));
    let job = submitted.json().get("job_id").and_then(Value::as_str).unwrap().to_owned();
    let view = h.wait_terminal(&job);
    assert_eq!(view.get("state").and_then(Value::as_str), Some("succeeded"), "{view:?}");
    let polled = h.call("GET", &format!("/v1/jobs/{job}"), "");
    assert_eq!(polled.header("x-hypellm-model").as_deref(), Some("trellis"));
    let parts = view.get("parts").and_then(Value::as_array).expect("parts listed");
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].get("name").and_then(Value::as_str), Some("mesh"));
    assert_eq!(
        parts[0].get("sha256").and_then(Value::as_str).map(str::to_owned),
        Some(hypellm_crypto::hex::encode(&hypellm_crypto::sha256::sha256(&glb)))
    );

    // The first part is the result, served as an attachment that cannot be
    // sniffed into a page.
    let result = h.call("GET", &format!("/v1/jobs/{job}/result"), "");
    assert_eq!(result.status, 200);
    assert_eq!(result.body, glb);
    assert_eq!(result.header("content-type").as_deref(), Some("model/gltf-binary"));
    assert_eq!(result.header("x-content-type-options").as_deref(), Some("nosniff"));
    assert!(result.header("content-disposition").unwrap_or_default().starts_with("attachment"));
    assert_eq!(result.header("x-hypellm-model").as_deref(), Some("trellis"));
    let points = h.call("GET", &format!("/v1/jobs/{job}/result/points"), "");
    assert_eq!(points.body, ply);
    assert_eq!(points.header("x-hypellm-model").as_deref(), Some("trellis"));
    assert_eq!(h.call("GET", &format!("/v1/jobs/{job}/result/nothing"), "").status, 404);

    // Every request to the shim carried the router's credential, and the
    // input travelled inline.
    let log = h.shim.log();
    assert!(!log.is_empty() && log.iter().all(|line| line.ends_with(" auth")), "{log:?}");
    let submit = parse(&h.shim.submits()[0], &Limits::DEFAULT).unwrap();
    assert_eq!(submit.get("verb").and_then(Value::as_str), Some("image-to-3d"));
    let inputs = submit.get("inputs").and_then(Value::as_array).unwrap();
    assert_eq!(inputs[0].get("data").and_then(Value::as_str), Some(PNG));
}

#[test]
fn a_part_larger_than_an_ordinary_upstream_body_is_fetched_whole() {
    // A TRELLIS.2 mesh_ply is ~190 MB (2026-11-24). The part limit is
    // `max_job_part_bytes` (1 GiB by default), not the 64 MiB cap on an
    // ordinary upstream reply: a part one byte past that cap must be spooled
    // and served intact, not refused at its response head.
    let big = vec![0x5a_u8; 64 * 1024 * 1024 + 1];
    let h = Harness::start(ShimScript::succeeding(vec![
        ShimPart::honest("mesh", "model/gltf-binary", b"glb"),
        ShimPart::honest("geometry", "application/octet-stream", &big),
    ]));
    let job = h.submit(&mesh_job());
    let view = h.wait_terminal(&job);
    assert_eq!(view.get("state").and_then(Value::as_str), Some("succeeded"), "{view:?}");
    let parts = view.get("parts").and_then(Value::as_array).expect("parts listed");
    assert_eq!(
        parts[1].get("sha256").and_then(Value::as_str).map(str::to_owned),
        Some(hypellm_crypto::hex::encode(&hypellm_crypto::sha256::sha256(&big)))
    );
    let served = h.call("GET", &format!("/v1/jobs/{job}/result/geometry"), "");
    assert_eq!(served.status, 200);
    assert!(served.body == big, "the served part differs from what the shim produced");
}

#[test]
fn a_part_longer_than_its_declared_length_fails_the_job_and_leaves_no_spool_file() {
    // Orchestration §11.8: the shim declares 8 bytes and serves 9 — for the
    // second part, after the first was spooled honestly, so the cleanup has
    // a file to remove.
    let mut liar = ShimPart::honest("points", "application/octet-stream", b"123456789");
    liar.declared_bytes = 8;
    let h = Harness::start(ShimScript::succeeding(vec![
        ShimPart::honest("mesh", "model/gltf-binary", b"honest"),
        liar,
    ]));
    let job = h.submit(&mesh_job());
    let view = h.wait_terminal(&job);
    assert_eq!(view.get("state").and_then(Value::as_str), Some("failed"), "{view:?}");
    assert!(!h.spool_dir(&job).exists(), "a spool file outlived a failed fetch");
    assert_eq!(h.call("GET", &format!("/v1/jobs/{job}/result"), "").status, 404);
}

#[test]
fn a_part_whose_type_differs_from_its_status_is_never_spooled_or_served() {
    // Declared a mesh, served a page: the head check refuses it before a byte
    // is kept, and nothing scriptable reaches a browser.
    let mut page = ShimPart::honest("mesh", "model/gltf-binary", b"<script>1</script>");
    page.served_type = "text/html".to_owned();
    let h = Harness::start(ShimScript::succeeding(vec![page]));
    let job = h.submit(&mesh_job());
    let view = h.wait_terminal(&job);
    assert_eq!(view.get("state").and_then(Value::as_str), Some("failed"), "{view:?}");
    assert!(!h.spool_dir(&job).exists());
}

#[test]
fn a_shim_that_has_not_loaded_its_model_makes_the_job_wait_rather_than_fail() {
    let mut script = ShimScript::succeeding(vec![ShimPart::honest("mesh", "model/gltf-binary", b"m")]);
    script.submit_refusals = vec![(503, "not_ready")];
    let h = Harness::start(script);
    let job = h.submit(&mesh_job());
    let view = h.wait_terminal(&job);
    assert_eq!(view.get("state").and_then(Value::as_str), Some("succeeded"), "{view:?}");
    assert_eq!(h.shim.submits().len(), 2, "the job was not tried again");
}

#[test]
fn a_shim_busy_or_out_of_memory_is_not_counted_against_its_health() {
    // A shim runs one job at a time and says `not_ready` while it does: that is
    // a full slot, not a sick service, and counting it would open the circuit
    // on a healthy shim after a restart, when the queue tries it back to back.
    let mut script = ShimScript::succeeding(vec![ShimPart::honest("mesh", "model/gltf-binary", b"m")]);
    script.submit_refusals = vec![(503, "not_ready"), (503, "out_of_memory")];
    let h = Harness::start(script);
    let job = h.submit(&mesh_job());
    let view = h.wait_terminal(&job);
    assert_eq!(view.get("state").and_then(Value::as_str), Some("succeeded"), "{view:?}");
    assert_eq!(h.shim.submits().len(), 3);
    let health = h
        .router
        .state
        .health
        .entry(&TargetId::new("trellis:img3d").unwrap(), Operation::Job);
    assert_eq!(health.total_failures(), 0, "a busy shim was counted as a failing one");
    // Each refusal is still on the record, as what it was.
    let failed = attempt_lines(&h);
    assert_eq!(failed.len(), 2, "{failed:?}");
    assert!(failed[0].contains(r#""provider_code":"not_ready""#), "{}", failed[0]);
    assert!(failed[1].contains(r#""provider_code":"out_of_memory""#), "{}", failed[1]);
    assert!(failed.iter().all(|l| l.contains(r#""error_class":"rate_limited""#)), "{failed:?}");
}

/// The `request.attempt_failed` lines the router logged.
fn attempt_lines(h: &Harness) -> Vec<String> {
    h.router
        .logs
        .lines()
        .into_iter()
        .filter(|line| line.contains(r#""event":"request.attempt_failed""#))
        .collect()
}

#[test]
fn a_shim_that_fails_internally_is_still_counted_against_its_health() {
    let mut script = ShimScript::succeeding(vec![ShimPart::honest("mesh", "model/gltf-binary", b"m")]);
    script.submit_refusals = vec![(500, "internal")];
    let h = Harness::start(script);
    let job = h.submit(&mesh_job());
    h.wait_terminal(&job);
    let health = h
        .router
        .state
        .health
        .entry(&TargetId::new("trellis:img3d").unwrap(), Operation::Job);
    assert_eq!(health.total_failures(), 1);
    // The job then succeeded, so its `request.completed` line says nothing of
    // the failure: this line is the only record of it.
    let failed = attempt_lines(&h);
    assert_eq!(failed.len(), 1, "{failed:?}");
    for field in [
        r#""target":"trellis:img3d""#,
        r#""alias":"mesh""#,
        r#""error_class":"server_error""#,
        r#""provider_code":"internal""#,
    ] {
        assert!(failed[0].contains(field), "{field} missing from {}", failed[0]);
    }
}

#[test]
fn an_input_the_service_refuses_ends_the_job_with_that_reason() {
    let mut script = ShimScript::succeeding(Vec::new());
    script.fail_with = Some("invalid_input");
    let h = Harness::start(script);
    let job = h.submit(&mesh_job());
    let view = h.wait_terminal(&job);
    assert_eq!(view.get("state").and_then(Value::as_str), Some("failed"));
    assert_eq!(h.shim.submits().len(), 1, "an invalid input was retried");
}

#[test]
fn a_verb_the_alias_does_not_serve_is_refused_at_submission() {
    let h = Harness::start(ShimScript::succeeding(Vec::new()));
    let response = h.call(
        "POST",
        "/v1/jobs",
        r#"{"model":"mesh","verb":"text-to-music","prompt":"a song"}"#,
    );
    assert_eq!(response.status, 400, "{}", response.text());
    assert!(h.shim.submits().is_empty());
}

#[test]
fn a_cancelled_job_tells_its_shim_and_fetches_nothing() {
    let mut script = ShimScript::succeeding(vec![ShimPart::honest("mesh", "model/gltf-binary", b"m")]);
    script.polls_before_done = 1_000;
    let h = Harness::start(script);
    let job = h.submit(&mesh_job());
    let until = Instant::now() + Duration::from_secs(10);
    while !h.shim.log().iter().any(|l| l.starts_with("GET /job/v1/jobs/sim_0001 ")) {
        assert!(Instant::now() < until, "the job never reached its shim");
        std::thread::sleep(Duration::from_millis(10));
    }
    let cancelled = h.call("DELETE", &format!("/v1/jobs/{job}"), "");
    assert_eq!(cancelled.status, 200, "{}", cancelled.text());
    let view = h.wait_terminal(&job);
    assert_eq!(view.get("state").and_then(Value::as_str), Some("cancelled"));
    let until = Instant::now() + Duration::from_secs(10);
    while !h.shim.log().iter().any(|l| l.starts_with("DELETE /job/v1/jobs/sim_0001 ")) {
        assert!(Instant::now() < until, "the shim was never told: {:?}", h.shim.log());
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!h.shim.log().iter().any(|l| l.contains("/parts/")), "a cancelled job fetched parts");
}

/// A port nothing listens on.
fn closed_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn view_of(h: &Harness, job: &str) -> Value {
    h.call("GET", &format!("/v1/jobs/{job}"), "").json()
}

#[test]
fn a_job_for_a_shim_that_is_down_waits_for_it_by_default() {
    // The shim's provider sets no `recovery_wait_ms`: an unreachable shim is
    // waited out for the job's patience rather than failing it.
    let h = Harness::start_with(ShimScript::succeeding(Vec::new()), |_| config(closed_port()));
    let job = h.submit(&mesh_job());
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        let view = view_of(&h, &job);
        if view.get("waiting_for").and_then(Value::as_str) == Some("recovery") {
            assert_eq!(view.get("state").and_then(Value::as_str), Some("queued"));
            break;
        }
        assert_ne!(view.get("state").and_then(Value::as_str), Some("failed"), "{view:?}");
        assert!(Instant::now() < until, "the job never began waiting: {view:?}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn an_explicit_zero_recovery_wait_still_fails_a_job_for_a_shim_that_is_down() {
    let h = Harness::start_with(ShimScript::succeeding(Vec::new()), |_| {
        config(closed_port()).replace("credential=cred_shim", "credential=cred_shim recovery_wait_ms=0")
    });
    let job = h.submit(&mesh_job());
    let view = h.wait_terminal(&job);
    assert_eq!(view.get("state").and_then(Value::as_str), Some("failed"), "{view:?}");
}

#[test]
fn a_shim_that_fails_a_run_gets_the_job_run_again() {
    let mut script = ShimScript::succeeding(vec![ShimPart::honest("mesh", "model/gltf-binary", b"m")]);
    script.fail_with = Some("internal");
    script.fail_times = Some(1);
    let h = Harness::start(script);
    let job = h.submit(&mesh_job());
    let view = h.wait_terminal(&job);
    assert_eq!(view.get("state").and_then(Value::as_str), Some("succeeded"), "{view:?}");
    assert_eq!(h.shim.submits().len(), 2, "the failed run was not retried");
}

// -- A restart under a running job ------------------------------------------

/// The marker the previous process would have left for a job `shim_job` on
/// the fixture's target, with `patience_ms` of patience left.
fn left_running(h: &Harness, shim_job: &str, patience_ms: i64) -> String {
    let job = hypellm_router::jobs::JobId::generate().unwrap();
    let now = h.router.state.clock.wall_millis();
    let marker = Marker {
        job: job.clone(),
        tenant: TenantId::new("acme").unwrap(),
        principal: PrincipalId::new("svc:test").unwrap(),
        alias: AliasId::new("mesh").unwrap(),
        target: TargetId::new("trellis:img3d").unwrap(),
        shim_job: ProviderJobId::parse(shim_job).unwrap(),
        request_id: RequestId::from_u128(42),
        class: PriorityClass::Standard,
        created_wall_ms: now.saturating_sub(5_000),
        deadline_wall_ms: now.saturating_add_signed(patience_ms),
    };
    Markers::open(h.router.dir.path()).unwrap().write(&marker).unwrap();
    job.as_str().to_owned()
}

fn marker_path(h: &Harness, job: &str) -> std::path::PathBuf {
    h.router.dir.path().join("jobs-running").join(job)
}

#[test]
fn an_accepted_job_is_recorded_until_it_ends_and_never_with_its_prompt() {
    let mut script = ShimScript::succeeding(vec![ShimPart::honest("mesh", "model/gltf-binary", b"m")]);
    script.polls_before_done = 6;
    let h = Harness::start(script);
    let job = h.submit(&mesh_job());
    let until = Instant::now() + Duration::from_secs(10);
    let recorded = loop {
        if let Ok(bytes) = std::fs::read(marker_path(&h, &job)) {
            break bytes;
        }
        assert!(Instant::now() < until, "no marker was written for the accepted job");
        std::thread::sleep(Duration::from_millis(10));
    };
    let marker = Marker::parse(&recorded).expect("a well-formed marker");
    assert_eq!(marker.job.as_str(), job);
    assert_eq!(marker.shim_job.as_str(), "sim_0001");
    assert_eq!(marker.target.as_str(), "trellis:img3d");
    assert_eq!(marker.tenant.as_str(), "acme");
    let text = String::from_utf8_lossy(&recorded);
    assert!(!text.contains("a chair") && !text.contains(PNG), "the marker carries the request: {text}");

    let view = h.wait_terminal(&job);
    assert_eq!(view.get("state").and_then(Value::as_str), Some("succeeded"), "{view:?}");
    assert!(!marker_path(&h, &job).exists(), "the marker outlived its job");
}

/// Orchestration §11.8 names this property.
#[test]
fn a_restarted_router_reattaches_to_a_running_shim_job_without_resubmitting() {
    let mut script = ShimScript::succeeding(vec![ShimPart::honest("mesh", "model/gltf-binary", b"the mesh")]);
    script.polls_before_done = 2;
    let h = Harness::start(script);
    let job = left_running(&h, "sim_0001", 60_000);

    assert_eq!(hypellm_router::jobs::resume_running(&h.router.state), 1);
    let view = h.wait_terminal(&job);
    assert_eq!(view.get("state").and_then(Value::as_str), Some("succeeded"), "{view:?}");
    let result = h.call("GET", &format!("/v1/jobs/{job}/result"), "");
    assert_eq!(result.status, 200);
    assert!(result.body.ends_with(b"the mesh"));
    assert!(h.shim.submits().is_empty(), "the resumed job was submitted again");
    assert!(!marker_path(&h, &job).exists());
}

#[test]
fn a_resumed_job_holds_its_shims_slot_so_a_new_job_waits_for_it() {
    let mut script = ShimScript::succeeding(vec![ShimPart::honest("mesh", "model/gltf-binary", b"m")]);
    script.polls_before_done = 6;
    let h = Harness::start(script);
    let resumed = left_running(&h, "sim_0001", 60_000);
    assert_eq!(hypellm_router::jobs::resume_running(&h.router.state), 1);
    let until = Instant::now() + Duration::from_secs(10);
    while !h.shim.log().iter().any(|l| l.starts_with("GET /job/v1/jobs/sim_0001 ")) {
        assert!(Instant::now() < until, "the resumed job never polled its shim");
        std::thread::sleep(Duration::from_millis(10));
    }
    // Submitted while the resumed job runs: it must wait for the slot, not be
    // sent to a shim that is busy with the other.
    let fresh = h.submit(&mesh_job());
    let view = h.wait_terminal(&resumed);
    assert_eq!(view.get("state").and_then(Value::as_str), Some("succeeded"), "{view:?}");
    h.wait_terminal(&fresh);
    let log = h.shim.log();
    let fetched = log.iter().position(|l| l.contains("/parts/")).expect("the resumed job fetched its part");
    let submitted = log.iter().position(|l| l.starts_with("POST /job/v1/jobs ")).expect("the new job was submitted");
    assert!(submitted > fetched, "a job was submitted while the resumed one held the shim: {log:?}");
}

#[test]
fn a_job_its_shim_no_longer_knows_fails_instead_of_running_again() {
    let h = Harness::start(ShimScript::succeeding(vec![ShimPart::honest("mesh", "model/gltf-binary", b"m")]));
    let job = left_running(&h, "sim_gone", 60_000);
    assert_eq!(hypellm_router::jobs::resume_running(&h.router.state), 1);
    let view = h.wait_terminal(&job);
    assert_eq!(view.get("state").and_then(Value::as_str), Some("failed"), "{view:?}");
    let error = view.get("error").map(|e| wire_json::to_string(e)).unwrap_or_default();
    assert!(error.contains("lost_on_restart"), "{view:?}");
    assert!(h.shim.submits().is_empty());
    assert!(!marker_path(&h, &job).exists());
}

#[test]
fn a_job_whose_patience_ran_out_while_the_router_was_down_is_not_resumed() {
    let h = Harness::start(ShimScript::succeeding(Vec::new()));
    let job = left_running(&h, "sim_0001", -1_000);
    assert_eq!(hypellm_router::jobs::resume_running(&h.router.state), 0);
    assert_eq!(h.call("GET", &format!("/v1/jobs/{job}"), "").status, 404);
    assert!(!marker_path(&h, &job).exists());
    assert!(h.shim.log().is_empty(), "the shim was asked about a job nobody waits for");
}

#[test]
fn a_resumed_job_is_readable_by_its_tenant_only() {
    let mut script = ShimScript::succeeding(vec![ShimPart::honest("mesh", "model/gltf-binary", b"m")]);
    script.polls_before_done = 2;
    let h = Harness::start(script);
    let job = left_running(&h, "sim_0001", 60_000);
    // Rewrite the marker as another tenant's job.
    let path = marker_path(&h, &job);
    let text = std::fs::read_to_string(&path).unwrap().replace("\"acme\"", "\"globex\"");
    std::fs::write(&path, text).unwrap();
    assert_eq!(hypellm_router::jobs::resume_running(&h.router.state), 1);
    assert_eq!(h.call("GET", &format!("/v1/jobs/{job}"), "").status, 404);
}

#[test]
fn a_router_stopped_again_before_resuming_a_job_keeps_it_for_the_next_start() {
    let shim = SimulatedShim::start(ShimScript::succeeding(Vec::new()));
    let upstream = FakeUpstream::start(CannedResponse::json(200, "{}"));
    let router = router_with_config(&upstream, &config(shim.address.port()));
    let job = hypellm_router::jobs::JobId::generate().unwrap();
    let now = router.state.clock.wall_millis();
    Markers::open(router.dir.path())
        .unwrap()
        .write(&Marker {
            job: job.clone(),
            tenant: TenantId::new("acme").unwrap(),
            principal: PrincipalId::new("svc:test").unwrap(),
            alias: AliasId::new("mesh").unwrap(),
            target: TargetId::new("trellis:img3d").unwrap(),
            shim_job: ProviderJobId::parse("sim_0001").unwrap(),
            request_id: RequestId::from_u128(1),
            class: PriorityClass::Standard,
            created_wall_ms: now,
            deadline_wall_ms: now + 60_000,
        })
        .unwrap();
    assert_eq!(hypellm_router::jobs::resume_running(&router.state), 1);

    // Stopping before any worker took it: the worker discards it, and the
    // marker must survive for the start after this one.
    router.state.jobs().unwrap().shutdown();
    hypellm_router::jobs::worker_loop(&router.state);
    assert!(router.dir.path().join("jobs-running").join(job.as_str()).exists());
    assert!(shim.log().is_empty());
}
