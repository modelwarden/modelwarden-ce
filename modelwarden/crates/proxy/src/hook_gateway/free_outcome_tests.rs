//! Stateless Free outcome HTTP controls.
//!
//! The production router and actual local Judge/provider receivers are used
//! throughout. Setup/control traffic is counted separately from the 92 named
//! matrix observations. Stream controls exercise the decoded request body.

use std::{
    collections::HashSet,
    future::Future,
    io,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    Json, Router,
    body::{Body, Bytes, to_bytes},
    extract::State,
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
};
use futures::Stream;
use mw_core::{
    client_credentials::PreparedClientKey,
    config::{JudgeReviewPolicy, ModelWardenConfig, ProviderConfig},
    credentials::SecretReference,
    judge_observation::{EvaluationOrigin, JudgeTerminalOutcome},
    session_tracker::StoppedSession,
    types::JudgeAction,
};
use serde_json::{Value, json};
use tokio::sync::{RwLock, oneshot};
use tower::ServiceExt;

const L: usize = 16_384;
const CLIENT_KEY: &str = "free-outcome-fixture-client";
const JUDGE_KEY: &str = "free-outcome-fixture-judge";
const PROVIDER_KEY: &str = "free-outcome-fixture-provider";
const INVALID: &str = "Invalid hook outcome request";
const TOO_LARGE: &str = "Hook outcome request is too large";
const STREAM_SENTINEL: &str = "FREE_OUTCOME_STREAM_FAILURE_CANARY";
const POISON_SENTINEL: &str = "FREE_OUTCOME_UNREAD_TAIL_CANARY";

type GroupFuture<'a> = Pin<Box<dyn Future<Output = ()> + 'a>>;
type Group = for<'a> fn(&'a mut Fixture) -> GroupFuture<'a>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Counts {
    polls: usize,
    supplied: usize,
    eof: usize,
    errors: usize,
    poison: usize,
}

#[derive(Clone, Copy)]
enum ProbeKind {
    Raw,
    ExactLimit,
    CrossLimit,
    ErrorFirst,
    PoisonFirst,
}

struct Probe {
    kind: ProbeKind,
    raw: Vec<u8>,
    sent: usize,
    phase: usize,
    counts: Arc<Mutex<Counts>>,
}

impl Probe {
    fn raw(bytes: Vec<u8>) -> Self {
        Self {
            kind: ProbeKind::Raw,
            raw: bytes,
            sent: 0,
            phase: 0,
            counts: Arc::new(Mutex::new(Counts::default())),
        }
    }

    fn with_kind(kind: ProbeKind, prefix: Vec<u8>) -> Self {
        assert!(prefix.len() < L);
        Self {
            kind,
            raw: prefix,
            sent: 0,
            phase: 0,
            counts: Arc::new(Mutex::new(Counts::default())),
        }
    }
}

impl Stream for Probe {
    type Item = Result<Bytes, io::Error>;

    fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        let shared = this.counts.clone();
        let mut counts = shared.lock().unwrap();
        counts.polls += 1;
        match this.kind {
            ProbeKind::PoisonFirst => {
                counts.poison += 1;
                Poll::Ready(Some(Err(io::Error::other(POISON_SENTINEL))))
            }
            ProbeKind::ErrorFirst => {
                if this.phase == 0 {
                    this.phase = 1;
                    counts.errors += 1;
                    Poll::Ready(Some(Err(io::Error::other(STREAM_SENTINEL))))
                } else {
                    counts.poison += 1;
                    Poll::Ready(Some(Err(io::Error::other(POISON_SENTINEL))))
                }
            }
            ProbeKind::Raw => {
                if this.phase == 0 {
                    this.phase = 1;
                    counts.supplied += this.raw.len();
                    Poll::Ready(Some(Ok(Bytes::copy_from_slice(&this.raw))))
                } else {
                    counts.eof += 1;
                    Poll::Ready(None)
                }
            }
            ProbeKind::ExactLimit | ProbeKind::CrossLimit => {
                let target = match this.kind {
                    ProbeKind::CrossLimit => L + 1,
                    _ => L,
                };
                if this.sent >= target {
                    return match this.kind {
                        ProbeKind::CrossLimit => {
                            counts.poison += 1;
                            Poll::Ready(Some(Err(io::Error::other(POISON_SENTINEL))))
                        }
                        _ => {
                            counts.eof += 1;
                            Poll::Ready(None)
                        }
                    };
                }
                let bytes = if this.sent < this.raw.len() {
                    let end = (this.sent + 1024).min(this.raw.len());
                    Bytes::copy_from_slice(&this.raw[this.sent..end])
                } else {
                    // End a frame at exactly L, then offer the one crossing byte
                    // in its own frame. The remaining source is poisoned.
                    let boundary = if this.sent < L { L } else { target };
                    Bytes::from(vec![b' '; (boundary - this.sent).min(1024)])
                };
                this.sent += bytes.len();
                counts.supplied += bytes.len();
                Poll::Ready(Some(Ok(bytes)))
            }
        }
    }
}

#[derive(Clone, Copy)]
enum ExpectedProbe {
    Complete(usize),
    Zero,
    Crossed,
    Error,
}

struct Row {
    name: String,
    method: Method,
    uri: &'static str,
    headers: HeaderMap,
    body: Probe,
    expected: StatusCode,
    probe: ExpectedProbe,
}

impl Row {
    fn bytes(name: impl Into<String>, bytes: Vec<u8>, expected: StatusCode) -> Self {
        let size = bytes.len();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {CLIENT_KEY}")).unwrap(),
        );
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        Self {
            name: name.into(),
            method: Method::POST,
            uri: "/v1/hooks/tool-outcome",
            headers,
            body: Probe::raw(bytes),
            expected,
            probe: ExpectedProbe::Complete(size),
        }
    }

    fn json(name: impl Into<String>, body: Value) -> Self {
        Self::bytes(name, serde_json::to_vec(&body).unwrap(), StatusCode::OK)
    }

    fn source(
        name: impl Into<String>,
        body: Probe,
        expected: StatusCode,
        probe: ExpectedProbe,
    ) -> Self {
        let mut row = Self::bytes(name, Vec::new(), expected);
        row.body = body;
        row.probe = probe;
        row
    }

    fn auth(mut self, authorization: Option<&str>, api_key: Option<&str>) -> Self {
        self.headers.remove(header::AUTHORIZATION);
        self.headers.remove("x-api-key");
        if let Some(value) = authorization {
            self.headers
                .insert(header::AUTHORIZATION, HeaderValue::from_str(value).unwrap());
        }
        if let Some(value) = api_key {
            self.headers
                .insert("x-api-key", HeaderValue::from_str(value).unwrap());
        }
        self
    }

    fn lengths(mut self, values: &[&[u8]]) -> Self {
        self.headers.remove(header::CONTENT_LENGTH);
        for value in values {
            self.headers.append(
                header::CONTENT_LENGTH,
                HeaderValue::from_bytes(value).unwrap(),
            );
        }
        self
    }

    fn refusal(mut self) -> Self {
        self.expected = StatusCode::UNAUTHORIZED;
        self.probe = ExpectedProbe::Zero;
        self
    }
}

#[derive(Clone, Copy)]
enum ReceiverRole {
    Judge,
    Provider,
}

#[derive(Clone)]
struct ReceiverState {
    role: ReceiverRole,
    model: String,
}

async fn count_model_posts(
    State(posts): State<Arc<AtomicUsize>>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    if request.method() == Method::POST && request.uri().path() == "/v1/chat/completions" {
        posts.fetch_add(1, Ordering::SeqCst);
    }
    next.run(request).await
}

async fn receiver(
    State(state): State<ReceiverState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let key = match state.role {
        ReceiverRole::Judge => JUDGE_KEY,
        ReceiverRole::Provider => PROVIDER_KEY,
    };
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        != Some(format!("Bearer {key}").as_str())
        || body.get("model").and_then(Value::as_str) != Some(state.model.as_str())
    {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"fixture auth/model"})),
        );
    }
    let content = match state.role {
        ReceiverRole::Judge => json!({
            "action":"deny", "confidence":0.99, "risk_level":"high",
            "reasoning":"inert Free outcome seed judgment",
            "concerns":[], "suggestions":[], "tier":"llm",
            "judge_model":state.model
        })
        .to_string(),
        ReceiverRole::Provider => "inert provider control".to_owned(),
    };
    (
        StatusCode::OK,
        Json(json!({
            "id":"outcome-fixture-response",
            "object":"chat.completion",
            "created":1,
            "model":state.model,
            "choices":[{
                "index":0,
                "message":{"role":"assistant","content":content},
                "finish_reason":"stop"
            }],
            "usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}
        })),
    )
}

async fn catalog(State(state): State<ReceiverState>) -> Json<Value> {
    Json(json!({"object":"list","data":[{
        "id":state.model,"object":"model",
        "context_window":32768,"max_output_tokens":1024
    }]}))
}

struct LocalReceiver {
    base: String,
    posts: Arc<AtomicUsize>,
    stop: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl LocalReceiver {
    async fn new(role: ReceiverRole, model: String) -> Self {
        let posts = Arc::new(AtomicUsize::new(0));
        let router = Router::new()
            .route("/v1/chat/completions", post(receiver))
            .route("/v1/models", get(catalog))
            .with_state(ReceiverState { role, model })
            .layer(middleware::from_fn_with_state(
                posts.clone(),
                count_model_posts,
            ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .await
                .unwrap();
        });
        Self {
            base: format!("http://{address}"),
            posts,
            stop: Some(stop),
            task: Some(task),
        }
    }

    async fn close(&mut self) -> bool {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let Some(mut task) = self.task.take() else {
            return true;
        };
        match tokio::time::timeout(Duration::from_secs(3), &mut task).await {
            Ok(result) => result.is_ok(),
            Err(_) => {
                task.abort();
                let _ = task.await;
                false
            }
        }
    }
}

impl Drop for LocalReceiver {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    audit_ids: Vec<uuid::Uuid>,
    full_rows: Value,
    sessions: Vec<(String, u32, bool)>,
    stopped: Vec<StoppedSession>,
    judge_posts: usize,
    provider_posts: usize,
}

enum AuthMode {
    Literal,
    Disabled,
    ReadyReference,
    UnavailableReference,
    MismatchedReference,
}

struct Fixture {
    built: crate::server::RouterBuildResult,
    judge: LocalReceiver,
    provider: LocalReceiver,
    root: PathBuf,
    active: String,
    stopped: String,
    maximum: String,
    observed: Vec<String>,
    unique: HashSet<String>,
    setup_requests: usize,
}

async fn http_call(
    router: &Router,
    method: Method,
    uri: &str,
    headers: HeaderMap,
    body: Body,
) -> (StatusCode, Vec<u8>) {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .body(body)
        .unwrap();
    *request.headers_mut() = headers;
    let response = tokio::time::timeout(Duration::from_secs(10), router.clone().oneshot(request))
        .await
        .expect("router request completed within the hang guard")
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

fn authorized_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {CLIENT_KEY}")).unwrap(),
    );
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers
}

fn minimal(session: &str) -> Value {
    json!({"session_id":session,"outcome":"ran"})
}

impl Fixture {
    async fn new(root: &Path) -> Self {
        let judge_model = format!("outcome-judge-{}", uuid::Uuid::new_v4().simple());
        let judge = LocalReceiver::new(ReceiverRole::Judge, judge_model.clone()).await;
        let provider =
            LocalReceiver::new(ReceiverRole::Provider, "outcome-provider".to_owned()).await;
        let config_path = root.join("config.json");
        let mut config = ModelWardenConfig::default_valid();
        config.enabled = true;
        config.heuristics_only = false;
        config.api_key = CLIENT_KEY.to_owned();
        config.api_key_ref = None;
        config.proxy.host = "127.0.0.1".to_owned();
        config.proxy.port = 0;
        config.proxy.model_discovery_interval_secs = 3600;
        config.audit.enabled = true;
        config.audit.log_allowed = true;
        config.audit.log_denied = true;
        config.audit.log_dir = root.join("audit").display().to_string();
        config.logging.folder = root.join("logs").display().to_string();
        config.logging.console_output = false;
        config.kill_switch.enabled = false;
        config.kill_switch.sentinel_path = root.join("kill.sentinel").display().to_string();
        config.config_watch.enabled = false;
        config.dashboard.config_file_path = Some(config_path.clone());
        config.dashboard.interaction_log =
            Some(root.join("interactions.jsonl").display().to_string());
        config.loop_prevention.max_denials_per_session = 2;
        config.loop_prevention.drop_connection_on_denial_limit = true;
        config.judge.review_policy = JudgeReviewPolicy::AllTools;
        config.judge.timeout_ms = 5000;
        config.judge.max_retries = 0;
        config.judge.retry_on_rate_limit = false;
        config.judge.provider_chain = vec![
            serde_json::from_value(json!({
                "model":judge_model,
                "endpoint":format!("{}/v1/chat/completions",judge.base),
                "api_key":JUDGE_KEY
            }))
            .unwrap(),
        ];
        config.heuristic_patterns = vec![json!({
            "name":"free_outcome_judged_seed",
            "pattern_type":{"ArgRegex":{
                "cmd":"echo","regex":"free-outcome-judged-seed"
            }},
            "risk_level":"high",
            "description":"Inert outcome fixture judgment",
            "enabled":"judge",
            "allowed_dirs":null
        })];
        config.route.insert(
            "outcome-provider".to_owned(),
            vec![ProviderConfig {
                name: "outcome-fixture-provider".to_owned(),
                endpoint: provider.base.clone(),
                api_key: PROVIDER_KEY.to_owned(),
                model: "outcome-provider".to_owned(),
                ..ProviderConfig::default()
            }],
        );
        config.model_limits.insert(
            "outcome-provider".to_owned(),
            serde_json::from_value(json!({"context":32768,"output":1024})).unwrap(),
        );
        mw_core::sensitive_file::write_sensitive_file_sync(
            &config_path,
            &serde_json::to_vec(&config).unwrap(),
        )
        .unwrap();
        let built = crate::server::build_router_with_config_path_and_listener(
            Arc::new(RwLock::new(config)),
            config_path,
            "127.0.0.1",
        );
        let mut fixture = Self {
            built,
            judge,
            provider,
            root: root.to_owned(),
            active: uuid::Uuid::new_v4().to_string(),
            stopped: uuid::Uuid::new_v4().to_string(),
            maximum: "m".repeat(256),
            observed: Vec::new(),
            unique: HashSet::new(),
            setup_requests: 0,
        };
        fixture.bootstrap().await;
        fixture
    }

    async fn control(&mut self, method: Method, uri: &str, body: Value) -> (StatusCode, Vec<u8>) {
        self.setup_requests += 1;
        http_call(
            &self.built.router,
            method,
            uri,
            authorized_headers(),
            Body::from(serde_json::to_vec(&body).unwrap()),
        )
        .await
    }

    async fn bootstrap(&mut self) {
        assert!(self.built.client_key_ready);
        assert_eq!(self.built.state.judge_concurrency.max_permits().await, 1);
        let (status, _) = self.control(Method::GET, "/health", json!({})).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = self
            .control(
                Method::POST,
                "/v1/chat/completions",
                json!({
                    "model":"outcome-provider",
                    "messages":[{"role":"user","content":"inert provider control"}],
                    "max_tokens":16
                }),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(self.provider.posts.load(Ordering::SeqCst), 1);

        let seeds = [
            (self.active.clone(), "active"),
            (self.stopped.clone(), "stopped-a"),
            (self.stopped.clone(), "stopped-b"),
        ];
        for (session, suffix) in seeds {
            let call_id = format!("outcome_seed_{suffix}");
            let (status, bytes) = self
                .control(
                    Method::POST,
                    "/v1/hooks/tool-call",
                    json!({
                        "client":"claude-code",
                        "session_id":session,
                        "tool_use_id":call_id,
                        "tool_name":"Bash",
                        "tool_input":{
                            "command":format!("echo free-outcome-judged-seed {suffix}")
                        },
                        "permission_mode":"default"
                    }),
                )
                .await;
            assert_eq!(status, StatusCode::OK);
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["decision"], "deny");
        }
        assert_eq!(self.judge.posts.load(Ordering::SeqCst), 3);
        let tracker = &self.built.state.session_denial_tracker;
        assert_eq!(tracker.consecutive_denials(&self.active), 1);
        assert!(!tracker.is_dropped(&self.active, true));
        assert_eq!(tracker.consecutive_denials(&self.stopped), 2);
        assert!(tracker.is_dropped(&self.stopped, true));
        let rows = self.built.state.audit_store.events();
        let evaluated: Vec<_> = rows
            .iter()
            .filter(|event| {
                event.wire_format == super::AUDIT_WIRE_LABEL
                    && (event.session_id == self.active || event.session_id == self.stopped)
            })
            .collect();
        assert_eq!(evaluated.len(), 3);
        for event in evaluated {
            assert!(!event.event_id.is_nil());
            let observation = event.judge_observation.as_ref().unwrap();
            assert_eq!(observation.origin, EvaluationOrigin::Runtime);
            assert_eq!(
                observation.terminal_outcome,
                JudgeTerminalOutcome::Completed
            );
            assert_eq!(observation.original_judge_action, Some(JudgeAction::Deny));
            assert_eq!(observation.outbound_post_count, 1);
            assert_eq!(observation.response_observed_count, 1);
        }
        let before = self.snapshot();
        let (status, bytes) = self
            .control(
                Method::POST,
                "/v1/hooks/tool-outcome",
                minimal(&self.active.clone()),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(bytes, br#"{"recorded":false}"#);
        assert_eq!(self.snapshot(), before);
        assert_eq!(self.setup_requests, 6);
    }

    fn snapshot(&self) -> Snapshot {
        let rows = self.built.state.audit_store.events();
        let tracker = &self.built.state.session_denial_tracker;
        let sessions = [&self.active, &self.stopped, &self.maximum]
            .into_iter()
            .map(|session| {
                (
                    session.clone(),
                    tracker.consecutive_denials(session),
                    tracker.is_dropped(session, true),
                )
            })
            .collect();
        Snapshot {
            audit_ids: rows.iter().map(|event| event.event_id).collect(),
            full_rows: serde_json::to_value(&rows).unwrap(),
            sessions,
            stopped: tracker.stopped_sessions(),
            judge_posts: self.judge.posts.load(Ordering::SeqCst),
            provider_posts: self.provider.posts.load(Ordering::SeqCst),
        }
    }

    async fn check(&mut self, row: Row) {
        assert!(
            self.unique.insert(row.name.clone()),
            "duplicate observation id"
        );
        assert!(!self.built.state.audit_store.events().is_empty());
        let before = self.snapshot();
        let shared = row.body.counts.clone();
        let (status, bytes) = http_call(
            &self.built.router,
            row.method,
            row.uri,
            row.headers,
            Body::from_stream(row.body),
        )
        .await;
        let counts = *shared.lock().unwrap();
        assert_eq!(status, row.expected, "{}: {:?}", row.name, bytes);
        match status {
            StatusCode::OK => assert_eq!(bytes, br#"{"recorded":false}"#, "{}", row.name),
            StatusCode::UNAUTHORIZED => {
                assert_eq!(
                    serde_json::from_slice::<Value>(&bytes).unwrap(),
                    json!({"error":{"message":"Invalid API key"}}),
                    "{}",
                    row.name
                );
            }
            StatusCode::BAD_REQUEST | StatusCode::PAYLOAD_TOO_LARGE => {
                let message = if status == StatusCode::PAYLOAD_TOO_LARGE {
                    TOO_LARGE
                } else {
                    INVALID
                };
                assert_eq!(
                    serde_json::from_slice::<Value>(&bytes).unwrap(),
                    json!({"error":{"message":message}}),
                    "{}",
                    row.name
                );
            }
            _ => {}
        }
        let response_text = String::from_utf8_lossy(&bytes);
        assert!(!response_text.contains(STREAM_SENTINEL));
        assert!(!response_text.contains(POISON_SENTINEL));
        match row.probe {
            ExpectedProbe::Zero => assert_eq!(counts, Counts::default(), "{}", row.name),
            ExpectedProbe::Complete(size) => {
                assert!(counts.polls > 0, "{}", row.name);
                assert_eq!(counts.supplied, size, "{}", row.name);
                assert_eq!(counts.eof, 1, "{}", row.name);
                assert_eq!(counts.errors, 0, "{}", row.name);
                assert_eq!(counts.poison, 0, "{}", row.name);
            }
            ExpectedProbe::Crossed => {
                assert_eq!(counts.supplied, L + 1, "{}", row.name);
                assert!(counts.polls <= 20, "{}", row.name);
                assert_eq!(counts.eof, 0, "{}", row.name);
                assert_eq!(counts.errors, 0, "{}", row.name);
                assert_eq!(counts.poison, 0, "{}", row.name);
            }
            ExpectedProbe::Error => {
                assert_eq!(counts.polls, 1, "{}", row.name);
                assert_eq!(counts.errors, 1, "{}", row.name);
                assert_eq!(counts.supplied, 0, "{}", row.name);
                assert_eq!(counts.eof, 0, "{}", row.name);
                assert_eq!(counts.poison, 0, "{}", row.name);
            }
        }
        assert_eq!(
            self.snapshot(),
            before,
            "{} changed genuine state",
            row.name
        );
        eprintln!(
            "FREE_OUTCOME_HTTP {} status={} polls={} supplied={} eof={} errors={} poison={}",
            row.name,
            status.as_u16(),
            counts.polls,
            counts.supplied,
            counts.eof,
            counts.errors,
            counts.poison
        );
        self.observed.push(row.name);
    }

    async fn authenticate(&mut self, mode: AuthMode) {
        let mut config = self.built.state.config.read().await.clone();
        let path_a = self.root.join("fixture-client-a.key");
        let path_b = self.root.join("fixture-client-b.key");
        mw_core::sensitive_file::write_sensitive_file_sync(&path_a, CLIENT_KEY.as_bytes()).unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync(
            &path_b,
            b"other-free-outcome-fixture-client",
        )
        .unwrap();
        let prepared = match mode {
            AuthMode::Literal => {
                config.api_key = CLIENT_KEY.to_owned();
                config.api_key_ref = None;
                PreparedClientKey::prepare(&config).await.unwrap()
            }
            AuthMode::Disabled => {
                config.api_key.clear();
                config.api_key_ref = None;
                PreparedClientKey::prepare(&config).await.unwrap()
            }
            AuthMode::ReadyReference => {
                config.api_key.clear();
                config.api_key_ref = Some(SecretReference::File { path: path_a });
                PreparedClientKey::prepare(&config).await.unwrap()
            }
            AuthMode::UnavailableReference => {
                config.api_key.clear();
                config.api_key_ref = Some(SecretReference::File {
                    path: self.root.join("never-created-fixture-client.key"),
                });
                assert!(PreparedClientKey::prepare(&config).await.is_err());
                PreparedClientKey::locked()
            }
            AuthMode::MismatchedReference => {
                config.api_key.clear();
                config.api_key_ref = Some(SecretReference::File { path: path_a });
                let prepared = PreparedClientKey::prepare(&config).await.unwrap();
                config.api_key_ref = Some(SecretReference::File { path: path_b });
                prepared
            }
        };
        let _writer = self.built.state.config_write_lock.lock().await;
        *self.built.state.config.write().await = config;
        self.built.state.client_key.apply(prepared);
    }

    async fn close(&mut self) -> Vec<&'static str> {
        let mut errors = Vec::new();
        if !self.judge.close().await {
            errors.push("Judge receiver did not stop cleanly");
        }
        if !self.provider.close().await {
            errors.push("provider receiver did not stop cleanly");
        }
        errors
    }
}

fn run_group(expected: usize, group: Group) {
    // Drop order is intentional: router tasks are shut down/aborted by their
    // owned runtime before this outer directory is removed, including unwind.
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut fixture = runtime.block_on(Fixture::new(directory.path()));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        runtime.block_on(group(&mut fixture));
    }));
    let observed = fixture.observed.len();
    let setup_requests = fixture.setup_requests;
    let cleanup = runtime.block_on(fixture.close());
    drop(runtime);
    drop(fixture);
    eprintln!(
        "FREE_OUTCOME_GROUP matrix={} expected={} setup={} cleanup_errors={}",
        observed,
        expected,
        setup_requests,
        cleanup.len()
    );
    if let Err(payload) = result {
        if !cleanup.is_empty() {
            eprintln!("Free outcome cleanup failures: {cleanup:?}");
        }
        std::panic::resume_unwind(payload);
    }
    assert!(cleanup.is_empty(), "{cleanup:?}");
    assert_eq!(observed, expected);
}

async fn compatibility_rows(fx: &mut Fixture) {
    for outcome in ["ran", "failed", "denied"] {
        for shape in [
            "minimal",
            "id_only",
            "name_only",
            "both",
            "extensions",
            "nulls",
            "maxima",
        ] {
            let session = if shape == "minimal" {
                fx.stopped.clone()
            } else {
                fx.active.clone()
            };
            let mut body = json!({"session_id":session,"outcome":outcome});
            match shape {
                "id_only" => body["tool_use_id"] = json!("call_only"),
                "name_only" => body["tool_name"] = json!("Bash"),
                "both" => {
                    body["tool_use_id"] = json!("call_both");
                    body["tool_name"] = json!("Bash");
                }
                "extensions" => {
                    body["agent_id"] = json!({"ignored":["extension",1]});
                    body["other_extension"] = json!({"nested":true});
                }
                "nulls" => {
                    body["client"] = Value::Null;
                    body["tool_use_id"] = Value::Null;
                    body["tool_name"] = Value::Null;
                }
                "maxima" => {
                    body["session_id"] = json!(fx.maximum);
                    body["client"] = json!("c".repeat(64));
                    body["tool_use_id"] = json!("i".repeat(256));
                    body["tool_name"] = json!("é".repeat(128));
                }
                _ => {}
            }
            fx.check(Row::json(format!("compat_{outcome}_{shape}"), body))
                .await;
        }
    }
    let raw = format!(
        r#"{{"session_id":"{}","outcome":"ran","agent_id":null,"agent_id":"again"}}"#,
        fx.active
    );
    fx.check(Row::bytes(
        "compat_duplicate_ignored_agent_id",
        raw.into_bytes(),
        StatusCode::OK,
    ))
    .await;
}

async fn authentication_rows(fx: &mut Fixture) {
    let bearer = format!("Bearer {CLIENT_KEY}");
    for (name, authorization, api_key) in [
        ("auth_missing", None, None),
        ("auth_wrong_authorization", Some("Bearer wrong"), None),
        ("auth_wrong_x_api_key", None, Some("wrong")),
        ("auth_both_wrong", Some("Bearer wrong"), Some("wrong")),
    ] {
        fx.check(
            Row::json(name, minimal(&fx.active))
                .auth(authorization, api_key)
                .refusal(),
        )
        .await;
    }
    fx.authenticate(AuthMode::ReadyReference).await;
    fx.check(Row::json(
        "auth_ready_reference_bearer",
        minimal(&fx.active),
    ))
    .await;
    fx.authenticate(AuthMode::Literal).await;
    fx.check(Row::json("auth_raw_authorization", minimal(&fx.active)).auth(Some(CLIENT_KEY), None))
        .await;
    fx.check(Row::json("auth_x_api_key", minimal(&fx.active)).auth(None, Some(CLIENT_KEY)))
        .await;
    fx.check(
        Row::json("auth_wrong_bearer_correct_x_api_key", minimal(&fx.active))
            .auth(Some("Bearer wrong"), Some(CLIENT_KEY)),
    )
    .await;
    fx.authenticate(AuthMode::Disabled).await;
    fx.check(Row::json("auth_explicitly_disabled", minimal(&fx.active)).auth(None, None))
        .await;
    fx.authenticate(AuthMode::UnavailableReference).await;
    fx.check(
        Row::json("auth_unavailable_reference", minimal(&fx.active))
            .auth(Some(&bearer), None)
            .refusal(),
    )
    .await;
    fx.authenticate(AuthMode::MismatchedReference).await;
    fx.check(
        Row::json("auth_mismatched_reference", minimal(&fx.active))
            .auth(Some(&bearer), None)
            .refusal(),
    )
    .await;
    fx.authenticate(AuthMode::Literal).await;
}

async fn invalid_body_rows(fx: &mut Fixture) {
    let positional = serde_json::to_vec(&json!([fx.active, "ran", null, null, null])).unwrap();
    let raw_rows = vec![
        ("body_null", b"null".to_vec()),
        ("body_boolean", b"true".to_vec()),
        ("body_number", b"1".to_vec()),
        ("body_string", br#""text""#.to_vec()),
        ("body_empty_array", b"[]".to_vec()),
        ("body_positional_array", positional),
        ("body_empty", Vec::new()),
        ("body_whitespace", b" \r\n\t".to_vec()),
        ("body_invalid_utf8", vec![0xff]),
        (
            "body_trailing_data",
            format!(r#"{{"session_id":"{}","outcome":"ran"}} false"#, fx.active).into_bytes(),
        ),
    ];
    assert_eq!(raw_rows.len(), 10);
    for (name, raw) in raw_rows {
        fx.check(Row::bytes(name, raw, StatusCode::BAD_REQUEST))
            .await;
    }
    let utf8_rows = [
        (
            "body_utf8_known_value",
            b"{\"session_id\":\"".to_vec(),
            b"\",\"outcome\":\"ran\"}".to_vec(),
        ),
        (
            "body_utf8_ignored_value",
            format!(
                r#"{{"session_id":"{}","outcome":"ran","extension":""#,
                fx.active
            )
            .into_bytes(),
            b"\"}".to_vec(),
        ),
        (
            "body_utf8_ignored_nested_key",
            format!(
                r#"{{"session_id":"{}","outcome":"ran","extension":{{""#,
                fx.active
            )
            .into_bytes(),
            b"\":0}}".to_vec(),
        ),
    ];
    for (name, mut prefix, suffix) in utf8_rows {
        prefix.push(0xff);
        prefix.extend(suffix);
        fx.check(Row::bytes(name, prefix, StatusCode::BAD_REQUEST))
            .await;
    }
    let fields = vec![
        ("session_null", "session_id", Value::Null),
        ("session_number", "session_id", json!(1)),
        ("session_empty", "session_id", json!("")),
        ("session_non_ascii", "session_id", json!("é")),
        ("session_257", "session_id", json!("s".repeat(257))),
        ("session_control", "session_id", json!("s\u{7}")),
        ("client_empty", "client", json!("")),
        ("client_65", "client", json!("c".repeat(65))),
        ("client_non_ascii", "client", json!("é")),
        ("client_number", "client", json!(1)),
        ("tool_id_empty", "tool_use_id", json!("")),
        ("tool_id_257", "tool_use_id", json!("i".repeat(257))),
        ("tool_id_non_ascii", "tool_use_id", json!("é")),
        ("tool_id_number", "tool_use_id", json!(1)),
        ("tool_name_empty", "tool_name", json!("")),
        ("tool_name_257", "tool_name", json!("n".repeat(257))),
        ("tool_name_number", "tool_name", json!(1)),
        ("tool_name_object", "tool_name", json!({})),
        ("outcome_null", "outcome", Value::Null),
        ("outcome_number", "outcome", json!(1)),
        ("outcome_uppercase", "outcome", json!("RAN")),
        ("outcome_tagged_object", "outcome", json!({"ran":null})),
    ];
    assert_eq!(fields.len(), 22);
    for (name, field, value) in fields {
        let mut body = minimal(&fx.active);
        body[field] = value;
        fx.check(Row::bytes(
            format!("field_{name}"),
            serde_json::to_vec(&body).unwrap(),
            StatusCode::BAD_REQUEST,
        ))
        .await;
    }
    let duplicates = [
        (
            "duplicate_session",
            format!(
                r#"{{"session_id":"{0}","session_id":"{0}","outcome":"ran"}}"#,
                fx.active
            ),
        ),
        (
            "duplicate_outcome",
            format!(
                r#"{{"session_id":"{}","outcome":"ran","outcome":"failed"}}"#,
                fx.active
            ),
        ),
        (
            "duplicate_optional_null_value",
            format!(
                r#"{{"session_id":"{}","outcome":"ran","client":null,"client":"claude-code"}}"#,
                fx.active
            ),
        ),
    ];
    for (name, raw) in duplicates {
        fx.check(Row::bytes(name, raw.into_bytes(), StatusCode::BAD_REQUEST))
            .await;
    }
}

async fn extraction_rows(fx: &mut Fixture) {
    let prefix = serde_json::to_vec(&minimal(&fx.active)).unwrap();
    fx.check(
        Row::source(
            "extract_exact_declared",
            Probe::with_kind(ProbeKind::ExactLimit, prefix.clone()),
            StatusCode::OK,
            ExpectedProbe::Complete(L),
        )
        .lengths(&[b"16384"]),
    )
    .await;
    fx.check(Row::source(
        "extract_exact_unknown",
        Probe::with_kind(ProbeKind::ExactLimit, prefix.clone()),
        StatusCode::OK,
        ExpectedProbe::Complete(L),
    ))
    .await;
    fx.check(
        Row::source(
            "extract_authorized_declared_oversize",
            Probe::with_kind(ProbeKind::PoisonFirst, Vec::new()),
            StatusCode::PAYLOAD_TOO_LARGE,
            ExpectedProbe::Zero,
        )
        .lengths(&[b"16385"]),
    )
    .await;
    fx.check(Row::source(
        "extract_authorized_unknown_oversize",
        Probe::with_kind(ProbeKind::CrossLimit, prefix.clone()),
        StatusCode::PAYLOAD_TOO_LARGE,
        ExpectedProbe::Crossed,
    ))
    .await;
    fx.check(
        Row::source(
            "extract_unauthorized_declared_oversize",
            Probe::with_kind(ProbeKind::PoisonFirst, Vec::new()),
            StatusCode::UNAUTHORIZED,
            ExpectedProbe::Zero,
        )
        .lengths(&[b"16385"])
        .auth(None, None),
    )
    .await;
    fx.check(
        Row::source(
            "extract_unauthorized_unknown_oversize",
            Probe::with_kind(ProbeKind::CrossLimit, prefix.clone()),
            StatusCode::UNAUTHORIZED,
            ExpectedProbe::Zero,
        )
        .auth(None, None),
    )
    .await;
    fx.check(Row::source(
        "extract_authorized_stream_error",
        Probe::with_kind(ProbeKind::ErrorFirst, Vec::new()),
        StatusCode::BAD_REQUEST,
        ExpectedProbe::Error,
    ))
    .await;
    fx.check(
        Row::source(
            "extract_unauthorized_stream_error",
            Probe::with_kind(ProbeKind::ErrorFirst, Vec::new()),
            StatusCode::UNAUTHORIZED,
            ExpectedProbe::Zero,
        )
        .auth(None, None),
    )
    .await;
    fx.check(
        Row::source(
            "extract_understated_length",
            Probe::with_kind(ProbeKind::CrossLimit, prefix),
            StatusCode::PAYLOAD_TOO_LARGE,
            ExpectedProbe::Crossed,
        )
        .lengths(&[b"1"]),
    )
    .await;
}

async fn content_type_rows(fx: &mut Fixture) {
    let mut absent = Row::json("content_type_absent", minimal(&fx.active));
    absent.headers.remove(header::CONTENT_TYPE);
    fx.check(absent).await;
    let mut text = Row::json("content_type_text_plain", minimal(&fx.active));
    text.headers
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    fx.check(text).await;
}

async fn route_rows(fx: &mut Fixture) {
    let mut get = Row::source(
        "route_get_outcome",
        Probe::with_kind(ProbeKind::PoisonFirst, Vec::new()),
        StatusCode::METHOD_NOT_ALLOWED,
        ExpectedProbe::Zero,
    );
    get.method = Method::GET;
    fx.check(get).await;
    let mut removed = Row::source(
        "route_permission_hold_absent",
        Probe::with_kind(ProbeKind::PoisonFirst, Vec::new()),
        StatusCode::NOT_FOUND,
        ExpectedProbe::Zero,
    );
    removed.uri = "/v1/hooks/permission-hold";
    fx.check(removed).await;
}

async fn length_header_rows(fx: &mut Fixture) {
    let rows: Vec<(&str, Vec<&[u8]>, StatusCode)> = vec![
        (
            "length_duplicate_over",
            vec![b"1", b"16385"],
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        (
            "length_duplicate_small",
            vec![b"1", b"2"],
            StatusCode::BAD_REQUEST,
        ),
        ("length_non_numeric", vec![b"abc"], StatusCode::BAD_REQUEST),
        ("length_plus", vec![b"+10"], StatusCode::BAD_REQUEST),
        ("length_whitespace", vec![b" 10 "], StatusCode::BAD_REQUEST),
        (
            "length_overflow",
            vec![b"18446744073709551616"],
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        ("length_non_utf8", vec![b"\xff"], StatusCode::BAD_REQUEST),
    ];
    assert_eq!(rows.len(), 7);
    for (name, lengths, status) in rows {
        fx.check(
            Row::source(
                name,
                Probe::with_kind(ProbeKind::PoisonFirst, Vec::new()),
                status,
                ExpectedProbe::Zero,
            )
            .lengths(&lengths),
        )
        .await;
    }
    fx.check(
        Row::source(
            "length_unauthorized_malformed",
            Probe::with_kind(ProbeKind::PoisonFirst, Vec::new()),
            StatusCode::UNAUTHORIZED,
            ExpectedProbe::Zero,
        )
        .lengths(&[b"abc"])
        .auth(None, None),
    )
    .await;
}

#[test]
fn free_outcome_compatibility() {
    run_group(22, |fx| Box::pin(compatibility_rows(fx)));
}

#[test]
fn free_outcome_prepared_authentication() {
    run_group(11, |fx| Box::pin(authentication_rows(fx)));
}

#[test]
fn free_outcome_invalid_bodies() {
    run_group(38, |fx| Box::pin(invalid_body_rows(fx)));
}

#[test]
fn free_outcome_authentication_and_extraction_order() {
    run_group(9, |fx| Box::pin(extraction_rows(fx)));
}

#[test]
fn free_outcome_content_type_compatibility() {
    run_group(2, |fx| Box::pin(content_type_rows(fx)));
}

#[test]
fn free_outcome_production_route_boundaries() {
    run_group(2, |fx| Box::pin(route_rows(fx)));
}

#[test]
fn free_outcome_content_length_edges() {
    run_group(8, |fx| Box::pin(length_header_rows(fx)));
}
