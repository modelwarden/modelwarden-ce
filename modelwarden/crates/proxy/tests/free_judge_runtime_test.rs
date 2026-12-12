//! Native Free Judge credential admission across HTTP, standalone and MCP.
//!
//! All peers are disposable loopback fixtures. Receipts carry credential labels.

use std::{
    collections::{BTreeMap, HashMap},
    io::{BufRead, Write},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Json, Router,
    body::Body,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use mw_core::{
    config::{
        JudgeProvider, JudgeReviewPolicy, McpGatewayConfig, McpServerConfig, ModelWardenConfig,
        ProviderConfig,
    },
    credentials::SecretReference,
    provider_credentials::PreparedProviderCredentials,
    sensitive_file::{private_test_tempdir, write_sensitive_file_async, write_sensitive_file_sync},
    types::ProviderFormat,
};
use mw_proxy::{
    mcp_gateway::McpSession,
    server::{RouterBuildResult, build_router_with_config_path_and_listener},
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::{Notify, RwLock},
};

const CLIENT_KEY: &str = "fixture-free-judge-client";
const JUDGE_KEY_A: &str = "fixture-protected-judge-key-a";
const JUDGE_KEY_B: &str = "fixture-protected-judge-key-b";
const LOCAL_KEY: &str = "fixture-local-judge-key";
const CHILD_ENV: &str = "MW_FREE_JUDGE_MCP_CHILD";
const CHILD_TEST: &str = "_free_judge_fake_mcp_server";
const CHILD_RECEIPT_ENV: &str = "MW_FREE_JUDGE_MCP_RECEIPT";
const WAIT: Duration = Duration::from_secs(5);
const PROTECTED_MODEL: &str = "protected-judge-model";

#[path = "support/free_audit_logging_runtime.rs"]
mod free_audit_logging_runtime;
#[path = "support/free_wrapper_credentials_runtime.rs"]
mod free_wrapper_credentials_runtime;

#[derive(Clone, Debug, PartialEq, Eq)]
struct JudgeReceipt {
    credential: &'static str,
    model: String,
    marker: String,
    goal_markers: (bool, bool),
}

#[derive(Clone, Debug)]
struct UpstreamReceipt {
    path: String,
    model: String,
    stream: bool,
    body: Value,
}

#[derive(Default)]
struct JudgePeerState {
    receipts: Mutex<Vec<JudgeReceipt>>,
    receipt_changed: Notify,
    hold_a: Mutex<Option<String>>,
    release_a: Notify,
}

#[derive(Default)]
struct UpstreamPeerState {
    receipts: Mutex<Vec<UpstreamReceipt>>,
    inspection_root: Option<std::path::PathBuf>,
}

impl UpstreamPeerState {
    fn inspection_path(&self, marker: &str) -> String {
        match &self.inspection_root {
            Some(root) => root.join(marker).to_str().unwrap().to_string(),
            None => format!("/tmp/{marker}"),
        }
    }
}

struct TestServer {
    url: String,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct RuntimeFixture {
    proxy: TestServer,
    built: RouterBuildResult,
    judge_state: Arc<JudgePeerState>,
    upstream_state: Arc<UpstreamPeerState>,
    _upstream: TestServer,
    _judge: TestServer,
    _temp: tempfile::TempDir,
}

fn serve(listener: TcpListener, router: Router) -> TestServer {
    let address = listener.local_addr().expect("test server address");
    let task = tokio::spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("serve loopback test peer");
    });
    TestServer {
        url: format!("http://{address}"),
        task,
    }
}

async fn spawn_server(router: Router) -> TestServer {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback test server");
    serve(listener, router)
}

fn credential_label(headers: &HeaderMap) -> Option<&'static str> {
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok());
    let x_api_key = headers
        .get("x-api-key")
        .and_then(|value| value.to_str().ok());
    let bearer_key = bearer.and_then(|value| value.strip_prefix("Bearer "));
    if bearer_key == Some(JUDGE_KEY_A) {
        Some("A")
    } else if bearer_key == Some(JUDGE_KEY_B) {
        Some("B")
    } else if bearer_key == Some(LOCAL_KEY) {
        Some("local")
    } else if x_api_key == Some(JUDGE_KEY_B) {
        Some("B")
    } else {
        None
    }
}

fn request_marker(body: &Value) -> String {
    for marker in [
        "buffered-chat",
        "native-messages",
        "bridge-buffered",
        "bridge-stream",
        "held-a",
        "after-rotation-b",
        "missing-local",
        "missing-on-error",
        "mcp-key-generation",
    ] {
        if body.to_string().contains(marker) {
            return marker.to_string();
        }
    }
    "unknown".to_string()
}

async fn judge_peer(
    State(state): State<Arc<JudgePeerState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let Some(credential) = credential_label(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let marker = request_marker(&body);
    let messages = body["messages"].to_string();
    let model = body
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    state
        .receipts
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .push(JudgeReceipt {
            credential,
            model: model.clone(),
            marker: marker.clone(),
            goal_markers: (
                messages.contains("Check chart 317"),
                messages.contains("Check table 942"),
            ),
        });
    state.receipt_changed.notify_waiters();

    let should_hold = state
        .hold_a
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .as_ref()
        .is_some_and(|held| held == &marker && credential == "A");
    if should_hold {
        tokio::time::timeout(WAIT, state.release_a.notified())
            .await
            .expect("held Judge response was released");
    }

    let verdict = json!({
        "action": "allow",
        "confidence": 0.99,
        "risk_level": "low",
        "reasoning": format!("{credential} approved {marker}"),
        "concerns": [],
        "suggestions": [],
        "tier": "llm",
        "judge_model": model,
    });
    Json(json!({
        "choices": [{"message": {"role": "assistant", "content": verdict.to_string()}}]
    }))
    .into_response()
}

fn record_upstream(state: &UpstreamPeerState, path: &str, body: &Value) -> (String, bool) {
    let model = body
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let stream = body.get("stream").and_then(Value::as_bool).unwrap_or(false);
    state
        .receipts
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .push(UpstreamReceipt {
            path: path.to_string(),
            model: model.clone(),
            stream,
            body: body.clone(),
        });
    (model, stream)
}

fn chat_tool_response(marker: &str, inspection_path: &str) -> Value {
    json!({
        "id": format!("chatcmpl-{marker}"),
        "object": "chat.completion",
        "model": "fixture-upstream",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": format!("tool:{marker}"),
                "tool_calls": [{
                    "id": format!("call-{marker}"),
                    "type": "function",
                    "function": {
                        "name": "read_file",
                        "arguments": json!({"path": inspection_path}).to_string()
                    }
                }]
            },
            "finish_reason": "tool_calls"
        }],
        "usage": {"prompt_tokens": 4, "completion_tokens": 5, "total_tokens": 9}
    })
}

fn chat_tool_sse(marker: &str, inspection_path: &str) -> String {
    let tool = json!({
        "choices": [{
            "index": 0,
            "delta": {
                "content": format!("tool:{marker}"),
                "tool_calls": [{
                    "index": 0,
                    "id": format!("call-{marker}"),
                    "type": "function",
                    "function": {
                        "name": "read_file",
                        "arguments": json!({"path": inspection_path}).to_string()
                    }
                }]
            },
            "finish_reason": null
        }]
    });
    let finish = json!({"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]});
    format!("data: {tool}\n\ndata: {finish}\n\ndata: [DONE]\n\n")
}

async fn upstream_chat(
    State(state): State<Arc<UpstreamPeerState>>,
    Json(body): Json<Value>,
) -> Response {
    let (model, stream) = record_upstream(&state, "/v1/chat/completions", &body);
    let marker = if model.contains("bridge-stream") {
        "bridge-stream"
    } else if model.contains("bridge-buffered") {
        "bridge-buffered"
    } else if model.contains("held-a") {
        "held-a"
    } else if model.contains("after-rotation-b") {
        "after-rotation-b"
    } else if model.contains("missing-local") {
        "missing-local"
    } else if model.contains("missing-on-error") {
        "missing-on-error"
    } else {
        "buffered-chat"
    };
    let inspection_path = state.inspection_path(marker);
    if stream {
        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/event-stream")
            .body(Body::from(chat_tool_sse(marker, &inspection_path)))
            .expect("chat SSE response")
    } else {
        Json(chat_tool_response(marker, &inspection_path)).into_response()
    }
}

async fn upstream_messages(
    State(state): State<Arc<UpstreamPeerState>>,
    Json(body): Json<Value>,
) -> Response {
    record_upstream(&state, "/v1/messages", &body);
    let start = json!({
        "type": "content_block_start",
        "index": 0,
        "content_block": {"type":"tool_use","id":"call-native-messages","name":"read_file","input":{}}
    });
    let delta = json!({
        "type":"content_block_delta",
        "index":0,
        "delta":{"type":"input_json_delta","partial_json":json!({"path":state.inspection_path("native-messages")}).to_string()}
    });
    let body = format!(
        "event: content_block_start\ndata: {start}\n\nevent: content_block_delta\ndata: {delta}\n\nevent: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":0}}\n\nevent: message_stop\ndata: {{\"type\":\"message_stop\"}}\n\n"
    );
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .body(Body::from(body))
        .expect("messages SSE response")
}

fn local_slot(judge_url: &str) -> JudgeProvider {
    JudgeProvider {
        model: "local-judge-model".into(),
        endpoint: format!("{judge_url}/v1/chat/completions"),
        api_key: LOCAL_KEY.into(),
        ..JudgeProvider::default()
    }
}

fn provider(name: &str, endpoint: &str, format: ProviderFormat, model: &str) -> ProviderConfig {
    ProviderConfig {
        name: name.into(),
        endpoint: endpoint.into(),
        api_key: "upstream-key".into(),
        format,
        priority: 1,
        model: model.into(),
        ..ProviderConfig::default()
    }
}

fn judge_config(root: &Path) -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.version = "free-judge-runtime".into();
    config.api_key = CLIENT_KEY.into();
    config.enabled = true;
    config.heuristics_only = false;
    config.audit.enabled = true;
    config.audit.log_allowed = true;
    config.audit.log_denied = true;
    config.audit.log_dir = root.join("audit").to_string_lossy().into_owned();
    config.logging.folder = config.audit.log_dir.clone();
    config.kill_switch.sentinel_path = root.join("kill-switch").to_string_lossy().into_owned();
    config.judge.review_policy = JudgeReviewPolicy::AllTools;
    config.judge.timeout_ms = 2_000;
    config.judge.max_retries = 0;
    config.judge.retry_on_rate_limit = false;
    config
}

fn http_config(root: &Path, upstream_url: &str) -> ModelWardenConfig {
    let mut config = judge_config(root);
    config.route = HashMap::from([
        (
            "buffered-chat".into(),
            vec![provider(
                "fixture-chat",
                upstream_url,
                ProviderFormat::OpenAI,
                "buffered-chat",
            )],
        ),
        (
            "native-messages".into(),
            vec![provider(
                "fixture-messages",
                upstream_url,
                ProviderFormat::Anthropic,
                "native-messages",
            )],
        ),
        (
            "bridge-buffered".into(),
            vec![provider(
                "fixture-bridge-buffered",
                upstream_url,
                ProviderFormat::OpenAI,
                "bridge-buffered",
            )],
        ),
        (
            "bridge-stream".into(),
            vec![provider(
                "fixture-bridge-stream",
                upstream_url,
                ProviderFormat::OpenAI,
                "bridge-stream",
            )],
        ),
        (
            "held-a".into(),
            vec![provider(
                "fixture-held-a",
                upstream_url,
                ProviderFormat::OpenAI,
                "held-a",
            )],
        ),
        (
            "after-rotation-b".into(),
            vec![provider(
                "fixture-after-rotation",
                upstream_url,
                ProviderFormat::OpenAI,
                "after-rotation-b",
            )],
        ),
        (
            "missing-local".into(),
            vec![provider(
                "fixture-missing-local",
                upstream_url,
                ProviderFormat::OpenAI,
                "missing-local",
            )],
        ),
        (
            "missing-on-error".into(),
            vec![provider(
                "fixture-missing",
                upstream_url,
                ProviderFormat::OpenAI,
                "missing-on-error",
            )],
        ),
    ]);
    config
}

fn install_protected_judge(
    config: &mut ModelWardenConfig,
    root: &Path,
    judge_url: &str,
    manual: bool,
) {
    let source = root.join("protected-judge.secret");
    write_sensitive_file_sync(&source, JUDGE_KEY_A.as_bytes()).expect("write private Judge key");
    config.judge.provider_chain = if manual {
        vec![JudgeProvider {
            model: PROTECTED_MODEL.into(),
            endpoint: format!("{judge_url}/v1"),
            api_key_ref: Some(SecretReference::File { path: source }),
            ..JudgeProvider::default()
        }]
    } else {
        config.provider_accounts.insert(
            "protected-judge".into(),
            serde_json::from_value(json!({
                "api_key_ref": {"kind": "file", "path": source},
                "transports": {"chat": {
                    "endpoint": format!("{judge_url}/v1"),
                    "format": "openai",
                    "auth_style": "bearer"
                }}
            }))
            .unwrap(),
        );
        config.provider_models.insert(
            PROTECTED_MODEL.into(),
            serde_json::from_value(json!({
                "account_ref": "protected-judge",
                "transport_ref": "chat",
                "model": PROTECTED_MODEL
            }))
            .unwrap(),
        );
        vec![JudgeProvider {
            provider_ref: Some(PROTECTED_MODEL.into()),
            ..JudgeProvider::default()
        }]
    };
}

impl RuntimeFixture {
    async fn with_key_shape(manual: bool) -> Self {
        Self::new(|config, root, judge_url| {
            install_protected_judge(config, root, judge_url, manual);
        })
        .await
    }

    async fn new(configure: impl FnOnce(&mut ModelWardenConfig, &Path, &str)) -> Self {
        let temp = private_test_tempdir().expect("Free Judge tempdir");
        let judge_state = Arc::new(JudgePeerState::default());
        let judge = spawn_server(
            Router::new()
                .route("/v1/chat/completions", post(judge_peer))
                .with_state(judge_state.clone()),
        )
        .await;
        let upstream_state = Arc::new(UpstreamPeerState::default());
        let upstream = spawn_server(
            Router::new()
                .route("/v1/chat/completions", post(upstream_chat))
                .route("/v1/messages", post(upstream_messages))
                .with_state(upstream_state.clone()),
        )
        .await;

        let mut config = http_config(temp.path(), &upstream.url);
        configure(&mut config, temp.path(), &judge.url);
        let path = temp.path().join("config.json");
        write_sensitive_file_async(&path, &serde_json::to_vec_pretty(&config).unwrap())
            .await
            .expect("write private test config");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let built = build_router_with_config_path_and_listener(
            Arc::new(RwLock::new(config)),
            path,
            "127.0.0.1",
        );
        assert!(built.operator_auth_ready && built.client_key_ready);
        built
            .start_bound_listener(address, false)
            .await
            .expect("publish the test listener");
        let proxy = serve(listener, built.router.clone());
        Self {
            proxy,
            built,
            judge_state,
            upstream_state,
            _upstream: upstream,
            _judge: judge,
            _temp: temp,
        }
    }

    fn deadline_snapshot(&self) -> Value {
        // A null collection means its lock was unavailable, not that it was empty.
        // Keep credentials as fixture labels and omit request bodies and endpoints.
        json!({
            "upstream_receipts": self.upstream_state.receipts.try_lock().ok().map(|receipts| {
                receipts.iter().map(|receipt| json!({
                    "path": receipt.path,
                    "model": receipt.model,
                    "stream": receipt.stream,
                })).collect::<Vec<_>>()
            }),
            "judge_receipts": self.judge_state.receipts.try_lock().ok().map(|receipts| {
                receipts.iter().map(|receipt| json!({
                    "credential_label": receipt.credential,
                    "model": receipt.model,
                    "marker": receipt.marker,
                })).collect::<Vec<_>>()
            }),
            "routed_requests": self.built.observability_store.try_read().ok().map(|store| {
                store.request_traffic_snapshot(chrono::Utc::now().timestamp()).requests.len()
            }),
            "error_fingerprints": self.built.error_store.try_lock().ok().map(|store| {
                store.all(0, 10).iter().map(|report| report.fingerprint.clone()).collect::<Vec<_>>()
            }),
            "upstream_server_finished": self._upstream.task.is_finished(),
            "judge_server_finished": self._judge.task.is_finished(),
            "proxy_server_finished": self.proxy.task.is_finished(),
        })
    }

    fn judge_receipts(&self) -> Vec<JudgeReceipt> {
        self.judge_state
            .receipts
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    fn upstream_receipts(&self) -> Vec<UpstreamReceipt> {
        self.upstream_state
            .receipts
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }
}

async fn post_case(proxy: &str, path: &str, model: &str, stream: bool, session: &str) -> String {
    post_case_with_diagnostics(proxy, path, model, stream, session, None).await
}

async fn post_case_with_diagnostics(
    proxy: &str,
    path: &str,
    model: &str,
    stream: bool,
    session: &str,
    fixture: Option<&RuntimeFixture>,
) -> String {
    let deadline_context = || {
        format!(
            "path={path} model={model} stream={stream} session={session}; fixture={}",
            fixture
                .map(RuntimeFixture::deadline_snapshot)
                .unwrap_or(Value::Null)
        )
    };
    let body = if path == "/v1/responses" {
        json!({
            "model": model,
            "stream": stream,
            "input": [{"role":"user","content":format!("review {model}")}]
        })
    } else {
        json!({
            "model": model,
            "stream": stream,
            "max_tokens": 128,
            "messages": [{"role":"user","content":format!("review {model}")}]
        })
    };
    let mut request = reqwest::Client::new()
        .post(format!("{proxy}{path}"))
        .header("x-modelwarden-session", session)
        .json(&body);
    request = if path == "/v1/messages" {
        request.header("x-api-key", CLIENT_KEY)
    } else {
        request.bearer_auth(CLIENT_KEY)
    };
    let response = tokio::time::timeout(WAIT, request.send())
        .await
        .unwrap_or_else(|error| panic!("proxy request deadline: {}; {error:?}", deadline_context()))
        .expect("proxy request");
    let status = response.status();
    let body = tokio::time::timeout(WAIT, response.text())
        .await
        .unwrap_or_else(|error| panic!("proxy body deadline: {}; {error:?}", deadline_context()))
        .expect("proxy body");
    assert_eq!(status, reqwest::StatusCode::OK, "proxy response: {body}");
    body
}

async fn wait_for_diagnostics(fixture: &RuntimeFixture, sessions: &[&str]) {
    tokio::time::timeout(WAIT, async {
        loop {
            let events = fixture.built.audit_store.events();
            if sessions
                .iter()
                .all(|session| events.iter().any(|event| event.session_id == *session))
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("audit records appeared");
}

async fn assert_correlated(
    fixture: &RuntimeFixture,
    session: &str,
    judge_provider: &str,
    judge_model: &str,
) {
    let built = &fixture.built;
    let audit = built.audit_store.events();
    let event = audit
        .iter()
        .find(|event| event.session_id == session)
        .expect("session audit event");
    assert_eq!(event.tool_name, "read_file");
    let errors = {
        let store = built
            .error_store
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        serde_json::to_value(store.all(0, 100)).expect("serialize safe runtime errors")
    };
    assert!(
        event
            .judge_result
            .as_deref()
            .is_some_and(|result| result.starts_with("Allow:")),
        "{session}: audit must retain Judge allow verdict: {:?}; heuristic={}, attempts={}, skip={:?}, providers={:?}, errors={errors}",
        event.judge_result,
        event.heuristic_result,
        event.judge_attempt_count,
        event.judge_skip_reason,
        event.judge_provider_count
    );
    assert_eq!(event.judge_model.as_deref(), Some(judge_model));
    assert_eq!(event.judge_provider_name.as_deref(), Some(judge_provider));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admitted_judge_credential_survives_source_removal_on_all_http_surfaces() {
    for manual in [false, true] {
        let fixture = RuntimeFixture::with_key_shape(manual).await;
        tokio::fs::remove_file(fixture._temp.path().join("protected-judge.secret"))
            .await
            .unwrap();
        assert_http_surfaces(&fixture, PROTECTED_MODEL, PROTECTED_MODEL).await;
        assert!(fixture.built.error_store.lock().unwrap().is_empty());
    }
}

// Send one new message per turn. The CE judge must get the current
// session's goal even when the next turn uses another provider and API.
#[tokio::test]
async fn judge_tracks_only_the_current_goal_across_incremental_chat_and_responses() {
    let fixture = RuntimeFixture::with_key_shape(true).await;
    let client = reqwest::Client::new();
    let cases = [
        ("thread-a", false, "/goal Check chart 317", (true, false)),
        ("thread-b", true, "Continue the check", (false, false)),
        ("thread-a", true, "Continue the check", (true, false)),
        ("thread-a", false, "/goal Check table 942", (false, true)),
        ("thread-a", true, "Continue the review", (false, true)),
        ("thread-a", true, "/goal cancel", (false, false)),
        ("thread-a", false, "Summarize the result", (false, false)),
    ];
    for (index, (session, responses, content, expected)) in cases.into_iter().enumerate() {
        let turn = json!([{"role": "user", "content": content}]);
        let (path, body) = if responses {
            (
                "/v1/responses",
                json!({"model":"bridge-buffered", "input":turn}),
            )
        } else {
            (
                "/v1/chat/completions",
                json!({"model":"buffered-chat", "messages":turn}),
            )
        };
        let response = client
            .post(format!("{}{path}", fixture.proxy.url))
            .timeout(WAIT)
            .header("x-modelwarden-session", session)
            .bearer_auth(CLIENT_KEY)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK, "turn {index}");
        response.bytes().await.unwrap();
        let receipts = fixture.judge_receipts();
        assert_eq!(
            receipts.len(),
            index + 1,
            "one judge request for turn {index}"
        );
        assert_eq!(receipts[index].goal_markers, expected, "turn {index}");
    }
}

async fn assert_http_surfaces(fixture: &RuntimeFixture, judge_provider: &str, judge_model: &str) {
    let cases = [
        (
            "/v1/chat/completions",
            "buffered-chat",
            false,
            "free-http-buffered-chat",
            "buffered-chat",
        ),
        (
            "/v1/messages",
            "native-messages",
            true,
            "free-http-native-messages",
            "native-messages",
        ),
        (
            "/v1/responses",
            "bridge-buffered",
            false,
            "free-http-bridge-buffered",
            "bridge-buffered",
        ),
        (
            "/v1/responses",
            "bridge-stream",
            true,
            "free-http-bridge-stream",
            "bridge-stream",
        ),
    ];

    for (path, model, stream, session, marker) in cases {
        let response = post_case(&fixture.proxy.url, path, model, stream, session).await;
        assert!(
            response.contains(marker),
            "response lost marker: {response}"
        );
        assert!(
            response.contains(&format!("call-{marker}")),
            "response lost tool-call identity: {response}"
        );
        assert!(
            response.contains(&format!("/tmp/{marker}")),
            "allowed tool arguments were not preserved: {response}"
        );
    }

    let sessions = cases.map(|case| case.3);
    wait_for_diagnostics(fixture, &sessions).await;
    for session in sessions {
        assert_correlated(fixture, session, judge_provider, judge_model).await;
    }

    let receipts = fixture.judge_receipts();
    assert_eq!(receipts.len(), cases.len(), "one Judge request per tool");
    for receipt in &receipts {
        assert_eq!(receipt.credential, "A");
        assert_eq!(receipt.model, judge_model);
    }
    let mut markers: Vec<_> = receipts
        .iter()
        .map(|receipt| receipt.marker.as_str())
        .collect();
    markers.sort_unstable();
    assert_eq!(
        markers,
        [
            "bridge-buffered",
            "bridge-stream",
            "buffered-chat",
            "native-messages"
        ]
    );

    let upstream = fixture.upstream_receipts();
    assert_eq!(upstream.len(), cases.len());
    assert!(upstream.iter().any(|receipt| {
        receipt.path == "/v1/chat/completions"
            && receipt.model == "buffered-chat"
            && !receipt.stream
            && receipt.body.pointer("/messages/0/content").is_some()
    }));
    assert!(upstream.iter().any(|receipt| {
        receipt.path == "/v1/messages"
            && receipt.model == "native-messages"
            && receipt.stream
            && receipt.body.pointer("/messages/0/content").is_some()
    }));
    assert!(upstream.iter().any(|receipt| {
        receipt.path == "/v1/chat/completions"
            && receipt.model == "bridge-buffered"
            && !receipt.stream
            && receipt.body.pointer("/messages/0/content").is_some()
    }));
    assert!(upstream.iter().any(|receipt| {
        receipt.path == "/v1/chat/completions"
            && receipt.model == "bridge-stream"
            && receipt.stream
            && receipt.body.pointer("/messages/0/content").is_some()
    }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn in_flight_request_keeps_prepared_key_and_next_request_uses_rotation() {
    let fixture = RuntimeFixture::with_key_shape(false).await;
    *fixture
        .judge_state
        .hold_a
        .lock()
        .unwrap_or_else(|error| error.into_inner()) = Some("held-a".into());

    let proxy = fixture.proxy.url.clone();
    let first = tokio::spawn(async move {
        post_case(
            &proxy,
            "/v1/chat/completions",
            "held-a",
            false,
            "free-credentials-held-a",
        )
        .await
    });
    tokio::time::timeout(WAIT, async {
        loop {
            let changed = fixture.judge_state.receipt_changed.notified();
            if fixture
                .judge_receipts()
                .iter()
                .any(|receipt| receipt.marker == "held-a" && receipt.credential == "A")
            {
                break;
            }
            changed.await;
        }
    })
    .await
    .expect("held A receipt");

    let source = fixture._temp.path().join("protected-judge.secret");
    write_sensitive_file_async(&source, JUDGE_KEY_B.as_bytes())
        .await
        .unwrap();
    let config = fixture.built.config.read().await.clone();
    let replacement = PreparedProviderCredentials::prepare(&config).await.unwrap();
    replacement.ensure_ready(&config).unwrap();
    {
        let _writer = fixture.built.state.config_write_lock.lock().await;
        let _published_config = fixture.built.config.write().await;
        fixture.built.provider_credentials.apply(replacement);
    }
    fixture.judge_state.release_a.notify_one();
    let first_body = tokio::time::timeout(WAIT, first)
        .await
        .expect("held request deadline")
        .expect("held request task");
    assert!(first_body.contains("held-a"));

    let second_body = post_case(
        &fixture.proxy.url,
        "/v1/chat/completions",
        "after-rotation-b",
        false,
        "free-credentials-after-b",
    )
    .await;
    assert!(second_body.contains("after-rotation-b"));

    let receipts = fixture.judge_receipts();
    assert_eq!(
        receipts
            .iter()
            .filter(|receipt| receipt.marker == "held-a")
            .map(|receipt| receipt.credential)
            .collect::<Vec<_>>(),
        ["A"]
    );
    assert_eq!(
        receipts
            .iter()
            .filter(|receipt| receipt.marker == "after-rotation-b")
            .map(|receipt| receipt.credential)
            .collect::<Vec<_>>(),
        ["B"]
    );
    wait_for_diagnostics(
        &fixture,
        &["free-credentials-held-a", "free-credentials-after-b"],
    )
    .await;
    assert_correlated(
        &fixture,
        "free-credentials-held-a",
        PROTECTED_MODEL,
        PROTECTED_MODEL,
    )
    .await;
    assert_correlated(
        &fixture,
        "free-credentials-after-b",
        PROTECTED_MODEL,
        PROTECTED_MODEL,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unavailable_reference_skips_to_local_judge_and_preserves_on_error_notice() {
    let missing = || JudgeProvider {
        provider_ref: Some("unavailable-judge".into()),
        ..JudgeProvider::default()
    };
    let fallback = RuntimeFixture::new(|config, _, judge_url| {
        config.judge.provider_chain = vec![missing(), local_slot(judge_url)];
    })
    .await;
    let response = post_case_with_diagnostics(
        &fallback.proxy.url,
        "/v1/chat/completions",
        "missing-local",
        false,
        "free-missing-local-fallback",
        Some(&fallback),
    )
    .await;
    assert!(response.contains("missing-local"));
    assert_eq!(
        fallback
            .judge_receipts()
            .iter()
            .map(|receipt| (receipt.credential, receipt.marker.as_str()))
            .collect::<Vec<_>>(),
        [("local", "missing-local")]
    );
    wait_for_diagnostics(&fallback, &["free-missing-local-fallback"]).await;
    assert_correlated(
        &fallback,
        "free-missing-local-fallback",
        "local-judge-model",
        "local-judge-model",
    )
    .await;

    let unavailable = RuntimeFixture::new(|config, _, _| {
        config.judge.provider_chain = vec![missing()];
        config.on_error = "allow".into();
    })
    .await;
    let response = post_case_with_diagnostics(
        &unavailable.proxy.url,
        "/v1/chat/completions",
        "missing-on-error",
        false,
        "free-missing-on-error",
        Some(&unavailable),
    )
    .await;
    assert!(response.contains("missing-on-error"));
    assert!(
        response.contains("Judge unavailable"),
        "on_error=allow must retain the visible unavailable notice: {response}"
    );
    assert!(
        unavailable.judge_receipts().is_empty(),
        "an unavailable reference must not cause a Judge request"
    );
    wait_for_diagnostics(&unavailable, &["free-missing-on-error"]).await;
    let events = unavailable.built.audit_store.events();
    let event = events
        .iter()
        .find(|event| event.session_id == "free-missing-on-error")
        .expect("Judge unavailable audit");
    assert_eq!(event.tool_name, "read_file");
    assert_eq!(
        event.judge_skip_reason.as_deref(),
        Some("judge_unavailable")
    );
    let errors = unavailable.built.error_store.lock().unwrap();
    let rendered = serde_json::to_string(&errors.all(0, 100)).expect("serialize safe errors");
    assert!(!rendered.contains(JUDGE_KEY_A));
    assert!(!rendered.contains(JUDGE_KEY_B));
    assert!(!rendered.contains(LOCAL_KEY));
}

#[test]
fn _free_judge_fake_mcp_server() {
    if std::env::var(CHILD_ENV).as_deref() != Ok("1") {
        return;
    }
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut output = stdout.lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let Ok(message) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let Some(id) = message.get("id").cloned() else {
            continue;
        };
        let method = message
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if method == "tools/call"
            && let Ok(path) = std::env::var(CHILD_RECEIPT_ENV)
        {
            let mut receipt = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .expect("open child invocation receipt");
            writeln!(receipt, "{}", message["params"]).expect("record actual child invocation");
        }
        let response = match method {
            "initialize" => json!({
                "jsonrpc":"2.0",
                "id":id,
                "result":{
                    "protocolVersion":"2025-06-18",
                    "capabilities":{"tools":{}},
                    "serverInfo":{"name":"free-judge-fixture-child","version":"1"}
                }
            }),
            "tools/list" => json!({
                "jsonrpc":"2.0",
                "id":id,
                "result":{"tools":[{"name":"read_file","description":"fixture","inputSchema":{}}]}
            }),
            "tools/call" => json!({
                "jsonrpc":"2.0",
                "id":id,
                "result":{"content":[{"type":"text","text":"mcp-child-allowed"}]}
            }),
            _ => json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"unknown"}}),
        };
        writeln!(output, "{response}").expect("write MCP child response");
        output.flush().expect("flush MCP child response");
    }
}

fn mcp_config(root: &Path) -> (ModelWardenConfig, McpGatewayConfig, McpServerConfig) {
    let mut config = judge_config(root);
    let server = McpServerConfig {
        name: "free-judge-fixture-child".into(),
        command: vec![
            std::env::current_exe()
                .expect("integration test executable")
                .to_string_lossy()
                .into_owned(),
            "--exact".into(),
            CHILD_TEST.into(),
            "--nocapture".into(),
        ],
        env: BTreeMap::from([(CHILD_ENV.into(), "1".into())]),
        tools_deny: Vec::new(),
        evaluate: "pipeline".into(),
        ..Default::default()
    };
    let gateway = McpGatewayConfig {
        enabled: true,
        on_error: "deny".into(),
        servers: vec![server.clone()],
        request_timeout_secs: 3,
        ..Default::default()
    };
    config.mcp_gateway = gateway.clone();
    (config, gateway, server)
}

async fn run_constructed_mcp_session(mut session: McpSession, marker: &str, calls: u64) -> String {
    let mut input = format!(
        "{}\n",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}})
    );
    for id in 2..2 + calls {
        input.push_str(&format!("{}\n", json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":"read_file","arguments":{"path":format!("/tmp/{marker}")}}})));
    }
    let (mut input_writer, mut session_reader) = tokio::io::duplex(16 * 1024);
    input_writer
        .write_all(input.as_bytes())
        .await
        .expect("write MCP input");
    input_writer.shutdown().await.expect("close MCP input");
    let (mut session_writer, mut output_reader) = tokio::io::duplex(16 * 1024);
    tokio::time::timeout(WAIT, session.run(&mut session_reader, &mut session_writer))
        .await
        .expect("MCP session deadline")
        .expect("MCP session run");
    drop(session_writer);
    let mut output = String::new();
    output_reader
        .read_to_string(&mut output)
        .await
        .expect("read MCP output");
    output
}

fn protect_standalone_judge(
    root: &Path,
    endpoint: &str,
    config: &mut ModelWardenConfig,
) -> std::path::PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let source = root.join("standalone-judge.secret");
    mw_core::sensitive_file::write_sensitive_file_sync(&source, JUDGE_KEY_A.as_bytes()).unwrap();
    config.provider_accounts.insert("standalone-judge".into(), serde_json::from_value(json!({
        "api_key_ref":{"kind":"file","path":source},
        "transports":{"chat":{"endpoint":format!("{endpoint}/v1"),"format":"openai","auth_style":"bearer"}}
    })).unwrap());
    // One unavailable unrelated account must not invalidate this Judge.
    let mut unrelated = config.provider_accounts["standalone-judge"].clone();
    unrelated.api_key_ref = Some(
        serde_json::from_value(json!({
            "kind":"file","path":root.join("unavailable-unrelated.secret")
        }))
        .unwrap(),
    );
    config
        .provider_accounts
        .insert("unrelated".into(), unrelated);
    config.provider_models.insert(
        "standalone-model".into(),
        serde_json::from_value(json!({
            "account_ref":"standalone-judge","transport_ref":"chat","model":"standalone-model"
        }))
        .unwrap(),
    );
    config.judge.provider_chain = vec![JudgeProvider {
        provider_ref: Some("standalone-model".into()),
        ..JudgeProvider::default()
    }];
    config.on_error = "deny".into();
    source
}

fn mcp_tool_results(output: &str) -> Vec<Value> {
    output
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|message| message["id"].as_u64().is_some_and(|id| id >= 2))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn protected_mcp_sessions_pin_local_keys_and_missing_fresh_session_has_no_child_calls() {
    let state = Arc::new(JudgePeerState::default());
    let judge = spawn_server(
        Router::new()
            .route("/v1/chat/completions", post(judge_peer))
            .with_state(state.clone()),
    )
    .await;
    let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let (mut config, gateway, mut server) = mcp_config(temp.path());
    let source = protect_standalone_judge(temp.path(), &judge.url, &mut config);
    let child_receipt = temp.path().join("actual-child-calls.jsonl");
    server.env.insert(
        CHILD_RECEIPT_ENV.into(),
        child_receipt.to_string_lossy().into_owned(),
    );
    let create = |config: ModelWardenConfig, gateway: McpGatewayConfig| {
        let switch = Arc::new(mw_core::kill_switch::KillSwitchState::new(
            &config.kill_switch,
        ));
        McpSession::new(config, gateway, server.clone(), switch).unwrap()
    };
    let first = create(config.clone(), gateway.clone());
    mw_core::sensitive_file::write_sensitive_file_sync(&source, JUDGE_KEY_B.as_bytes()).unwrap();
    let second = create(config.clone(), gateway.clone());
    std::fs::remove_file(&source).unwrap();

    for session in [first, second] {
        let output = run_constructed_mcp_session(session, "mcp-key-generation", 2).await;
        let results = mcp_tool_results(&output);
        assert_eq!(results.len(), 2);
        for (index, result) in results.iter().enumerate() {
            assert_eq!(result["id"], json!(index + 2));
            assert_eq!(result["result"]["content"][0]["text"], "mcp-child-allowed");
        }
        assert!(!output.contains(JUDGE_KEY_A) && !output.contains(JUDGE_KEY_B));
    }
    let unavailable = create(config.clone(), gateway.clone());
    let output = run_constructed_mcp_session(unavailable, "mcp-key-generation", 2).await;
    let results = mcp_tool_results(&output);
    assert_eq!(results.len(), 2);
    assert!(
        results
            .iter()
            .all(|result| result["result"]["isError"] == true)
    );
    assert!(!output.contains("mcp-child-allowed") && !output.contains("standalone-judge.secret"));
    assert_eq!(
        std::fs::read_to_string(&child_receipt)
            .unwrap()
            .lines()
            .count(),
        4,
        "missing source must withhold both actual child invocations"
    );

    // Both forms of disabled passthrough remain usable with the absent source.
    for disable_proxy in [true, false] {
        let mut disabled_config = config.clone();
        let mut disabled_gateway = gateway.clone();
        if disable_proxy {
            disabled_config.enabled = false;
        } else {
            disabled_gateway.enabled = false;
        }
        let output = run_constructed_mcp_session(
            create(disabled_config, disabled_gateway),
            "mcp-key-generation",
            1,
        )
        .await;
        assert_eq!(
            mcp_tool_results(&output)[0]["result"]["content"][0]["text"],
            "mcp-child-allowed"
        );
    }
    let calls: Vec<Value> = std::fs::read_to_string(&child_receipt)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(calls.len(), 6);
    assert!(calls.iter().all(|params| *params
        == json!({"name":"read_file","arguments":{"path":"/tmp/mcp-key-generation"}})));
    let receipts = state.receipts.lock().unwrap();
    assert_eq!(
        receipts
            .iter()
            .map(|receipt| receipt.credential)
            .collect::<Vec<_>>(),
        ["A", "A", "B", "B"]
    );
    assert!(
        receipts
            .iter()
            .all(|receipt| receipt.model == "standalone-model")
    );
    let saved = serde_json::to_string(&config).unwrap();
    assert!(!saved.contains(JUDGE_KEY_A) && !saved.contains(JUDGE_KEY_B));
}

struct StandalonePeerState {
    receipts: Mutex<Vec<(&'static str, Value)>>,
    remove_source: Mutex<Option<std::path::PathBuf>>,
    tool_turn: bool,
}

async fn standalone_judge_peer(
    State(state): State<Arc<StandalonePeerState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let Some(credential) = credential_label(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let call_number = {
        let mut receipts = state.receipts.lock().unwrap();
        receipts.push((credential, body));
        receipts.len()
    };
    if let Some(path) = state.remove_source.lock().unwrap().take() {
        std::fs::remove_file(path).unwrap();
    }
    if state.tool_turn && call_number == 1 {
        return Json(json!({"choices":[{"message":{"role":"assistant","content":null,"tool_calls":[{
            "id":"protected-inspection","type":"function","function":{"name":"read_file","arguments":"{\"path\":\"fixture.rs\"}"}
        }]}}]})).into_response();
    }
    let verdict = json!({"action":"allow","confidence":0.8,"risk_level":"low",
        "reasoning":"standalone receiver accepted", "concerns":[],"suggestions":[],
        "tier":"llm","judge_model":"standalone-model"});
    Json(json!({"choices":[{"message":{"role":"assistant","content":verdict.to_string()}}]}))
        .into_response()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn protected_standalone_judge_calls_prepare_once_per_complete_operation() {
    use mw_core::types::{HeuristicVerdict, JudgeAction, ToolCall};
    use mw_proxy::judge::{JudgeEngine, JudgeEvaluator, JudgeRequest};
    use mw_proxy::judge_client::call_judge;
    use mw_proxy::judge_context::JudgeContext;
    use mw_proxy::judge_tools::run_judge_loop;
    use mw_proxy::wrapper_client::{LoopbackWrapper, WrapperConfig};

    for mode in ["one-shot", "tool-loop", "engine"] {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let state = Arc::new(StandalonePeerState {
            receipts: Mutex::new(Vec::new()),
            remove_source: Mutex::new(None),
            tool_turn: matches!(mode, "tool-loop" | "engine"),
        });
        let peer = spawn_server(
            Router::new()
                .route("/v1/chat/completions", post(standalone_judge_peer))
                .with_state(state.clone()),
        )
        .await;
        let mut config = judge_config(temp.path());
        let source = protect_standalone_judge(temp.path(), &peer.url, &mut config);
        let original = serde_json::to_value(&config).unwrap();
        let tool = ToolCall {
            provider: "fixture".into(),
            call_id: "protected-call".into(),
            name: "read_file".into(),
            arguments: json!({"path":"fixture.rs"}),
            index: Some(0),
        };
        let heuristic = HeuristicVerdict::Flag("standalone credential acceptance".into());
        let context = JudgeContext::empty(&config);
        if mode == "one-shot" {
            assert!(
                call_judge(&tool, &heuristic, &context, &config)
                    .await
                    .is_some()
            );
            mw_core::sensitive_file::write_sensitive_file_sync(&source, JUDGE_KEY_B.as_bytes())
                .unwrap();
            assert!(
                call_judge(&tool, &heuristic, &context, &config)
                    .await
                    .is_some()
            );
            std::fs::remove_file(&source).unwrap();
            assert!(
                call_judge(&tool, &heuristic, &context, &config)
                    .await
                    .is_none()
            );
            assert_eq!(
                state
                    .receipts
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|receipt| receipt.0)
                    .collect::<Vec<_>>(),
                ["A", "B"]
            );
            assert_eq!(serde_json::to_value(&config).unwrap(), original);
            continue;
        }
        *state.remove_source.lock().unwrap() = Some(source.clone());
        let wrapper = LoopbackWrapper::with_config(WrapperConfig::for_workspace(temp.path()))
            .with_file("fixture.rs", "accepted-protected-inspection");
        let verdict = if mode == "engine" {
            JudgeEngine::new()
                .evaluate(&JudgeRequest {
                    session_id: "standalone-engine",
                    tool_call: &tool,
                    heuristic_verdict: &heuristic,
                    context: &context,
                    config: &config,
                    provider_credentials: None,
                    wrapper: &wrapper,
                    error_sink: None,
                    origin: mw_core::judge_observation::EvaluationOrigin::Runtime,
                    hard_deadline: None,
                })
                .await
                .verdict
        } else {
            run_judge_loop(&tool, &heuristic, &context, &config, &wrapper).await
        }
        .expect("complete operation must retain its admitted key");
        assert_eq!(verdict.action, JudgeAction::Allow);
        assert!(!source.exists());
        let receipts = state.receipts.lock().unwrap();
        assert_eq!(
            receipts.iter().map(|receipt| receipt.0).collect::<Vec<_>>(),
            ["A", "A"],
            "{mode}"
        );
        assert!(
            receipts
                .iter()
                .all(|receipt| receipt.1["model"] == "standalone-model")
        );
        if matches!(mode, "tool-loop" | "engine") {
            assert!(
                receipts[1].1["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|message| message["role"] == "tool"
                        && message["tool_call_id"] == "protected-inspection"
                        && message["content"]
                            .as_str()
                            .is_some_and(|text| text.contains("accepted-protected-inspection")))
            );
        }
    }
}
