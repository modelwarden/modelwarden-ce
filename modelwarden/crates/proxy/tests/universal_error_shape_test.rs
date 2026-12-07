//! Universal error-shape contract suite (plan:
//! `docs/plans/universal-retryable-error-responses.md`).
//!
//! Every pre-stream failure the proxy emits must be classifiable by AI
//! coding-harness retry logic (OpenCode session retry, Claude Code, official
//! OpenAI SDKs, Vercel AI SDK). That requires, per response:
//!
//! 1. a retriable status (503 for availability failures, 429 for rate limits),
//! 2. `Content-Type: application/json`,
//! 3. the canonical error envelope of the wire protocol the client speaks:
//!    - OpenAI endpoints (`/v1/chat/completions`, `/v1/responses`):
//!      `{"error":{"message","type","code"}}`
//!    - Anthropic endpoint (`/v1/messages`):
//!      `{"type":"error","error":{"type","message"}}`
//! 4. a `Retry-After` header within every researched client's acceptance
//!    window, and NEVER a `retry-after-ms` header (OpenCode's delay()
//!    implementation lets a `retry-after-ms: 0` override `retry-after`).
//!
//! These tests prove each cell of the plan's normative matrix end-to-end.

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
};
use mw_core::config::ModelWardenConfig;
use mw_proxy::server::build_router;
use serde_json::{Value, json};
use tokio::sync::RwLock;

struct PrivateTestStorage(PathBuf);

impl Drop for PrivateTestStorage {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn storage_root_path() -> String {
    std::env::temp_dir()
        .join(format!(
            "modelwarden-universal-error-shape-test-{}",
            uuid::Uuid::new_v4()
        ))
        .to_string_lossy()
        .into_owned()
}

fn prepare_private_test_storage(path: &str) -> Option<PrivateTestStorage> {
    let configured_path = Path::new(path);
    let temp_dir = std::env::temp_dir();
    let root = configured_path.ancestors().find(|candidate| {
        candidate.parent() == Some(temp_dir.as_path())
            && candidate.file_name().is_some_and(|name| {
                name.to_string_lossy()
                    .starts_with("modelwarden-universal-error-shape-test-")
            })
    })?;
    mw_core::sensitive_file::create_private_directory(root)
        .expect("create private universal error shape test storage root");
    if configured_path != root {
        mw_core::sensitive_file::create_private_directory(configured_path)
            .expect("create private universal error shape test storage directory");
    }
    Some(PrivateTestStorage(root.to_path_buf()))
}

#[path = "universal_error_shape_test/invalid_requests.rs"]
mod invalid_requests;

#[path = "universal_error_shape_test/transport_diagnostics.rs"]
mod transport_diagnostics;

#[path = "universal_error_shape_test/stream_errors.rs"]
mod stream_errors;

// ── Upstream fixtures ──

#[derive(Clone)]
struct UpstreamBehavior {
    status: StatusCode,
    /// When set, upstream replies with this raw text body instead of JSON.
    raw_body: Option<&'static str>,
}

async fn chat_upstream(
    State(state): State<UpstreamBehavior>,
    Json(_body): Json<Value>,
) -> Response {
    upstream_reply(&state).await
}

async fn messages_upstream(
    State(state): State<UpstreamBehavior>,
    Json(_body): Json<Value>,
) -> Response {
    upstream_reply(&state).await
}

async fn responses_upstream(
    State(state): State<UpstreamBehavior>,
    Json(_body): Json<Value>,
) -> Response {
    upstream_reply(&state).await
}

async fn upstream_reply(state: &UpstreamBehavior) -> Response {
    if let Some(raw) = state.raw_body {
        return (state.status, raw.to_string()).into_response();
    }
    if state.status == StatusCode::OK {
        return Json(json!({
            "id": "upstream-ok",
            "created": 1,
            "model": "upstream-model",
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": "ok"},
                "finish_reason": "stop"
            }]
        }))
        .into_response();
    }
    (state.status, Json(json!({"error": "upstream broke"}))).into_response()
}

async fn spawn_upstream(behavior: UpstreamBehavior) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new()
                .route("/v1/chat/completions", post(chat_upstream))
                .route("/v1/messages", post(messages_upstream))
                .route("/v1/responses", post(responses_upstream))
                .with_state(behavior),
        )
        .await
        .unwrap();
    });
    format!("http://{addr}")
}

#[derive(Clone)]
struct CountingUpstream {
    behavior: UpstreamBehavior,
    calls: Arc<AtomicUsize>,
}

async fn counting_upstream(
    State(state): State<CountingUpstream>,
    Json(_body): Json<Value>,
) -> Response {
    state.calls.fetch_add(1, Ordering::SeqCst);
    upstream_reply(&state.behavior).await
}

async fn spawn_counting_upstream(behavior: UpstreamBehavior) -> (String, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let state = CountingUpstream {
        behavior,
        calls: calls.clone(),
    };
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new()
                .route("/v1/chat/completions", post(counting_upstream))
                .route("/v1/messages", post(counting_upstream))
                .route("/v1/responses", post(counting_upstream))
                .route("/api/chat", post(counting_upstream))
                .route("/v1beta/models/{resource}", post(counting_upstream))
                .with_state(state),
        )
        .await
        .unwrap();
    });
    (format!("http://{addr}"), calls)
}

// ── Proxy fixtures ──

fn build_config(
    route_name: &str,
    route_value: Value,
    providers: &[(&str, &str, &str)],
) -> ModelWardenConfig {
    let storage_path = storage_root_path();
    let mut config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "universal-error-shape-test",
        "enabled": false,
        "api_key": "mw-secret",
        "route": {route_name: route_value},
        "judge": {"provider_chain": []},
        "audit": {
            "enabled": false,
            "log_dir": storage_path.clone(),
            "retention_days": 7
        },
        "logging": {
            "folder": storage_path
        },
    }))
    .unwrap();
    config.provider_accounts = providers
        .iter()
        .map(|(name, endpoint, format)| {
            (
                (*name).to_string(),
                serde_json::from_value(json!({
                    "api_key": "k",
                    "transports": {
                        "chat": {
                            "endpoint": endpoint,
                            "format": format,
                            "auth_style": "bearer"
                        }
                    }
                }))
                .unwrap(),
            )
        })
        .collect();
    config.provider_models = providers
        .iter()
        .map(|(name, _, _)| {
            (
                (*name).to_string(),
                serde_json::from_value(json!({
                    "account_ref": name,
                    "transport_ref": "chat",
                    "model": "upstream-model",
                    "capabilities": {"input": {"text": true}, "output": {}}
                }))
                .unwrap(),
            )
        })
        .collect();
    config
}

/// Single-provider route entry referencing the given provider name.
fn single_provider_route(name: &str) -> Value {
    json!([{"provider_ref": name, "priority": 1}])
}

async fn spawn_proxy(config: ModelWardenConfig) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let storage = prepare_private_test_storage(&config.audit.log_dir);
    let router = build_router(Arc::new(RwLock::new(config)));
    tokio::spawn(async move {
        let _storage = storage;
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{addr}")
}

fn chat_request(model: &str) -> Value {
    json!({"model": model, "messages": [{"role": "user", "content": "hi"}]})
}

fn messages_request(model: &str) -> Value {
    json!({
        "model": model,
        "messages": [{"role": "user", "content": "hi"}],
        "max_tokens": 16
    })
}

fn responses_request(model: &str) -> Value {
    json!({"model": model, "input": "hi"})
}

struct FailureRequest<'a> {
    path: &'a str,
    body: Value,
}

fn failure_requests(model: &str) -> [FailureRequest<'static>; 3] {
    [
        FailureRequest {
            path: "/v1/chat/completions",
            body: chat_request(model),
        },
        FailureRequest {
            path: "/v1/messages",
            body: messages_request(model),
        },
        FailureRequest {
            path: "/v1/responses",
            body: responses_request(model),
        },
    ]
}

async fn post_failure(proxy_url: &str, request: &FailureRequest<'_>) -> reqwest::Response {
    authenticated(client(), proxy_url, request.path)
        .json(&request.body)
        .send()
        .await
        .unwrap()
}

async fn dashboard_json(proxy_url: &str, path: &str) -> Value {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let login = client
        .post(format!("{proxy_url}/admin/login"))
        .form(&[("password", "mw-secret")])
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::OK);
    let cookie = login
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .unwrap()
        .to_string();
    let response = client
        .get(format!("{proxy_url}{path}"))
        .header(reqwest::header::COOKIE, cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.json::<Value>().await.unwrap()
}

async fn error_groups(proxy_url: &str) -> Vec<Value> {
    dashboard_json(proxy_url, "/admin/api/v1/errors?severity=all").await["groups"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

async fn failover_records(proxy_url: &str) -> Vec<Value> {
    use sha2::Digest;

    // This proxy-owned endpoint uses the dashboard-password digest bearer
    // contract; the dashboard-owned Errors endpoint uses its login cookie.
    let token = format!("{:x}", sha2::Sha256::digest(b"mw-secret"));
    let response = client()
        .get(format!("{proxy_url}/admin/api/v1/failovers?limit=50"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.json::<Value>().await.unwrap()["failovers"]
        .as_array()
        .cloned()
        .expect("failover API must return a failovers array")
}

fn client() -> reqwest::Client {
    reqwest::Client::new()
}

/// Attach credentials in both wire styles: OpenAI endpoints validate the
/// bearer token, the Anthropic endpoint validates `x-api-key`.
fn authenticated(client: reqwest::Client, proxy_url: &str, path: &str) -> reqwest::RequestBuilder {
    client
        .post(format!("{proxy_url}{path}"))
        .bearer_auth("mw-secret")
        .header("x-api-key", "mw-secret")
}

/// Captured response under assertion.
struct Probe {
    status: reqwest::StatusCode,
    content_type: Option<String>,
    retry_after: Option<String>,
    retry_after_ms: Option<String>,
    body: String,
}

impl Probe {
    async fn capture(response: reqwest::Response) -> Probe {
        let status = response.status();
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let retry_after = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let retry_after_ms = response
            .headers()
            .get("retry-after-ms")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body = response.text().await.unwrap();
        Probe {
            status,
            content_type,
            retry_after,
            retry_after_ms,
            body,
        }
    }
}

/// The matrix cell for one failure helper across both wire formats.
struct ExpectedCell {
    openai_type: &'static str,
    openai_code: &'static str,
    anthropic_type: &'static str,
    message_predicate: fn(&str) -> bool,
}

const UPSTREAM_FAILURE_CELL: ExpectedCell = ExpectedCell {
    openai_type: "server_error",
    openai_code: "provider_unavailable",
    anthropic_type: "overloaded_error",
    message_predicate: |message| message == NO_PROVIDER_MESSAGE,
};

fn all_providers_failed_cell() -> ExpectedCell {
    ExpectedCell {
        message_predicate: |message| {
            message.contains("All providers failed") && message.contains("500")
        },
        ..UPSTREAM_FAILURE_CELL
    }
}

const TIME_EXCLUSION_CELL: ExpectedCell = ExpectedCell {
    openai_type: "server_error",
    openai_code: "service_unavailable",
    anthropic_type: "overloaded_error",
    message_predicate: |message| {
        message
            == "No provider available for route 'universal-test': all candidates excluded by time windows"
    },
};

const RATE_LIMIT_CELL: ExpectedCell = ExpectedCell {
    openai_type: "rate_limit_exceeded",
    openai_code: "rate_limit_exceeded",
    anthropic_type: "rate_limit_error",
    message_predicate: |message| message == "Rate limit exceeded",
};

fn bridge_cell() -> ExpectedCell {
    ExpectedCell {
        openai_type: "server_error",
        openai_code: "bridge_unavailable",
        anthropic_type: "api_error",
        message_predicate: |message| !message.is_empty(),
    }
}

/// Shared harness-contract assertions for one captured failure response.
///
/// `expected_status` is 503 or 429; `expected_retry_after` pins the header
/// when the test knows its exact value.
fn assert_envelope(
    path: &str,
    probe: &Probe,
    expected_status: u16,
    cell: &ExpectedCell,
    expected_retry_after: Option<&str>,
) {
    let body_text = &probe.body;
    assert_eq!(
        probe.status.as_u16(),
        expected_status,
        "retriable status required via {path}: {body_text}"
    );
    assert_eq!(
        probe.content_type.as_deref(),
        Some("application/json"),
        "Content-Type must be application/json via {path}"
    );
    assert!(
        probe.retry_after.is_some(),
        "Retry-After must be present via {path}"
    );
    // Regression guard for OpenCode's delay(): a `retry-after-ms: 0` header
    // would override the Retry-After value and suppress client backoff.
    assert!(
        probe.retry_after_ms.is_none(),
        "retry-after-ms must NEVER be emitted via {path} (OpenCode 0ms-override bug)"
    );
    let retry_after_secs: u64 = probe
        .retry_after
        .as_deref()
        .unwrap()
        .parse()
        .expect("Retry-After parseable");
    assert!(retry_after_secs >= 1, "Retry-After must be >= 1 via {path}");
    assert!(
        retry_after_secs <= 120,
        "Retry-After must stay inside every researched client cap (120s)"
    );
    if let Some(expected) = expected_retry_after {
        assert_eq!(
            probe.retry_after.as_deref(),
            Some(expected),
            "exact Retry-After mismatch via {path}"
        );
    }

    let parsed: Value = serde_json::from_str(body_text).expect("failure body must parse as JSON");
    if path == "/v1/messages" {
        assert_eq!(
            parsed["type"], "error",
            "Anthropic envelope via {path}: {body_text}"
        );
        assert!(
            parsed["error"].is_object(),
            "Anthropic error object required via {path}: {body_text}"
        );
        assert_eq!(parsed["error"]["type"], cell.anthropic_type);
        assert!(
            (cell.message_predicate)(parsed["error"]["message"].as_str().unwrap_or("")),
            "message must preserve human-readable text via {path}: {body_text}"
        );

        let top = parsed.as_object().unwrap();
        assert!(
            top.contains_key("type") && top.contains_key("error") && top.len() == 2,
            "Anthropic envelope has exactly type/error via {path}: {body_text}"
        );
    } else {
        assert!(
            parsed["error"].is_object(),
            "OpenAI envelope required via {path}: {body_text}"
        );
        assert_eq!(parsed["error"]["type"], cell.openai_type);
        assert_eq!(parsed["error"]["code"], cell.openai_code);
        assert!(
            (cell.message_predicate)(parsed["error"]["message"].as_str().unwrap_or("")),
            "message must preserve human-readable text via {path}: {body_text}"
        );

        let top = parsed.as_object().unwrap();
        assert!(
            top.contains_key("error") && top.len() == 1,
            "OpenAI envelope has exactly error via {path}: {body_text}"
        );
    }
}

const NO_PROVIDER_MESSAGE: &str = "No available providers";
const UNKNOWN_MODEL_MESSAGE: &str = "The requested model is not configured";
const CONTEXT_EXCLUSION_MESSAGE: &str = "No provider available for route 'context-limited': every candidate context window is smaller than the required output reserve";
const I052_DIRECT_UPSTREAM_HOST: &str = "i052-private-upstream.invalid";
const I052_DIRECT_BODY_MARKER: &str = "I052_DIRECT_OPAQUE_ECHO_BODY";
const I052_DIRECT_UPSTREAM_BODY: &str = r#"{"error":{"message":"provider diagnostic http://i052-private-upstream.invalid/internal/v1?token=i052-direct-token I052_DIRECT_OPAQUE_ECHO_BODY"}}"#;
const I052_BRIDGED_UPSTREAM_HOST: &str = "i052-bridge-private.invalid";
const I052_BRIDGED_BODY_MARKER: &str = "I052_BRIDGED_OPAQUE_ECHO_BODY";
const I052_BRIDGED_UPSTREAM_BODY: &str = r#"{"error":{"message":"bridge diagnostic http://i052-bridge-private.invalid/internal/v1?token=i052-bridge-token I052_BRIDGED_OPAQUE_ECHO_BODY"}}"#;

fn assert_projection_has_no_upstream_echo(value: &Value, host: &str, marker: &str, context: &str) {
    let projected = value.to_string();
    assert!(
        !projected.contains(host) && !projected.contains(marker),
        "{context} must not expose upstream host/body marker: {projected}"
    );
}

fn context_exclusion_cell() -> ExpectedCell {
    ExpectedCell {
        openai_type: "server_error",
        openai_code: "service_unavailable",
        anthropic_type: "overloaded_error",
        message_predicate: |message| message == CONTEXT_EXCLUSION_MESSAGE,
    }
}

fn assert_no_operational_errors(groups: &[Value], context: &str) {
    assert!(
        groups.iter().all(|group| group["severity"] != "Error"),
        "{context} must not create an operational Error group: {groups:?}"
    );
}

#[derive(Clone, Copy)]
struct I052ContextFormat {
    name: &'static str,
    provider_format: &'static str,
    direct_path: &'static str,
    overflow_body: &'static str,
    healthy_body: &'static str,
    upstream_host: &'static str,
    body_marker: &'static str,
}

const I052_CONTEXT_OPENAI_400: &str = r#"{"error":{"message":"This model's maximum context length is 8192 tokens; I052_CONTEXT_OPENAI_BODY http://i052-context-openai.invalid/internal?token=i052-context-openai-token","type":"invalid_request_error","code":"context_length_exceeded"}}"#;
const I052_CONTEXT_ANTHROPIC_400: &str = r#"{"type":"error","error":{"type":"invalid_request_error","message":"prompt is too long; I052_CONTEXT_ANTHROPIC_BODY http://i052-context-anthropic.invalid/internal?token=i052-context-anthropic-token"}}"#;
const I052_CONTEXT_RESPONSES_400: &str = r#"{"error":{"message":"maximum context length is 8192 tokens; I052_CONTEXT_RESPONSES_BODY http://i052-context-responses.invalid/internal?token=i052-context-responses-token","type":"invalid_request_error","code":"context_length_exceeded"}}"#;

// Gemini's own wording (forum-reported), as an OpenAI-compatible Gemini endpoint returns it. The
// marker and host avoid "context", "prompt" and "window", so only the Gemini rule can match it.
const I052_CONTEXT_GEMINI_400: &str = r#"{"error":{"code":400,"message":"The input token count (860489) exceeds the maximum number of tokens allowed (131072). I052_GEMINI_BODY http://i052-gemini.invalid/internal?token=i052-gemini-token","status":"INVALID_ARGUMENT"}}"#;

const I052_CONTEXT_FORMATS: [I052ContextFormat; 4] = [
    I052ContextFormat {
        name: "openai",
        provider_format: "openai",
        direct_path: "/v1/chat/completions",
        overflow_body: I052_CONTEXT_OPENAI_400,
        healthy_body: r#"{"id":"chatcmpl-i052-healthy","object":"chat.completion","created":1,"model":"upstream-model","choices":[{"index":0,"message":{"role":"assistant","content":"healthy chat"},"finish_reason":"stop"}]}"#,
        upstream_host: "i052-context-openai.invalid",
        body_marker: "I052_CONTEXT_OPENAI_BODY",
    },
    I052ContextFormat {
        name: "anthropic",
        provider_format: "anthropic",
        direct_path: "/v1/messages",
        overflow_body: I052_CONTEXT_ANTHROPIC_400,
        healthy_body: r#"{"id":"msg_i052_healthy","type":"message","role":"assistant","model":"upstream-model","content":[{"type":"text","text":"healthy messages"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}"#,
        upstream_host: "i052-context-anthropic.invalid",
        body_marker: "I052_CONTEXT_ANTHROPIC_BODY",
    },
    I052ContextFormat {
        name: "openai-responses",
        provider_format: "openai_responses",
        direct_path: "/v1/responses",
        overflow_body: I052_CONTEXT_RESPONSES_400,
        healthy_body: r#"{"id":"resp_i052_healthy","object":"response","status":"completed","model":"upstream-model","output":[{"id":"msg_i052_healthy","type":"message","status":"completed","role":"assistant","content":[{"type":"output_text","text":"healthy responses","annotations":[]}]}]}"#,
        upstream_host: "i052-context-responses.invalid",
        body_marker: "I052_CONTEXT_RESPONSES_BODY",
    },
    I052ContextFormat {
        name: "gemini-openai-compatible",
        provider_format: "openai",
        direct_path: "/v1/chat/completions",
        overflow_body: I052_CONTEXT_GEMINI_400,
        healthy_body: r#"{"id":"chatcmpl-i052-gemini-healthy","object":"chat.completion","created":1,"model":"upstream-model","choices":[{"index":0,"message":{"role":"assistant","content":"healthy gemini"},"finish_reason":"stop"}]}"#,
        upstream_host: "i052-gemini.invalid",
        body_marker: "I052_GEMINI_BODY",
    },
];

const I052_CLIENT_PATHS: [&str; 3] = ["/v1/chat/completions", "/v1/messages", "/v1/responses"];

fn fresh_i052_audit_dir(mut config: ModelWardenConfig, label: &str) -> ModelWardenConfig {
    let log_dir =
        PathBuf::from(&config.audit.log_dir).join(format!("i052-{label}-{}", uuid::Uuid::new_v4()));
    config.audit.log_dir = log_dir.to_string_lossy().into_owned();
    config.logging.folder = config.audit.log_dir.clone();
    config
}

fn i052_context_request(path: &'static str, model: &str, stream: bool) -> FailureRequest<'static> {
    let mut body = match path {
        "/v1/chat/completions" => chat_request(model),
        "/v1/messages" => messages_request(model),
        "/v1/responses" => responses_request(model),
        _ => unreachable!("I052 matrix contains only mounted client endpoints"),
    };
    body.as_object_mut()
        .expect("I052 request fixture must be an object")
        .insert("stream".into(), json!(stream));
    FailureRequest { path, body }
}

fn assert_i052_context_response(path: &str, probe: &Probe, expected_body: &str, context: &str) {
    assert_eq!(
        probe.status,
        StatusCode::BAD_REQUEST,
        "{context} must preserve upstream HTTP 400 via {path}: {}",
        probe.body
    );
    assert!(
        probe.retry_after.is_none(),
        "context overflow must not advertise Retry-After via {path}: {}",
        probe.body
    );
    assert!(
        probe.retry_after_ms.is_none(),
        "context overflow must not advertise retry-after-ms via {path}: {}",
        probe.body
    );
    assert_eq!(
        probe.body, expected_body,
        "context overflow must preserve exact upstream body bytes via {path}"
    );
}

fn assert_i052_context_warning(
    groups: &[Value],
    provider: &str,
    format: I052ContextFormat,
    context: &str,
) {
    assert_no_operational_errors(groups, context);
    let matching: Vec<&Value> = groups
        .iter()
        .filter(|group| {
            group["severity"] == "Warning"
                && group["metadata"]["classification"] == "context_overflow"
        })
        .collect();
    assert_eq!(
        matching.len(),
        1,
        "{context} must produce exactly one context_overflow Warning group: {groups:?}"
    );
    let group = matching[0];
    assert_eq!(
        groups.len(),
        1,
        "{context} must not add a second generic report"
    );
    assert_eq!(group["category"], "UpstreamError");
    assert_eq!(group["severity"], "Warning");
    assert_eq!(
        group["count"], 1,
        "{context} must not duplicate the final context report: {groups:?}"
    );
    assert!(
        group["message"]
            .as_str()
            .is_some_and(|message| message.contains("context limit exceeded")),
        "{context} must use the safe fixed context summary: {groups:?}"
    );
    let metadata = &group["metadata"];
    assert_eq!(metadata["classification"], "context_overflow");
    assert_eq!(metadata["upstream_status"], 400);
    assert_eq!(metadata["terminal"], false);
    assert_eq!(metadata["provider"], provider);
    assert!(
        metadata["trace_id"]
            .as_str()
            .is_some_and(|trace_id| uuid::Uuid::parse_str(trace_id).is_ok()),
        "{context} must retain a UUID trace_id: {groups:?}"
    );
    assert_projection_has_no_upstream_echo(
        group,
        format.upstream_host,
        format.body_marker,
        context,
    );
}

fn assert_i052_diagnostics_scrubbed(
    groups: &[Value],
    records: &[Value],
    route_name: &str,
    format: I052ContextFormat,
    context: &str,
) {
    for group in groups {
        assert_projection_has_no_upstream_echo(
            group,
            format.upstream_host,
            format.body_marker,
            context,
        );
    }
    for record in records {
        if record["route_model"].as_str() == Some(route_name) {
            assert_projection_has_no_upstream_echo(
                record,
                format.upstream_host,
                format.body_marker,
                context,
            );
        }
    }
}

fn assert_unknown_model_response(path: &str, probe: &Probe, supplied_model: &str) {
    assert_eq!(
        probe.status,
        StatusCode::BAD_REQUEST,
        "unknown model must be a client error via {path}: {}",
        probe.body
    );
    assert_eq!(
        probe.content_type.as_deref(),
        Some("application/json"),
        "unknown model must use JSON via {path}: {}",
        probe.body
    );
    assert!(
        probe.retry_after.is_none(),
        "unknown model must not advertise Retry-After via {path}: {}",
        probe.body
    );
    assert!(
        probe.retry_after_ms.is_none(),
        "unknown model must not advertise retry-after-ms via {path}: {}",
        probe.body
    );
    assert!(
        !probe.body.contains(supplied_model)
            && !probe.body.contains("synthetic-host.invalid")
            && !probe.body.contains("mw-test-token"),
        "unknown-model response must not echo request model data via {path}: {}",
        probe.body
    );

    let parsed: Value = serde_json::from_str(&probe.body).expect("unknown model body must be JSON");
    if path == "/v1/messages" {
        assert_eq!(parsed["type"], "error");
        assert_eq!(parsed["error"]["type"], "invalid_request_error");
        assert_eq!(parsed["error"]["message"], UNKNOWN_MODEL_MESSAGE);
        let top = parsed.as_object().unwrap();
        assert!(
            top.contains_key("type") && top.contains_key("error") && top.len() == 2,
            "Anthropic unknown-model envelope has exactly type/error via {path}: {}",
            probe.body
        );
    } else {
        assert_eq!(parsed["error"]["type"], "invalid_request_error");
        assert_eq!(parsed["error"]["code"], "model_not_found");
        assert_eq!(parsed["error"]["message"], UNKNOWN_MODEL_MESSAGE);
        let top = parsed.as_object().unwrap();
        assert!(
            top.contains_key("error") && top.len() == 1,
            "OpenAI unknown-model envelope has exactly error via {path}: {}",
            probe.body
        );
    }
}

#[tokio::test]
async fn unknown_model_is_safe_canonical_400_across_endpoints_without_upstream_or_error() {
    const SUPPLIED_MODEL: &str = "https://synthetic-host.invalid/models/mw-test-token";

    let (upstream, calls) = spawn_counting_upstream(UpstreamBehavior {
        status: StatusCode::OK,
        raw_body: None,
    })
    .await;
    let config = build_config(
        "known-model",
        single_provider_route("known"),
        &[("known", upstream.as_str(), "openai")],
    );
    let proxy_url = spawn_proxy(config).await;

    for request in failure_requests(SUPPLIED_MODEL) {
        let probe = Probe::capture(post_failure(&proxy_url, &request).await).await;
        assert_unknown_model_response(request.path, &probe, SUPPLIED_MODEL);
    }

    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "unknown model must fail before any upstream attempt"
    );
    assert_no_operational_errors(&error_groups(&proxy_url).await, "unknown model");
}

#[tokio::test]
async fn all_known_context_is_undersized_with_canonical_503_across_endpoints() {
    let (upstream, calls) = spawn_counting_upstream(UpstreamBehavior {
        status: StatusCode::OK,
        raw_body: None,
    })
    .await;
    let mut config = build_config(
        "context-limited",
        single_provider_route("tiny"),
        &[("tiny", upstream.as_str(), "openai")],
    );
    config
        .provider_models
        .get_mut("tiny")
        .unwrap()
        .context_window = Some(1);
    let proxy_url = spawn_proxy(config).await;

    let mut requests = failure_requests("context-limited");
    requests[0].body["max_completion_tokens"] = json!(2);
    requests[1].body["max_tokens"] = json!(2);
    requests[2].body["max_output_tokens"] = json!(2);
    for request in requests {
        let probe = Probe::capture(post_failure(&proxy_url, &request).await).await;
        assert_envelope(
            request.path,
            &probe,
            503,
            &context_exclusion_cell(),
            Some("30"),
        );
    }

    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "all-undersized context gate must fail before any upstream attempt"
    );
    assert_no_operational_errors(
        &error_groups(&proxy_url).await,
        "all-undersized context gate",
    );
}

#[tokio::test]
async fn ambiguous_upstream_400_is_passthrough_across_endpoints() {
    const AMBIGUOUS_BODY: &str =
        r#"{"error":{"message":"synthetic ambiguous validation failure"}}"#;

    let (upstream, calls) = spawn_counting_upstream(UpstreamBehavior {
        status: StatusCode::BAD_REQUEST,
        raw_body: Some(AMBIGUOUS_BODY),
    })
    .await;
    let config = build_config(
        "universal-test",
        single_provider_route("ambiguous"),
        &[("ambiguous", upstream.as_str(), "openai")],
    );
    let proxy_url = spawn_proxy(config).await;

    for (expected_calls, request) in failure_requests("universal-test").into_iter().enumerate() {
        let probe = Probe::capture(post_failure(&proxy_url, &request).await).await;
        assert_eq!(
            probe.status,
            StatusCode::BAD_REQUEST,
            "ambiguous upstream 400 status must pass through via {}: {}",
            request.path,
            probe.body
        );
        assert_eq!(
            probe.body, AMBIGUOUS_BODY,
            "ambiguous upstream 400 body must pass through via {}",
            request.path
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            expected_calls + 1,
            "each ambiguous 400 must make exactly one upstream attempt via {}",
            request.path
        );
    }
}

#[tokio::test]
async fn i052_context_overflow_final_400_is_exact_and_safe_across_mounted_protocols() {
    // The direct cells cover each native provider/client pair. The bridged
    // cells cover every other mounted client path, so each source format and
    // client protocol is exercised with both pre-stream request shapes.
    for format in I052_CONTEXT_FORMATS {
        for path in I052_CLIENT_PATHS {
            for stream in [false, true] {
                let route_name = format!(
                    "i052-final-{}-{}-{}-{}",
                    std::process::id(),
                    format.name,
                    path.trim_matches('/').replace('/', "-"),
                    stream
                );
                let (upstream, calls) = spawn_counting_upstream(UpstreamBehavior {
                    status: StatusCode::BAD_REQUEST,
                    raw_body: Some(format.overflow_body),
                })
                .await;
                let mut config = build_config(
                    &route_name,
                    single_provider_route("context-final"),
                    &[("context-final", upstream.as_str(), format.provider_format)],
                );
                config = fresh_i052_audit_dir(config, &route_name);
                let proxy_url = spawn_proxy(config).await;
                let request = i052_context_request(path, &route_name, stream);
                let probe = Probe::capture(post_failure(&proxy_url, &request).await).await;

                assert_i052_context_response(
                    path,
                    &probe,
                    format.overflow_body,
                    &format!("final {} {} stream={stream}", format.name, path),
                );
                assert_eq!(
                    calls.load(Ordering::SeqCst),
                    1,
                    "sole context-overflow provider must receive exactly one request via {path}"
                );
                let groups = error_groups(&proxy_url).await;
                assert_i052_context_warning(
                    &groups,
                    "context-final",
                    format,
                    &format!("final {} {} stream={stream}", format.name, path),
                );
                let records = failover_records(&proxy_url).await;
                assert_i052_diagnostics_scrubbed(
                    &groups,
                    &records,
                    &route_name,
                    format,
                    &format!("final {} {} stream={stream}", format.name, path),
                );
            }
        }
    }
}

#[tokio::test]
async fn retryable_upstream_body_is_scrubbed_from_wire_errors_and_failover_projection() {
    const PATHS: [&str; 3] = ["/v1/chat/completions", "/v1/messages", "/v1/responses"];
    const FIRST_PROVIDER: &str = "i052-direct-first";

    for path in PATHS {
        // Keep each proxy's route unique so the mounted failover ring cannot
        // include records from an earlier test process.
        let route_name = format!(
            "i052-direct-{}-{}",
            std::process::id(),
            path.trim_matches('/').replace('/', "-")
        );
        let request = match path {
            "/v1/chat/completions" => FailureRequest {
                path,
                body: chat_request(&route_name),
            },
            "/v1/messages" => FailureRequest {
                path,
                body: messages_request(&route_name),
            },
            "/v1/responses" => FailureRequest {
                path,
                body: responses_request(&route_name),
            },
            _ => unreachable!("PATHS contains only known client endpoints"),
        };

        let (upstream, calls) = spawn_counting_upstream(UpstreamBehavior {
            status: StatusCode::BAD_GATEWAY,
            raw_body: Some(I052_DIRECT_UPSTREAM_BODY),
        })
        .await;
        let mut config = build_config(
            &route_name,
            single_provider_route(FIRST_PROVIDER),
            &[(FIRST_PROVIDER, upstream.as_str(), "openai")],
        );
        // Keep the single Community Edition binding to one deterministic pass
        // while preserving terminal failover-log recording.
        config.upstream_retry.max_passes = 1;
        let proxy_url = spawn_proxy(config).await;

        let probe = Probe::capture(post_failure(&proxy_url, &request).await).await;
        let cell = ExpectedCell {
            openai_type: "server_error",
            openai_code: "provider_unavailable",
            anthropic_type: "overloaded_error",
            message_predicate: |message| {
                message.contains("All providers failed") && message.contains("502")
            },
        };
        assert_envelope(path, &probe, 503, &cell, None);
        assert!(
            !probe.body.contains(I052_DIRECT_UPSTREAM_HOST)
                && !probe.body.contains(I052_DIRECT_BODY_MARKER),
            "canonical 503 must not echo upstream host/body via {path}: {}",
            probe.body
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "retryable 502 must attempt the Free binding exactly once via {path}"
        );

        let groups = error_groups(&proxy_url).await;
        assert!(
            groups.iter().any(|group| {
                group["severity"] == "Warning"
                    && group["message"].as_str().is_some_and(|message| {
                        message.contains(FIRST_PROVIDER) && message.contains("502")
                    })
            }),
            "Errors must retain provider + 502 attempt classification via {path}: {groups:?}"
        );
        assert!(
            groups.iter().any(|group| {
                group["severity"] == "Error"
                    && group["message"]
                        .as_str()
                        .is_some_and(|message| message.contains("All providers failed"))
            }),
            "Errors must retain terminal failure classification via {path}: {groups:?}"
        );
        for group in &groups {
            assert_projection_has_no_upstream_echo(
                group,
                I052_DIRECT_UPSTREAM_HOST,
                I052_DIRECT_BODY_MARKER,
                &format!("Errors projection via {path}"),
            );
        }

        let records = failover_records(&proxy_url).await;
        let attempts: Vec<&Value> = records
            .iter()
            .filter(|record| record["route_model"].as_str() == Some(route_name.as_str()))
            .collect();
        assert_eq!(
            attempts.len(),
            1,
            "failover Logs must retain the attempted binding via {path}: {records:?}"
        );
        assert!(
            attempts[0]["id"].as_u64().is_some_and(|id| id > 0),
            "failover Logs must retain a positive numeric id via {path}: {attempts:?}"
        );
        assert!(
            attempts.iter().any(|record| matches!(
                record["followed_by"].as_str(),
                Some("exhausted" | "terminal_early_abort")
            )),
            "failover Logs must retain the terminal exhaustion classification via {path}: {attempts:?}"
        );
        for record in attempts {
            assert_eq!(
                record["outcome"]["upstream"]["status"], 502,
                "failover Logs must retain upstream status via {path}: {record:?}"
            );
            assert!(
                record["binding_name"] == FIRST_PROVIDER,
                "failover Logs must retain provider identity via {path}: {record:?}"
            );
            assert!(
                record["detail"]
                    .as_str()
                    .is_some_and(|detail| detail.contains("502")),
                "failover Logs must retain status in the diagnostic detail via {path}: {record:?}"
            );
            assert_projection_has_no_upstream_echo(
                record,
                I052_DIRECT_UPSTREAM_HOST,
                I052_DIRECT_BODY_MARKER,
                &format!("failover Logs projection via {path}"),
            );
        }
    }
}

#[tokio::test]
async fn bridged_upstream_400_preserves_provider_bytes_but_scrubs_error_projection() {
    const PATHS: [&str; 2] = ["/v1/chat/completions", "/v1/messages"];
    const PROVIDER: &str = "i052-bridge-provider";
    let route_name = format!("i052-bridge-{}", std::process::id());
    let (upstream, calls) = spawn_counting_upstream(UpstreamBehavior {
        status: StatusCode::BAD_REQUEST,
        raw_body: Some(I052_BRIDGED_UPSTREAM_BODY),
    })
    .await;
    let config = build_config(
        &route_name,
        single_provider_route(PROVIDER),
        &[(PROVIDER, upstream.as_str(), "openai_responses")],
    );
    let proxy_url = spawn_proxy(config).await;

    for path in PATHS {
        let body = if path == "/v1/chat/completions" {
            chat_request(&route_name)
        } else {
            messages_request(&route_name)
        };
        let response = authenticated(client(), &proxy_url, path)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "bridged upstream 400 status must pass through via {path}"
        );
        let received_body = response.text().await.unwrap();
        assert_eq!(
            received_body, I052_BRIDGED_UPSTREAM_BODY,
            "bridged upstream 400 body bytes must pass through unchanged via {path}"
        );
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        PATHS.len(),
        "bridged passthrough must make exactly one upstream attempt per client protocol"
    );

    let groups = error_groups(&proxy_url).await;
    assert!(
        groups.iter().any(|group| {
            group["severity"] == "Warning"
                && group["message"]
                    .as_str()
                    .is_some_and(|message| message.contains("400"))
        }),
        "Errors must retain the intentional bridged 400 classification: {groups:?}"
    );
    for group in &groups {
        assert_projection_has_no_upstream_echo(
            group,
            I052_BRIDGED_UPSTREAM_HOST,
            I052_BRIDGED_BODY_MARKER,
            "bridged Errors projection",
        );
    }

    // A passthrough 400 does not schedule failover, but if an operational
    // record is added by the bridge path it must obey the same projection
    // boundary. This also guards against a future diagnostic row bypassing
    // the central scrubber.
    for record in failover_records(&proxy_url).await {
        if record["route_model"].as_str() == Some(route_name.as_str()) {
            assert_projection_has_no_upstream_echo(
                &record,
                I052_BRIDGED_UPSTREAM_HOST,
                I052_BRIDGED_BODY_MARKER,
                "bridged failover Logs projection",
            );
        }
    }
}

#[tokio::test]
async fn no_available_providers_emits_canonical_envelope_across_endpoints() {
    // Empty route binding = deterministic no-provider failure on all three
    // endpoints without contacting any upstream.
    let config = build_config("universal-test", json!([]), &[]);
    let proxy_url = spawn_proxy(config).await;

    for request in failure_requests("universal-test") {
        let probe = Probe::capture(post_failure(&proxy_url, &request).await).await;
        assert_envelope(request.path, &probe, 503, &UPSTREAM_FAILURE_CELL, None);
    }
    let groups = error_groups(&proxy_url).await;
    assert!(groups.iter().any(|group| {
        group["severity"] == "Error"
            && group["message"] == "No available providers for model: universal-test"
    }));
}

#[tokio::test]
async fn all_providers_failed_emits_canonical_envelope_across_endpoints() {
    let upstream = spawn_upstream(UpstreamBehavior {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        raw_body: None,
    })
    .await;
    let mut config = build_config(
        "universal-test",
        single_provider_route("failing"),
        &[("failing", upstream.as_str(), "openai")],
    );
    config.upstream_timeouts.provider_health_cooldown_secs = 17;
    let proxy_url = spawn_proxy(config).await;

    for request in failure_requests("universal-test") {
        let probe = Probe::capture(post_failure(&proxy_url, &request).await).await;
        assert_envelope(
            request.path,
            &probe,
            503,
            &all_providers_failed_cell(),
            Some("17"),
        );
    }
}

#[tokio::test]
async fn exhausted_provider_chain_records_attempt_warning_and_one_terminal_error() {
    let upstream = spawn_upstream(UpstreamBehavior {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        raw_body: None,
    })
    .await;
    let config = build_config(
        "universal-test",
        single_provider_route("failing"),
        &[("failing", upstream.as_str(), "openai")],
    );
    let proxy_url = spawn_proxy(config).await;

    let response = post_failure(
        &proxy_url,
        &FailureRequest {
            path: "/v1/chat/completions",
            body: chat_request("universal-test"),
        },
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

    let groups = error_groups(&proxy_url).await;
    assert!(groups.iter().any(|group| group["severity"] == "Warning"));
    let terminal: Vec<&Value> = groups
        .iter()
        .filter(|group| {
            group["severity"] == "Error"
                && group["message"]
                    .as_str()
                    .is_some_and(|message| message.contains("All providers failed"))
        })
        .collect();
    assert_eq!(
        terminal.len(),
        1,
        "terminal request failure must be reported once"
    );
}

#[tokio::test]
async fn time_exclusion_emits_canonical_envelope_with_fixed_retry_after() {
    // Always-active deny rule empties the candidate set purely by time
    // windows; the fixed TIME_EXCLUSION_RETRY_AFTER_SECS (30) applies.
    let (upstream, calls) = spawn_counting_upstream(UpstreamBehavior {
        status: StatusCode::OK,
        raw_body: None,
    })
    .await;
    let route = json!([{
        "provider_ref": "denied",
        "priority": 1,
        "time_schedule": {"rules": [
            {"kind": "deny", "cron_start": "* * * * *", "cron_end": "* * * * *"}
        ]}
    }]);
    let mut config = build_config(
        "universal-test",
        route,
        &[("denied", upstream.as_str(), "openai")],
    );
    config.audit.log_dir = PathBuf::from(&config.audit.log_dir)
        .join(format!("i051-all-excluded-{}", uuid::Uuid::new_v4()))
        .to_string_lossy()
        .into_owned();
    config.logging.folder = config.audit.log_dir.clone();
    let proxy_url = spawn_proxy(config).await;

    for request in failure_requests("universal-test") {
        let probe = Probe::capture(post_failure(&proxy_url, &request).await).await;
        assert_envelope(request.path, &probe, 503, &TIME_EXCLUSION_CELL, Some("30"));
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "scheduled peers must never receive a request"
    );
    let records = failover_records(&proxy_url).await;
    let skipped: Vec<_> = records
        .iter()
        .filter(|record| {
            record["route_model"] == "universal-test" && record["binding_name"] == "denied"
        })
        .collect();
    assert_eq!(
        skipped.len(),
        3,
        "each zero-attempt client request must explain its excluded binding: {records:?}"
    );
    for record in skipped {
        assert_eq!(record["outcome"]["skipped"]["reason"], "time_window");
        assert!(
            record["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains("time-window"))
        );
        assert_eq!(record["pass_index"], 1);
        assert_eq!(record["followed_by"], "no_attempt");
        assert_eq!(record["duration_ms"], 0);
        assert_eq!(
            mw_core::observability::event_severity::failover_severity(record),
            mw_core::observability::error_monitoring::ErrorSeverity::Info,
            "policy exclusions must not be operational errors"
        );
    }
}

#[tokio::test]
async fn rate_limit_emits_canonical_envelope_across_endpoints() {
    // A Free rate limit of 1 request/minute: the second request
    // on the same session bucket must get the canonical 429 envelope.
    for request in failure_requests("universal-test") {
        let upstream = spawn_upstream(UpstreamBehavior {
            status: StatusCode::OK,
            raw_body: None,
        })
        .await;
        let mut config = build_config(
            "universal-test",
            single_provider_route("rate-limited"),
            &[("rate-limited", upstream.as_str(), "openai")],
        );
        config.rate_limit.requests_per_minute = 1;
        let proxy_url = spawn_proxy(config).await;

        let first = authenticated(client(), &proxy_url, request.path)
            .header("x-modelwarden-session", "universal-rate-bucket")
            .json(&request.body)
            .send()
            .await
            .unwrap();
        assert_eq!(
            first.status(),
            reqwest::StatusCode::OK,
            "first request must succeed via {}",
            request.path
        );

        let second = authenticated(client(), &proxy_url, request.path)
            .header("x-modelwarden-session", "universal-rate-bucket")
            .json(&request.body)
            .send()
            .await
            .unwrap();
        let probe = Probe::capture(second).await;
        assert_envelope(request.path, &probe, 429, &RATE_LIMIT_CELL, None);
    }
}

#[tokio::test]
async fn bridge_failure_emits_client_protocol_envelope() {
    // Client speaks ChatCompletions; upstream speaks Responses but returns a
    // non-JSON 200 body. The Responses→Chat bridge fails before any bytes
    // reach the client, producing the bridge cell of the matrix in the
    // CLIENT's protocol format.
    let garbage = spawn_upstream(UpstreamBehavior {
        status: StatusCode::OK,
        raw_body: Some("<html>definitely not a Responses payload</html>"),
    })
    .await;
    let config = build_config(
        "universal-test",
        single_provider_route("bridged"),
        &[("bridged", garbage.as_str(), "openai_responses")],
    );
    let proxy_url = spawn_proxy(config).await;

    let response = authenticated(client(), &proxy_url, "/v1/chat/completions")
        .json(&chat_request("universal-test"))
        .send()
        .await
        .unwrap();
    let probe = Probe::capture(response).await;
    assert_envelope(
        "/v1/chat/completions",
        &probe,
        503,
        &bridge_cell(),
        Some("5"),
    );

    // Messages client over the same broken Responses upstream: the envelope
    // must switch to Anthropic shape because THAT is what this client parses.
    let response = authenticated(client(), &proxy_url, "/v1/messages")
        .json(&messages_request("universal-test"))
        .send()
        .await
        .unwrap();
    let status = response.status();
    let body = response.text().await.unwrap();
    assert_eq!(status.as_u16(), 503);
    let parsed: Value = serde_json::from_str(&body).expect("bridge failure must be JSON");
    assert_eq!(
        parsed["type"], "error",
        "Messages client gets Anthropic envelope: {body}"
    );
    assert_eq!(parsed["error"]["type"], "api_error");
    assert!(
        !parsed["error"]["message"].as_str().unwrap_or("").is_empty(),
        "bridge failure message preserved: {body}"
    );
}

#[tokio::test]
async fn successful_completion_does_not_carry_error_envelope() {
    // Negative guard: the JSON conversion must apply ONLY to failure paths.
    let upstream = spawn_upstream(UpstreamBehavior {
        status: StatusCode::OK,
        raw_body: None,
    })
    .await;
    let config = build_config(
        "universal-test",
        single_provider_route("healthy"),
        &[("healthy", upstream.as_str(), "openai")],
    );
    let proxy_url = spawn_proxy(config).await;

    let response = authenticated(client(), &proxy_url, "/v1/chat/completions")
        .json(&chat_request("universal-test"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body = response.text().await.unwrap();
    let parsed: Value = serde_json::from_str(&body).expect("success body must be JSON");
    assert!(
        parsed.get("error").is_none(),
        "success responses must not carry an error envelope: {body}"
    );
}

// ── DLP policy block cell ────────────────────────
//
// The DLP block is a 400 POLICY decision, not a retriable outage: canonical
// wire envelope with type=invalid_request_error / code=dlp_policy, and —
// unlike every availability cell — NO Retry-After header at all.

#[tokio::test]
async fn dlp_block_emits_policy_envelope_without_retry_after_across_endpoints() {
    let upstream = spawn_upstream(UpstreamBehavior {
        status: StatusCode::OK,
        raw_body: None,
    })
    .await;
    let mut config = build_config(
        "universal-test",
        single_provider_route("dlp-blocked"),
        &[("dlp-blocked", upstream.as_str(), "openai")],
    );
    config.enabled = true;
    config.dlp.enabled = true;
    // Token-less free lane: the harness professional token has no heartbeat
    // endpoint, which puts grace into bypass_safety passthrough (DLP gated
    // off). dlp_basic is free-baseline, so free mode scans normally.
    let proxy_url = spawn_proxy(config).await;

    // AWS access key in the user message trips the default secrets=block rule.
    let secret = concat!("AKIA", "IOSFODNN7EXAMPLE");
    let bodies: [Value; 3] = [
        json!({
            "model": "universal-test",
            "messages": [{"role": "user", "content": format!("use {secret} please")}]
        }),
        json!({
            "model": "universal-test",
            "messages": [{"role": "user", "content": format!("use {secret} please")}],
            "max_tokens": 16
        }),
        json!({"model": "universal-test", "input": format!("use {secret} please")}),
    ];
    let paths = ["/v1/chat/completions", "/v1/messages", "/v1/responses"];
    for (path, body) in paths.iter().zip(bodies.iter()) {
        let response = authenticated(client(), &proxy_url, path)
            .json(body)
            .send()
            .await
            .unwrap();
        let status = response.status();
        let retry_after = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok().map(String::from));
        let retry_after_ms = response
            .headers()
            .get("retry-after-ms")
            .and_then(|v| v.to_str().ok().map(String::from));
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok().map(String::from));
        let body = response.text().await.unwrap();

        assert_eq!(
            status.as_u16(),
            400,
            "DLP block must be a 400 policy decision via {path}: {body}"
        );
        assert_eq!(
            content_type.as_deref(),
            Some("application/json"),
            "DLP block must be JSON via {path}: {body}"
        );
        assert!(
            retry_after.is_none(),
            "DLP block is a policy decision — NO Retry-After via {path}"
        );
        assert!(
            retry_after_ms.is_none(),
            "retry-after-ms must NEVER be emitted via {path}"
        );

        let parsed: Value = serde_json::from_str(&body).expect("DLP block body must be JSON");
        if *path == "/v1/messages" {
            assert_eq!(
                parsed["type"], "error",
                "Anthropic envelope via {path}: {body}"
            );
            assert_eq!(
                parsed["error"]["type"], "invalid_request_error",
                "DLP block anthropic type via {path}: {body}"
            );
            let top = parsed.as_object().unwrap();
            assert!(
                top.contains_key("type") && top.contains_key("error") && top.len() == 2,
                "Anthropic envelope has exactly type/error via {path}: {body}"
            );
        } else {
            assert_eq!(
                parsed["error"]["type"], "invalid_request_error",
                "DLP block openai type via {path}: {body}"
            );
            assert_eq!(
                parsed["error"]["code"], "dlp_policy",
                "DLP block openai code via {path}: {body}"
            );
            let top = parsed.as_object().unwrap();
            assert!(
                top.contains_key("error") && top.len() == 1,
                "OpenAI envelope has exactly error via {path}: {body}"
            );
        }
        let message = parsed
            .pointer("/error/message")
            .and_then(Value::as_str)
            .unwrap_or_default();
        assert!(
            message.contains("DLP") && message.contains("secret"),
            "message must name DLP + category via {path}: {body}"
        );
    }
}
