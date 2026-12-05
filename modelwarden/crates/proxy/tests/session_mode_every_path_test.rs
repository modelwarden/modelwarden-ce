//! Session modes must apply on every `/v1` path, not only on the hook path
//! (judge plan). These are red-first tests: they describe what an Audit or
//! Heuristics-only session must get when its harness calls the proxy through
//! Chat, Responses or Messages instead of the hook tool gateway.
//!
//! Each fixture owns a loopback upstream that proposes one inert
//! `echo <MARKER>` shell call and a real router built without a config path, so
//! its session-mode ledger is in memory (`server.rs`). The client key, session
//! header and client label are the ones the pi plugin sends. No tool runs and
//! no real provider is reached.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    Json, Router,
    body::Body,
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use mw_core::audit::InMemoryAuditStore;
use mw_core::config::ModelWardenConfig;
use mw_core::types::AuditEvent;
use mw_proxy::server::build_router_with_audit_store;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::{Mutex, RwLock};

const MODEL: &str = "session-mode-every-path-fixture";
const CLIENT_API_KEY: &str = "mw-session-mode-every-path-key";
const MARKER: &str = "mw_session_mode_every_path_marker";
const SESSION: &str = "pi-session-every-path";
const OTHER_SESSION: &str = "pi-session-every-path-other";
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const AUDIT_WAIT: Duration = Duration::from_secs(3);

const CHAT: &str = "openai";
const RESPONSES: &str = "openai_responses";
const MESSAGES: &str = "anthropic";

// ---------------------------------------------------------------------------
// Loopback upstream
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum UpstreamBody {
    Json(Value),
    Sse(String),
}

async fn upstream_handler(
    State(body): State<UpstreamBody>,
    Json(_request): Json<Value>,
) -> Response {
    match body {
        UpstreamBody::Json(value) => Json(value).into_response(),
        UpstreamBody::Sse(text) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/event-stream")
            .body(Body::from(text))
            .expect("SSE fixture response should build"),
    }
}

async fn spawn_upstream(path: &str, body: UpstreamBody) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback upstream");
    let address = listener.local_addr().expect("upstream address");
    let app = Router::new()
        .route(path, post(upstream_handler))
        .with_state(body);
    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("loopback upstream should remain available");
    });
    format!("http://{address}")
}

fn proposed_command() -> String {
    format!("echo {MARKER}")
}

fn chat_bash_arguments() -> String {
    json!({"command": proposed_command()}).to_string()
}

/// The wire path the client uses for each provider format.
fn client_path(format: &str) -> &'static str {
    match format {
        CHAT => "/v1/chat/completions",
        RESPONSES => "/v1/responses",
        MESSAGES => "/v1/messages",
        other => panic!("unknown format {other}"),
    }
}

fn sse_event(name: &str, value: Value) -> String {
    format!("event: {name}\ndata: {value}\n\n")
}

fn upstream_body(format: &str, stream: bool) -> UpstreamBody {
    match (format, stream) {
        (CHAT, false) => UpstreamBody::Json(json!({
            "id": "chatcmpl-session-mode",
            "object": "chat.completion",
            "created": 1,
            "model": "fixture-model",
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_session_mode",
                        "type": "function",
                        "function": {"name": "bash", "arguments": chat_bash_arguments()}
                    }]
                },
                "finish_reason": "tool_calls"
            }]
        })),
        (CHAT, true) => UpstreamBody::Sse(
            [
                format!(
                    "data: {}\n\n",
                    json!({
                        "id": "chatcmpl-session-mode",
                        "object": "chat.completion.chunk",
                        "created": 1,
                        "model": "fixture-model",
                        "choices": [{
                            "index": 0,
                            "delta": {
                                "role": "assistant",
                                "content": null,
                                "tool_calls": [{
                                    "index": 0,
                                    "id": "call_session_mode",
                                    "type": "function",
                                    "function": {"name": "bash", "arguments": chat_bash_arguments()}
                                }]
                            },
                            "finish_reason": null
                        }]
                    })
                ),
                format!(
                    "data: {}\n\n",
                    json!({
                        "id": "chatcmpl-session-mode",
                        "object": "chat.completion.chunk",
                        "created": 1,
                        "model": "fixture-model",
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]
                    })
                ),
                "data: [DONE]\n\n".to_string(),
            ]
            .concat(),
        ),
        (RESPONSES, false) => UpstreamBody::Json(json!({
            "id": "resp-session-mode",
            "object": "response",
            "status": "completed",
            "model": "fixture-model",
            "output": [{
                "type": "function_call",
                "id": "item_session_mode",
                "call_id": "call_session_mode",
                "name": "bash",
                "arguments": chat_bash_arguments()
            }]
        })),
        (RESPONSES, true) => {
            let item = json!({
                "type": "function_call",
                "id": "item_session_mode",
                "call_id": "call_session_mode",
                "name": "bash",
                "arguments": chat_bash_arguments()
            });
            UpstreamBody::Sse(
                [
                    sse_event(
                        "response.output_item.added",
                        json!({"type": "response.output_item.added", "output_index": 0, "item": item}),
                    ),
                    sse_event(
                        "response.output_item.done",
                        json!({"type": "response.output_item.done", "output_index": 0, "item": item}),
                    ),
                    sse_event(
                        "response.completed",
                        json!({
                            "type": "response.completed",
                            "response": {
                                "id": "resp-session-mode-sse",
                                "status": "completed",
                                "model": "fixture-model",
                                "output": [item]
                            }
                        }),
                    ),
                ]
                .concat(),
            )
        }
        (MESSAGES, false) => UpstreamBody::Json(json!({
            "id": "msg-session-mode",
            "type": "message",
            "role": "assistant",
            "model": "fixture-model",
            "content": [{
                "type": "tool_use",
                "id": "toolu_session_mode",
                "name": "bash",
                "input": {"command": proposed_command()}
            }],
            "stop_reason": "tool_use",
            "stop_sequence": null,
            "usage": {"input_tokens": 10, "output_tokens": 5}
        })),
        (MESSAGES, true) => UpstreamBody::Sse(
            [
                sse_event(
                    "message_start",
                    json!({"type": "message_start", "message": {
                        "id": "msg-session-mode", "type": "message", "role": "assistant",
                        "model": "fixture-model", "content": [], "stop_reason": null,
                        "stop_sequence": null,
                        "usage": {"input_tokens": 10, "output_tokens": 1}
                    }}),
                ),
                sse_event(
                    "content_block_start",
                    json!({"type": "content_block_start", "index": 0, "content_block":
                        {"type": "tool_use", "id": "toolu_session_mode", "name": "bash", "input": {}}}),
                ),
                sse_event(
                    "content_block_delta",
                    json!({"type": "content_block_delta", "index": 0, "delta":
                        {"type": "input_json_delta", "partial_json": chat_bash_arguments()}}),
                ),
                sse_event(
                    "content_block_stop",
                    json!({"type": "content_block_stop", "index": 0}),
                ),
                sse_event(
                    "message_delta",
                    json!({"type": "message_delta", "delta":
                        {"stop_reason": "tool_use", "stop_sequence": null},
                        "usage": {"output_tokens": 5}}),
                ),
                sse_event("message_stop", json!({"type": "message_stop"})),
            ]
            .concat(),
        ),
        (other, _) => panic!("unknown format {other}"),
    }
}

// ---------------------------------------------------------------------------
// Proxy and fake judge
// ---------------------------------------------------------------------------

struct Proxy {
    base_url: String,
    audit_store: Arc<InMemoryAuditStore>,
    _audit_dir: TempDir,
}

/// `hard_block` = the marker's hard rule Blocks; otherwise it is a Judge-tier
/// Flag that asks the fake judge.
fn proxy_config(
    upstream_url: &str,
    format: &str,
    audit_dir: &Path,
    judge_url: Option<&str>,
    heuristics_only: bool,
) -> ModelWardenConfig {
    let pattern = if judge_url.is_some() {
        json!({
            "name": "session-mode-judge-marker",
            "pattern_type": {"ArgRegex": {"cmd": "echo", "regex": MARKER}},
            "risk_level": "high",
            "description": "Inert Judge-tier marker for session-mode tests.",
            "enabled": "judge",
            "allowed_dirs": null
        })
    } else {
        json!({
            "name": "session-mode-hard-block-marker",
            "pattern_type": {"ArgRegex": {"cmd": "echo", "regex": MARKER}},
            "risk_level": "critical",
            "description": "Inert hard-block marker for session-mode tests.",
            "enabled": "true",
            "allowed_dirs": null
        })
    };
    let provider_chain = match judge_url {
        Some(url) => json!([{"model": "mock-judge", "endpoint": url, "api_key": "judge-key"}]),
        None => json!([]),
    };
    serde_json::from_value(json!({
        "version": "session-mode-every-path",
        "enabled": true,
        "api_key": CLIENT_API_KEY,
        "heuristics_only": heuristics_only,
        "route": {
            (MODEL): [{
                "name": "session-mode-upstream",
                "endpoint": upstream_url,
                "api_key": "session-mode-provider-key",
                "format": format,
                "priority": 1,
                "model": "fixture-model"
            }]
        },
        "heuristic_patterns": [pattern],
        "judge": {
            "provider_chain": provider_chain,
            "timeout_ms": 5000,
            "max_retries": 0,
            "retry_on_rate_limit": false
        },
        "audit": {
            "enabled": true,
            "log_allowed": true,
            "log_denied": true,
            "log_dir": audit_dir.to_string_lossy().to_string(),
            "retention_days": 1
        },
        "upstream_retry": {"enabled": false}
    }))
    .expect("session-mode proxy config should deserialize")
}

async fn spawn_proxy(
    upstream_url: &str,
    format: &str,
    judge_url: Option<&str>,
    heuristics_only: bool,
) -> Proxy {
    spawn_proxy_with(upstream_url, format, judge_url, heuristics_only, |_| {}).await
}

async fn spawn_proxy_with(
    upstream_url: &str,
    format: &str,
    judge_url: Option<&str>,
    heuristics_only: bool,
    configure: impl FnOnce(&mut ModelWardenConfig),
) -> Proxy {
    let audit_store = Arc::new(InMemoryAuditStore::new(128));
    let audit_dir = mw_core::sensitive_file::private_test_tempdir()
        .expect("create isolated session-mode audit directory");
    let mut config = proxy_config(
        upstream_url,
        format,
        audit_dir.path(),
        judge_url,
        heuristics_only,
    );
    configure(&mut config);
    let config = Arc::new(RwLock::new(config));
    let router = build_router_with_audit_store(config, audit_store.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind session-mode proxy");
    let address = listener.local_addr().expect("session-mode proxy address");
    tokio::spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("session-mode proxy should remain available");
    });
    Proxy {
        base_url: format!("http://{address}"),
        audit_store,
        _audit_dir: audit_dir,
    }
}

/// A proxy with a real configuration path, so its in-memory session-mode
/// ledger can sign an Offline grant (the pathless build has no signing key).
async fn spawn_proxy_with_signing(
    upstream_url: &str,
    format: &str,
    judge_url: Option<&str>,
    heuristics_only: bool,
) -> Proxy {
    spawn_proxy_with_signing_and(upstream_url, format, judge_url, heuristics_only, |_| {}).await
}

async fn spawn_proxy_with_signing_and(
    upstream_url: &str,
    format: &str,
    judge_url: Option<&str>,
    heuristics_only: bool,
    configure: impl FnOnce(&mut ModelWardenConfig),
) -> Proxy {
    let audit_dir = mw_core::sensitive_file::private_test_tempdir()
        .expect("create isolated signed session-mode audit directory");
    let config_path = audit_dir.path().join("config.json");
    let mut config = proxy_config(
        upstream_url,
        format,
        audit_dir.path(),
        judge_url,
        heuristics_only,
    );
    configure(&mut config);
    std::fs::write(
        &config_path,
        serde_json::to_vec(&config).expect("serialize the fixture config"),
    )
    .expect("write the fixture config");
    let built = mw_proxy::server::build_router_with_config_path_and_kill_switch(
        Arc::new(RwLock::new(config)),
        config_path,
    );
    let audit_store = built.audit_store.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind signed session-mode proxy");
    let address = listener
        .local_addr()
        .expect("signed session-mode proxy address");
    tokio::spawn(async move {
        axum::serve(listener, built.router)
            .await
            .expect("signed session-mode proxy should remain available");
    });
    Proxy {
        base_url: format!("http://{address}"),
        audit_store,
        _audit_dir: audit_dir,
    }
}

async fn judge_handler(
    State(requests): State<Arc<Mutex<Vec<Value>>>>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    requests.lock().await.push(body);
    Json(json!({
        "choices": [{
            "message": {
                "role": "assistant",
                "content": json!({
                    "action": "allow",
                    "confidence": 0.9,
                    "risk_level": "low",
                    "reasoning": "inert judge fixture allows the marker",
                    "concerns": [],
                    "suggestions": [],
                    "tier": "llm",
                    "judge_model": "mock-judge"
                }).to_string()
            },
            "finish_reason": "stop"
        }]
    }))
}

async fn spawn_judge() -> (String, Arc<Mutex<Vec<Value>>>) {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route("/v1/chat/completions", post(judge_handler))
        .with_state(requests.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake judge");
    let address = listener.local_addr().expect("fake judge address");
    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("fake judge should remain available");
    });
    (format!("http://{address}/v1/chat/completions"), requests)
}

// ---------------------------------------------------------------------------
// Client requests
// ---------------------------------------------------------------------------

fn loopback_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .no_proxy()
        .build()
        .expect("build bounded loopback client")
}

fn request_body(format: &str, stream: bool) -> Value {
    let parameters = json!({
        "type": "object",
        "properties": {"command": {"type": "string"}},
        "required": ["command"]
    });
    match format {
        CHAT => json!({
            "model": MODEL,
            "stream": stream,
            "messages": [{"role": "user", "content": "Propose the fixture call; do not execute it."}],
            "tools": [{"type": "function", "function": {
                "name": "bash",
                "description": "Synthetic proposed command",
                "parameters": parameters
            }}]
        }),
        RESPONSES => json!({
            "model": MODEL,
            "stream": stream,
            "input": "Propose the fixture call; do not execute it.",
            "tools": [{
                "type": "function",
                "name": "bash",
                "description": "Synthetic proposed command",
                "parameters": parameters
            }]
        }),
        MESSAGES => json!({
            "model": MODEL,
            "max_tokens": 64,
            "stream": stream,
            "messages": [{"role": "user", "content": "Propose the fixture call; do not execute it."}],
            "tools": [{
                "name": "bash",
                "description": "Synthetic proposed command",
                "input_schema": parameters
            }]
        }),
        other => panic!("unknown format {other}"),
    }
}

async fn set_session_mode(
    proxy: &Proxy,
    client: &str,
    session_id: &str,
    mode: &str,
    origin: &str,
) -> Value {
    let response = loopback_client()
        .post(format!("{}/v1/hooks/session-mode", proxy.base_url))
        .bearer_auth(CLIENT_API_KEY)
        .json(&json!({
            "client": client,
            "session_id": session_id,
            "mode": mode,
            "duration_secs": 3600,
            "origin": origin,
            // pi reads Offline grants itself, so its Offline switch is allowed.
            "plugin_offline": 1
        }))
        .send()
        .await
        .expect("send session-mode switch");
    let status = response.status();
    let body = response.text().await.expect("read session-mode body");
    assert!(
        status.is_success(),
        "session-mode switch failed: {status} {body}"
    );
    serde_json::from_str(&body).expect("session-mode switch should answer JSON")
}

/// Send one `/v1` request. `session` is the `x-modelwarden-session` header the
/// pi plugin sends; `client_label` is the harness on `x-modelwarden-client`.
async fn send_request_raw(
    proxy: &Proxy,
    format: &str,
    stream: bool,
    session: Option<&str>,
    client_label: &str,
) -> (StatusCode, String) {
    let path = client_path(format);
    let mut request = loopback_client()
        .post(format!("{}{path}", proxy.base_url))
        .header("x-modelwarden-client", client_label)
        .json(&request_body(format, stream));
    request = if format == MESSAGES {
        request.header("x-api-key", CLIENT_API_KEY)
    } else {
        request.bearer_auth(CLIENT_API_KEY)
    };
    if let Some(session_id) = session {
        request = request.header("x-modelwarden-session", session_id);
    }
    let response = request.send().await.expect("send /v1 request");
    let status = response.status();
    let body = response.text().await.expect("read /v1 response body");
    (status, body)
}

async fn send_request(
    proxy: &Proxy,
    format: &str,
    stream: bool,
    session: Option<&str>,
    client_label: &str,
) -> String {
    let (status, body) = send_request_raw(proxy, format, stream, session, client_label).await;
    assert!(
        status.is_success(),
        "{format} request failed: {status} {body}"
    );
    body
}

/// Send a `/v1` request with caller-chosen identity headers (ZCode uses
/// `x-session-id` for its bare session id instead of `x-modelwarden-session`).
async fn send_request_with_headers(
    proxy: &Proxy,
    format: &str,
    stream: bool,
    headers: &[(&str, &str)],
) -> String {
    let path = client_path(format);
    let mut request = loopback_client()
        .post(format!("{}{path}", proxy.base_url))
        .json(&request_body(format, stream));
    request = if format == MESSAGES {
        request.header("x-api-key", CLIENT_API_KEY)
    } else {
        request.bearer_auth(CLIENT_API_KEY)
    };
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = request.send().await.expect("send /v1 request");
    let status = response.status();
    let body = response.text().await.expect("read /v1 response body");
    assert!(
        status.is_success(),
        "{format} request failed: {status} {body}"
    );
    body
}

/// One hook `tool-call` request, as pi sends it.
async fn send_pi_hook_call(
    proxy: &Proxy,
    session_id: &str,
    tool_use_id: &str,
    command: &str,
) -> (StatusCode, Value) {
    let response = loopback_client()
        .post(format!("{}/v1/hooks/tool-call", proxy.base_url))
        .bearer_auth(CLIENT_API_KEY)
        .json(&json!({
            "client": "pi",
            "session_id": session_id,
            "tool_use_id": tool_use_id,
            "tool_name": "bash",
            "tool_input": {"command": command},
            "cwd": "/var/tmp/mw-session-mode-hook"
        }))
        .send()
        .await
        .expect("send pi hook call");
    let status = response.status();
    let body = response.text().await.expect("read hook response body");
    let value = serde_json::from_str(&body).unwrap_or(Value::Null);
    (status, value)
}

/// The proxy's refusal once the session's denial limit is reached.
fn is_denial_dropped(status: StatusCode, body: &str) -> bool {
    status == StatusCode::FORBIDDEN && body.contains("session_denial_limit_exceeded")
}

/// The lowest denial limit the config allows while drop-on-limit is on.
fn drop_after_two_denials() -> impl FnOnce(&mut ModelWardenConfig) {
    |config: &mut ModelWardenConfig| {
        config.loop_prevention.drop_connection_on_denial_limit = true;
        config.loop_prevention.max_denials_per_session = 2;
    }
}

// ---------------------------------------------------------------------------
// Client-side observation
// ---------------------------------------------------------------------------

fn sse_values(body: &str) -> Vec<Value> {
    body.replace("\r\n", "\n")
        .split("\n\n")
        .filter_map(|frame| {
            frame
                .lines()
                .find_map(|line| line.strip_prefix("data: "))
                .filter(|data| *data != "[DONE]")
                .and_then(|data| serde_json::from_str(data).ok())
        })
        .collect()
}

fn parse_command(arguments: &str) -> Option<String> {
    let value: Value = serde_json::from_str(arguments).ok()?;
    value.get("command")?.as_str().map(str::to_owned)
}

fn chat_command(body: &str, stream: bool) -> Option<String> {
    if !stream {
        let value: Value = serde_json::from_str(body).ok()?;
        let arguments = value
            .pointer("/choices/0/message/tool_calls/0/function/arguments")?
            .as_str()?;
        return parse_command(arguments);
    }
    let mut arguments = String::new();
    let mut seen = false;
    for value in sse_values(body) {
        if let Some(fragment) = value
            .pointer("/choices/0/delta/tool_calls/0/function/arguments")
            .and_then(Value::as_str)
        {
            arguments.push_str(fragment);
            seen = true;
        }
    }
    seen.then(|| parse_command(&arguments)).flatten()
}

fn find_function_call(value: &Value) -> Option<&Value> {
    match value {
        Value::Object(map) => {
            if map.get("type").and_then(Value::as_str) == Some("function_call") {
                return Some(value);
            }
            map.values().find_map(find_function_call)
        }
        Value::Array(values) => values.iter().find_map(find_function_call),
        _ => None,
    }
}

fn responses_command(body: &str, stream: bool) -> Option<String> {
    let values = if stream {
        sse_values(body)
    } else {
        vec![serde_json::from_str(body).ok()?]
    };
    values.iter().find_map(|value| {
        let item = find_function_call(value)?;
        parse_command(item.get("arguments")?.as_str()?)
    })
}

fn anthropic_command(body: &str, stream: bool) -> Option<String> {
    if !stream {
        let value: Value = serde_json::from_str(body).ok()?;
        return value
            .get("content")?
            .as_array()?
            .iter()
            .find(|block| block.get("type").and_then(Value::as_str) == Some("tool_use"))
            .and_then(|block| block.pointer("/input/command"))
            .and_then(Value::as_str)
            .map(str::to_owned);
    }
    let mut partial = BTreeMap::<u64, String>::new();
    for value in sse_values(body) {
        match value.get("type").and_then(Value::as_str) {
            Some("content_block_start") => {
                let block = &value["content_block"];
                if block.get("type").and_then(Value::as_str) == Some("tool_use")
                    && let Some(command) = block.pointer("/input/command").and_then(Value::as_str)
                {
                    return Some(command.to_owned());
                }
            }
            Some("content_block_delta") => {
                let delta = &value["delta"];
                if delta.get("type").and_then(Value::as_str) == Some("input_json_delta")
                    && let Some(fragment) = delta.get("partial_json").and_then(Value::as_str)
                {
                    let index = value.get("index").and_then(Value::as_u64).unwrap_or(0);
                    partial.entry(index).or_default().push_str(fragment);
                }
            }
            _ => {}
        }
    }
    partial
        .values()
        .find_map(|arguments| parse_command(arguments))
}

/// The command the client would execute from the delivered tool call, if any.
/// A blocked call is disarmed: its `command` becomes a `printf` notice, so the
/// proposed command is not delivered.
fn delivered_command(format: &str, stream: bool, body: &str) -> Option<String> {
    match format {
        CHAT => chat_command(body, stream),
        RESPONSES => responses_command(body, stream),
        MESSAGES => anthropic_command(body, stream),
        other => panic!("unknown format {other}"),
    }
}

/// The latest audit row for the proposed `bash` call.
async fn call_row(proxy: &Proxy) -> AuditEvent {
    let deadline = tokio::time::Instant::now() + AUDIT_WAIT;
    loop {
        if let Some(event) = proxy
            .audit_store
            .events()
            .into_iter()
            .rev()
            .find(|event| event.tool_name == "bash")
        {
            return event;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no audit row for the proposed bash call"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// The latest audit row for one call id (the hook path keys rows that way).
async fn row_for_call(proxy: &Proxy, call_id: &str) -> AuditEvent {
    let deadline = tokio::time::Instant::now() + AUDIT_WAIT;
    loop {
        if let Some(event) = proxy
            .audit_store
            .events()
            .into_iter()
            .rev()
            .find(|event| event.call_id.as_deref() == Some(call_id))
        {
            return event;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no audit row for call {call_id}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn row_json(event: &AuditEvent) -> Value {
    serde_json::to_value(event).expect("the audit row serializes")
}

/// Exactly one `bash` row so an Offline call records once, not twice.
fn bash_row_count(proxy: &Proxy) -> usize {
    proxy
        .audit_store
        .events()
        .into_iter()
        .filter(|event| event.tool_name == "bash")
        .count()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// RED on master: the `/v1` handlers never read the session-mode ledger, so an
/// Audit session's marker call is blocked and disarmed on every protocol
/// instead of being delivered unchanged with `enforcement_mode: session:audit`.
#[tokio::test]
async fn an_audit_session_is_delivered_unchanged_on_every_v1_path() {
    // Every protocol/streaming case runs even on master, so one run shows each
    // path's current (red) behavior rather than stopping at the first.
    let mut failures = Vec::new();
    for format in [CHAT, RESPONSES, MESSAGES] {
        for stream in [false, true] {
            let upstream = spawn_upstream(client_path(format), upstream_body(format, stream)).await;
            let proxy = spawn_proxy(&upstream, format, None, true).await;
            let switch = set_session_mode(&proxy, "pi", SESSION, "audit", "pi_command").await;
            assert_eq!(
                switch["mode"],
                json!("audit"),
                "{format} stream={stream}: {switch}"
            );

            let body = send_request(&proxy, format, stream, Some(SESSION), "pi").await;
            let delivered = delivered_command(format, stream, &body);
            if delivered.as_deref() != Some(proposed_command().as_str()) {
                failures.push(format!(
                    "RED on master: the Audit session's {format} call (stream={stream}) must be \
                     delivered unchanged, not blocked or disarmed; delivered {delivered:?}; \
                     client body: {body}"
                ));
            }

            let event = call_row(&proxy).await;
            let row = row_json(&event);
            if !event.final_action.starts_with("Allow") {
                failures.push(format!(
                    "RED on master: the Audit session's {format} row must record Allow, got {:?} \
                     (stream={stream}): {row}",
                    event.final_action
                ));
            }
            if row["enforcement_mode"] != json!("session:audit") {
                failures.push(format!(
                    "RED on master: the {format} row must say the session's Audit mode applied \
                     (stream={stream}): {row}"
                ));
            }
            if row.get("approval_state").is_some() || row.get("approval_token").is_some() {
                failures.push(format!(
                    "RED on master: an audited call takes no approval or hold \
                     ({format} stream={stream}): {row}"
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "the Audit session did not get the same behavior on every /v1 path:\n{}",
        failures.join("\n")
    );
}

/// RED on master: a Heuristics-only session still reaches the judge on Chat.
#[tokio::test]
async fn a_heuristics_only_session_skips_the_judge_on_the_chat_path() {
    let upstream = spawn_upstream(client_path(CHAT), upstream_body(CHAT, false)).await;
    let (judge_url, judge_requests) = spawn_judge().await;
    let proxy = spawn_proxy(&upstream, CHAT, Some(&judge_url), false).await;
    let switch = set_session_mode(&proxy, "pi", SESSION, "heuristics_only", "pi_command").await;
    assert_eq!(switch["mode"], json!("heuristics_only"), "{switch}");

    let _body = send_request(&proxy, CHAT, false, Some(SESSION), "pi").await;

    let judge_calls = judge_requests.lock().await.len();
    assert_eq!(
        judge_calls, 0,
        "RED on master: a Heuristics-only session's flagged call must not reach the judge"
    );
    let event = call_row(&proxy).await;
    let row = row_json(&event);
    assert_eq!(
        row["enforcement_mode"],
        json!("session:heuristics_only"),
        "RED on master: the row must say the session's Heuristics-only mode applied: {row}"
    );
}

/// CONTROL: a mode belongs to one (client, session) pair, so another session
/// or another harness is still blocked and carries no `enforcement_mode`.
#[tokio::test]
async fn a_session_mode_does_not_spread_to_another_session_or_client() {
    let upstream = spawn_upstream(client_path(CHAT), upstream_body(CHAT, false)).await;
    let proxy = spawn_proxy(&upstream, CHAT, None, true).await;
    set_session_mode(&proxy, "pi", SESSION, "audit", "pi_command").await;

    let body = send_request(&proxy, CHAT, false, Some(OTHER_SESSION), "pi").await;
    assert_ne!(
        delivered_command(CHAT, false, &body),
        Some(proposed_command()),
        "CONTROL: another session must still be blocked; client body: {body}"
    );
    let event = call_row(&proxy).await;
    let row = row_json(&event);
    assert!(
        event.final_action.starts_with("Deny"),
        "CONTROL: another session's row stays a Deny, got {:?}",
        event.final_action
    );
    assert!(
        row.get("enforcement_mode").is_none(),
        "CONTROL: another session's row carries no enforcement_mode: {row}"
    );

    let body = send_request(&proxy, CHAT, false, Some(SESSION), "opencode").await;
    assert_ne!(
        delivered_command(CHAT, false, &body),
        Some(proposed_command()),
        "CONTROL: the same session under another harness must still be blocked; client body: {body}"
    );
    let event = call_row(&proxy).await;
    let row = row_json(&event);
    assert!(
        event.final_action.starts_with("Deny"),
        "CONTROL: another harness's row stays a Deny, got {:?}",
        event.final_action
    );
    assert!(
        row.get("enforcement_mode").is_none(),
        "CONTROL: another harness's row carries no enforcement_mode: {row}"
    );
}

/// CONTROL: without a session header (the synthetic `model:` session) the
/// call is still blocked and carries no `enforcement_mode`.
#[tokio::test]
async fn no_session_header_is_blocked_and_carries_no_session_mode() {
    let upstream = spawn_upstream(client_path(CHAT), upstream_body(CHAT, false)).await;
    let proxy = spawn_proxy(&upstream, CHAT, None, true).await;
    set_session_mode(&proxy, "pi", SESSION, "audit", "pi_command").await;

    let body = send_request(&proxy, CHAT, false, None, "pi").await;
    assert_ne!(
        delivered_command(CHAT, false, &body),
        Some(proposed_command()),
        "CONTROL: a request without a session header must still be blocked; client body: {body}"
    );
    let event = call_row(&proxy).await;
    let row = row_json(&event);
    assert!(
        event.final_action.starts_with("Deny"),
        "CONTROL: the synthetic model: session's row stays a Deny, got {:?}",
        event.final_action
    );
    assert!(
        row.get("enforcement_mode").is_none(),
        "CONTROL: the synthetic model: session's row carries no enforcement_mode: {row}"
    );
}

/// RED on master: an Audit session records no denial strike, so a loop of
/// denied calls never drops it.
#[tokio::test]
async fn an_audit_session_is_never_dropped_for_denials() {
    let upstream = spawn_upstream(client_path(CHAT), upstream_body(CHAT, false)).await;
    let proxy = spawn_proxy_with(&upstream, CHAT, None, true, drop_after_two_denials()).await;
    set_session_mode(&proxy, "pi", SESSION, "audit", "pi_command").await;

    for attempt in 0..4 {
        let (status, body) = send_request_raw(&proxy, CHAT, false, Some(SESSION), "pi").await;
        assert!(
            !is_denial_dropped(status, &body),
            "RED on master: the Audit session must never be dropped (attempt {attempt}): \
             {status} {body}"
        );
        assert_eq!(status, StatusCode::OK, "attempt {attempt}: {body}");
    }
}

/// CONTROL: the same loop drops a session that is not in Audit mode, so the
/// limit is reachable. (The exact request that trips it is the tracker's
/// business; this only proves the configured limit is live.)
#[tokio::test]
async fn a_session_without_audit_is_dropped_at_the_denial_limit() {
    let upstream = spawn_upstream(client_path(CHAT), upstream_body(CHAT, false)).await;
    let proxy = spawn_proxy_with(&upstream, CHAT, None, true, drop_after_two_denials()).await;

    let mut statuses = Vec::new();
    for _ in 0..4 {
        let (status, body) = send_request_raw(&proxy, CHAT, false, Some(OTHER_SESSION), "pi").await;
        statuses.push((status, body));
    }
    assert_eq!(
        statuses[0].0,
        StatusCode::OK,
        "CONTROL: the first denial is answered, not pre-dropped: {}",
        statuses[0].1
    );
    let dropped: Vec<usize> = statuses
        .iter()
        .enumerate()
        .filter(|(_, (status, body))| is_denial_dropped(*status, body))
        .map(|(attempt, _)| attempt)
        .collect();
    assert!(
        !dropped.is_empty(),
        "CONTROL: the same loop must drop a session that is not in Audit mode; \
         statuses: {:?}",
        statuses
            .iter()
            .map(|(status, _)| *status)
            .collect::<Vec<_>>()
    );
}

/// RED before the Offline skip: an Offline session records the call without
/// reaching the heuristics or the judge, on every protocol and stream.
#[tokio::test]
async fn an_offline_session_is_never_evaluated_on_every_v1_path() {
    for format in [CHAT, RESPONSES, MESSAGES] {
        for stream in [false, true] {
            let upstream = spawn_upstream(client_path(format), upstream_body(format, stream)).await;
            let (judge_url, judge_requests) = spawn_judge().await;
            let proxy = spawn_proxy_with_signing(&upstream, format, Some(&judge_url), false).await;
            let switch = set_session_mode(&proxy, "pi", SESSION, "offline", "pi_command").await;
            assert_eq!(
                switch["mode"],
                json!("offline"),
                "{format} stream={stream}: {switch}"
            );

            let body = send_request(&proxy, format, stream, Some(SESSION), "pi").await;
            assert_eq!(
                delivered_command(format, stream, &body),
                Some(proposed_command()),
                "an Offline session's {format} call (stream={stream}) must be delivered unchanged; \
                 client body: {body}"
            );
            let judge_calls = judge_requests.lock().await.len();
            assert_eq!(
                judge_calls, 0,
                "an Offline session's {format} call (stream={stream}) must not reach the judge"
            );

            let event = call_row(&proxy).await;
            let row = row_json(&event);
            assert_eq!(
                bash_row_count(&proxy),
                1,
                "an Offline {format} call (stream={stream}) records exactly one row: {row}"
            );
            assert_eq!(
                event.final_action, "Allow",
                "{format} stream={stream}: {row}"
            );
            assert_eq!(
                row["decision_source"],
                json!("session_offline"),
                "{format} stream={stream}: {row}"
            );
            assert_eq!(
                row["enforcement_mode"],
                json!("session:offline"),
                "{format} stream={stream}: {row}"
            );
        }
    }
}

/// Offline beats a hard-block rule too: the same skip, not a Deny.
#[tokio::test]
async fn an_offline_session_delivers_a_hard_block_marker_unchanged() {
    let upstream = spawn_upstream(client_path(CHAT), upstream_body(CHAT, false)).await;
    let proxy = spawn_proxy_with_signing(&upstream, CHAT, None, true).await;
    set_session_mode(&proxy, "pi", SESSION, "offline", "pi_command").await;

    let body = send_request(&proxy, CHAT, false, Some(SESSION), "pi").await;
    assert_eq!(
        delivered_command(CHAT, false, &body),
        Some(proposed_command()),
        "an Offline session's hard-block marker must be delivered unchanged; client body: {body}"
    );
    let event = call_row(&proxy).await;
    let row = row_json(&event);
    assert_eq!(bash_row_count(&proxy), 1, "exactly one row: {row}");
    assert_eq!(event.final_action, "Allow", "{row}");
    assert_eq!(row["decision_source"], json!("session_offline"), "{row}");
    assert_eq!(row["enforcement_mode"], json!("session:offline"), "{row}");
}

/// CONTROL: Offline belongs to its own session; another one stays enforced.
#[tokio::test]
async fn another_session_stays_enforced_when_one_is_offline() {
    let upstream = spawn_upstream(client_path(CHAT), upstream_body(CHAT, false)).await;
    let proxy = spawn_proxy_with_signing(&upstream, CHAT, None, true).await;
    set_session_mode(&proxy, "pi", SESSION, "offline", "pi_command").await;

    let body = send_request(&proxy, CHAT, false, Some(OTHER_SESSION), "pi").await;
    assert_ne!(
        delivered_command(CHAT, false, &body),
        Some(proposed_command()),
        "CONTROL: another session must still be blocked; client body: {body}"
    );
    let event = call_row(&proxy).await;
    let row = row_json(&event);
    assert!(
        event.final_action.starts_with("Deny"),
        "CONTROL: another session's row stays a Deny, got {:?}: {row}",
        event.final_action
    );
    assert!(
        row.get("enforcement_mode").is_none(),
        "CONTROL: another session's row carries no enforcement_mode: {row}"
    );
}

/// CONTROL: the hook path keeps its old Offline behaviour: the plugin skips
/// ModelWarden, and the gateway evaluates (and here denies) as usual.
#[tokio::test]
async fn the_hook_path_is_unchanged_for_an_offline_session() {
    let upstream = spawn_upstream(client_path(CHAT), upstream_body(CHAT, false)).await;
    let proxy = spawn_proxy_with_signing(&upstream, CHAT, None, true).await;
    set_session_mode(&proxy, "pi", SESSION, "offline", "pi_command").await;

    let (status, verdict) =
        send_pi_hook_call(&proxy, SESSION, "call_offline_hook", &proposed_command()).await;
    assert_eq!(status, StatusCode::OK, "{verdict}");
    assert_eq!(
        verdict["decision"],
        json!("deny"),
        "the hook path must still deny the hard marker for an Offline session: {verdict}"
    );

    let event = row_for_call(&proxy, "call_offline_hook").await;
    let row = row_json(&event);
    assert!(
        event.final_action.starts_with("Deny"),
        "the hook row stays a Deny, got {:?}: {row}",
        event.final_action
    );
    assert!(
        row.get("enforcement_mode").is_none(),
        "the hook row carries no enforcement_mode (Offline does nothing there): {row}"
    );
}

/// ZCode's `/v1` identity: the session is keyed by its bare id, while its
/// switch arrives with ZCode's `sess_` form.
#[tokio::test]
async fn a_zcode_session_mode_applies_to_its_bare_v1_session() {
    let upstream = spawn_upstream(client_path(CHAT), upstream_body(CHAT, false)).await;
    let proxy = spawn_proxy(&upstream, CHAT, None, true).await;
    let bare = "zcode-session-mode-1";
    let switch = set_session_mode(
        &proxy,
        "zcode",
        &format!("sess_{bare}"),
        "audit",
        "user_prompt_submit",
    )
    .await;
    assert_eq!(switch["mode"], json!("audit"), "{switch}");

    let body = send_request_with_headers(
        &proxy,
        CHAT,
        false,
        &[("x-session-id", bare), ("x-modelwarden-client", "zcode")],
    )
    .await;
    assert_eq!(
        delivered_command(CHAT, false, &body),
        Some(proposed_command()),
        "the ZCode session's Audit call must be delivered unchanged; client body: {body}"
    );
    let event = call_row(&proxy).await;
    let row = row_json(&event);
    assert_eq!(event.final_action, "Allow", "{row}");
    assert_eq!(
        row["enforcement_mode"],
        json!("session:audit"),
        "the ZCode session's bare key must find its mode: {row}"
    );
    assert_eq!(
        event.session_id, bare,
        "the /v1 row must use ZCode's bare session key"
    );
}

/// Hook + Offline makes no config change, but a globally audit-only config
/// still labels the hook row `global:audit` (it must not skip the final check).
#[tokio::test]
async fn a_hook_call_in_an_offline_session_still_reports_a_global_audit() {
    let upstream = spawn_upstream(client_path(CHAT), upstream_body(CHAT, false)).await;
    let proxy = spawn_proxy_with_signing_and(&upstream, CHAT, None, true, |config| {
        config.audit_only = true;
    })
    .await;
    set_session_mode(&proxy, "pi", SESSION, "offline", "pi_command").await;

    let (status, verdict) = send_pi_hook_call(
        &proxy,
        SESSION,
        "call_global_audit_hook",
        &proposed_command(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{verdict}");

    let event = row_for_call(&proxy, "call_global_audit_hook").await;
    let row = row_json(&event);
    assert_eq!(
        row["enforcement_mode"],
        json!("global:audit"),
        "an Offline hook call under global Audit keeps the global label: {row}"
    );
}

/// When global Audit and a session's Heuristics-only are both on, Audit is
/// what releases the call, so the row says `global:audit`.
#[tokio::test]
async fn a_heuristics_only_session_under_global_audit_is_labelled_global_audit() {
    let upstream = spawn_upstream(client_path(CHAT), upstream_body(CHAT, false)).await;
    let proxy = spawn_proxy_with(&upstream, CHAT, None, true, |config| {
        config.audit_only = true;
    })
    .await;
    set_session_mode(&proxy, "pi", SESSION, "heuristics_only", "pi_command").await;

    let body = send_request(&proxy, CHAT, false, Some(SESSION), "pi").await;
    assert_eq!(
        delivered_command(CHAT, false, &body),
        Some(proposed_command()),
        "global Audit releases the session's Heuristics-only call unchanged; client body: {body}"
    );
    let event = call_row(&proxy).await;
    let row = row_json(&event);
    assert_eq!(
        row["enforcement_mode"],
        json!("global:audit"),
        "Audit released this row, so it is labelled global:audit: {row}"
    );
}

/// Under global Audit no denial strike ever accrues (every call ends Allow),
/// so an explicit session is never dropped. This pins that property, not the
/// drop check's `audit_only` guard (see the switched-to-Audit pin below).
#[tokio::test]
async fn global_audit_never_drops_an_explicit_session_at_the_denial_limit() {
    let upstream = spawn_upstream(client_path(CHAT), upstream_body(CHAT, false)).await;
    let proxy = spawn_proxy_with(&upstream, CHAT, None, true, |config| {
        config.audit_only = true;
        config.loop_prevention.drop_connection_on_denial_limit = true;
        config.loop_prevention.max_denials_per_session = 2;
    })
    .await;

    for attempt in 0..4 {
        let (status, body) = send_request_raw(&proxy, CHAT, false, Some(OTHER_SESSION), "pi").await;
        assert!(
            !is_denial_dropped(status, &body),
            "global Audit must never drop the session (attempt {attempt}): {status} {body}"
        );
        assert_eq!(status, StatusCode::OK, "attempt {attempt}: {body}");
    }
    let rows: Vec<Value> = proxy
        .audit_store
        .events()
        .into_iter()
        .filter(|event| event.tool_name == "bash")
        .map(|event| row_json(&event))
        .collect();
    assert_eq!(rows.len(), 4, "one row per request: {rows:?}");
    for row in rows {
        assert_eq!(
            row["enforcement_mode"],
            json!("global:audit"),
            "every audit-only row names the global mode: {row}"
        );
    }
}

/// The drop guard matters for a session that already has strikes when Audit
/// comes on: an enforced session is refused as dropped, then switched to
/// Audit, and the same request is served (not refused) with `session:audit`.
#[tokio::test]
async fn a_session_dropped_before_audit_is_served_after_switching_to_audit() {
    let upstream = spawn_upstream(client_path(CHAT), upstream_body(CHAT, false)).await;
    let proxy = spawn_proxy_with(&upstream, CHAT, None, true, drop_after_two_denials()).await;

    // Control part: the session is genuinely dropped before the switch.
    let mut dropped = false;
    for attempt in 0..6 {
        let (status, body) = send_request_raw(&proxy, CHAT, false, Some(SESSION), "pi").await;
        if is_denial_dropped(status, &body) {
            dropped = true;
            break;
        }
        assert_eq!(status, StatusCode::OK, "attempt {attempt}: {body}");
    }
    assert!(
        dropped,
        "the enforced session must reach the denial drop first"
    );

    set_session_mode(&proxy, "pi", SESSION, "audit", "pi_command").await;

    let (status, body) = send_request_raw(&proxy, CHAT, false, Some(SESSION), "pi").await;
    assert!(
        !is_denial_dropped(status, &body),
        "a session switched to Audit must not be refused as dropped: {status} {body}"
    );
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        delivered_command(CHAT, false, &body),
        Some(proposed_command()),
        "the Audit session's call is delivered unchanged; client body: {body}"
    );
    let event = call_row(&proxy).await;
    let row = row_json(&event);
    assert_eq!(
        row["enforcement_mode"],
        json!("session:audit"),
        "the served-after-drop row names the session's Audit mode: {row}"
    );
}
