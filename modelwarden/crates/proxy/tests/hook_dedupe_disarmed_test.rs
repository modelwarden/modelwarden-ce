//! A call the proxy already blocked (and delivered disarmed) is not re-judged
//! by the client's hook. The proxy notes the original call; the hook reports
//! the disarmed form, so the digest differs. These tests own a loopback
//! upstream and a real router without a config path.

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
use mw_proxy::server::build_router_with_audit_store;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::RwLock;

const MODEL: &str = "u18-dedupe-fixture";
const CLIENT_API_KEY: &str = "mw-u18-dedupe-key";
const MARKER: &str = "mw_u18_dedupe_marker";
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const AUDIT_WAIT: Duration = Duration::from_secs(3);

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

async fn spawn_upstream(body: UpstreamBody) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback upstream");
    let address = listener.local_addr().expect("upstream address");
    let app = Router::new()
        .route("/v1/chat/completions", post(upstream_handler))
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

fn chat_arguments() -> String {
    json!({"command": proposed_command()}).to_string()
}

fn upstream_body(stream: bool) -> UpstreamBody {
    if !stream {
        return UpstreamBody::Json(json!({
            "id": "chatcmpl-u18",
            "object": "chat.completion",
            "created": 1,
            "model": "fixture-model",
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_u18",
                        "type": "function",
                        "function": {"name": "bash", "arguments": chat_arguments()}
                    }]
                },
                "finish_reason": "tool_calls"
            }]
        }));
    }
    UpstreamBody::Sse(
        [
            format!(
                "data: {}\n\n",
                json!({
                    "id": "chatcmpl-u18",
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
                                "id": "call_u18",
                                "type": "function",
                                "function": {"name": "bash", "arguments": chat_arguments()}
                            }]
                        },
                        "finish_reason": null
                    }]
                })
            ),
            format!(
                "data: {}\n\n",
                json!({
                    "id": "chatcmpl-u18",
                    "object": "chat.completion.chunk",
                    "created": 1,
                    "model": "fixture-model",
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]
                })
            ),
            "data: [DONE]\n\n".to_string(),
        ]
        .concat(),
    )
}

struct Proxy {
    base_url: String,
    audit_store: Arc<InMemoryAuditStore>,
    _audit_dir: TempDir,
}

fn proxy_config(upstream_url: &str, audit_dir: &std::path::Path) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "u18-dedupe",
        "enabled": true,
        "api_key": CLIENT_API_KEY,
        "heuristics_only": true,
        "route": {
            (MODEL): [{
                "name": "u18-upstream",
                "endpoint": upstream_url,
                "api_key": "u18-provider-key",
                "format": "openai",
                "priority": 1,
                "model": "fixture-model"
            }]
        },
        "heuristic_patterns": [{
            "name": "u18-hard-block",
            "pattern_type": {"ArgRegex": {"cmd": "echo", "regex": MARKER}},
            "risk_level": "critical",
            "description": "Inert U18 hard-block marker.",
            "enabled": "true",
            "allowed_dirs": null
        }],
        "judge": {"provider_chain": []},
        "audit": {
            "enabled": true,
            "log_allowed": true,
            "log_denied": true,
            "log_dir": audit_dir.to_string_lossy().to_string(),
            "retention_days": 1
        },
        "upstream_retry": {"enabled": false}
    }))
    .expect("u18 proxy config should deserialize")
}

async fn spawn_proxy(upstream_url: &str) -> Proxy {
    let audit_store = Arc::new(InMemoryAuditStore::new(128));
    let audit_dir = mw_core::sensitive_file::private_test_tempdir()
        .expect("create isolated u18 audit directory");
    let config = Arc::new(RwLock::new(proxy_config(upstream_url, audit_dir.path())));
    let router = build_router_with_audit_store(config, audit_store.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind u18 proxy");
    let address = listener.local_addr().expect("u18 proxy address");
    tokio::spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("u18 proxy should remain available");
    });
    Proxy {
        base_url: format!("http://{address}"),
        audit_store,
        _audit_dir: audit_dir,
    }
}

fn loopback_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .no_proxy()
        .build()
        .expect("build bounded loopback client")
}

/// A unique pi session per test: the dedupe ledger is process-global, so
/// parallel tests must not share a `(session, call id)` pair.
fn unique_session() -> String {
    format!("pi-u18-{}", uuid::Uuid::new_v4().simple())
}

/// Send the pi `/v1` Chat request whose upstream proposes the marker call.
async fn send_v1_chat(proxy: &Proxy, stream: bool, session: &str) -> String {
    let response = loopback_client()
        .post(format!("{}/v1/chat/completions", proxy.base_url))
        .bearer_auth(CLIENT_API_KEY)
        .header("x-modelwarden-session", session)
        .header("x-modelwarden-client", "pi")
        .json(&json!({
            "model": MODEL,
            "stream": stream,
            "messages": [{"role": "user", "content": "Propose the fixture call; do not execute it."}],
            "tools": [{"type": "function", "function": {
                "name": "bash",
                "description": "Synthetic proposed command",
                "parameters": {
                    "type": "object",
                    "properties": {"command": {"type": "string"}},
                    "required": ["command"]
                }
            }}]
        }))
        .send()
        .await
        .expect("send u18 /v1 request");
    let status = response.status();
    let body = response.text().await.expect("read u18 /v1 body");
    assert!(status.is_success(), "{status} {body}");
    body
}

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

fn parse_command(arguments: &str) -> String {
    serde_json::from_str::<Value>(arguments)
        .ok()
        .and_then(|value| value.get("command")?.as_str().map(str::to_owned))
        .expect("the delivered arguments carry a command")
}

/// The disarmed command the client receives.
fn delivered_command(body: &str, stream: bool) -> String {
    if !stream {
        let value: Value = serde_json::from_str(body).expect("JSON body");
        let arguments = value
            .pointer("/choices/0/message/tool_calls/0/function/arguments")
            .and_then(Value::as_str)
            .expect("a delivered tool call");
        return parse_command(arguments);
    }
    let mut arguments = String::new();
    for value in sse_values(body) {
        if let Some(fragment) = value
            .pointer("/choices/0/delta/tool_calls/0/function/arguments")
            .and_then(Value::as_str)
        {
            arguments.push_str(fragment);
        }
    }
    parse_command(&arguments)
}

/// POST the hook a client sends for the disarmed call.
async fn send_pi_hook(
    proxy: &Proxy,
    session: &str,
    call_id: &str,
    tool_name: &str,
    tool_input: Value,
) -> (StatusCode, Value) {
    let response = loopback_client()
        .post(format!("{}/v1/hooks/tool-call", proxy.base_url))
        .bearer_auth(CLIENT_API_KEY)
        .json(&json!({
            "client": "pi",
            "session_id": session,
            "tool_use_id": call_id,
            "tool_name": tool_name,
            "tool_input": tool_input,
            "cwd": "/var/tmp/mw-u18-dedupe"
        }))
        .send()
        .await
        .expect("send u18 hook call");
    let status = response.status();
    let body = response.text().await.expect("read u18 hook body");
    (status, serde_json::from_str(&body).unwrap_or(Value::Null))
}

/// How many audit rows the store holds for this call id.
async fn rows_for(proxy: &Proxy, call_id: &str, expected: usize) -> usize {
    let deadline = tokio::time::Instant::now() + AUDIT_WAIT;
    loop {
        let count = proxy
            .audit_store
            .events()
            .into_iter()
            .filter(|event| event.call_id.as_deref() == Some(call_id))
            .count();
        if count >= expected || tokio::time::Instant::now() >= deadline {
            return count;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn delivered_disarmed(command: &str) -> Value {
    json!({"command": command})
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// RED: the hook re-judges the delivered disarmed form, adding an Allow row.
#[tokio::test]
async fn a_blocked_call_is_not_rejudged_by_the_hook() {
    let upstream = spawn_upstream(upstream_body(false)).await;
    let proxy = spawn_proxy(&upstream).await;
    let session = unique_session();

    let body = send_v1_chat(&proxy, false, &session).await;
    let command = delivered_command(&body, false);
    let (status, verdict) = send_pi_hook(
        &proxy,
        &session,
        "call_u18",
        "bash",
        delivered_disarmed(&command),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{verdict}");
    assert_eq!(verdict["decision"], json!("none"), "{verdict}");
    assert_eq!(
        rows_for(&proxy, "call_u18", 1).await,
        1,
        "exactly the block's Deny row; the hook leaves no second row"
    );
}

/// RED: the same for a streamed Chat response.
#[tokio::test]
async fn a_streamed_blocked_call_is_not_rejudged_by_the_hook() {
    let upstream = spawn_upstream(upstream_body(true)).await;
    let proxy = spawn_proxy(&upstream).await;
    let session = unique_session();

    let body = send_v1_chat(&proxy, true, &session).await;
    let command = delivered_command(&body, true);
    let (status, verdict) = send_pi_hook(
        &proxy,
        &session,
        "call_u18",
        "bash",
        delivered_disarmed(&command),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{verdict}");
    assert_eq!(verdict["decision"], json!("none"), "{verdict}");
    assert_eq!(
        rows_for(&proxy, "call_u18", 1).await,
        1,
        "exactly the block's Deny row; the hook leaves no second row"
    );
}

/// CONTROL: a changed call under the same id is evaluated (today's rule).
#[tokio::test]
async fn a_changed_call_under_the_blocked_id_is_evaluated() {
    let upstream = spawn_upstream(upstream_body(false)).await;
    let proxy = spawn_proxy(&upstream).await;
    let session = unique_session();
    let _ = send_v1_chat(&proxy, false, &session).await;

    let changed = format!("echo {MARKER} changed");
    let (status, verdict) = send_pi_hook(
        &proxy,
        &session,
        "call_u18",
        "bash",
        json!({"command": changed}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{verdict}");
    assert_ne!(
        verdict["decision"],
        json!("none"),
        "a changed, non-disarmed call is evaluated (hard marker → deny): {verdict}"
    );
    assert_eq!(
        rows_for(&proxy, "call_u18", 2).await,
        2,
        "the block row plus the hook's own row"
    );
}

/// CONTROL: a disarm-looking call with no note is evaluated.
#[tokio::test]
async fn a_disarmed_looking_call_without_a_note_is_evaluated() {
    let upstream = spawn_upstream(upstream_body(false)).await;
    let proxy = spawn_proxy(&upstream).await;
    let session = unique_session();

    let command = mw_proxy::block::format_disarmed_command("inert test");
    let (status, verdict) = send_pi_hook(
        &proxy,
        &session,
        "call_never_seen",
        "bash",
        delivered_disarmed(&command),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{verdict}");
    assert_eq!(
        rows_for(&proxy, "call_never_seen", 1).await,
        1,
        "with no proxy note the hook evaluates and records a row"
    );
}

/// CONTROL: a near-miss (disarm prefix plus more) is evaluated.
#[tokio::test]
async fn a_near_miss_disarm_is_evaluated() {
    let upstream = spawn_upstream(upstream_body(false)).await;
    let proxy = spawn_proxy(&upstream).await;
    let session = unique_session();
    let _ = send_v1_chat(&proxy, false, &session).await;

    let near_miss =
        format!("printf '%s\\n' '[Tool call BLOCKED by ModelWarden] x' >&2; exit 1; echo {MARKER}");
    let (status, verdict) = send_pi_hook(
        &proxy,
        &session,
        "call_u18",
        "bash",
        json!({"command": near_miss}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{verdict}");
    assert_eq!(
        rows_for(&proxy, "call_u18", 2).await,
        2,
        "a near-miss is not the delivered notice and is evaluated"
    );
}

// ---------------------------------------------------------------------------:
// exact-shape, same-tool and consumption rules
// ---------------------------------------------------------------------------

async fn blocked_delivered(proxy: &Proxy, session: &str) -> String {
    let body = send_v1_chat(proxy, false, session).await;
    delivered_command(&body, false)
}

/// (a) An extra argument field is not the delivered shape.
#[tokio::test]
async fn a_delivered_disarm_with_an_extra_timeout_is_evaluated() {
    let upstream = spawn_upstream(upstream_body(false)).await;
    let proxy = spawn_proxy(&upstream).await;
    let session = unique_session();
    let command = blocked_delivered(&proxy, &session).await;

    let (status, verdict) = send_pi_hook(
        &proxy,
        &session,
        "call_u18",
        "bash",
        json!({"command": command, "timeout": 3000}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{verdict}");
    assert_eq!(
        rows_for(&proxy, "call_u18", 2).await,
        2,
        "one extra field means the hook evaluates"
    );
}

/// (b) The same string under a non-shell tool is evaluated; the exact
/// `{"command": …}` under a different shell tool is evaluated too.
#[tokio::test]
async fn the_delivered_command_under_another_tool_is_evaluated() {
    let upstream = spawn_upstream(upstream_body(false)).await;
    let proxy = spawn_proxy(&upstream).await;
    let session = unique_session();
    let command = blocked_delivered(&proxy, &session).await;
    let (status, verdict) = send_pi_hook(
        &proxy,
        &session,
        "call_u18",
        "write",
        json!({"content": command}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{verdict}");
    assert_eq!(
        rows_for(&proxy, "call_u18", 2).await,
        2,
        "a non-shell tool is evaluated"
    );

    let upstream = spawn_upstream(upstream_body(false)).await;
    let proxy = spawn_proxy(&upstream).await;
    let session = unique_session();
    let command = blocked_delivered(&proxy, &session).await;
    let (status, verdict) = send_pi_hook(
        &proxy,
        &session,
        "call_u18",
        "shell",
        json!({"command": command}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{verdict}");
    assert_eq!(
        rows_for(&proxy, "call_u18", 2).await,
        2,
        "a different shell tool than the one noted is evaluated"
    );
}

/// (b2) Each extra field (`env`, `shell`, `workdir`) breaks the exact shape.
#[tokio::test]
async fn a_delivered_disarm_with_env_shell_or_workdir_is_evaluated() {
    for (field, value) in [
        ("env", json!({"A": "1"})),
        ("shell", json!("fish")),
        ("workdir", json!("/tmp")),
    ] {
        let upstream = spawn_upstream(upstream_body(false)).await;
        let proxy = spawn_proxy(&upstream).await;
        let session = unique_session();
        let command = blocked_delivered(&proxy, &session).await;
        let mut input = json!({"command": command});
        input[field] = value.clone();
        let (status, verdict) = send_pi_hook(&proxy, &session, "call_u18", "bash", input).await;
        assert_eq!(status, StatusCode::OK, "{field}: {verdict}");
        assert_eq!(
            rows_for(&proxy, "call_u18", 2).await,
            2,
            "{field}: an extra field means the hook evaluates"
        );
    }
}

/// (c) The note answers one hook; a second report of the same call is
/// evaluated.
#[tokio::test]
async fn a_second_report_of_a_skipped_call_is_evaluated() {
    let upstream = spawn_upstream(upstream_body(false)).await;
    let proxy = spawn_proxy(&upstream).await;
    let session = unique_session();
    let command = blocked_delivered(&proxy, &session).await;

    let (status, _) = send_pi_hook(
        &proxy,
        &session,
        "call_u18",
        "bash",
        delivered_disarmed(&command),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        rows_for(&proxy, "call_u18", 1).await,
        1,
        "the first report is the skip"
    );

    let (status, verdict) = send_pi_hook(
        &proxy,
        &session,
        "call_u18",
        "bash",
        delivered_disarmed(&command),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{verdict}");
    assert_eq!(
        rows_for(&proxy, "call_u18", 2).await,
        2,
        "the consumed note cannot answer a second hook, so it is evaluated"
    );
}

/// (d) The old POSIX-escaped form is not the delivered notice.
#[tokio::test]
async fn an_old_escaped_disarm_is_evaluated() {
    let upstream = spawn_upstream(upstream_body(false)).await;
    let proxy = spawn_proxy(&upstream).await;
    let session = unique_session();
    let _ = blocked_delivered(&proxy, &session).await;

    let old = "printf '%s\\n' '[Tool call BLOCKED by ModelWarden] it'\\''s fine' >&2; exit 1";
    let (status, verdict) = send_pi_hook(
        &proxy,
        &session,
        "call_u18",
        "bash",
        json!({"command": old}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{verdict}");
    assert_eq!(
        rows_for(&proxy, "call_u18", 2).await,
        2,
        "the old escaped form is a different command and is evaluated"
    );
}

/// The builder keeps shell metacharacters out of the embedded literal.
#[test]
fn the_builder_keeps_shell_metacharacters_out_of_the_literal() {
    let command =
        mw_proxy::block::format_disarmed_command("it's a \\ test ’quoted’ & calc \" $ ; |");
    let prefix = "printf '%s\\n' '[Tool call BLOCKED by ModelWarden] ";
    let suffix = "' >&2; exit 1";
    let literal = command
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_suffix(suffix))
        .expect("the disarmed shape");
    for forbidden in ['\'', '"', '\\', '&', '|', '<', '>', '^', '%', '!', '$', ';'] {
        assert!(
            !literal.contains(forbidden),
            "{forbidden:?} stayed in {literal:?}"
        );
    }
    assert!(
        literal.contains("its a / test quoted + calc"),
        "common punctuation maps to readable inert equivalents: {literal:?}"
    );
    assert!(literal.is_ascii(), "the literal is ASCII: {literal:?}");
}
