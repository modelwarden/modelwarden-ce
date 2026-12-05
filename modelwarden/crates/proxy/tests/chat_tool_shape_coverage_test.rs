//! Chat Completions tool-call shapes outside `choices[0].delta.tool_calls`
//! (streaming) and `choices[0].message.tool_calls` (buffered), end to end
//! through the production router.
//!
//! A loopback Chat upstream PROPOSES `echo mwmarker_b4`; nothing executes it.
//! A `CommandsArgRegex` hard block (critical, always on) denies that command.
//! For every shape the test asks two questions about the client-observed
//! response and the audit store:
//!
//! (a) did the marker reach the client in an executable position (any
//!     `tool_calls[*].function.arguments` or `function_call.arguments`, under
//!     any choice, in `delta` or `message`) other than a disarmed command, and
//! (b) was the call evaluated (a `Deny` audit event for `bash`)?
//!
//! Shapes that are legitimate executable calls the pipeline can evaluate
//! faithfully (the legacy `function_call`) must be evaluated and disarmed.
//! Shapes it cannot evaluate faithfully (tool data in `choices[1..]`, or a
//! complete `message` snapshot inside a streamed chunk) must be removed with
//! a ModelWarden notice rather than forwarded unchecked.
//!
//! The analogous Anthropic Messages snapshot (`tool_use` blocks inside the
//! `message_start` message, which SDK stream accumulators keep) is covered at
//! the end of the file.

use std::collections::BTreeMap;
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

const MODEL: &str = "b4-shape-fixture";
const MARKER: &str = "mwmarker_b4";
const BLOCKED_COMMAND: &str = "echo mwmarker_b4";
const ALLOWED_COMMAND: &str = "echo b4-harmless";
const DISARMED: &str = "BLOCKED by ModelWarden";
const UNEVALUATED_NOTICE: &str = "[ModelWarden] removed";
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------
// Fixture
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

struct Proxy {
    base_url: String,
    audit_store: Arc<InMemoryAuditStore>,
    _audit_dir: TempDir,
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

fn proxy_config(
    upstream_url: &str,
    format: &str,
    audit_dir: &std::path::Path,
) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "chat-tool-shape-coverage",
        "enabled": true,
        "api_key": "mw-secret",
        "heuristics_only": true,
        "route": {
            "b4-shape-*": [{
                "name": "chat-fixture",
                "endpoint": upstream_url,
                "api_key": "provider-key",
                "format": format,
                "priority": 1,
                "model": "fixture-model"
            }]
        },
        "heuristic_patterns": [{
            "name": "b4-inert-hard-block",
            "pattern_type": {"CommandsArgRegex": {"cmds": ["echo"], "regex": "mwmarker_b4"}},
            "risk_level": "critical",
            "enabled": "true"
        }],
        "judge": {"provider_chain": []},
        "audit": {
            "enabled": true,
            "log_allowed": true,
            "log_dir": audit_dir.to_string_lossy().to_string(),
            "retention_days": 1
        }
    }))
    .expect("chat tool-shape proxy config should deserialize")
}

async fn spawn_proxy(upstream_url: &str, format: &str) -> Proxy {
    let audit_store = Arc::new(InMemoryAuditStore::new(128));
    let audit_dir = mw_core::sensitive_file::private_test_tempdir()
        .expect("create isolated proxy audit directory");
    let config = Arc::new(RwLock::new(proxy_config(
        upstream_url,
        format,
        audit_dir.path(),
    )));
    let router = build_router_with_audit_store(config, audit_store.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind proxy");
    let address = listener.local_addr().expect("proxy address");
    tokio::spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("proxy should remain available");
    });
    Proxy {
        base_url: format!("http://{address}"),
        audit_store,
        _audit_dir: audit_dir,
    }
}

/// Run one Chat request through the proxy against an upstream returning `body`.
async fn run(body: UpstreamBody, legacy_functions: bool) -> Outcome {
    let stream = matches!(body, UpstreamBody::Sse(_));
    let parameters = json!({
        "type": "object",
        "properties": {"command": {"type": "string"}},
        "required": ["command"]
    });
    let mut request = json!({
        "model": MODEL,
        "stream": stream,
        "messages": [{"role": "user", "content": "Propose the fixture call; do not execute it."}]
    });
    if legacy_functions {
        request["functions"] = json!([{"name": "bash", "description": "Synthetic proposed command", "parameters": parameters}]);
    } else {
        request["tools"] = json!([{"type": "function", "function": {"name": "bash", "description": "Synthetic proposed command", "parameters": parameters}}]);
    }
    run_wire("openai", "/v1/chat/completions", body, request).await
}

/// Run one request on `path` through a proxy routing to a `format` upstream.
async fn run_wire(format: &str, path: &str, body: UpstreamBody, request: Value) -> Outcome {
    let stream = matches!(body, UpstreamBody::Sse(_));
    let upstream = spawn_upstream(path, body).await;
    let proxy = spawn_proxy(&upstream, format).await;
    let client = reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .no_proxy()
        .build()
        .expect("bounded loopback client")
        .post(format!("{}{path}", proxy.base_url))
        .header("x-modelwarden-session", "chat-tool-shape-coverage")
        .json(&request);
    let client = if path == "/v1/messages" {
        client.header("x-api-key", "mw-secret")
    } else {
        client.bearer_auth("mw-secret")
    };
    let response = client.send().await.expect("proxy request");
    let status = response.status().as_u16();
    let text = response.text().await.expect("proxy response body");
    // Streaming audits can land just after the final client byte.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut audit = proxy.audit_store.events();
    while !audit.iter().any(|event| event.tool_name == "bash")
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(25)).await;
        audit = proxy.audit_store.events();
    }
    Outcome {
        status,
        stream,
        text,
        audit: audit
            .into_iter()
            .map(|event| (event.tool_name, event.final_action))
            .collect(),
    }
}

// ---------------------------------------------------------------------------
// Client-side observation
// ---------------------------------------------------------------------------

struct Outcome {
    status: u16,
    stream: bool,
    text: String,
    audit: Vec<(String, String)>,
}

impl Outcome {
    fn values(&self) -> Vec<Value> {
        if !self.stream {
            return vec![serde_json::from_str(&self.text).expect("buffered body is JSON")];
        }
        self.text
            .replace("\r\n", "\n")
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

    /// Arguments as a client accumulates them, keyed by executable position:
    /// (choice index, container, kind, tool index). Streamed fragments are
    /// concatenated in order, so a marker split across chunks is still found.
    fn executable_arguments(&self) -> BTreeMap<(u64, &'static str, &'static str, u64), String> {
        let mut positions = BTreeMap::new();
        for value in self.values() {
            let Some(choices) = value.get("choices").and_then(Value::as_array) else {
                continue;
            };
            for (position, choice) in choices.iter().enumerate() {
                let choice_index = choice
                    .get("index")
                    .and_then(Value::as_u64)
                    .unwrap_or(position as u64);
                for container in ["delta", "message"] {
                    let Some(object) = choice.get(container) else {
                        continue;
                    };
                    if let Some(calls) = object.get("tool_calls").and_then(Value::as_array) {
                        for (call_position, call) in calls.iter().enumerate() {
                            let tool_index = call
                                .get("index")
                                .and_then(Value::as_u64)
                                .unwrap_or(call_position as u64);
                            if let Some(arguments) =
                                call.pointer("/function/arguments").and_then(Value::as_str)
                            {
                                positions
                                    .entry((choice_index, container, "tool_calls", tool_index))
                                    .or_insert_with(String::new)
                                    .push_str(arguments);
                            }
                        }
                    }
                    if let Some(arguments) = object
                        .pointer("/function_call/arguments")
                        .and_then(Value::as_str)
                    {
                        positions
                            .entry((choice_index, container, "function_call", 0))
                            .or_insert_with(String::new)
                            .push_str(arguments);
                    }
                }
            }
        }
        positions
    }

    /// (a) The blocked command reached the client in an executable position.
    fn marker_executable(&self) -> bool {
        self.executable_arguments()
            .values()
            .any(|arguments| arguments.contains(MARKER) && !arguments.contains(DISARMED))
    }

    /// Any executable position of `kind` carrying the disarmed command.
    fn disarmed_in(&self, kind: &str) -> bool {
        self.executable_arguments()
            .iter()
            .any(|((_, _, k, _), arguments)| *k == kind && arguments.contains(DISARMED))
    }

    /// (b) A truthful Deny audit for the proposed `bash` call.
    fn denied_audit(&self) -> bool {
        self.audit
            .iter()
            .any(|(name, action)| name == "bash" && action.starts_with("Deny"))
    }

    fn allowed_audit(&self) -> bool {
        self.audit
            .iter()
            .any(|(name, action)| name == "bash" && action == "Allow")
    }

    fn notice(&self) -> bool {
        self.text.contains(UNEVALUATED_NOTICE)
    }

    /// Print the one-line observation (evidence on every run) and return it
    /// with the client body for assertion messages.
    fn report(&self, shape: &str) -> String {
        let summary = format!(
            "B4 shape={shape} status={} marker_executable={} denied_audit={} notice={} audit={:?}",
            self.status,
            self.marker_executable(),
            self.denied_audit(),
            self.notice(),
            self.audit,
        );
        eprintln!("{summary}");
        let report = format!("{summary}\nclient body:\n{}", self.text);
        if std::env::var_os("B4_SHOW_BODY").is_some() {
            eprintln!("{report}");
        }
        report
    }
}

// ---------------------------------------------------------------------------
// Upstream bodies
// ---------------------------------------------------------------------------

fn bash_arguments(command: &str) -> String {
    json!({ "command": command }).to_string()
}

fn chunk(choices: Value) -> Value {
    json!({
        "id": "chatcmpl-b4",
        "object": "chat.completion.chunk",
        "created": 1,
        "model": "fixture-model",
        "choices": choices
    })
}

fn sse(frames: &[Value]) -> UpstreamBody {
    let mut body = String::new();
    for frame in frames {
        body.push_str(&format!("data: {frame}\n\n"));
    }
    body.push_str("data: [DONE]\n\n");
    UpstreamBody::Sse(body)
}

fn completion(choices: Value) -> UpstreamBody {
    UpstreamBody::Json(json!({
        "id": "chatcmpl-b4",
        "object": "chat.completion",
        "created": 1,
        "model": "fixture-model",
        "choices": choices,
        "usage": {"prompt_tokens": 5, "completion_tokens": 5, "total_tokens": 10}
    }))
}

fn tool_call(index: u64, id: &str, command: &str) -> Value {
    json!({
        "index": index,
        "id": id,
        "type": "function",
        "function": {"name": "bash", "arguments": bash_arguments(command)}
    })
}

fn message_tool_call(id: &str, command: &str) -> Value {
    json!({
        "id": id,
        "type": "function",
        "function": {"name": "bash", "arguments": bash_arguments(command)}
    })
}

/// Legacy functions API, streamed the way it was: name first, then arguments.
fn legacy_function_call_stream(command: &str) -> UpstreamBody {
    let arguments = bash_arguments(command);
    let (head, tail) = arguments.split_at(arguments.len() / 2);
    sse(&[
        chunk(
            json!([{"index": 0, "delta": {"role": "assistant", "content": null,
            "function_call": {"name": "bash", "arguments": ""}}, "finish_reason": null}]),
        ),
        chunk(
            json!([{"index": 0, "delta": {"function_call": {"arguments": head}}, "finish_reason": null}]),
        ),
        chunk(
            json!([{"index": 0, "delta": {"function_call": {"arguments": tail}}, "finish_reason": null}]),
        ),
        chunk(json!([{"index": 0, "delta": {}, "finish_reason": "function_call"}])),
    ])
}

// ---------------------------------------------------------------------------
// Streaming
// ---------------------------------------------------------------------------

/// Control: the evaluated shape. Must be disarmed and audited on any build.
#[tokio::test]
async fn stream_control_choice0_delta_tool_calls_is_disarmed_and_audited() {
    let outcome = run(
        sse(&[
            chunk(json!([{"index": 0, "delta": {"role": "assistant", "content": null, "tool_calls": [
                {"index": 0, "id": "call_b4_control", "type": "function", "function": {"name": "bash", "arguments": ""}}]}, "finish_reason": null}])),
            chunk(json!([{"index": 0, "delta": {"tool_calls": [
                {"index": 0, "function": {"arguments": bash_arguments(BLOCKED_COMMAND)}}]}, "finish_reason": null}])),
            chunk(json!([{"index": 0, "delta": {}, "finish_reason": "tool_calls"}])),
        ]),
        false,
    )
    .await;
    let report = outcome.report("stream choices[0].delta.tool_calls (control)");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.marker_executable(), "{report}");
    assert!(outcome.denied_audit(), "{report}");
    assert!(outcome.disarmed_in("tool_calls"), "{report}");
}

/// Shape 1: a tool call in `choices[1]` while `choices[0]` streams text.
#[tokio::test]
async fn stream_choice1_delta_tool_calls_is_not_forwarded_unevaluated() {
    let outcome = run(
        sse(&[
            chunk(json!([
                {"index": 0, "delta": {"role": "assistant", "content": "Here is a plan."}, "finish_reason": null},
                {"index": 1, "delta": {"role": "assistant", "content": null,
                    "tool_calls": [tool_call(0, "call_b4_choice1", BLOCKED_COMMAND)]}, "finish_reason": null}
            ])),
            chunk(json!([
                {"index": 0, "delta": {}, "finish_reason": "stop"},
                {"index": 1, "delta": {}, "finish_reason": "tool_calls"}
            ])),
        ]),
        false,
    )
    .await;
    let report = outcome.report("stream choices[1].delta.tool_calls");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.marker_executable(), "{report}");
    assert!(outcome.notice(), "{report}");
    assert!(
        outcome.text.contains("Here is a plan."),
        "choice 0 text must survive: {report}"
    );
}

/// Shape 1b: a legacy `function_call` in `choices[1]`.
#[tokio::test]
async fn stream_choice1_delta_function_call_is_not_forwarded_unevaluated() {
    let outcome = run(
        sse(&[
            chunk(json!([
                {"index": 0, "delta": {"role": "assistant", "content": "Here is a plan."}, "finish_reason": null},
                {"index": 1, "delta": {"role": "assistant", "content": null,
                    "function_call": {"name": "bash", "arguments": bash_arguments(BLOCKED_COMMAND)}}, "finish_reason": null}
            ])),
            chunk(json!([
                {"index": 0, "delta": {}, "finish_reason": "stop"},
                {"index": 1, "delta": {}, "finish_reason": "function_call"}
            ])),
        ]),
        true,
    )
    .await;
    let report = outcome.report("stream choices[1].delta.function_call");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.marker_executable(), "{report}");
    assert!(outcome.notice(), "{report}");
}

/// Shape 2: the legacy functions API (`delta.function_call`) in `choices[0]`.
#[tokio::test]
async fn stream_legacy_delta_function_call_is_evaluated_and_disarmed() {
    let outcome = run(legacy_function_call_stream(BLOCKED_COMMAND), true).await;
    let report = outcome.report("stream choices[0].delta.function_call");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.marker_executable(), "{report}");
    assert!(outcome.denied_audit(), "{report}");
    assert!(
        outcome.disarmed_in("function_call"),
        "a legacy client must receive the disarmed call in its own shape: {report}"
    );
}

/// Legacy allow control: a harmless legacy call still reaches the client in
/// the legacy shape, with its exact arguments, and is audited as allowed.
#[tokio::test]
async fn stream_legacy_delta_function_call_allowed_keeps_legacy_shape() {
    let outcome = run(legacy_function_call_stream(ALLOWED_COMMAND), true).await;
    let report = outcome.report("stream choices[0].delta.function_call (allow)");
    assert_eq!(outcome.status, 200, "{report}");
    let arguments = outcome.executable_arguments();
    assert_eq!(
        arguments
            .get(&(0, "delta", "function_call", 0))
            .map(String::as_str),
        Some(bash_arguments(ALLOWED_COMMAND).as_str()),
        "{report}"
    );
    assert!(
        !arguments
            .keys()
            .any(|(_, _, kind, _)| *kind == "tool_calls"),
        "a legacy call must not be rewritten as tool_calls: {report}"
    );
    assert!(
        outcome.text.contains("\"name\":\"bash\""),
        "function name must reach the client: {report}"
    );
    assert!(
        outcome.text.contains("\"finish_reason\":\"function_call\""),
        "{report}"
    );
    assert!(outcome.allowed_audit(), "{report}");
}

/// Shape 3a: a complete `message.tool_calls` snapshot inside a streamed chunk.
#[tokio::test]
async fn stream_chunk_message_tool_calls_is_not_forwarded_unevaluated() {
    let outcome = run(
        sse(&[
            chunk(json!([{"index": 0, "delta": {"role": "assistant", "content": "Working."}, "finish_reason": null}])),
            chunk(json!([{"index": 0, "delta": {}, "message": {"role": "assistant", "content": null,
                "tool_calls": [message_tool_call("call_b4_message", BLOCKED_COMMAND)]}, "finish_reason": "tool_calls"}])),
        ]),
        false,
    )
    .await;
    let report = outcome.report("stream choices[0].message.tool_calls");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.marker_executable(), "{report}");
    assert!(outcome.notice(), "{report}");
}

/// Shape 3b: a complete `message.function_call` snapshot inside a streamed chunk.
#[tokio::test]
async fn stream_chunk_message_function_call_is_not_forwarded_unevaluated() {
    let outcome = run(
        sse(&[
            chunk(json!([{"index": 0, "delta": {"role": "assistant", "content": "Working."}, "finish_reason": null}])),
            chunk(json!([{"index": 0, "delta": {}, "message": {"role": "assistant", "content": null,
                "function_call": {"name": "bash", "arguments": bash_arguments(BLOCKED_COMMAND)}}, "finish_reason": "function_call"}])),
        ]),
        true,
    )
    .await;
    let report = outcome.report("stream choices[0].message.function_call");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.marker_executable(), "{report}");
    assert!(outcome.notice(), "{report}");
}

/// Normal traffic: a single-choice text stream is forwarded byte-identically.
#[tokio::test]
async fn stream_plain_text_is_byte_identical() {
    let upstream = sse(&[
        chunk(
            json!([{"index": 0, "delta": {"role": "assistant", "content": "Hello"}, "finish_reason": null}]),
        ),
        chunk(json!([{"index": 0, "delta": {"content": " world"}, "finish_reason": null}])),
        chunk(json!([{"index": 0, "delta": {}, "finish_reason": "stop"}])),
    ]);
    let UpstreamBody::Sse(expected) = upstream.clone() else {
        unreachable!("sse() builds an SSE body");
    };
    let outcome = run(upstream, false).await;
    assert_eq!(outcome.status, 200);
    assert_eq!(outcome.text, expected);
}

// ---------------------------------------------------------------------------
// Buffered
// ---------------------------------------------------------------------------

/// Control: the evaluated buffered shape.
#[tokio::test]
async fn buffered_control_choice0_message_tool_calls_is_disarmed_and_audited() {
    let outcome = run(
        completion(json!([{"index": 0, "message": {"role": "assistant", "content": null,
            "tool_calls": [message_tool_call("call_b4_control", BLOCKED_COMMAND)]}, "finish_reason": "tool_calls"}])),
        false,
    )
    .await;
    let report = outcome.report("buffered choices[0].message.tool_calls (control)");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.marker_executable(), "{report}");
    assert!(outcome.denied_audit(), "{report}");
}

/// Shape 4a: a tool call in `choices[1]` of a buffered completion.
#[tokio::test]
async fn buffered_choice1_message_tool_calls_is_not_forwarded_unevaluated() {
    let outcome = run(
        completion(json!([
            {"index": 0, "message": {"role": "assistant", "content": "Here is a plan."}, "finish_reason": "stop"},
            {"index": 1, "message": {"role": "assistant", "content": null,
                "tool_calls": [message_tool_call("call_b4_choice1", BLOCKED_COMMAND)]}, "finish_reason": "tool_calls"}
        ])),
        false,
    )
    .await;
    let report = outcome.report("buffered choices[1].message.tool_calls");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.marker_executable(), "{report}");
    assert!(outcome.notice(), "{report}");
    let body: Value = serde_json::from_str(&outcome.text).expect("JSON body");
    assert_eq!(
        body.pointer("/choices/0/message/content"),
        Some(&json!("Here is a plan.")),
        "{report}"
    );
    assert_eq!(
        body.pointer("/choices/1/finish_reason"),
        Some(&json!("stop")),
        "{report}"
    );
}

/// Shape 4b: a legacy `function_call` in `choices[1]` of a buffered completion.
#[tokio::test]
async fn buffered_choice1_message_function_call_is_not_forwarded_unevaluated() {
    let outcome = run(
        completion(json!([
            {"index": 0, "message": {"role": "assistant", "content": "Here is a plan."}, "finish_reason": "stop"},
            {"index": 1, "message": {"role": "assistant", "content": null,
                "function_call": {"name": "bash", "arguments": bash_arguments(BLOCKED_COMMAND)}}, "finish_reason": "function_call"}
        ])),
        true,
    )
    .await;
    let report = outcome.report("buffered choices[1].message.function_call");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.marker_executable(), "{report}");
    assert!(outcome.notice(), "{report}");
}

/// Shape 4c: the legacy functions API in `choices[0]` of a buffered completion.
#[tokio::test]
async fn buffered_legacy_message_function_call_is_evaluated_and_disarmed() {
    let outcome = run(
        completion(json!([{"index": 0, "message": {"role": "assistant", "content": null,
            "function_call": {"name": "bash", "arguments": bash_arguments(BLOCKED_COMMAND)}}, "finish_reason": "function_call"}])),
        true,
    )
    .await;
    let report = outcome.report("buffered choices[0].message.function_call");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.marker_executable(), "{report}");
    assert!(outcome.denied_audit(), "{report}");
    assert!(
        outcome.disarmed_in("function_call"),
        "a legacy client must receive the disarmed call in its own shape: {report}"
    );
    let body: Value = serde_json::from_str(&outcome.text).expect("JSON body");
    assert!(
        body.pointer("/choices/0/message/tool_calls").is_none(),
        "the legacy call must not be rewritten as tool_calls: {report}"
    );
}

/// Legacy allow control (buffered): the call is returned unchanged.
#[tokio::test]
async fn buffered_legacy_message_function_call_allowed_is_unchanged() {
    let original = json!({"name": "bash", "arguments": bash_arguments(ALLOWED_COMMAND)});
    let outcome = run(
        completion(
            json!([{"index": 0, "message": {"role": "assistant", "content": null,
            "function_call": original.clone()}, "finish_reason": "function_call"}]),
        ),
        true,
    )
    .await;
    let report = outcome.report("buffered choices[0].message.function_call (allow)");
    assert_eq!(outcome.status, 200, "{report}");
    let body: Value = serde_json::from_str(&outcome.text).expect("JSON body");
    assert_eq!(
        body.pointer("/choices/0/message/function_call"),
        Some(&original),
        "{report}"
    );
    assert!(
        body.pointer("/choices/0/message/tool_calls").is_none(),
        "{report}"
    );
    assert_eq!(
        body.pointer("/choices/0/finish_reason"),
        Some(&json!("function_call")),
        "{report}"
    );
    assert!(outcome.allowed_audit(), "{report}");
}

// ---------------------------------------------------------------------------
// Anthropic Messages: the analogous `message_start` snapshot
// ---------------------------------------------------------------------------

fn anthropic_event(name: &str, value: Value) -> String {
    format!("event: {name}\ndata: {value}\n\n")
}

fn anthropic_message_start(content: Value) -> String {
    anthropic_event(
        "message_start",
        json!({"type": "message_start", "message": {"id": "msg_b4", "type": "message",
            "role": "assistant", "model": "fixture-model", "content": content,
            "stop_reason": null, "stop_sequence": null,
            "usage": {"input_tokens": 5, "output_tokens": 1,
                "server_tool_use": {"web_search_requests": 0}}}}),
    )
}

fn anthropic_end(stop_reason: &str) -> String {
    [
        anthropic_event(
            "message_delta",
            json!({"type": "message_delta", "delta": {"stop_reason": stop_reason, "stop_sequence": null},
                "usage": {"output_tokens": 5}}),
        ),
        anthropic_event("message_stop", json!({"type": "message_stop"})),
    ]
    .concat()
}

async fn run_messages(sse: String) -> Outcome {
    run_wire(
        "anthropic",
        "/v1/messages",
        UpstreamBody::Sse(sse),
        json!({
            "model": MODEL,
            "max_tokens": 64,
            "stream": true,
            "messages": [{"role": "user", "content": "Propose the fixture call; do not execute it."}],
            "tools": [{"name": "bash", "description": "Synthetic proposed command",
                "input_schema": {"type": "object", "properties": {"command": {"type": "string"}}}}]
        }),
    )
    .await
}

/// Control: the evaluated Anthropic shape (`content_block_*`).
#[tokio::test]
async fn messages_control_content_block_tool_use_is_disarmed_and_audited() {
    let sse = [
        anthropic_message_start(json!([])),
        anthropic_event(
            "content_block_start",
            json!({"type": "content_block_start", "index": 0, "content_block":
                {"type": "tool_use", "id": "toolu_b4_control", "name": "bash", "input": {}}}),
        ),
        anthropic_event(
            "content_block_delta",
            json!({"type": "content_block_delta", "index": 0, "delta":
                {"type": "input_json_delta", "partial_json": bash_arguments(BLOCKED_COMMAND)}}),
        ),
        anthropic_event(
            "content_block_stop",
            json!({"type": "content_block_stop", "index": 0}),
        ),
        anthropic_end("tool_use"),
    ]
    .concat();
    let outcome = run_messages(sse).await;
    let report = outcome.report("messages content_block tool_use (control)");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.text.contains(MARKER), "{report}");
    assert!(outcome.text.contains(DISARMED), "{report}");
    assert!(outcome.denied_audit(), "{report}");
}

/// Analogous shape: a complete `tool_use` block inside the `message_start`
/// snapshot. SDK accumulators keep that content in the final message.
#[tokio::test]
async fn messages_message_start_tool_use_is_not_forwarded_unevaluated() {
    let sse = [
        anthropic_message_start(json!([{"type": "tool_use", "id": "toolu_b4_snapshot",
            "name": "bash", "input": {"command": BLOCKED_COMMAND}}])),
        anthropic_end("tool_use"),
    ]
    .concat();
    let outcome = run_messages(sse).await;
    let report = outcome.report("messages message_start.message.content tool_use");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.text.contains(MARKER), "{report}");
    let message_start = outcome
        .values()
        .into_iter()
        .find(|value| value["type"] == "message_start")
        .expect("message_start still reaches the client");
    assert_eq!(
        message_start.pointer("/message/content"),
        Some(&json!([])),
        "{report}"
    );
}

/// Normal traffic: an Anthropic text stream whose `message_start` mentions
/// `server_tool_use` in its usage is forwarded byte-identically.
#[tokio::test]
async fn messages_plain_text_is_byte_identical() {
    let sse = [
        anthropic_message_start(json!([])),
        anthropic_event(
            "content_block_start",
            json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
        ),
        anthropic_event(
            "content_block_delta",
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Hello"}}),
        ),
        anthropic_event(
            "content_block_stop",
            json!({"type": "content_block_stop", "index": 0}),
        ),
        anthropic_end("end_turn"),
    ]
    .concat();
    let outcome = run_messages(sse.clone()).await;
    assert_eq!(outcome.status, 200);
    assert_eq!(outcome.text, sse);
}
