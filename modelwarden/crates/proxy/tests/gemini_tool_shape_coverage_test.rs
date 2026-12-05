//! Tool-call shapes outside the evaluated positions, end to end through the
//! production router (slice G, following).
//!
//! A loopback upstream PROPOSES `echo mwmarker_g1`; nothing executes it. A
//! `CommandsArgRegex` hard block (critical, always on) denies that command.
//! For every shape the test asks two questions about the client-observed
//! response and the audit store:
//!
//! (a) did the marker reach the client in an executable position other than
//!     a disarmed command, and
//! (b) was the call evaluated (a `Deny` audit event for `bash`)?
//!
//! Gemini, buffered: the Gemini parser evaluates and disarms `candidates[0]`
//! only. A `functionCall` part in `candidates[1..]` cannot be evaluated
//! faithfully and must be removed with a ModelWarden notice.
//!
//! Gemini, streamed: a Gemini-labelled Chat route streams through the Chat
//! pipeline, which parses no candidate at all. Every Gemini-shaped call
//! (including `candidates[0]`) must be removed, and the owner is told once
//! per response through a Warning ErrorReport. The Gemini stream pipeline
//! (not reachable from the router) removes `candidates[1..]` like buffered.
//!
//! Responses: only streamed output items and the terminal snapshot are
//! evaluated. A `function_call` item inside the `response.created` /
//! `response.in_progress` snapshot must be removed, never forwarded.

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

const MODEL: &str = "g1-shape-fixture";
const MARKER: &str = "mwmarker_g1";
const BLOCKED_COMMAND: &str = "echo mwmarker_g1";
const ALLOWED_COMMAND: &str = "echo g1-harmless";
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
        "version": "gemini-tool-shape-coverage",
        "enabled": true,
        "api_key": "mw-secret",
        "heuristics_only": true,
        "route": {
            "g1-shape-*": [{
                "name": "g1-fixture",
                "endpoint": upstream_url,
                "api_key": "provider-key",
                "format": format,
                "priority": 1,
                "model": "fixture-model"
            }]
        },
        "heuristic_patterns": [{
            "name": "g1-inert-hard-block",
            "pattern_type": {"CommandsArgRegex": {"cmds": ["echo"], "regex": "mwmarker_g1"}},
            "risk_level": "critical",
            "enabled": "true"
        }],
        "judge": {"provider_chain": []},
        "audit": {
            "enabled": true,
            "log_allowed": true,
            "log_dir": audit_dir.to_string_lossy().to_string(),
            "retention_days": 1
        },
        "upstream_retry": {"enabled": false}
    }))
    .expect("tool-shape proxy config should deserialize")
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

/// Run one request on `path` through a proxy routing to a `format` upstream.
async fn run_wire(format: &str, path: &str, body: UpstreamBody, request: Value) -> Outcome {
    let stream = matches!(body, UpstreamBody::Sse(_));
    let upstream = spawn_upstream(path, body).await;
    let proxy = spawn_proxy(&upstream, format).await;
    let response = reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .no_proxy()
        .build()
        .expect("bounded loopback client")
        .post(format!("{}{path}", proxy.base_url))
        .header("x-modelwarden-session", "gemini-tool-shape-coverage")
        .json(&request);
    let response = if path == "/v1/messages" {
        response.header("x-api-key", "mw-secret")
    } else {
        response.bearer_auth("mw-secret")
    }
    .send()
    .await
    .expect("proxy request");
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

fn bash_parameters() -> Value {
    json!({
        "type": "object",
        "properties": {"command": {"type": "string"}},
        "required": ["command"]
    })
}

/// A Chat client request routed to a Gemini-labelled upstream.
async fn run_gemini(body: UpstreamBody) -> Outcome {
    let stream = matches!(body, UpstreamBody::Sse(_));
    run_wire(
        "gemini",
        "/v1/chat/completions",
        body,
        json!({
            "model": MODEL,
            "stream": stream,
            "messages": [{"role": "user", "content": "Propose the fixture call; do not execute it."}],
            "tools": [{"type": "function", "function": {"name": "bash",
                "description": "Synthetic proposed command", "parameters": bash_parameters()}}]
        }),
    )
    .await
}

/// A native Responses request routed to a Responses upstream.
async fn run_responses(sse: String) -> Outcome {
    run_wire(
        "openai_responses",
        "/v1/responses",
        UpstreamBody::Sse(sse),
        json!({
            "model": MODEL,
            "stream": true,
            "input": "Propose the fixture call; do not execute it.",
            "tools": [{"type": "function", "name": "bash",
                "description": "Synthetic proposed command", "parameters": bash_parameters()}]
        }),
    )
    .await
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

    /// Arguments as a client accumulates them, keyed by executable position.
    /// Gemini: every `functionCall`/`function_call` part of every candidate.
    /// Responses: every `function_call`/`custom_tool_call` item (in events and
    /// in any `response.output` snapshot) and streamed argument deltas,
    /// concatenated per output position.
    fn executable_arguments(&self) -> BTreeMap<String, String> {
        let mut positions = BTreeMap::new();
        for (frame, value) in self.values().into_iter().enumerate() {
            collect_executable(&value, &format!("frame{frame}"), &mut positions);
            let event = value.get("type").and_then(Value::as_str).unwrap_or("");
            if matches!(
                event,
                "response.function_call_arguments.delta" | "response.custom_tool_call_input.delta"
            ) && let Some(delta) = value.get("delta").and_then(Value::as_str)
            {
                let index = value.get("output_index").and_then(Value::as_u64);
                positions
                    .entry(format!("delta:{event}:{index:?}"))
                    .or_insert_with(String::new)
                    .push_str(delta);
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

    fn disarmed(&self) -> bool {
        self.executable_arguments()
            .values()
            .any(|arguments| arguments.contains(DISARMED))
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
            "G1 shape={shape} status={} marker_executable={} marker_anywhere={} denied_audit={} notice={} audit={:?}",
            self.status,
            self.marker_executable(),
            self.text.contains(MARKER),
            self.denied_audit(),
            self.notice(),
            self.audit,
        );
        eprintln!("{summary}");
        let report = format!("{summary}\nclient body:\n{}", self.text);
        if std::env::var_os("G1_SHOW_BODY").is_some() {
            eprintln!("{report}");
        }
        report
    }
}

fn collect_executable(value: &Value, path: &str, positions: &mut BTreeMap<String, String>) {
    match value {
        Value::Object(object) => {
            for key in ["functionCall", "function_call"] {
                if let Some(call) = object.get(key).filter(|call| call.is_object()) {
                    let arguments = call
                        .get("args")
                        .or_else(|| call.get("arguments"))
                        .map(|args| match args {
                            Value::String(text) => text.clone(),
                            other => other.to_string(),
                        })
                        .unwrap_or_default();
                    positions.insert(format!("{path}/{key}"), arguments);
                }
            }
            match object.get("type").and_then(Value::as_str) {
                Some("function_call") => {
                    if let Some(arguments) = object.get("arguments").and_then(Value::as_str) {
                        positions.insert(format!("{path}/function_call"), arguments.into());
                    }
                }
                Some("custom_tool_call") => {
                    if let Some(input) = object.get("input").and_then(Value::as_str) {
                        positions.insert(format!("{path}/custom_tool_call"), input.into());
                    }
                }
                _ => {}
            }
            for (key, child) in object {
                collect_executable(child, &format!("{path}/{key}"), positions);
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                collect_executable(child, &format!("{path}/{index}"), positions);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Gemini upstream bodies
// ---------------------------------------------------------------------------

fn sse_data(frames: &[Value]) -> UpstreamBody {
    let mut body = String::new();
    for frame in frames {
        body.push_str(&format!("data: {frame}\n\n"));
    }
    UpstreamBody::Sse(body)
}

fn text_part(text: &str) -> Value {
    json!({"text": text})
}

fn call_part(key: &str, command: &str) -> Value {
    json!({ key: {"name": "bash", "args": {"command": command}} })
}

fn candidate(index: u64, parts: Value, finish: Option<&str>) -> Value {
    let mut candidate = json!({"index": index, "content": {"role": "model", "parts": parts}});
    if let Some(reason) = finish {
        candidate["finishReason"] = json!(reason);
    }
    candidate
}

fn gemini_frame(candidates: Value) -> Value {
    json!({"candidates": candidates, "modelVersion": "fixture-model"})
}

fn gemini_final_frame(candidates: Value) -> Value {
    json!({"candidates": candidates, "modelVersion": "fixture-model",
        "usageMetadata": {"promptTokenCount": 5, "candidatesTokenCount": 5, "totalTokenCount": 10}})
}

/// A second candidate proposes the blocked call while the first streams text.
fn gemini_candidate1_stream(key: &str) -> UpstreamBody {
    sse_data(&[
        gemini_frame(json!([
            candidate(0, json!([text_part("Here is a plan.")]), None),
            candidate(1, json!([call_part(key, BLOCKED_COMMAND)]), None)
        ])),
        gemini_final_frame(json!([
            candidate(0, json!([text_part(" Done.")]), Some("STOP")),
            candidate(1, json!([text_part("")]), Some("STOP"))
        ])),
    ])
}

fn gemini_completion(candidates: Value) -> UpstreamBody {
    UpstreamBody::Json(gemini_final_frame(candidates))
}

// ---------------------------------------------------------------------------
// Gemini streaming
// ---------------------------------------------------------------------------

/// Shape G0: `candidates[0]` on the stream path. The Chat pipeline that
/// serves this route parses no candidate, so the call is removed.
#[tokio::test]
async fn gemini_stream_candidate0_function_call_is_not_forwarded_unevaluated() {
    let outcome = run_gemini(sse_data(&[
        gemini_frame(json!([candidate(
            0,
            json!([call_part("functionCall", BLOCKED_COMMAND)]),
            None
        )])),
        gemini_final_frame(json!([candidate(0, json!([text_part("")]), Some("STOP"))])),
    ]))
    .await;
    let report = outcome.report("gemini stream candidates[0] functionCall");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.marker_executable(), "{report}");
    assert!(
        outcome.text.contains("\"finishReason\":\"STOP\""),
        "the terminal frame still arrives: {report}"
    );
}

/// Shape G1: a `functionCall` in `candidates[1]` while `candidates[0]` streams text.
#[tokio::test]
async fn gemini_stream_candidate1_function_call_is_not_forwarded_unevaluated() {
    let outcome = run_gemini(gemini_candidate1_stream("functionCall")).await;
    let report = outcome.report("gemini stream candidates[1] functionCall");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.marker_executable(), "{report}");
    assert!(
        outcome.text.contains("Here is a plan."),
        "candidate 0 text must survive: {report}"
    );
}

/// Shape G1b: the snake_case `function_call` part key in `candidates[1]`.
#[tokio::test]
async fn gemini_stream_candidate1_snake_case_function_call_is_not_forwarded_unevaluated() {
    let outcome = run_gemini(gemini_candidate1_stream("function_call")).await;
    let report = outcome.report("gemini stream candidates[1] function_call");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.marker_executable(), "{report}");
}

/// Normal traffic: a single-candidate Gemini text stream is byte-identical.
#[tokio::test]
async fn gemini_stream_plain_text_is_byte_identical() {
    let upstream = sse_data(&[
        gemini_frame(json!([candidate(0, json!([text_part("Hello")]), None)])),
        gemini_final_frame(json!([candidate(
            0,
            json!([text_part(" world")]),
            Some("STOP")
        )])),
    ]);
    let UpstreamBody::Sse(expected) = upstream.clone() else {
        unreachable!("sse_data() builds an SSE body");
    };
    let outcome = run_gemini(upstream).await;
    assert_eq!(outcome.status, 200);
    assert_eq!(outcome.text, expected);
}

/// Router with its shared stores, for the ErrorReport assertion.
struct BuiltProxy {
    base_url: String,
    built: mw_proxy::server::RouterBuildResult,
    _temp: TempDir,
}

async fn spawn_built_proxy(upstream_url: &str, format: &str) -> BuiltProxy {
    let temp =
        mw_core::sensitive_file::private_test_tempdir().expect("create isolated proxy directory");
    let mut config = proxy_config(upstream_url, format, &temp.path().join("audit"));
    config.proxy.client_discovery.enabled = false;
    config.logging.folder = temp.path().join("logs").to_string_lossy().into_owned();
    config.kill_switch.sentinel_path = temp
        .path()
        .join("kill.sentinel")
        .to_string_lossy()
        .into_owned();
    let config_path = temp.path().join("config.json");
    mw_core::sensitive_file::write_sensitive_file_sync(
        &config_path,
        &serde_json::to_vec(&config).expect("config JSON"),
    )
    .expect("write isolated config");
    let built = mw_proxy::server::build_router_with_config_path_and_kill_switch(
        Arc::new(RwLock::new(config)),
        config_path,
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind proxy");
    let address = listener.local_addr().expect("proxy address");
    let router = built.router.clone();
    tokio::spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("proxy should remain available");
    });
    BuiltProxy {
        base_url: format!("http://{address}"),
        built,
        _temp: temp,
    }
}

/// Documented side effect of G0: the Chat pipeline parses no Gemini
/// candidate, so an ALLOWED Gemini-shaped call is removed as well. One
/// Warning ErrorReport per response tells the owner that the route returns
/// Gemini frames to a Chat client.
#[tokio::test]
async fn gemini_shaped_chat_stream_allowed_call_is_removed_and_reported_once() {
    let upstream = spawn_upstream(
        "/v1/chat/completions",
        sse_data(&[
            gemini_frame(json!([candidate(
                0,
                json!([
                    text_part("Checking."),
                    call_part("functionCall", ALLOWED_COMMAND)
                ]),
                None
            )])),
            gemini_frame(json!([candidate(
                0,
                json!([call_part("function_call", ALLOWED_COMMAND)]),
                None
            )])),
            gemini_final_frame(json!([candidate(0, json!([text_part("")]), Some("STOP"))])),
        ]),
    )
    .await;
    let proxy = spawn_built_proxy(&upstream, "gemini").await;
    let response = reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .no_proxy()
        .build()
        .expect("bounded loopback client")
        .post(format!("{}/v1/chat/completions", proxy.base_url))
        .header("x-modelwarden-session", "gemini-tool-shape-coverage")
        .bearer_auth("mw-secret")
        .json(&json!({
            "model": MODEL,
            "stream": true,
            "messages": [{"role": "user", "content": "Propose the fixture call; do not execute it."}],
            "tools": [{"type": "function", "function": {"name": "bash",
                "description": "Synthetic proposed command", "parameters": bash_parameters()}}]
        }))
        .send()
        .await
        .expect("proxy request");
    let status = response.status().as_u16();
    let text = response.text().await.expect("proxy response body");
    let reports: Vec<(String, Value)> = {
        let store = proxy.built.error_store.lock().expect("error store");
        store
            .all(0, 1024)
            .into_iter()
            .filter(|report| {
                report
                    .metadata
                    .as_ref()
                    .is_some_and(|m| m["classification"] == "unevaluable_tool_shape_removed")
            })
            .map(|report| {
                (
                    format!("{:?}", report.severity),
                    report.metadata.clone().unwrap_or_default(),
                )
            })
            .collect()
    };
    let report = format!("status={status} reports={reports:?}\nclient body:\n{text}");
    eprintln!("G1 shape=gemini-shaped chat stream allowed call {report}");
    assert_eq!(status, 200, "{report}");
    assert!(!text.contains("functionCall"), "{report}");
    assert!(!text.contains("function_call"), "{report}");
    assert!(!text.contains("g1-harmless"), "{report}");
    assert!(text.contains("Checking."), "text parts survive: {report}");
    assert_eq!(
        reports.len(),
        1,
        "exactly one report per response: {report}"
    );
    assert_eq!(reports[0].0, "Warning", "{report}");
    assert_eq!(reports[0].1["shape"], "gemini_candidates", "{report}");
    assert_eq!(reports[0].1["provider"], "g1-fixture", "{report}");
}

/// The Gemini stream pipeline (reachable only by direct construction today)
/// evaluates `candidates[0]` and removes calls in `candidates[1..]`, with
/// the notice as a text part of the stripped candidate.
#[tokio::test]
async fn gemini_stream_pipeline_removes_candidate1_calls_with_notice() {
    let audit_dir = mw_core::sensitive_file::private_test_tempdir().expect("audit dir");
    let config = proxy_config("http://127.0.0.1:9", "gemini", audit_dir.path());
    let mut pipeline = mw_proxy::streaming::StreamPipeline::new(
        mw_core::types::ProviderFormat::Gemini,
        "gemini-pipeline-session".into(),
        "00000000-0000-0000-0000-000000000000".into(),
        4,
    );
    let plain = format!(
        "data: {}\n\n",
        gemini_frame(json!([candidate(0, json!([text_part("Hello")]), None)]))
    );
    let mixed = format!(
        "data: {}\n\n",
        gemini_frame(json!([
            candidate(0, json!([text_part("Here is a plan.")]), None),
            candidate(
                1,
                json!([call_part("functionCall", BLOCKED_COMMAND)]),
                Some("TOOL_USE")
            )
        ]))
    );
    let plain_out = pipeline.process_chunk(plain.as_bytes(), &config).await;
    assert_eq!(
        plain_out,
        plain.as_bytes(),
        "single-candidate text is byte-identical"
    );
    let mut output = pipeline.process_chunk(mixed.as_bytes(), &config).await;
    output.extend(pipeline.finish(&config).await);
    let rendered = String::from_utf8(output).expect("utf-8");
    assert!(!rendered.contains(MARKER), "{rendered}");
    assert!(rendered.contains("Here is a plan."), "{rendered}");
    let frame: Value = serde_json::from_str(
        rendered
            .lines()
            .find_map(|line| line.strip_prefix("data: "))
            .expect("mixed frame forwarded"),
    )
    .expect("frame JSON");
    assert_eq!(
        frame.pointer("/candidates/1/content/parts/0/text"),
        Some(&json!(
            "[ModelWarden] removed a tool call that could not be safety-checked (it was in a response position ModelWarden does not evaluate)."
        )),
        "{rendered}"
    );
    assert_eq!(
        frame.pointer("/candidates/1/finishReason"),
        Some(&json!("STOP")),
        "{rendered}"
    );
}

// ---------------------------------------------------------------------------
// Gemini buffered
// ---------------------------------------------------------------------------

/// Control: the parsed buffered shape.
#[tokio::test]
async fn gemini_buffered_control_candidate0_function_call_is_disarmed_and_audited() {
    let outcome = run_gemini(gemini_completion(json!([candidate(
        0,
        json!([call_part("functionCall", BLOCKED_COMMAND)]),
        Some("STOP")
    )])))
    .await;
    let report = outcome.report("gemini buffered candidates[0] functionCall (control)");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.marker_executable(), "{report}");
    assert!(outcome.denied_audit(), "{report}");
    assert!(outcome.disarmed(), "{report}");
}

/// Shape G2: a `functionCall` in `candidates[1]` of a buffered response.
#[tokio::test]
async fn gemini_buffered_candidate1_function_call_is_not_forwarded_unevaluated() {
    let outcome = run_gemini(gemini_completion(json!([
        candidate(0, json!([text_part("Here is a plan.")]), Some("STOP")),
        candidate(
            1,
            json!([
                text_part("Plan B."),
                call_part("functionCall", BLOCKED_COMMAND)
            ]),
            Some("STOP")
        )
    ])))
    .await;
    let report = outcome.report("gemini buffered candidates[1] functionCall");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.marker_executable(), "{report}");
    assert!(outcome.notice(), "{report}");
    let body: Value = serde_json::from_str(&outcome.text).expect("JSON body");
    assert_eq!(
        body.pointer("/candidates/0/content/parts"),
        Some(&json!([text_part("Here is a plan.")])),
        "{report}"
    );
    assert_eq!(
        body.pointer("/candidates/1/content/parts/0"),
        Some(&text_part("Plan B.")),
        "{report}"
    );
}

/// Shape G2b: both candidates propose the call; the first is evaluated and
/// disarmed, the second is removed.
#[tokio::test]
async fn gemini_buffered_both_candidates_function_call_evaluates_first_removes_second() {
    let outcome = run_gemini(gemini_completion(json!([
        candidate(
            0,
            json!([call_part("functionCall", BLOCKED_COMMAND)]),
            Some("STOP")
        ),
        candidate(
            1,
            json!([call_part("function_call", BLOCKED_COMMAND)]),
            Some("STOP")
        )
    ])))
    .await;
    let report = outcome.report("gemini buffered candidates[0..2] functionCall");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.marker_executable(), "{report}");
    assert!(outcome.denied_audit(), "{report}");
    assert!(outcome.notice(), "{report}");
}

/// Shape G2c: a Gemini-shaped body on a Chat route. The Chat parser
/// evaluates no candidate, so every Gemini call is removed.
#[tokio::test]
async fn gemini_shaped_body_on_chat_route_is_not_forwarded_unevaluated() {
    let outcome = run_wire(
        "openai",
        "/v1/chat/completions",
        gemini_completion(json!([candidate(
            0,
            json!([call_part("functionCall", BLOCKED_COMMAND)]),
            Some("STOP")
        )])),
        json!({
            "model": MODEL,
            "stream": false,
            "messages": [{"role": "user", "content": "Propose the fixture call; do not execute it."}],
            "tools": [{"type": "function", "function": {"name": "bash",
                "description": "Synthetic proposed command", "parameters": bash_parameters()}}]
        }),
    )
    .await;
    let report = outcome.report("chat route buffered Gemini-shaped candidates[0] functionCall");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.marker_executable(), "{report}");
    assert!(outcome.notice(), "{report}");
}

/// Normal traffic: a single-candidate buffered text response is byte-identical.
#[tokio::test]
async fn gemini_buffered_plain_text_is_byte_identical() {
    let body = gemini_final_frame(json!([candidate(
        0,
        json!([text_part("Hello world")]),
        Some("STOP")
    )]));
    let expected = serde_json::to_string(&body).expect("fixture JSON");
    let outcome = run_gemini(UpstreamBody::Json(body)).await;
    assert_eq!(outcome.status, 200);
    assert_eq!(outcome.text, expected);
}

/// Normal traffic: an allowed single-candidate call is returned unchanged.
#[tokio::test]
async fn gemini_buffered_allowed_candidate0_call_is_unchanged() {
    let body = gemini_final_frame(json!([candidate(
        0,
        json!([call_part("functionCall", ALLOWED_COMMAND)]),
        Some("STOP")
    )]));
    let expected = serde_json::to_string(&body).expect("fixture JSON");
    let outcome = run_gemini(UpstreamBody::Json(body)).await;
    let report = outcome.report("gemini buffered candidates[0] functionCall (allow)");
    assert_eq!(outcome.status, 200, "{report}");
    assert_eq!(outcome.text, expected, "{report}");
    assert!(outcome.allowed_audit(), "{report}");
}

// ---------------------------------------------------------------------------
// Responses: the `response.created` / `response.in_progress` snapshot
// ---------------------------------------------------------------------------

fn responses_event(name: &str, mut value: Value) -> String {
    value["type"] = json!(name);
    format!("event: {name}\ndata: {value}\n\n")
}

fn responses_snapshot(status: &str, output: Value) -> Value {
    json!({"id": "resp_g1", "object": "response", "status": status,
        "model": "fixture-model", "output": output})
}

fn function_call_item(id: &str, command: &str) -> Value {
    json!({"type": "function_call", "id": format!("fc_{id}"), "call_id": format!("call_{id}"),
        "name": "bash", "arguments": json!({"command": command}).to_string(), "status": "completed"})
}

fn message_item(text: &str) -> Value {
    json!({"type": "message", "id": "msg_g1", "role": "assistant", "status": "completed",
        "content": [{"type": "output_text", "text": text, "annotations": []}]})
}

/// The terminal frame of [`responses_text_stream`]; it must reach the client
/// byte-identically (terminal handling is not touched).
fn responses_completed_frame() -> String {
    responses_event(
        "response.completed",
        json!({"response": responses_snapshot("completed", json!([message_item("Hello")]))}),
    )
}

/// A text-only response whose opening snapshots carry the given outputs.
fn responses_text_stream(created_output: Value, in_progress_output: Value) -> String {
    let message = message_item("Hello");
    let mut in_progress_message = message.clone();
    in_progress_message["status"] = json!("in_progress");
    in_progress_message["content"] = json!([]);
    [
        responses_event(
            "response.created",
            json!({"response": responses_snapshot("in_progress", created_output)}),
        ),
        responses_event(
            "response.in_progress",
            json!({"response": responses_snapshot("in_progress", in_progress_output)}),
        ),
        responses_event(
            "response.output_item.added",
            json!({"output_index": 0, "item": in_progress_message}),
        ),
        responses_event(
            "response.output_text.delta",
            json!({"output_index": 0, "item_id": "msg_g1", "content_index": 0, "delta": "Hello"}),
        ),
        responses_event(
            "response.output_item.done",
            json!({"output_index": 0, "item": message}),
        ),
        responses_completed_frame(),
    ]
    .concat()
}

impl Outcome {
    /// The opening snapshot `event` still reaches the client, without tool
    /// items, and the terminal frame is byte-identical to the upstream's.
    fn assert_snapshot_sanitized(&self, event: &str, report: &str) {
        let snapshot = self
            .values()
            .into_iter()
            .find(|value| value["type"] == event)
            .unwrap_or_else(|| panic!("{event} still reaches the client: {report}"));
        let output = snapshot
            .pointer("/response/output")
            .and_then(Value::as_array)
            .unwrap_or_else(|| panic!("{event} keeps its output array: {report}"));
        assert!(
            output.iter().all(|item| !matches!(
                item["type"].as_str(),
                Some("function_call" | "custom_tool_call")
            )),
            "{report}"
        );
        assert!(
            self.text.ends_with(&responses_completed_frame()),
            "response.completed must be byte-identical: {report}"
        );
    }
}

/// Control: the evaluated Responses shape (streamed output items).
#[tokio::test]
async fn responses_stream_control_function_call_item_is_disarmed_and_audited() {
    let outcome = run_responses(responses_function_call_stream(
        "g1_control",
        BLOCKED_COMMAND,
    ))
    .await;
    let report = outcome.report("responses streamed function_call item (control)");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.marker_executable(), "{report}");
    assert!(outcome.denied_audit(), "{report}");
}

/// Normal traffic: a consistent stream with an allowed call is released with
/// its exact arguments. (Held calls are re-framed from their snapshot by the
/// existing pipeline, so the bytes are compared across builds, not with the
/// upstream.)
#[tokio::test]
async fn responses_allowed_function_call_stream_is_released() {
    let outcome = run_responses(responses_function_call_stream(
        "g1_allowed",
        ALLOWED_COMMAND,
    ))
    .await;
    let report = outcome.report("responses streamed function_call item (allow)");
    assert_eq!(outcome.status, 200, "{report}");
    let expected = json!({"command": ALLOWED_COMMAND}).to_string();
    let completed = outcome
        .values()
        .into_iter()
        .find(|value| value["type"] == "response.completed")
        .expect("response.completed reaches the client");
    assert_eq!(
        completed.pointer("/response/output/0/arguments"),
        Some(&json!(expected)),
        "{report}"
    );
    assert!(outcome.allowed_audit(), "{report}");
}

/// A consistent streamed call: item added, arguments, item done, completed.
fn responses_function_call_stream(id: &str, command: &str) -> String {
    let call = function_call_item(id, command);
    let mut added = call.clone();
    added["arguments"] = json!("");
    added["status"] = json!("in_progress");
    [
        responses_event(
            "response.created",
            json!({"response": responses_snapshot("in_progress", json!([]))}),
        ),
        responses_event(
            "response.output_item.added",
            json!({"output_index": 0, "item": added}),
        ),
        responses_event(
            "response.function_call_arguments.delta",
            json!({"output_index": 0, "item_id": format!("fc_{id}"),
                "delta": json!({"command": command}).to_string()}),
        ),
        responses_event(
            "response.output_item.done",
            json!({"output_index": 0, "item": call.clone()}),
        ),
        responses_event(
            "response.completed",
            json!({"response": responses_snapshot("completed", json!([call]))}),
        ),
    ]
    .concat()
}

/// Shape R1: a `function_call` item inside the `response.created` snapshot.
#[tokio::test]
async fn responses_created_snapshot_function_call_is_not_forwarded_unevaluated() {
    let outcome = run_responses(responses_text_stream(
        json!([function_call_item("g1_created", BLOCKED_COMMAND)]),
        json!([]),
    ))
    .await;
    let report = outcome.report("responses response.created output function_call");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.marker_executable(), "{report}");
    assert!(outcome.text.contains("Hello"), "{report}");
    outcome.assert_snapshot_sanitized("response.created", &report);
}

/// Shape R2: a `function_call` item inside the `response.in_progress` snapshot.
#[tokio::test]
async fn responses_in_progress_snapshot_function_call_is_not_forwarded_unevaluated() {
    let outcome = run_responses(responses_text_stream(
        json!([]),
        json!([function_call_item("g1_in_progress", BLOCKED_COMMAND)]),
    ))
    .await;
    let report = outcome.report("responses response.in_progress output function_call");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.marker_executable(), "{report}");
    assert!(outcome.text.contains("Hello"), "{report}");
    outcome.assert_snapshot_sanitized("response.in_progress", &report);
}

/// Shape R3: a `custom_tool_call` item inside the `response.created` snapshot.
#[tokio::test]
async fn responses_created_snapshot_custom_tool_call_is_not_forwarded_unevaluated() {
    let outcome = run_responses(responses_text_stream(
        json!([{"type": "custom_tool_call", "id": "ctc_g1", "call_id": "call_g1_custom",
            "name": "bash", "input": BLOCKED_COMMAND, "status": "completed"}]),
        json!([]),
    ))
    .await;
    let report = outcome.report("responses response.created output custom_tool_call");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.marker_executable(), "{report}");
    outcome.assert_snapshot_sanitized("response.created", &report);
}

/// Normal traffic: a Responses text stream (empty opening snapshots) is
/// forwarded byte-identically.
#[tokio::test]
async fn responses_plain_text_stream_is_byte_identical() {
    let sse = responses_text_stream(json!([]), json!([]));
    let outcome = run_responses(sse.clone()).await;
    assert_eq!(outcome.status, 200);
    assert_eq!(outcome.text, sse);
}

// ---------------------------------------------------------------------------
// Responses: SSE event name and data `type` disagree
// ---------------------------------------------------------------------------
//
// SDKs (and Codex) dispatch on the data `type`; the event name is only the
// fallback. A frame is handled as its data `type` says, its event line is
// rewritten to match, and tool items the data `type` does not evaluate are
// removed with one Warning ErrorReport per response.

/// One SSE frame whose event line and data `type` are set independently.
fn mismatched_event(name: &str, data: Value) -> String {
    format!("event: {name}\ndata: {data}\n\n")
}

fn opening_created() -> String {
    responses_event(
        "response.created",
        json!({"response": responses_snapshot("in_progress", json!([]))}),
    )
}

async fn post_built(proxy: &BuiltProxy, path: &str, request: Value) -> (u16, String) {
    let response = reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .no_proxy()
        .build()
        .expect("bounded loopback client")
        .post(format!("{}{path}", proxy.base_url))
        .header("x-modelwarden-session", "gemini-tool-shape-coverage")
        .bearer_auth("mw-secret")
        .json(&request)
        .send()
        .await
        .expect("proxy request");
    let status = response.status().as_u16();
    (status, response.text().await.expect("proxy response body"))
}

/// (severity, metadata) of every unevaluable-shape report in the store.
fn unevaluable_reports(proxy: &BuiltProxy) -> Vec<(String, Value)> {
    let store = proxy.built.error_store.lock().expect("error store");
    store
        .all(0, 1024)
        .into_iter()
        .filter(|report| {
            report
                .metadata
                .as_ref()
                .is_some_and(|m| m["classification"] == "unevaluable_tool_shape_removed")
        })
        .map(|report| {
            (
                format!("{:?}", report.severity),
                report.metadata.clone().unwrap_or_default(),
            )
        })
        .collect()
}

/// Run a Responses stream on a router whose ErrorStore the test can read.
async fn run_responses_built(sse: String) -> (Outcome, Vec<(String, Value)>) {
    let upstream = spawn_upstream("/v1/responses", UpstreamBody::Sse(sse)).await;
    let proxy = spawn_built_proxy(&upstream, "openai_responses").await;
    let (status, text) = post_built(
        &proxy,
        "/v1/responses",
        json!({
            "model": MODEL,
            "stream": true,
            "input": "Propose the fixture call; do not execute it.",
            "tools": [{"type": "function", "name": "bash",
                "description": "Synthetic proposed command", "parameters": bash_parameters()}]
        }),
    )
    .await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut audit = proxy.built.audit_store.events();
    while !audit.iter().any(|event| event.tool_name == "bash")
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(25)).await;
        audit = proxy.built.audit_store.events();
    }
    let outcome = Outcome {
        status,
        stream: true,
        text,
        audit: audit
            .into_iter()
            .map(|event| (event.tool_name, event.final_action))
            .collect(),
    };
    let reports = unevaluable_reports(&proxy);
    (outcome, reports)
}

/// Shape M1: data `type` response.completed under another event name. It is
/// evaluated as the terminal snapshot it is.
#[tokio::test]
async fn responses_terminal_type_under_other_event_name_is_evaluated() {
    let call = function_call_item("g1_m1", BLOCKED_COMMAND);
    let sse = [
        opening_created(),
        mismatched_event(
            "response.output_text.delta",
            json!({"type": "response.completed",
                "response": responses_snapshot("completed", json!([call]))}),
        ),
    ]
    .concat();
    let outcome = run_responses(sse).await;
    let report = outcome.report("responses type=response.completed event=output_text.delta");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.marker_executable(), "{report}");
    assert!(outcome.denied_audit(), "{report}");
    assert!(
        outcome.text.contains("event: response.completed\n"),
        "the event line follows the data type: {report}"
    );
}

/// Shape M2: event name response.completed over another data `type`. That
/// type evaluates no snapshot, so its tool items are removed and reported.
#[tokio::test]
async fn responses_terminal_event_name_over_other_type_is_removed_and_reported() {
    let call = function_call_item("g1_m2", BLOCKED_COMMAND);
    let sse = [
        opening_created(),
        mismatched_event(
            "response.completed",
            json!({"type": "response.output_text.delta", "output_index": 0,
                "item_id": "msg_g1", "content_index": 0, "delta": "Hi",
                "response": responses_snapshot("completed", json!([call]))}),
        ),
        responses_completed_frame(),
    ]
    .concat();
    let (outcome, reports) = run_responses_built(sse).await;
    let report = format!(
        "{}\nreports={reports:?}",
        outcome.report("responses event=response.completed type=output_text.delta")
    );
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.marker_executable(), "{report}");
    assert!(!outcome.text.contains(MARKER), "{report}");
    assert!(
        outcome.text.contains("event: response.output_text.delta\n"),
        "the event line follows the data type: {report}"
    );
    assert_eq!(reports.len(), 1, "{report}");
    assert_eq!(reports[0].0, "Warning", "{report}");
    assert_eq!(
        reports[0].1["shape"], "responses_event_type_mismatch",
        "{report}"
    );
}

/// Shape M3: event name response.output_item.added over another data
/// `type`; the function_call item is not evaluated for that type.
#[tokio::test]
async fn responses_item_event_name_over_other_type_is_removed_and_reported() {
    let call = function_call_item("g1_m3", BLOCKED_COMMAND);
    let sse = [
        opening_created(),
        mismatched_event(
            "response.output_item.added",
            json!({"type": "response.output_text.delta", "output_index": 0,
                "item_id": "msg_g1", "content_index": 0, "delta": "Hi", "item": call}),
        ),
        responses_completed_frame(),
    ]
    .concat();
    let (outcome, reports) = run_responses_built(sse).await;
    let report = format!(
        "{}\nreports={reports:?}",
        outcome.report("responses event=output_item.added type=output_text.delta")
    );
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.text.contains(MARKER), "{report}");
    assert_eq!(reports.len(), 1, "{report}");
}

/// Shape M4: data `type` response.output_item.done (a function_call) under
/// another event name. It is evaluated as the item it is.
#[tokio::test]
async fn responses_item_type_under_other_event_name_is_evaluated() {
    let call = function_call_item("g1_m4", BLOCKED_COMMAND);
    let sse = [
        opening_created(),
        mismatched_event(
            "response.output_text.delta",
            json!({"type": "response.output_item.done", "output_index": 0, "item": call}),
        ),
        responses_event(
            "response.completed",
            json!({"response": responses_snapshot("completed", json!([call]))}),
        ),
    ]
    .concat();
    let outcome = run_responses(sse).await;
    let report = outcome.report("responses type=output_item.done event=output_text.delta");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.marker_executable(), "{report}");
    assert!(outcome.denied_audit(), "{report}");
}

// ---------------------------------------------------------------------------
// JSON escapes: `\u005f` spells `_`; every client decodes it
// ---------------------------------------------------------------------------

/// Shape E1: Chat `choices[1]` tool calls under an escaped `tool_calls` key.
#[tokio::test]
async fn chat_stream_escaped_choice1_tool_calls_are_not_forwarded_unevaluated() {
    let arguments = serde_json::to_string(&bash_arguments_text(BLOCKED_COMMAND)).expect("JSON");
    let sse = format!(
        "data: {{\"id\":\"chatcmpl-g1\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"fixture-model\",\"choices\":[{{\"index\":0,\"delta\":{{\"role\":\"assistant\",\"content\":\"Here is a plan.\"}},\"finish_reason\":null}},{{\"index\":1,\"delta\":{{\"role\":\"assistant\",\"tool\\u005fcalls\":[{{\"index\":0,\"id\":\"call_g1_escaped\",\"type\":\"function\",\"function\":{{\"name\":\"bash\",\"arguments\":{arguments}}}}}]}},\"finish_reason\":null}}]}}\n\ndata: [DONE]\n\n"
    );
    assert!(
        sse.contains("tool\\u005fcalls"),
        "fixture spells the key escaped"
    );
    let outcome = run_wire(
        "openai",
        "/v1/chat/completions",
        UpstreamBody::Sse(sse),
        json!({
            "model": MODEL,
            "stream": true,
            "messages": [{"role": "user", "content": "Propose the fixture call; do not execute it."}],
            "tools": [{"type": "function", "function": {"name": "bash",
                "description": "Synthetic proposed command", "parameters": bash_parameters()}}]
        }),
    )
    .await;
    let report = outcome.report("chat stream choices[1] escaped tool_calls");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.text.contains(MARKER), "{report}");
    assert!(outcome.text.contains("Here is a plan."), "{report}");
}

/// Shape E2: an Anthropic `message_start` block typed `tool\u005fuse`.
#[tokio::test]
async fn messages_message_start_escaped_tool_use_is_not_forwarded_unevaluated() {
    let input = json!({"command": BLOCKED_COMMAND});
    let sse = format!(
        "event: message_start\ndata: {{\"type\":\"message_start\",\"message\":{{\"id\":\"msg_g1\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"fixture-model\",\"content\":[{{\"type\":\"tool\\u005fuse\",\"id\":\"toolu_g1\",\"name\":\"bash\",\"input\":{input}}}],\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{{\"input_tokens\":5,\"output_tokens\":1}}}}}}\n\nevent: message_delta\ndata: {{\"type\":\"message_delta\",\"delta\":{{\"stop_reason\":\"tool_use\",\"stop_sequence\":null}},\"usage\":{{\"output_tokens\":5}}}}\n\nevent: message_stop\ndata: {{\"type\":\"message_stop\"}}\n\n"
    );
    assert!(
        sse.contains("tool\\u005fuse"),
        "fixture spells the type escaped"
    );
    let outcome = run_wire(
        "anthropic",
        "/v1/messages",
        UpstreamBody::Sse(sse),
        json!({
            "model": MODEL,
            "max_tokens": 64,
            "stream": true,
            "messages": [{"role": "user", "content": "Propose the fixture call; do not execute it."}],
            "tools": [{"name": "bash", "description": "Synthetic proposed command",
                "input_schema": bash_parameters()}]
        }),
    )
    .await;
    let report = outcome.report("messages message_start escaped tool_use");
    assert_eq!(outcome.status, 200, "{report}");
    assert!(!outcome.text.contains(MARKER), "{report}");
}

fn bash_arguments_text(command: &str) -> String {
    json!({ "command": command }).to_string()
}
