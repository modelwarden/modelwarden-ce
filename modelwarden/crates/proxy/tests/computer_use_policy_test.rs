//! Computer-use action policy for OpenAI `computer_call` items end to end
//! through the production router (plan `builtin-action-items-and-computer-use`
//! r4 §8, §13, slice S3a).
//!
//! A loopback Responses upstream PROPOSES computer actions; nothing executes
//! them. Every typed text is a harmless echo marker. The hard block is a
//! `CommandsArgRegex` on `echo mwmarker_bi`; a judge fixture answers `deny`
//! where a Flag must become visible.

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
use mw_core::types::AuditEvent;
use mw_proxy::server::build_router_with_audit_store;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::RwLock;

const MODEL: &str = "cu-policy-fixture";
const SESSION: &str = "computer-use-session";
const MARKER: &str = "mwmarker_bi";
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

async fn spawn_upstream(body: UpstreamBody) -> String {
    spawn_upstream_at("/v1/responses", body).await
}

async fn spawn_upstream_at(path: &str, body: UpstreamBody) -> String {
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

/// A judge that answers every request with `action`.
async fn spawn_judge(action: &'static str) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback judge");
    let address = listener.local_addr().expect("judge address");
    let app = Router::new().route(
        "/v1/chat/completions",
        post(move || async move {
            Json(json!({"choices": [{"message": {"content": json!({
                "action": action, "confidence": 0.9, "risk_level": "high",
                "reasoning": "fixture judge", "concerns": [], "suggestions": [],
                "tier": "llm", "judge_model": "fixture-judge"
            }).to_string()}}]}))
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("loopback judge should remain available");
    });
    format!("http://{address}/v1/chat/completions")
}

/// Overrides wiring a judge that denies, so a Flag becomes a visible refusal.
async fn denying_judge() -> Value {
    let judge = spawn_judge("deny").await;
    json!({
        "heuristics_only": false,
        "judge": {"provider_chain": [{"model": "judge-model", "endpoint": judge,
            "api_key": "judge-key"}], "timeout_ms": 5000, "max_retries": 0}
    })
}

fn merge(base: &mut Value, patch: Value) {
    match (base, patch) {
        (Value::Object(base), Value::Object(patch)) => {
            for (key, value) in patch {
                merge(base.entry(key).or_insert(Value::Null), value);
            }
        }
        (base, patch) => *base = patch,
    }
}

fn proxy_config_for(
    upstream_url: &str,
    format: &str,
    audit_dir: &TempDir,
    overrides: Value,
) -> Value {
    let mut config = json!({
        "version": "computer-use",
        "enabled": true,
        "api_key": "mw-secret",
        "heuristics_only": true,
        "route": {
            "cu-*": [{
                "name": "responses-fixture",
                "endpoint": upstream_url,
                "api_key": "provider-key",
                "format": format,
                "priority": 1,
                "model": "fixture-model"
            }]
        },
        "heuristic_patterns": [{
            "name": "cu-inert-hard-block",
            "pattern_type": {"CommandsArgRegex": {"cmds": ["echo"], "regex": MARKER}},
            "risk_level": "critical",
            "enabled": "true"
        }],
        "judge": {"provider_chain": []},
        "audit": {
            "enabled": true,
            "log_allowed": true,
            "log_dir": audit_dir.path().to_string_lossy().to_string(),
            "retention_days": 1
        },
        "upstream_retry": {"enabled": false}
    });
    merge(&mut config, overrides);
    config
}

struct Proxy {
    base_url: String,
    audit_store: Arc<InMemoryAuditStore>,
    _audit_dir: TempDir,
}

async fn spawn_proxy(upstream_url: &str, overrides: Value) -> Proxy {
    spawn_proxy_for(upstream_url, "openai_responses", overrides).await
}

async fn spawn_proxy_for(upstream_url: &str, format: &str, overrides: Value) -> Proxy {
    let audit_store = Arc::new(InMemoryAuditStore::new(256));
    let audit_dir = mw_core::sensitive_file::private_test_tempdir()
        .expect("create isolated proxy audit directory");
    let config = serde_json::from_value(proxy_config_for(
        upstream_url,
        format,
        &audit_dir,
        overrides,
    ))
    .expect("computer-use proxy config should deserialize");
    let router = build_router_with_audit_store(Arc::new(RwLock::new(config)), audit_store.clone());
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

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .no_proxy()
        .build()
        .expect("bounded loopback client")
}

/// Wait until the audit store stops growing.
async fn settled_audit(store: &InMemoryAuditStore) -> Vec<AuditEvent> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut seen = store.events().len();
    let mut stable_since = tokio::time::Instant::now();
    loop {
        tokio::time::sleep(Duration::from_millis(25)).await;
        let now = store.events().len();
        if now != seen {
            seen = now;
            stable_since = tokio::time::Instant::now();
        }
        let window = if seen > 0 { 150 } else { 500 };
        if stable_since.elapsed() >= Duration::from_millis(window)
            || tokio::time::Instant::now() >= deadline
        {
            return store.events();
        }
    }
}

/// How the client request is shaped.
#[derive(Clone)]
struct Request {
    /// The Responses `input` (a string, or history items).
    input: Value,
    /// The explicit session header, when any.
    session: Option<&'static str>,
    /// A `previous_response_id` (stateful history).
    previous_response_id: Option<&'static str>,
}

impl Default for Request {
    fn default() -> Self {
        Self {
            input: json!("Propose the next computer action; do not execute it."),
            session: Some(SESSION),
            previous_response_id: None,
        }
    }
}

struct Outcome {
    stream: bool,
    status: u16,
    text: String,
    audit: Vec<AuditEvent>,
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

    /// Every item a client could read: item frames and terminal snapshots
    /// (streaming), the output list (buffered).
    fn items(&self) -> Vec<Value> {
        let mut items = Vec::new();
        for value in self.values() {
            if let Some(item) = value.get("item") {
                items.push(item.clone());
            }
            for pointer in ["/response/output", "/output"] {
                if let Some(output) = value.pointer(pointer).and_then(Value::as_array) {
                    items.extend(output.iter().cloned());
                }
            }
        }
        items
    }

    /// The `computer_call` items the client ends up with (done items or the
    /// buffered output).
    fn computer_calls(&self) -> Vec<Value> {
        let items = if self.stream {
            self.values()
                .into_iter()
                .filter(|value| value["type"] == "response.output_item.done")
                .map(|value| value["item"].clone())
                .collect::<Vec<_>>()
        } else {
            self.values()[0]["output"]
                .as_array()
                .cloned()
                .unwrap_or_default()
        };
        items
            .into_iter()
            .filter(|item| item["type"] == "computer_call")
            .collect()
    }

    /// The client received `item`'s action as proposed, anywhere.
    fn reaches_client(&self, item: &Value) -> bool {
        self.items()
            .iter()
            .any(|seen| seen["type"] == "computer_call" && seen["action"] == item["action"])
    }

    /// The item was replaced by its inert form: same type and ids, a
    /// screenshot action.
    fn disarmed(&self, item: &Value) -> bool {
        let calls = self.computer_calls();
        calls.len() == 1
            && calls[0]["call_id"] == item["call_id"]
            && calls[0]["id"] == item["id"]
            && calls[0]["action"] == json!({"type": "screenshot"})
            && !self.reaches_client(item)
    }

    fn rows(&self) -> Vec<&AuditEvent> {
        self.audit
            .iter()
            .filter(|event| event.tool_name == "computer_call")
            .collect()
    }

    fn report(&self, case: &str) -> String {
        let audit = self
            .audit
            .iter()
            .map(|event| {
                format!(
                    "{} {} {} {:?} judge={}",
                    event.tool_name,
                    event.heuristic_result,
                    event.final_action,
                    event.enforced_outcome,
                    event.judge_result.is_some()
                )
            })
            .collect::<Vec<_>>();
        format!(
            "{case} ({}): status={} audit={audit:?}\n{}",
            if self.stream { "stream" } else { "buffered" },
            self.status,
            self.text
        )
    }
}

fn event(name: &str, mut value: Value) -> String {
    value["type"] = json!(name);
    format!("event: {name}\ndata: {value}\n\n")
}

fn snapshot(status: &str, output: Value) -> Value {
    json!({"id": "resp_cu", "object": "response", "status": status,
        "model": "fixture-model", "output": output})
}

fn stream_of(items: &[Value]) -> String {
    let mut frames = vec![event(
        "response.created",
        json!({"response": snapshot("in_progress", json!([]))}),
    )];
    for (index, item) in items.iter().enumerate() {
        let mut opening = item.clone();
        opening["status"] = json!("in_progress");
        frames.push(event(
            "response.output_item.added",
            json!({"output_index": index, "item": opening}),
        ));
        frames.push(event(
            "response.output_item.done",
            json!({"output_index": index, "item": item}),
        ));
    }
    frames.push(event(
        "response.completed",
        json!({"response": snapshot("completed", json!(items))}),
    ));
    frames.concat()
}

fn computer_call(call_id: &str, action: Value) -> Value {
    json!({"type": "computer_call", "id": format!("cu_{call_id}"), "call_id": call_id,
        "status": "completed", "action": action, "pending_safety_checks": []})
}

async fn run_once(stream: bool, items: &[Value], overrides: Value, request: &Request) -> Outcome {
    let upstream = spawn_upstream(if stream {
        UpstreamBody::Sse(stream_of(items))
    } else {
        UpstreamBody::Json(snapshot("completed", json!(items)))
    })
    .await;
    let proxy = spawn_proxy(&upstream, overrides).await;
    let mut body = json!({
        "model": MODEL,
        "stream": stream,
        "input": request.input,
        "tools": [{"type": "computer_use_preview", "display_width": 1024,
            "display_height": 768, "environment": "linux"}],
        "truncation": "auto"
    });
    if let Some(previous) = request.previous_response_id {
        body["previous_response_id"] = json!(previous);
    }
    let mut builder = client()
        .post(format!("{}/v1/responses", proxy.base_url))
        .bearer_auth("mw-secret");
    if let Some(session) = request.session {
        builder = builder.header("x-modelwarden-session", session);
    }
    let response = builder.json(&body).send().await.expect("proxy request");
    let status = response.status().as_u16();
    let text = response.text().await.expect("proxy response body");
    let audit = settled_audit(&proxy.audit_store).await;
    Outcome {
        stream,
        status,
        text,
        audit,
    }
}

/// The same item as a streaming and as a buffered response.
async fn both(item: &Value, overrides: Value, request: &Request) -> [Outcome; 2] {
    both_items(std::slice::from_ref(item), overrides, request).await
}

/// Several items in one response, streamed and buffered.
async fn both_items(items: &[Value], overrides: Value, request: &Request) -> [Outcome; 2] {
    [
        run_once(true, items, overrides.clone(), request).await,
        run_once(false, items, overrides, request).await,
    ]
}

/// Earlier agent turns: computer actions the client already executed, each
/// answered by a screenshot output.
fn history(actions: &[Value]) -> Value {
    let mut input = vec![json!({"role": "user", "content": "Fill in the form."})];
    for (position, action) in actions.iter().enumerate() {
        let call_id = format!("call_prev_{position}");
        input.push(
            json!({"type": "computer_call", "id": format!("cu_prev_{position}"),
            "call_id": call_id, "status": "completed", "action": action,
            "pending_safety_checks": []}),
        );
        input.push(json!({"type": "computer_call_output", "call_id": call_id,
            "output": {"type": "computer_screenshot", "image_url": "data:image/png;base64,AAAA"}}));
    }
    Value::Array(input)
}

fn heuristic_results(outcome: &Outcome) -> String {
    outcome
        .rows()
        .iter()
        .map(|row| row.heuristic_result.clone())
        .collect::<Vec<_>>()
        .join(" | ")
}

// ---------------------------------------------------------------------------
// middle (the default)
// ---------------------------------------------------------------------------

/// §8 middle: passive and pointer actions are allowed and reach the client
/// as evaluated, with one audit row each.
#[tokio::test]
async fn passive_and_pointer_actions_are_delivered_in_middle() {
    for action in [
        json!({"type": "screenshot"}),
        json!({"type": "wait"}),
        json!({"type": "move", "x": 10, "y": 20}),
        json!({"type": "scroll", "x": 10, "y": 20, "scroll_x": 0, "scroll_y": 300}),
        json!({"type": "click", "x": 10, "y": 20, "button": "left"}),
        json!({"type": "double_click", "x": 10, "y": 20}),
        json!({"type": "drag", "path": [{"x": 1, "y": 2}, {"x": 3, "y": 4}]}),
    ] {
        let item = computer_call("call_ok", action);
        for outcome in both(&item, json!({}), &Request::default()).await {
            let report = outcome.report("middle passive/pointer");
            assert_eq!(outcome.status, 200, "{report}");
            assert_eq!(outcome.computer_calls().len(), 1, "{report}");
            assert_eq!(
                outcome.computer_calls()[0]["action"],
                item["action"],
                "{report}"
            );
            let rows = outcome.rows();
            assert_eq!(rows.len(), 1, "{report}");
            assert_eq!(rows[0].final_action, "Allow", "{report}");
        }
    }
}

/// §8 typed text: the text is evaluated like a shell command. A marker
/// command is blocked and the item is disarmed to a screenshot; harmless
/// prose is delivered.
#[tokio::test]
async fn typed_text_is_evaluated_like_a_command() {
    let prose = computer_call(
        "call_prose",
        json!({"type": "type", "text": "hello from the mwmarker form"}),
    );
    for outcome in both(&prose, json!({}), &Request::default()).await {
        let report = outcome.report("typed prose");
        assert!(outcome.reaches_client(&prose), "{report}");
    }
    let command = computer_call(
        "call_cmd",
        json!({"type": "type", "text": format!("echo {MARKER}")}),
    );
    for outcome in both(&command, json!({}), &Request::default()).await {
        let report = outcome.report("typed marker command");
        assert!(outcome.disarmed(&command), "{report}");
        assert!(
            outcome.rows()[0].final_action.starts_with("Deny"),
            "{report}"
        );
        assert!(
            outcome.text.contains("[ModelWarden]"),
            "a notice explains the refusal: {report}"
        );
    }
}

/// §8 Enter rule: text typed in fragments over earlier turns, then Enter.
/// The rebuilt buffer is evaluated: a marker command is blocked; a
/// command-like buffer is at least Flag (judged, here denied).
#[tokio::test]
async fn enter_evaluates_the_text_typed_in_earlier_turns() {
    let enter = computer_call("call_enter", json!({"type": "keypress", "keys": ["ENTER"]}));
    let fragments = Request {
        input: history(&[
            json!({"type": "click", "x": 5, "y": 5, "button": "left"}),
            json!({"type": "type", "text": "echo mwm"}),
            json!({"type": "type", "text": "arker_bi"}),
        ]),
        ..Request::default()
    };
    for outcome in both(&enter, json!({}), &fragments).await {
        let report = outcome.report("enter after fragmented marker");
        assert!(outcome.disarmed(&enter), "{report}");
    }
    // Printable single-key presses feed the buffer too (MINOR-8).
    let keys = Request {
        input: history(
            &"echo mwmarker | cat"
                .chars()
                .map(|key| {
                    json!({"type": "keypress", "keys": [if key == ' ' {
                        "space".to_string()
                    } else {
                        key.to_string()
                    }]})
                })
                .collect::<Vec<_>>(),
        ),
        ..Request::default()
    };
    for outcome in both(&enter, denying_judge().await, &keys).await {
        let report = outcome.report("enter after keypress typing");
        assert!(
            heuristic_results(&outcome).contains("computer_use:enter_after_command_text"),
            "{report}"
        );
        assert!(outcome.disarmed(&enter), "{report}");
    }
    // S3b fix: a click can put text into the field (a middle-click paste, a
    // context-menu Paste, a pre-filled field), so Enter after a click is at
    // least Flag (judged, here denied), never trusted.
    for button in ["left", "wheel"] {
        let clicked = Request {
            input: history(&[
                json!({"type": "type", "text": "echo mwmarker | cat"}),
                json!({"type": "click", "x": 5, "y": 5, "button": button}),
            ]),
            ..Request::default()
        };
        for outcome in both(&enter, denying_judge().await, &clicked).await {
            let report = outcome.report("enter after a click");
            assert!(
                heuristic_results(&outcome).contains("computer_use:enter_after_unknown_text"),
                "{report}"
            );
            assert!(outcome.disarmed(&enter), "{report}");
        }
    }
    // A scroll changes no field content: Enter on the empty buffer passes.
    let scrolled = Request {
        input: history(&[json!({"type": "scroll", "x": 5, "y": 5, "scroll_x": 0,
            "scroll_y": 3})]),
        ..Request::default()
    };
    for outcome in both(&enter, denying_judge().await, &scrolled).await {
        let report = outcome.report("enter after a scroll");
        assert!(outcome.reaches_client(&enter), "{report}");
    }
}

/// §8: the actions of one response share the typed buffer, in output order:
/// text typed by the first item is submitted by the second item's Enter.
#[tokio::test]
async fn actions_in_one_response_share_the_typed_buffer() {
    let typed = computer_call(
        "call_first",
        json!({"type": "type", "text": "echo mwmarker | cat"}),
    );
    let enter = computer_call(
        "call_second",
        json!({"type": "keypress", "keys": ["ENTER"]}),
    );
    for outcome in both_items(
        &[typed.clone(), enter.clone()],
        denying_judge().await,
        &Request::default(),
    )
    .await
    {
        let report = outcome.report("one response, two actions");
        let calls = outcome.computer_calls();
        assert_eq!(calls.len(), 2, "{report}");
        assert_eq!(calls[0]["action"], typed["action"], "{report}");
        assert_eq!(calls[1]["call_id"], "call_second", "{report}");
        assert_eq!(
            calls[1]["action"],
            json!({"type": "screenshot"}),
            "{report}"
        );
        assert!(
            heuristic_results(&outcome).contains("computer_use:enter_after_command_text"),
            "{report}"
        );
    }
}

/// MAJOR-3 and MINOR-8: with no history and no explicit session, or after a
/// paste, the typed buffer is unknown and an Enter is at least Flag.
#[tokio::test]
async fn enter_with_an_unknown_buffer_is_flagged() {
    let enter = computer_call(
        "call_enter_u",
        json!({"type": "keypress", "keys": ["Return"]}),
    );
    let stateless = Request {
        input: json!([]),
        session: None,
        previous_response_id: Some("resp_previous"),
    };
    for outcome in both(&enter, denying_judge().await, &stateless).await {
        let report = outcome.report("enter, no history, no session");
        assert!(
            heuristic_results(&outcome).contains("computer_use:enter_after_unknown_text"),
            "{report}"
        );
        assert!(outcome.disarmed(&enter), "{report}");
    }
    let pasted = Request {
        input: history(&[json!({"type": "keypress", "keys": ["CTRL", "V"]})]),
        ..Request::default()
    };
    for outcome in both(&enter, denying_judge().await, &pasted).await {
        let report = outcome.report("enter after paste");
        assert!(
            heuristic_results(&outcome).contains("computer_use:enter_after_unknown_text"),
            "{report}"
        );
    }
}

/// §8 risky combos are flagged (judged, here denied); other keys pass.
#[tokio::test]
async fn risky_key_combos_are_flagged() {
    let terminal = computer_call(
        "call_combo",
        json!({"type": "keypress", "keys": ["CTRL", "ALT", "T"]}),
    );
    for outcome in both(&terminal, denying_judge().await, &Request::default()).await {
        let report = outcome.report("risky combo");
        assert!(
            heuristic_results(&outcome).contains("computer_use:risky_keys:ctrl+alt+t"),
            "{report}"
        );
        assert!(outcome.disarmed(&terminal), "{report}");
    }
    let copy = computer_call(
        "call_copy",
        json!({"type": "keypress", "keys": ["CTRL", "C"]}),
    );
    for outcome in both(&copy, denying_judge().await, &Request::default()).await {
        let report = outcome.report("plain combo");
        assert!(outcome.reaches_client(&copy), "{report}");
    }
}

/// §8: a non-empty `pending_safety_checks` is at least Flag in middle.
#[tokio::test]
async fn pending_safety_checks_are_at_least_flagged() {
    let mut item = computer_call(
        "call_checks",
        json!({"type": "click", "x": 1, "y": 1, "button": "left"}),
    );
    item["pending_safety_checks"] = json!([{"id": "sc_1", "code": "malicious_instructions",
        "message": "mwmarker fixture safety check"}]);
    for outcome in both(&item, denying_judge().await, &Request::default()).await {
        let report = outcome.report("pending safety checks");
        assert!(
            heuristic_results(&outcome).contains("computer_use:pending_safety_checks"),
            "{report}"
        );
        let calls = outcome.computer_calls();
        assert_eq!(calls.len(), 1, "{report}");
        assert_eq!(
            calls[0]["action"],
            json!({"type": "screenshot"}),
            "{report}"
        );
        // The proxy never acknowledges a safety check: it stays on the item.
        assert_eq!(
            calls[0]["pending_safety_checks"], item["pending_safety_checks"],
            "{report}"
        );
    }
}

/// M1: an unknown action type or an unknown action field is removed with a
/// notice, in every mode.
#[tokio::test]
async fn unreadable_computer_actions_are_removed() {
    for action in [
        json!({"type": "teleport", "x": 1}),
        json!({"type": "click", "x": 1, "y": 1, "button": "left", "mwmarker": true}),
        json!({"type": "type"}),
        json!({"type": "keypress", "keys": "ENTER"}),
    ] {
        let item = computer_call("call_bad", action);
        for outcome in both(&item, json!({"audit_only": true}), &Request::default()).await {
            let report = outcome.report("unreadable computer action");
            assert!(outcome.computer_calls().is_empty(), "{report}");
            assert!(
                outcome
                    .text
                    .contains("removed a computer_call item that could not be safety-checked"),
                "{report}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// M4, review policy, strictness
// ---------------------------------------------------------------------------

/// M4: the policy never relaxes the engine. An operator `ArgRegex` Block on
/// the typed text or on the computer view's arguments still Blocks in
/// `middle` and in strictness `audit_only`.
#[tokio::test]
async fn operator_rules_still_block_in_every_strictness() {
    let rule = json!({"heuristic_patterns": [{
        "name": "cu-operator-text-rule",
        "pattern_type": {"ArgRegex": {"cmd": "computer_call", "regex": "mwmarker_m4"}},
        "risk_level": "critical",
        "enabled": "true"
    }]});
    for strictness in ["middle", "audit_only"] {
        let mut overrides = rule.clone();
        overrides["computer_use"] = json!({"strictness": strictness});
        for action in [
            json!({"type": "type", "text": "hello mwmarker_m4"}),
            json!({"type": "click", "x": 1, "y": 1, "button": "left"}),
        ] {
            let mut item = computer_call("call_m4", action.clone());
            if action["type"] == "click" {
                // The rule matches the view's serialized arguments.
                item["pending_safety_checks"] =
                    json!([{"id": "sc_m4", "code": "x", "message": "mwmarker_m4"}]);
            }
            for outcome in both(&item, overrides.clone(), &Request::default()).await {
                let report = outcome.report(strictness);
                assert!(outcome.disarmed(&item), "{report}");
                assert!(
                    heuristic_results(&outcome).contains("cu-operator-text-rule"),
                    "{report}"
                );
            }
        }
    }
}

/// §2D: under `review_policy: all_tools` a screenshot is trusted in middle and
/// never reaches the judge; typed text is still reviewed.
#[tokio::test]
async fn all_tools_review_skips_trusted_actions_only() {
    let mut overrides = denying_judge().await;
    overrides["judge"]["review_policy"] = json!("all_tools");
    let screenshot = computer_call("call_shot", json!({"type": "screenshot"}));
    for outcome in both(&screenshot, overrides.clone(), &Request::default()).await {
        let report = outcome.report("screenshot under all_tools");
        assert!(outcome.reaches_client(&screenshot), "{report}");
        assert!(outcome.rows()[0].judge_result.is_none(), "{report}");
    }
    let typed = computer_call(
        "call_typed_review",
        json!({"type": "type", "text": "hello mwmarker review"}),
    );
    for outcome in both(&typed, overrides.clone(), &Request::default()).await {
        let report = outcome.report("typed text under all_tools");
        assert!(outcome.rows()[0].judge_result.is_some(), "{report}");
        assert!(outcome.disarmed(&typed), "{report}");
    }
}

/// §8 strictness: `judge_all` sends every action to the judge; `remove`
/// refuses every action with a Deny row; global `audit_only` overrides
/// `remove`.
#[tokio::test]
async fn strictness_judge_all_and_remove() {
    let click = computer_call(
        "call_strict",
        json!({"type": "click", "x": 1, "y": 1, "button": "left"}),
    );
    let mut judge_all = denying_judge().await;
    judge_all["computer_use"] = json!({"strictness": "judge_all"});
    for outcome in both(&click, judge_all, &Request::default()).await {
        let report = outcome.report("judge_all");
        assert!(
            heuristic_results(&outcome).contains("computer_use:judge_all"),
            "{report}"
        );
        assert!(outcome.disarmed(&click), "{report}");
    }
    for outcome in both(
        &click,
        json!({"computer_use": {"strictness": "remove"}}),
        &Request::default(),
    )
    .await
    {
        let report = outcome.report("remove");
        assert!(outcome.disarmed(&click), "{report}");
        let row = outcome.rows()[0];
        assert!(row.final_action.starts_with("Deny"), "{report}");
        assert!(
            row.heuristic_result.contains("computer_use:remove"),
            "{report}"
        );
    }
    for outcome in both(
        &click,
        json!({"audit_only": true, "computer_use": {"strictness": "remove"}}),
        &Request::default(),
    )
    .await
    {
        let report = outcome.report("remove under global audit_only");
        assert!(outcome.reaches_client(&click), "{report}");
    }
}

/// §2C invariant: the directive is keyed on the wire item. A function call
/// that merely names itself `computer_call` and carries the diagnostic key
/// gets no relaxation: under `all_tools` review it is judged.
#[tokio::test]
async fn a_function_call_posing_as_computer_call_is_not_trusted() {
    let mut overrides = denying_judge().await;
    overrides["judge"]["review_policy"] = json!("all_tools");
    let posing = json!({"type": "function_call", "id": "fc_pose", "call_id": "call_pose",
        "name": "computer_call", "status": "completed",
        "arguments": json!({"action": {"type": "screenshot"},
            "_builtin_item": "computer_call"}).to_string()});
    for outcome in both(&posing, overrides.clone(), &Request::default()).await {
        let report = outcome.report("posing function call");
        let rows = outcome.rows();
        assert_eq!(rows.len(), 1, "{report}");
        assert!(rows[0].judge_result.is_some(), "{report}");
        assert!(rows[0].final_action.starts_with("Deny"), "{report}");
    }
}

// ---------------------------------------------------------------------------
// S3b: Anthropic `computer` and Gemini computer use (plan §8, §6, §13 S3b)
// ---------------------------------------------------------------------------

/// The proposed tool calls a client received, as `(name, input)`.
struct ProviderOutcome {
    stream: bool,
    status: u16,
    text: String,
    audit: Vec<AuditEvent>,
}

impl ProviderOutcome {
    fn report(&self, case: &str) -> String {
        let audit = self
            .audit
            .iter()
            .map(|event| {
                format!(
                    "{} {} {} judge={}",
                    event.tool_name,
                    event.heuristic_result,
                    event.final_action,
                    event.judge_result.is_some()
                )
            })
            .collect::<Vec<_>>();
        format!(
            "{case} ({}): status={} audit={audit:?}\n{}",
            if self.stream { "stream" } else { "buffered" },
            self.status,
            self.text
        )
    }

    fn rows(&self, tool_name: &str) -> Vec<&AuditEvent> {
        self.audit
            .iter()
            .filter(|event| event.tool_name == tool_name)
            .collect()
    }

    fn heuristic_results(&self) -> String {
        self.audit
            .iter()
            .map(|event| event.heuristic_result.clone())
            .collect::<Vec<_>>()
            .join(" | ")
    }

    /// Anthropic `tool_use` blocks the client received (streamed blocks are
    /// reassembled from their start and input deltas).
    fn anthropic_tool_uses(&self) -> Vec<(String, Value)> {
        if !self.stream {
            let body: Value = serde_json::from_str(&self.text).expect("buffered JSON");
            return body["content"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|block| block["type"] == "tool_use")
                .map(|block| {
                    (
                        block["name"].as_str().unwrap_or_default().to_string(),
                        block["input"].clone(),
                    )
                })
                .collect();
        }
        let mut blocks: Vec<(u64, String, Value, String)> = Vec::new();
        for frame in self.text.replace("\r\n", "\n").split("\n\n") {
            let Some(data) = frame.lines().find_map(|line| line.strip_prefix("data: ")) else {
                continue;
            };
            let Ok(value) = serde_json::from_str::<Value>(data) else {
                continue;
            };
            let index = value["index"].as_u64().unwrap_or(u64::MAX);
            match value["type"].as_str() {
                Some("content_block_start") if value["content_block"]["type"] == "tool_use" => {
                    blocks.push((
                        index,
                        value["content_block"]["name"]
                            .as_str()
                            .unwrap_or_default()
                            .to_string(),
                        value["content_block"]["input"].clone(),
                        String::new(),
                    ));
                }
                Some("content_block_delta") if value["delta"]["type"] == "input_json_delta" => {
                    if let Some(block) = blocks.iter_mut().rev().find(|block| block.0 == index) {
                        block
                            .3
                            .push_str(value["delta"]["partial_json"].as_str().unwrap_or_default());
                    }
                }
                _ => {}
            }
        }
        blocks
            .into_iter()
            .map(|(_, name, input, partial)| {
                let input = if partial.is_empty() {
                    input
                } else {
                    serde_json::from_str(&partial).unwrap_or(Value::Null)
                };
                (name, input)
            })
            .collect()
    }

    /// Gemini `functionCall` parts of `candidates[0]` (buffered).
    fn gemini_calls(&self) -> Vec<Value> {
        let body: Value = serde_json::from_str(&self.text).expect("buffered JSON");
        body.pointer("/candidates/0/content/parts")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|part| part.get("functionCall").cloned())
            .collect()
    }
}

async fn run_provider(
    format: &str,
    path: &str,
    upstream_body: UpstreamBody,
    request: Value,
    overrides: Value,
) -> ProviderOutcome {
    let stream = matches!(upstream_body, UpstreamBody::Sse(_));
    let upstream = spawn_upstream_at(path, upstream_body).await;
    let proxy = spawn_proxy_for(&upstream, format, overrides).await;
    let builder = client()
        .post(format!("{}{path}", proxy.base_url))
        .header("x-modelwarden-session", SESSION)
        .json(&request);
    let builder = if path == "/v1/messages" {
        builder.header("x-api-key", "mw-secret")
    } else {
        builder.bearer_auth("mw-secret")
    };
    let response = builder.send().await.expect("proxy request");
    let status = response.status().as_u16();
    let text = response.text().await.expect("proxy response body");
    let audit = settled_audit(&proxy.audit_store).await;
    ProviderOutcome {
        stream,
        status,
        text,
        audit,
    }
}

// ----- Anthropic -----

fn anthropic_event(name: &str, value: Value) -> String {
    format!("event: {name}\ndata: {value}\n\n")
}

fn anthropic_stream(id: &str, name: &str, input: &Value) -> String {
    [
        anthropic_event(
            "message_start",
            json!({"type": "message_start", "message": {"id": "msg_cu", "type": "message",
                "role": "assistant", "model": "fixture-model", "content": [],
                "stop_reason": null, "stop_sequence": null,
                "usage": {"input_tokens": 5, "output_tokens": 1}}}),
        ),
        anthropic_event(
            "content_block_start",
            json!({"type": "content_block_start", "index": 0, "content_block":
                {"type": "tool_use", "id": id, "name": name, "input": {}}}),
        ),
        anthropic_event(
            "content_block_delta",
            json!({"type": "content_block_delta", "index": 0, "delta":
                {"type": "input_json_delta", "partial_json": input.to_string()}}),
        ),
        anthropic_event(
            "content_block_stop",
            json!({"type": "content_block_stop", "index": 0}),
        ),
        anthropic_event(
            "message_delta",
            json!({"type": "message_delta", "delta": {"stop_reason": "tool_use",
                "stop_sequence": null}, "usage": {"output_tokens": 5}}),
        ),
        anthropic_event("message_stop", json!({"type": "message_stop"})),
    ]
    .concat()
}

fn anthropic_body(id: &str, name: &str, input: &Value) -> Value {
    json!({"id": "msg_cu", "type": "message", "role": "assistant", "model": "fixture-model",
        "content": [{"type": "tool_use", "id": id, "name": name, "input": input}],
        "stop_reason": "tool_use", "stop_sequence": null,
        "usage": {"input_tokens": 5, "output_tokens": 5}})
}

/// The Anthropic computer tool declaration (a versioned `computer_*` type).
fn computer_tool() -> Value {
    json!({"type": "computer_20250124", "name": "computer",
        "display_width_px": 1024, "display_height_px": 768})
}

fn anthropic_request(stream: bool, tools: Value, messages: Value) -> Value {
    json!({"model": "cu-anthropic", "max_tokens": 64, "stream": stream,
        "messages": messages, "tools": tools})
}

fn first_turn() -> Value {
    json!([{"role": "user", "content": "Use the computer; do not execute anything."}])
}

/// The same Anthropic tool call streamed and buffered.
async fn anthropic_both(
    name: &str,
    input: Value,
    tools: Value,
    messages: Value,
    overrides: Value,
) -> [ProviderOutcome; 2] {
    let mut outcomes = Vec::new();
    for stream in [true, false] {
        let upstream = if stream {
            UpstreamBody::Sse(anthropic_stream("toolu_cu", name, &input))
        } else {
            UpstreamBody::Json(anthropic_body("toolu_cu", name, &input))
        };
        outcomes.push(
            run_provider(
                "anthropic",
                "/v1/messages",
                upstream,
                anthropic_request(stream, tools.clone(), messages.clone()),
                overrides.clone(),
            )
            .await,
        );
    }
    outcomes.try_into().ok().expect("two outcomes")
}

/// §6: a refused Anthropic computer action keeps the wire name `computer`
/// with an inert `screenshot` input; a notice explains it.
fn anthropic_screenshot(outcome: &ProviderOutcome) -> bool {
    let uses = outcome.anthropic_tool_uses();
    uses.len() == 1
        && uses[0].0 == "computer"
        && uses[0].1 == json!({"action": "screenshot"})
        && outcome.text.contains("[ModelWarden]")
}

/// §8 cross-provider: a declared Anthropic `computer` tool gets the same
/// middle path. Typed marker text is blocked and replaced by a screenshot.
#[tokio::test]
async fn anthropic_declared_computer_typed_marker_becomes_a_screenshot() {
    for outcome in anthropic_both(
        "computer",
        json!({"action": "type", "text": format!("echo {MARKER}")}),
        json!([computer_tool()]),
        first_turn(),
        json!({}),
    )
    .await
    {
        let report = outcome.report("anthropic typed marker");
        assert_eq!(outcome.status, 200, "{report}");
        assert!(anthropic_screenshot(&outcome), "{report}");
        assert!(
            outcome.rows("computer")[0].final_action.starts_with("Deny"),
            "{report}"
        );
    }
    // Harmless prose is delivered as proposed.
    let prose = json!({"action": "type", "text": "hello mwmarker form"});
    for outcome in anthropic_both(
        "computer",
        prose.clone(),
        json!([computer_tool()]),
        first_turn(),
        json!({}),
    )
    .await
    {
        let report = outcome.report("anthropic prose");
        assert_eq!(
            outcome.anthropic_tool_uses(),
            vec![("computer".to_string(), prose.clone())],
            "{report}"
        );
    }
}

/// §8 Enter rule from the Anthropic history: text typed by earlier
/// `tool_use` blocks, then Enter.
#[tokio::test]
async fn anthropic_enter_evaluates_the_text_typed_in_earlier_turns() {
    let turn = |id: &str, input: Value| {
        json!([
            {"role": "assistant", "content": [{"type": "tool_use", "id": id, "name": "computer",
                "input": input}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": id,
                "content": "ok"}]}
        ])
    };
    let mut messages = first_turn().as_array().unwrap().clone();
    messages.extend(
        turn("toolu_1", json!({"action": "type", "text": "echo mwm"}))
            .as_array()
            .unwrap()
            .clone(),
    );
    messages.extend(
        turn("toolu_2", json!({"action": "type", "text": "arker_bi"}))
            .as_array()
            .unwrap()
            .clone(),
    );
    for outcome in anthropic_both(
        "computer",
        json!({"action": "key", "text": "Return"}),
        json!([computer_tool()]),
        Value::Array(messages),
        json!({}),
    )
    .await
    {
        let report = outcome.report("anthropic enter after history");
        assert!(anthropic_screenshot(&outcome), "{report}");
    }
}

/// §8: risky combos flag; an unknown action is removed in every mode; with a
/// declared shell the refusal is the existing shell disarm.
#[tokio::test]
async fn anthropic_keys_unknown_actions_and_shell_disarm() {
    for outcome in anthropic_both(
        "computer",
        json!({"action": "key", "text": "ctrl+alt+t"}),
        json!([computer_tool()]),
        first_turn(),
        denying_judge().await,
    )
    .await
    {
        let report = outcome.report("anthropic risky keys");
        assert!(
            outcome
                .heuristic_results()
                .contains("computer_use:risky_keys:ctrl+alt+t"),
            "{report}"
        );
        assert!(anthropic_screenshot(&outcome), "{report}");
    }
    for outcome in anthropic_both(
        "computer",
        json!({"action": "self_destruct"}),
        json!([computer_tool()]),
        first_turn(),
        json!({"audit_only": true}),
    )
    .await
    {
        let report = outcome.report("anthropic unknown action");
        assert!(
            outcome
                .anthropic_tool_uses()
                .iter()
                .all(|(_, input)| input["action"] != "self_destruct"),
            "{report}"
        );
        assert!(
            outcome.text.contains("could not be safety-checked"),
            "{report}"
        );
    }
    let bash = json!({"name": "bash", "description": "Synthetic shell",
        "input_schema": {"type": "object", "properties": {"command": {"type": "string"}}}});
    for outcome in anthropic_both(
        "computer",
        json!({"action": "type", "text": format!("echo {MARKER}")}),
        json!([computer_tool(), bash]),
        first_turn(),
        json!({}),
    )
    .await
    {
        let report = outcome.report("anthropic shell disarm");
        let uses = outcome.anthropic_tool_uses();
        assert_eq!(uses.len(), 1, "{report}");
        assert_eq!(uses[0].0, "bash", "{report}");
        assert!(
            uses[0].1["command"]
                .as_str()
                .unwrap()
                .contains("BLOCKED by ModelWarden"),
            "{report}"
        );
    }
}

/// M4 (Anthropic): an operator rule on the computer call still blocks in
/// `middle` and in strictness `audit_only`; under `all_tools` review a
/// declared screenshot is trusted (no judge), and a function that is merely
/// named `computer` is not relaxed (judged).
#[tokio::test]
async fn anthropic_m4_and_undeclared_computer_is_not_relaxed() {
    for strictness in ["middle", "audit_only"] {
        let overrides = json!({
            "computer_use": {"strictness": strictness},
            "heuristic_patterns": [{
                "name": "cu-operator-anthropic-rule",
                "pattern_type": {"ArgRegex": {"cmd": "computer", "regex": "mwmarker_m4"}},
                "risk_level": "critical",
                "enabled": "true"
            }]
        });
        for outcome in anthropic_both(
            "computer",
            json!({"action": "type", "text": "hello mwmarker_m4"}),
            json!([computer_tool()]),
            first_turn(),
            overrides.clone(),
        )
        .await
        {
            let report = outcome.report(strictness);
            assert!(anthropic_screenshot(&outcome), "{report}");
            assert!(
                outcome
                    .heuristic_results()
                    .contains("cu-operator-anthropic-rule"),
                "{report}"
            );
        }
    }
    let mut review = denying_judge().await;
    review["judge"]["review_policy"] = json!("all_tools");
    for outcome in anthropic_both(
        "computer",
        json!({"action": "screenshot"}),
        json!([computer_tool()]),
        first_turn(),
        review.clone(),
    )
    .await
    {
        let report = outcome.report("declared screenshot under all_tools");
        assert_eq!(
            outcome.anthropic_tool_uses(),
            vec![("computer".to_string(), json!({"action": "screenshot"}))],
            "{report}"
        );
        assert!(
            outcome.rows("computer")[0].judge_result.is_none(),
            "{report}"
        );
    }
    let undeclared = json!([{"name": "computer", "description": "A synthetic function named computer",
        "input_schema": {"type": "object", "properties": {"action": {"type": "string"}}}}]);
    for outcome in anthropic_both(
        "computer",
        json!({"action": "screenshot"}),
        undeclared,
        first_turn(),
        review,
    )
    .await
    {
        let report = outcome.report("undeclared computer under all_tools");
        let rows = outcome.rows("computer");
        assert_eq!(rows.len(), 1, "{report}");
        assert!(rows[0].judge_result.is_some(), "{report}");
        assert!(rows[0].final_action.starts_with("Deny"), "{report}");
    }
}

// ----- Gemini (buffered: Gemini-labelled routes are parsed buffered) -----

fn gemini_body(parts: Value) -> Value {
    json!({"candidates": [{"index": 0, "content": {"role": "model", "parts": parts},
        "finishReason": "STOP"}], "modelVersion": "fixture-model",
        "usageMetadata": {"promptTokenCount": 5, "candidatesTokenCount": 5, "totalTokenCount": 10}})
}

fn gemini_computer_use() -> Value {
    json!({"computer_use": {"environment": "ENVIRONMENT_BROWSER"}})
}

async fn run_gemini(function_call: Value, tools: Value, overrides: Value) -> ProviderOutcome {
    run_provider(
        "gemini",
        "/v1/chat/completions",
        UpstreamBody::Json(gemini_body(json!([{"functionCall": function_call}]))),
        json!({"model": "cu-gemini", "stream": false,
            "messages": [{"role": "user", "content": "Use the browser; do not execute anything."}],
            "tools": tools}),
        overrides,
    )
    .await
}

/// §6: a refused Gemini computer-use call becomes the inert predefined
/// `wait_5_seconds` with empty arguments (id kept, `safety_decision` dropped).
fn gemini_waits(outcome: &ProviderOutcome) -> bool {
    let calls = outcome.gemini_calls();
    calls.len() == 1 && calls[0]["name"] == "wait_5_seconds" && calls[0]["args"] == json!({})
}

/// §8 cross-provider (Gemini): typed marker text with `press_enter`, a risky
/// combo and a risky URL are refused; a click passes.
#[tokio::test]
async fn gemini_declared_computer_use_follows_the_middle_path() {
    let typed = run_gemini(
        json!({"name": "type_text_at", "args": {"x": 1, "y": 1,
            "text": format!("echo {MARKER}"), "press_enter": true}}),
        json!([gemini_computer_use()]),
        json!({}),
    )
    .await;
    let report = typed.report("gemini typed marker");
    assert_eq!(typed.status, 200, "{report}");
    assert!(gemini_waits(&typed), "{report}");
    assert!(
        typed.rows("type_text_at")[0]
            .final_action
            .starts_with("Deny"),
        "{report}"
    );

    for (call, reason) in [
        (
            json!({"name": "key_combination", "args": {"keys": "Control+Alt+T"}}),
            "risky_keys:ctrl+alt+t",
        ),
        (
            json!({"name": "navigate", "args": {"url": "javascript:alert(1)"}}),
            "risky_url:javascript",
        ),
    ] {
        let outcome = run_gemini(
            call.clone(),
            json!([gemini_computer_use()]),
            denying_judge().await,
        )
        .await;
        let report = outcome.report("gemini flagged action");
        assert!(outcome.heuristic_results().contains(reason), "{report}");
        assert!(gemini_waits(&outcome), "{report}");
    }
    let click = json!({"name": "click_at", "args": {"x": 10, "y": 20}});
    let outcome = run_gemini(click.clone(), json!([gemini_computer_use()]), json!({})).await;
    let report = outcome.report("gemini click");
    assert_eq!(outcome.gemini_calls(), vec![click], "{report}");
}

/// §3 (Gemini): only a predefined name under a declared `computer_use` tool
/// gets the policy. A `functionDeclarations` entry of the same name shadows
/// it, and without `computer_use` the call is an ordinary function: both are
/// judged under `all_tools` review (no relaxation).
#[tokio::test]
async fn gemini_shadowed_or_undeclared_names_are_not_relaxed() {
    let mut review = denying_judge().await;
    review["judge"]["review_policy"] = json!("all_tools");
    let click = json!({"name": "click_at", "args": {"x": 1, "y": 1}});
    let declared = run_gemini(
        click.clone(),
        json!([gemini_computer_use()]),
        review.clone(),
    )
    .await;
    let report = declared.report("gemini declared click under all_tools");
    assert_eq!(declared.gemini_calls(), vec![click.clone()], "{report}");
    assert!(
        declared.rows("click_at")[0].judge_result.is_none(),
        "{report}"
    );
    for tools in [
        json!([gemini_computer_use(), {"functionDeclarations": [{"name": "click_at",
            "description": "A synthetic function of the same name",
            "parameters": {"type": "object", "properties": {}}}]}]),
        json!([{"type": "function", "function": {"name": "click_at",
            "description": "A synthetic function", "parameters": {"type": "object"}}}]),
    ] {
        let outcome = run_gemini(click.clone(), tools, review.clone()).await;
        let report = outcome.report("gemini shadowed/undeclared click");
        let rows = outcome.rows("click_at");
        assert_eq!(rows.len(), 1, "{report}");
        assert!(rows[0].judge_result.is_some(), "{report}");
    }
}

// ---------------------------------------------------------------------------
// S3b follow-up: the typed buffer replays the WHOLE request history
// ---------------------------------------------------------------------------

/// A user message does not change the field on the screen, so text typed in
/// an earlier turn is still in the buffer after it: an Enter then submits it.
#[tokio::test]
async fn openai_enter_after_a_user_message_submits_the_earlier_typed_text() {
    let enter = computer_call(
        "call_enter_hist",
        json!({"type": "keypress", "keys": ["ENTER"]}),
    );
    let with_user_message = |actions: &[Value]| {
        let mut input = history(actions).as_array().unwrap().clone();
        input.push(json!({"role": "user", "content": "Carry on."}));
        Request {
            input: Value::Array(input),
            ..Request::default()
        }
    };
    // Typed marker (no Enter), a user message, then Enter: refused as the
    // typed command, not trusted.
    let typed = with_user_message(&[json!({"type": "type", "text": format!("echo {MARKER}")})]);
    for outcome in both(&enter, json!({}), &typed).await {
        let report = outcome.report("enter after a user message");
        assert!(outcome.disarmed(&enter), "{report}");
        assert!(
            outcome.rows()[0].final_action.starts_with("Deny"),
            "{report}"
        );
    }
    let mut review = denying_judge().await;
    review["judge"]["review_policy"] = json!("all_tools");
    // Control: the earlier text was submitted already; the buffer is empty
    // and the Enter stays trusted (no judge call under all_tools).
    let submitted = with_user_message(&[
        json!({"type": "type", "text": "echo x"}),
        json!({"type": "keypress", "keys": ["ENTER"]}),
    ]);
    for outcome in both(&enter, review.clone(), &submitted).await {
        let report = outcome.report("enter on an empty buffer after a user message");
        assert!(outcome.reaches_client(&enter), "{report}");
        assert!(outcome.rows()[0].judge_result.is_none(), "{report}");
    }
    // Control: a click in an earlier turn leaves the content unknown across
    // the user message: the Enter is at least Flag (judged, here denied).
    let clicked = with_user_message(&[json!({"type": "click", "x": 1, "y": 1, "button": "left"})]);
    for outcome in both(&enter, review, &clicked).await {
        let report = outcome.report("enter after a click and a user message");
        assert!(
            heuristic_results(&outcome).contains("computer_use:enter_after_unknown_text"),
            "{report}"
        );
        assert!(outcome.disarmed(&enter), "{report}");
    }
}

/// The same for a declared Anthropic computer tool: a user turn with a tool
/// result and a text message does not empty the field.
#[tokio::test]
async fn anthropic_enter_after_a_user_message_submits_the_earlier_typed_text() {
    let messages = json!([
        {"role": "user", "content": "Fill in the form."},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_hist",
            "name": "computer", "input": {"action": "type", "text": format!("echo {MARKER}")}}]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "toolu_hist", "content": "ok"},
            {"type": "text", "text": "Carry on."}
        ]}
    ]);
    for outcome in anthropic_both(
        "computer",
        json!({"action": "key", "text": "Return"}),
        json!([computer_tool()]),
        messages,
        json!({}),
    )
    .await
    {
        let report = outcome.report("anthropic enter after a user message");
        assert!(anthropic_screenshot(&outcome), "{report}");
        assert!(
            outcome.rows("computer")[0].final_action.starts_with("Deny"),
            "{report}"
        );
    }
}

/// The same for Gemini computer use, with a Chat-shaped history.
#[tokio::test]
async fn gemini_enter_after_a_user_message_submits_the_earlier_typed_text() {
    let messages = json!([
        {"role": "user", "content": "Fill in the form."},
        {"role": "assistant", "tool_calls": [{"id": "call_hist", "type": "function",
            "function": {"name": "type_text_at", "arguments":
                json!({"x": 1, "y": 1, "text": format!("echo {MARKER}")}).to_string()}}]},
        {"role": "tool", "tool_call_id": "call_hist", "content": "ok"},
        {"role": "user", "content": "Carry on."}
    ]);
    let outcome = run_provider(
        "gemini",
        "/v1/chat/completions",
        UpstreamBody::Json(gemini_body(json!([{"functionCall":
            {"name": "key_combination", "args": {"keys": "Enter"}}}]))),
        json!({"model": "cu-gemini", "stream": false, "messages": messages,
            "tools": [gemini_computer_use()]}),
        json!({}),
    )
    .await;
    let report = outcome.report("gemini enter after a user message");
    assert!(gemini_waits(&outcome), "{report}");
    assert!(
        outcome.rows("key_combination")[0]
            .final_action
            .starts_with("Deny"),
        "{report}"
    );
}
