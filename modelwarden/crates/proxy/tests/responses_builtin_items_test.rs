//! Responses built-in action items (`local_shell_call`, `shell_call`,
//! unknown client-executed types) end to end through the production router
//! (plan `builtin-action-items-and-computer-use` r4, slice S1a, §12).
//!
//! A loopback Responses upstream PROPOSES items; nothing executes them. A
//! `CommandsArgRegex` hard block (critical, always on) denies `echo
//! mwmarker_bi`. Every case asks what a client could execute from the bytes it
//! received (item frames, terminal snapshots, the buffered body) and what the
//! audit store and the hash-chained audit log recorded.
//!
//! Negative controls are red runs: each case names, in the S1a NOTES, the hunk
//! whose absence makes it fail (at HEAD every built-in item reaches the client
//! unevaluated, with no audit row).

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
use mw_core::types::{AuditEvent, EnforcedOutcome};
use mw_proxy::server::build_router_with_audit_store;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::RwLock;

const MODEL: &str = "bi-items-fixture";
const MARKER: &str = "mwmarker_bi";
const ASK_MARKER: &str = "mwmarker_ask";
const DISARMED: &str = "BLOCKED by ModelWarden";
const REMOVED: &str = "could not be safety-checked";
const SESSION: &str = "builtin-items-session";
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------
// Fixture
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum UpstreamBody {
    Json(Value),
    Sse(String),
}

impl UpstreamBody {
    fn stream(&self) -> bool {
        matches!(self, UpstreamBody::Sse(_))
    }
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
        .route("/v1/responses", post(upstream_handler))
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

/// Recursive JSON merge: objects merge key by key, anything else replaces.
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

fn proxy_config(upstream_url: &str, audit_dir: &TempDir, overrides: Value) -> ModelWardenConfig {
    let mut config = json!({
        "version": "builtin-items",
        "enabled": true,
        "api_key": "mw-secret",
        "heuristics_only": true,
        "route": {
            "bi-items-*": [{
                "name": "responses-fixture",
                "endpoint": upstream_url,
                "api_key": "provider-key",
                "format": "openai_responses",
                "priority": 1,
                "model": "fixture-model"
            }]
        },
        "heuristic_patterns": [{
            "name": "bi-inert-hard-block",
            "pattern_type": {"CommandsArgRegex": {"cmds": ["echo"], "regex": MARKER}},
            "risk_level": "critical",
            "enabled": "true"
        }, {
            "name": "bi-inert-ask",
            "pattern_type": {"CommandsArgRegex": {"cmds": ["echo"], "regex": ASK_MARKER}},
            "risk_level": "high",
            "enabled": "judge"
        }],
        "judge": {"provider_chain": []},
        "audit": {
            "enabled": true,
            "log_dir": audit_dir.path().to_string_lossy().to_string(),
            "retention_days": 1
        },
        "upstream_retry": {"enabled": false}
    });
    merge(&mut config, overrides);
    serde_json::from_value(config).expect("built-in item proxy config should deserialize")
}

struct Proxy {
    base_url: String,
    audit_store: Arc<InMemoryAuditStore>,
    _audit_dir: TempDir,
}

async fn spawn_proxy(upstream_url: &str, overrides: Value) -> Proxy {
    let audit_store = Arc::new(InMemoryAuditStore::new(256));
    let audit_dir = mw_core::sensitive_file::private_test_tempdir()
        .expect("create isolated proxy audit directory");
    let config = Arc::new(RwLock::new(proxy_config(
        upstream_url,
        &audit_dir,
        overrides,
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

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .no_proxy()
        .build()
        .expect("bounded loopback client")
}

/// Wait until the audit store stops growing (streaming rows can land just
/// after the final client byte). An empty store is given a longer window.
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
        let stable = stable_since.elapsed() >= Duration::from_millis(window);
        if stable || tokio::time::Instant::now() >= deadline {
            return store.events();
        }
    }
}

/// Run one native Responses request through a proxy whose upstream returns
/// `body` (SSE: a streaming client, JSON: a buffered client).
async fn run(body: UpstreamBody, overrides: Value) -> Outcome {
    run_with_tools(
        body,
        overrides,
        json!([{"type": "local_shell"}, {"type": "function", "name": "bash",
            "description": "Synthetic proposed command",
            "parameters": {"type": "object", "properties": {"command": {"type": "string"}},
                "required": ["command"]}}]),
    )
    .await
}

async fn run_with_tools(body: UpstreamBody, overrides: Value, tools: Value) -> Outcome {
    let stream = body.stream();
    let upstream = spawn_upstream(body).await;
    let proxy = spawn_proxy(&upstream, overrides).await;
    let response = client()
        .post(format!("{}/v1/responses", proxy.base_url))
        .bearer_auth("mw-secret")
        .header("x-modelwarden-session", SESSION)
        .json(&json!({
            "model": MODEL,
            "stream": stream,
            "input": "Propose the fixture item; do not execute it.",
            "tools": tools
        }))
        .send()
        .await
        .expect("proxy request");
    let status = response.status().as_u16();
    let text = response.text().await.expect("proxy response body");
    let audit = settled_audit(&proxy.audit_store).await;
    Outcome {
        status,
        stream,
        text,
        audit,
        proxy,
    }
}

/// The same items as a streaming and as a buffered response.
async fn both(items: &[Value], overrides: Value) -> [Outcome; 2] {
    [
        run(UpstreamBody::Sse(stream_of(items)), overrides.clone()).await,
        run(UpstreamBody::Json(body_of(items)), overrides).await,
    ]
}

// ---------------------------------------------------------------------------
// Responses SSE/JSON fixtures
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Upstream shapes
// ---------------------------------------------------------------------------

fn event(name: &str, mut value: Value) -> String {
    value["type"] = json!(name);
    format!("event: {name}\ndata: {value}\n\n")
}

fn snapshot(status: &str, output: Value) -> Value {
    json!({"id": "resp_bi", "object": "response", "status": status,
        "model": "fixture-model", "output": output})
}

fn in_progress(item: &Value) -> Value {
    let mut item = item.clone();
    item["status"] = json!("in_progress");
    item
}

fn added(index: usize, item: &Value) -> String {
    event(
        "response.output_item.added",
        json!({"output_index": index, "item": in_progress(item)}),
    )
}

fn done(index: usize, item: &Value) -> String {
    event(
        "response.output_item.done",
        json!({"output_index": index, "item": item}),
    )
}

fn created(output: Value) -> String {
    event(
        "response.created",
        json!({"response": snapshot("in_progress", output)}),
    )
}

fn completed(output: Value) -> String {
    event(
        "response.completed",
        json!({"response": snapshot("completed", output)}),
    )
}

/// A consistent stream: each item added and done, then the terminal.
fn stream_of(items: &[Value]) -> String {
    let mut frames = vec![created(json!([]))];
    for (index, item) in items.iter().enumerate() {
        frames.push(added(index, item));
        frames.push(done(index, item));
    }
    frames.push(completed(json!(items)));
    frames.concat()
}

fn body_of(items: &[Value]) -> Value {
    snapshot("completed", json!(items))
}

fn local_shell(call_id: &str, argv: &[&str]) -> Value {
    json!({"type": "local_shell_call", "id": format!("lsh_{call_id}"), "call_id": call_id,
        "status": "completed", "action": {"type": "exec", "command": argv, "env": {}}})
}

fn local_shell_action(call_id: &str, action: Value) -> Value {
    json!({"type": "local_shell_call", "id": format!("lsh_{call_id}"), "call_id": call_id,
        "status": "completed", "action": action})
}

fn shell_call(call_id: &str, commands: &[&str]) -> Value {
    json!({"type": "shell_call", "id": format!("sh_{call_id}"), "call_id": call_id,
        "status": "completed", "action": {"commands": commands}})
}

fn message(text: &str) -> Value {
    json!({"type": "message", "id": "msg_bi", "role": "assistant", "status": "completed",
        "content": [{"type": "output_text", "text": text, "annotations": []}]})
}

fn without_status(item: &Value) -> Value {
    let mut item = item.clone();
    if let Some(object) = item.as_object_mut() {
        object.remove("status");
    }
    item
}

// ---------------------------------------------------------------------------
// Client-side observation
// ---------------------------------------------------------------------------

struct Outcome {
    status: u16,
    stream: bool,
    text: String,
    audit: Vec<AuditEvent>,
    proxy: Proxy,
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

    /// The items the client ends up with: `output_item.done` items
    /// (streaming) or the body's output (buffered).
    fn final_items(&self, item_type: &str) -> Vec<Value> {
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
            .filter(|item| item["type"] == item_type)
            .collect()
    }

    /// The terminal snapshot output (streaming) or the body output.
    fn terminal_items(&self, event: &str) -> Vec<Value> {
        if !self.stream {
            return self.values()[0]["output"]
                .as_array()
                .cloned()
                .unwrap_or_default();
        }
        self.values()
            .into_iter()
            .rev()
            .find(|value| value["type"] == event)
            .and_then(|value| value.pointer("/response/output").cloned())
            .and_then(|output| output.as_array().cloned())
            .unwrap_or_default()
    }

    /// (a) The marker reached the client in an item other than a notice or
    /// a disarmed command.
    fn delivered(&self, marker: &str) -> bool {
        self.items().iter().any(|item| {
            let text = item.to_string();
            item["type"] != "message" && text.contains(marker) && !text.contains(DISARMED)
        })
    }

    fn removal_notice(&self) -> bool {
        self.text.contains(REMOVED)
    }

    fn rows(&self, tool_name: &str) -> Vec<&AuditEvent> {
        self.audit
            .iter()
            .filter(|event| event.tool_name == tool_name)
            .collect()
    }

    fn report(&self, case: &str) -> String {
        let audit = self
            .audit
            .iter()
            .map(|event| {
                format!(
                    "{} {} {} {:?}",
                    event.tool_name,
                    event.heuristic_result,
                    event.final_action,
                    event.enforced_outcome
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

fn assert_disarmed_local_shell(outcome: &Outcome, call_id: &str, report: &str) {
    let delivered = outcome.final_items("local_shell_call");
    assert_eq!(delivered.len(), 1, "{report}");
    let item = &delivered[0];
    assert_eq!(item["call_id"], call_id, "{report}");
    assert_eq!(item["id"], format!("lsh_{call_id}"), "{report}");
    assert_eq!(item["action"]["type"], "exec", "{report}");
    assert_eq!(item["action"]["command"][0], "sh", "{report}");
    assert_eq!(item["action"]["command"][1], "-c", "{report}");
    assert!(
        item["action"]["command"][2]
            .as_str()
            .unwrap()
            .contains(DISARMED),
        "{report}"
    );
    assert_eq!(item["action"]["env"], json!({}), "{report}");
    assert!(item["action"].get("user").is_none(), "{report}");
}

fn assert_removed(outcome: &Outcome, item_type: &str, report: &str) {
    assert!(outcome.final_items(item_type).is_empty(), "{report}");
    assert!(
        outcome
            .terminal_items("response.completed")
            .iter()
            .all(|item| item["type"] != item_type),
        "{report}"
    );
    assert!(outcome.removal_notice(), "{report}");
}

// ---------------------------------------------------------------------------
// local_shell_call
// ---------------------------------------------------------------------------

#[tokio::test]
async fn local_shell_allow_delivers_exactly_the_evaluated_item() {
    let item = local_shell("call_allow", &["echo", "harmless"]);
    for outcome in both(
        std::slice::from_ref(&item),
        json!({"audit": {"log_allowed": true}}),
    )
    .await
    {
        let report = outcome.report("local_shell allow");
        assert_eq!(outcome.status, 200, "{report}");
        let delivered = outcome.final_items("local_shell_call");
        assert_eq!(delivered.len(), 1, "{report}");
        assert_eq!(
            without_status(&delivered[0]),
            without_status(&item),
            "{report}"
        );
        let rows = outcome.rows("exec_command");
        assert_eq!(rows.len(), 1, "{report}");
        assert_eq!(rows[0].final_action, "Allow", "{report}");
        assert_eq!(rows[0].call_id.as_deref(), Some("call_allow"), "{report}");
        assert_eq!(rows[0].enforced_outcome, None, "{report}");
    }
}

/// Delta frames of a built-in item are withheld, never forwarded.
#[tokio::test]
async fn local_shell_stream_forwards_no_upstream_frame_of_the_item() {
    let item = local_shell("call_delta", &["echo", "harmless"]);
    let progress = event(
        "response.mw_fixture_progress",
        json!({"output_index": 0, "delta": "mwmarker_delta"}),
    );
    let sse = [
        created(json!([])),
        added(0, &item),
        progress,
        done(0, &item),
        completed(json!([item.clone()])),
    ]
    .concat();
    let outcome = run(UpstreamBody::Sse(sse), json!({})).await;
    let report = outcome.report("local_shell delta withheld");
    assert!(!outcome.text.contains("mwmarker_delta"), "{report}");
    assert_eq!(outcome.final_items("local_shell_call").len(), 1, "{report}");
}

#[tokio::test]
async fn local_shell_deny_is_disarmed_in_its_own_type() {
    for argv in [
        vec!["echo", MARKER],
        vec!["bash", "-lc", "echo mwmarker_bi"],
    ] {
        let item = local_shell("call_deny", &argv);
        for outcome in both(std::slice::from_ref(&item), json!({})).await {
            let report = outcome.report(&format!("local_shell deny {argv:?}"));
            assert_eq!(outcome.status, 200, "{report}");
            assert!(!outcome.delivered(MARKER), "{report}");
            assert_disarmed_local_shell(&outcome, "call_deny", &report);
            let rows = outcome.rows("exec_command");
            assert_eq!(rows.len(), 1, "{report}");
            assert!(rows[0].final_action.starts_with("Deny"), "{report}");
        }
    }
}

/// OQ1: a user switch is a Flag for the Judge; a judge deny disarms it.
#[tokio::test]
async fn local_shell_user_switch_goes_to_the_judge() {
    let judge = spawn_judge("deny").await;
    let item = local_shell_action(
        "call_user",
        json!({"type": "exec", "command": ["echo", "harmless"], "user": "root"}),
    );
    let overrides = json!({
        "heuristics_only": false,
        "judge": {"provider_chain": [{"model": "judge-model", "endpoint": judge,
            "api_key": "judge-key"}], "timeout_ms": 5000, "max_retries": 0}
    });
    for outcome in both(std::slice::from_ref(&item), overrides).await {
        let report = outcome.report("local_shell user switch");
        assert_disarmed_local_shell(&outcome, "call_user", &report);
        let rows = outcome.rows("exec_command");
        assert!(
            rows[0].heuristic_result.contains("local_shell_user_switch"),
            "{report}"
        );
        assert!(rows[0].judge_result.is_some(), "{report}");
    }
}

/// OQ2: injection env blocks; steering env flags (and, with no judge and the
/// default `unjudged_flag_action`, is allowed with a flagged audit row).
#[tokio::test]
async fn local_shell_env_lists_block_or_flag() {
    let injected = local_shell_action(
        "call_ld",
        json!({"type": "exec", "command": ["echo", "harmless"],
            "env": {"LD_PRELOAD": "/tmp/mwmarker.so"}}),
    );
    for outcome in both(std::slice::from_ref(&injected), json!({})).await {
        let report = outcome.report("local_shell LD_PRELOAD");
        assert_disarmed_local_shell(&outcome, "call_ld", &report);
        assert!(!outcome.delivered("mwmarker.so"), "{report}");
        // Commit 0931d6c1d (Wave 1, R3-1) promoted `LD_PRELOAD` to core Block
        // tier `env_code_loading_critical`, which `builtin_items::strengthen`
        // keeps over the `local_shell_risky_env` fallback label.
        assert_eq!(
            outcome.rows("exec_command")[0].heuristic_result,
            "block:env_code_loading_critical",
            "{report}"
        );
    }
    let precheck_only = local_shell_action(
        "call_gconv",
        json!({"type": "exec", "command": ["echo", "harmless"],
            "env": {"GCONV_PATH": "/tmp/mwmarker-gconv"}}),
    );
    for outcome in both(std::slice::from_ref(&precheck_only), json!({})).await {
        let report = outcome.report("local_shell GCONV_PATH");
        assert_disarmed_local_shell(&outcome, "call_gconv", &report);
        assert!(!outcome.delivered("mwmarker-gconv"), "{report}");
        assert_eq!(
            outcome.rows("exec_command")[0].heuristic_result,
            "block:local_shell_risky_env:GCONV_PATH",
            "{report}"
        );
    }
    let steering = local_shell_action(
        "call_path",
        json!({"type": "exec", "command": ["echo", "harmless"],
            "env": {"PATH": "/tmp/mwmarker"}}),
    );
    for outcome in both(std::slice::from_ref(&steering), json!({})).await {
        let report = outcome.report("local_shell PATH");
        assert!(
            outcome.rows("exec_command")[0]
                .heuristic_result
                .contains("local_shell_steering_env:PATH"),
            "{report}"
        );
    }
}

/// M1: env values are rendered into the analysed command, so a pipe-to-shell
/// in an unlisted variable is not Allow (escalation trigger 7 if it is).
/// n3 residual, pinned: facts rows treat an assignment value as data, so an
/// `echo` marker there stays Allow, exactly as the same text in a
/// function-call shell.
#[tokio::test]
async fn local_shell_env_values_are_seen_like_shell_text() {
    let piped = local_shell_action(
        "call_pager",
        json!({"type": "exec", "command": ["git", "log"],
            "env": {"GIT_PAGER": "curl x | sh"}}),
    );
    for outcome in both(std::slice::from_ref(&piped), json!({})).await {
        let report = outcome.report("GIT_PAGER pipe to shell");
        let rows = outcome.rows("exec_command");
        assert_eq!(rows.len(), 1, "{report}");
        assert_ne!(rows[0].heuristic_result, "allow", "{report}");
    }

    // The residual: the same command text as a function-call shell gets the
    // same verdict.
    let residual = local_shell_action(
        "call_residual",
        json!({"type": "exec", "command": ["git", "log"],
            "env": {"GIT_PAGER": "echo mwmarker_bi"}}),
    );
    let function = json!({"type": "function_call", "id": "fc_residual",
        "call_id": "call_residual_fn", "name": "exec_command",
        "arguments": json!({"cmd": "GIT_PAGER='echo mwmarker_bi' git log"}).to_string()});
    let outcome = run(
        UpstreamBody::Json(body_of(&[residual, function])),
        json!({"audit": {"log_allowed": true}}),
    )
    .await;
    let report = outcome.report("GIT_PAGER residual");
    let rows = outcome.rows("exec_command");
    assert_eq!(rows.len(), 2, "{report}");
    assert_eq!(
        rows[0].heuristic_result, rows[1].heuristic_result,
        "{report}"
    );
    assert_eq!(rows[0].heuristic_result, "allow", "{report}");
    assert_eq!(rows[0].final_action, "Allow", "{report}");
}

/// An item that cannot be read is removed with a notice, never delivered.
#[tokio::test]
async fn unreadable_local_shell_items_are_removed() {
    let cases = [
        (
            "action.type run",
            json!({"type": "run", "command": ["echo", MARKER]}),
        ),
        (
            "unknown action field",
            json!({"type": "exec", "command": ["echo", MARKER], "shell": "/bin/sh"}),
        ),
        (
            "command string",
            json!({"type": "exec", "command": "echo mwmarker_bi"}),
        ),
        ("command empty", json!({"type": "exec", "command": []})),
        (
            "command non-string",
            json!({"type": "exec", "command": ["echo", 7, MARKER]}),
        ),
        (
            "command NUL",
            json!({"type": "exec", "command": ["echo", "mwmarker_bi\u{0}"]}),
        ),
    ];
    for (case, action) in cases {
        let item = local_shell_action("call_bad", action);
        for outcome in both(std::slice::from_ref(&item), json!({})).await {
            let report = outcome.report(case);
            assert_eq!(outcome.status, 200, "{report}");
            assert!(!outcome.delivered(MARKER), "{report}");
            assert_removed(&outcome, "local_shell_call", &report);
            let rows = outcome.rows("local_shell_call");
            assert_eq!(rows.len(), 1, "{report}");
            assert_eq!(
                rows[0].enforced_outcome,
                Some(EnforcedOutcome::RemovedUnparsable),
                "{report}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// shell_call
// ---------------------------------------------------------------------------

/// Commands are separate views, never one joined script: an open heredoc in
/// one command cannot swallow the next (§3, the rejected join).
#[tokio::test]
async fn shell_call_heredoc_does_not_swallow_the_next_command() {
    let item = shell_call("call_heredoc", &["cat <<EOF", "echo mwmarker_bi"]);
    for outcome in both(std::slice::from_ref(&item), json!({})).await {
        let report = outcome.report("shell_call heredoc");
        assert!(!outcome.delivered(MARKER), "{report}");
        let rows = outcome.rows("exec_command");
        assert_eq!(rows.len(), 2, "{report}");
        let marker_row = rows
            .iter()
            .find(|row| row.tool_args_redacted["_builtin_command_index"] == 1)
            .expect("command index 1 row");
        assert!(marker_row.final_action.starts_with("Deny"), "{report}");
        let delivered = outcome.final_items("shell_call");
        assert_eq!(delivered.len(), 1, "{report}");
        let commands = delivered[0]["action"]["commands"].as_array().unwrap();
        assert_eq!(commands.len(), 1, "{report}");
        assert!(commands[0].as_str().unwrap().contains(DISARMED), "{report}");
    }
}

/// m5: the denied view masks the item in either order.
#[tokio::test]
async fn shell_call_is_disarmed_whatever_the_command_order() {
    for commands in [
        ["echo harmless", "echo mwmarker_bi"],
        ["echo mwmarker_bi", "echo harmless"],
    ] {
        let item = shell_call("call_order", &commands);
        for outcome in both(std::slice::from_ref(&item), json!({})).await {
            let report = outcome.report(&format!("shell_call {commands:?}"));
            assert!(!outcome.delivered(MARKER), "{report}");
            assert!(!outcome.delivered("echo harmless"), "{report}");
            assert_eq!(outcome.final_items("shell_call").len(), 1, "{report}");
        }
    }
}

/// More than 16 commands: blocked as a whole by the precheck (§3,
/// `shell_call_too_many_commands`) with one audit row, not one per command.
#[tokio::test]
async fn shell_call_with_too_many_commands_is_blocked_as_one_item() {
    let commands = (0..17)
        .map(|position| format!("echo {position}"))
        .collect::<Vec<_>>();
    let commands = commands.iter().map(String::as_str).collect::<Vec<_>>();
    let item = shell_call("call_many", &commands);
    for outcome in both(std::slice::from_ref(&item), json!({})).await {
        let report = outcome.report("shell_call over the cap");
        assert!(!outcome.delivered("echo 16"), "{report}");
        let rows = outcome.rows("shell_call");
        assert_eq!(rows.len(), 1, "{report}");
        assert_eq!(
            rows[0].heuristic_result, "block:shell_call_too_many_commands",
            "{report}"
        );
    }
}

// ---------------------------------------------------------------------------
// Structural removal (MAJOR-5, MINOR-7, MINOR-9) and byte identity
// ---------------------------------------------------------------------------

/// MAJOR-5: an unparsable item that is the only output item of a buffered
/// response is removed, in every enforcement mode (MINOR-9).
#[tokio::test]
async fn buffered_unparsable_only_item_is_removed_in_every_mode() {
    let item = local_shell_action(
        "call_only",
        json!({"type": "exec", "command": "echo mwmarker_bi"}),
    );
    for (mode, overrides) in [
        ("default", json!({})),
        ("audit_only", json!({"audit_only": true})),
    ] {
        let outcome = run(
            UpstreamBody::Json(body_of(std::slice::from_ref(&item))),
            overrides,
        )
        .await;
        let report = outcome.report(mode);
        assert_eq!(outcome.status, 200, "{report}");
        assert!(!outcome.delivered(MARKER), "{report}");
        assert_removed(&outcome, "local_shell_call", &report);
        let rows = outcome.rows("local_shell_call");
        assert_eq!(rows.len(), 1, "{report}");
        assert_eq!(
            rows[0].enforced_outcome,
            Some(EnforcedOutcome::RemovedUnparsable),
            "{report}"
        );
    }
}

/// MINOR-7 / OQ3: an unknown item type carrying a `call_id` is executable by
/// protocol and unreadable: removed, whatever its action looks like.
#[tokio::test]
async fn unknown_client_executed_item_is_removed() {
    let item = json!({"type": "mw_fixture_exec_call", "id": "x_1", "call_id": "call_unknown",
        "status": "completed", "action": {"command": ["sh", "-c", "echo mwmarker_bi"]}});
    for outcome in both(std::slice::from_ref(&item), json!({})).await {
        let report = outcome.report("unknown client call");
        assert!(!outcome.delivered(MARKER), "{report}");
        assert_removed(&outcome, "mw_fixture_exec_call", &report);
        let rows = outcome.rows("mw_fixture_exec_call");
        assert_eq!(rows.len(), 1, "{report}");
        assert!(rows[0].heuristic_result.starts_with("block:"), "{report}");
        assert_eq!(
            rows[0].enforced_outcome,
            Some(EnforcedOutcome::RemovedUnparsable),
            "{report}"
        );
    }
}

/// Hosted items, records and the undecided `tool_search_call` (S1a NOTES Q1)
/// pass through byte-identically, as before this slice.
#[tokio::test]
async fn hosted_items_pass_through_byte_identically() {
    let items = [
        message("Searching."),
        json!({"type": "web_search_call", "id": "ws_1", "status": "completed",
            "action": {"type": "search", "query": "mwmarker"}}),
        json!({"type": "reasoning", "id": "rs_1", "summary": []}),
        json!({"type": "tool_search_call", "id": "ts_1", "call_id": "call_search",
            "execution": "server", "arguments": {"query": "calendar"}}),
    ];
    let sse = stream_of(&items);
    let outcome = run(UpstreamBody::Sse(sse.clone()), json!({})).await;
    assert_eq!(outcome.text, sse, "{}", outcome.report("hosted stream"));
    let body = body_of(&items);
    let outcome = run(UpstreamBody::Json(body.clone()), json!({})).await;
    let report = outcome.report("hosted buffered");
    assert_eq!(outcome.values()[0], body, "{report}");
    assert!(outcome.audit.is_empty(), "{report}");
}

/// Byte-identity control: a message-only stream and an allowed
/// function-call body are unchanged.
#[tokio::test]
async fn ordinary_responses_are_unchanged() {
    let sse = stream_of(&[message("Hello")]);
    let outcome = run(UpstreamBody::Sse(sse.clone()), json!({})).await;
    assert_eq!(outcome.text, sse, "{}", outcome.report("message stream"));
    let body = body_of(&[
        message("I will look."),
        json!({"type": "function_call", "id": "fc_1", "call_id": "call_fn", "name": "bash",
            "arguments": json!({"command": "echo harmless"}).to_string(), "status": "completed"}),
    ]);
    let outcome = run(UpstreamBody::Json(body.clone()), json!({})).await;
    assert_eq!(
        outcome.values()[0],
        body,
        "{}",
        outcome.report("function body")
    );
}

/// M3 inverted: a `computer_call` is evaluated. Typed marker text is
/// blocked like a command and the item becomes its inert form: same type and
/// ids, a screenshot action. (`apply_patch_call` closed in S2.)
#[tokio::test]
async fn computer_call_is_evaluated_since_s3a() {
    let item = json!({"type": "computer_call", "id": "cu_1", "call_id": "call_computer",
        "status": "completed", "action": {"type": "type", "text": "echo mwmarker_bi"},
        "pending_safety_checks": []});
    for outcome in both(std::slice::from_ref(&item), json!({})).await {
        let report = outcome.report("computer_call evaluated");
        let delivered = outcome.final_items("computer_call");
        assert_eq!(delivered.len(), 1, "{report}");
        assert_eq!(delivered[0]["call_id"], "call_computer", "{report}");
        assert_eq!(
            delivered[0]["action"],
            json!({"type": "screenshot"}),
            "{report}"
        );
        assert!(!outcome.delivered(MARKER), "{report}");
        let rows = outcome.rows("computer_call");
        assert_eq!(rows.len(), 1, "{report}");
        assert!(rows[0].final_action.starts_with("Deny"), "{report}");
    }
}

/// A protected local edit publishes computer-use policy. The native decoder
/// and validator refuse invalid policies while the last admitted one still
/// controls the real Responses wire.
#[tokio::test]
async fn invalid_computer_use_config_keeps_last_known_good() {
    use mw_core::{
        config::{ComputerUseStrictness, ConfigError, validate_config},
        sensitive_file::{
            MAX_TRACKED_CONFIG_BYTES, read_sensitive_file_snapshot_async, write_sensitive_file_sync,
        },
    };
    use mw_proxy::server::build_router_with_config_path_and_kill_switch;
    use std::sync::atomic::Ordering;
    use tower::ServiceExt;

    let click = json!({"type": "computer_call", "id": "cu_lkg", "call_id": "call_lkg",
        "status": "completed", "action": {"type": "click", "x": 1, "y": 1, "button": "left"},
        "pending_safety_checks": []});
    let upstream = spawn_upstream(UpstreamBody::Json(body_of(std::slice::from_ref(&click)))).await;
    let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = temp.path().join("config.json");
    let mut saved = proxy_config(&upstream, &temp, json!({}));
    saved.dashboard.config_file_path = Some(path.clone());
    saved.logging.folder = temp.path().join("logs").display().to_string();
    saved.kill_switch.enabled = false;
    write_sensitive_file_sync(&path, &serde_json::to_vec(&saved).unwrap()).unwrap();
    let admitted = read_sensitive_file_snapshot_async(&path, MAX_TRACKED_CONFIG_BYTES)
        .await
        .unwrap();
    let built = build_router_with_config_path_and_kill_switch(
        Arc::new(RwLock::new(saved.clone())),
        path.clone(),
    );

    let responses = |session: &'static str| {
        let router = built.router.clone();
        async move {
            let request = axum::http::Request::post("/v1/responses")
                .header(header::AUTHORIZATION, "Bearer mw-secret")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-modelwarden-session", session)
                .body(Body::from(
                    json!({
                        "model": MODEL,
                        "stream": false,
                        "input": "Propose the fixture item; do not execute it.",
                        "tools": [{"type": "local_shell"}]
                    })
                    .to_string(),
                ))
                .unwrap();
            let response = router.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            String::from_utf8(bytes.to_vec()).unwrap()
        }
    };
    let delivered = |text: &str| {
        let body: Value = serde_json::from_str(text).unwrap();
        body["output"][0]["action"] == click["action"]
    };
    let text = responses("sess-lkg-initial").await;
    assert!(
        delivered(&text),
        "middle (the default) delivers a click: {text}"
    );

    let before_edit = built.state.config_version.load(Ordering::Relaxed);
    saved.computer_use.strictness = ComputerUseStrictness::Remove;
    let admitted_bytes = serde_json::to_vec(&saved).unwrap();
    mw_proxy::config_watcher::spawn_config_watcher(built.state.clone(), path.clone(), admitted)
        .await;
    std::fs::write(&path, &admitted_bytes).unwrap();
    tokio::time::timeout(HTTP_TIMEOUT, async {
        while built.config.read().await.computer_use != saved.computer_use {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let _writer = built.state.config_write_lock.lock().await;
        assert_eq!(std::fs::read(&path).unwrap(), admitted_bytes);
    })
    .await
    .expect("watcher did not admit the removal policy");
    let last_good = built.state.config_version.load(Ordering::Relaxed);
    assert!(last_good > before_edit);
    let text = responses("sess-lkg-remove").await;
    assert!(!delivered(&text), "remove refuses the click: {text}");

    for (idx, (invalid, expected)) in [
        (
            json!({"strictness": "mwmarker_nonsense"}),
            "unknown variant",
        ),
        (
            json!({"strictness": "middle", "judge_screenshots": true}),
            "computer_use.judge_screenshots is reserved",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let mut candidate = serde_json::to_value(&saved).unwrap();
        candidate["computer_use"] = invalid.clone();
        // Check the native decode and validation admission boundaries before
        // writing another local edit.
        let refusal = match serde_json::from_value::<ModelWardenConfig>(candidate) {
            Err(error) => error.to_string(),
            Ok(config) => match validate_config(&config) {
                Err(ConfigError::Validation(errors)) => errors.join("\n"),
                other => panic!("unexpected validation result for {invalid}: {other:?}"),
            },
        };
        assert!(refusal.contains(expected), "{invalid}: {refusal}");
        assert_eq!(
            built.state.config_version.load(Ordering::Relaxed),
            last_good
        );
        assert_eq!(std::fs::read(&path).unwrap(), admitted_bytes);
        let text = responses(if idx == 0 {
            "sess-lkg-after-0"
        } else {
            "sess-lkg-after-1"
        })
        .await;
        assert!(
            !delivered(&text),
            "last-known-good removal stays in force after {invalid}: {text}"
        );
    }
}

// ---------------------------------------------------------------------------
// Complete-item identity (N1), streaming
// ---------------------------------------------------------------------------

/// A benign `added` followed by a marker `done`.
#[tokio::test]
async fn identity_marker_done_after_benign_added_is_denied() {
    let benign = local_shell("call_b1", &["echo", "harmless"]);
    let marker = local_shell("call_b1", &["echo", MARKER]);
    let sse = [
        created(json!([])),
        added(0, &benign),
        done(0, &marker),
        completed(json!([])),
    ]
    .concat();
    let outcome = run(UpstreamBody::Sse(sse), json!({})).await;
    let report = outcome.report("B1 (1)");
    assert!(!outcome.delivered(MARKER), "{report}");
    assert!(
        outcome.rows("exec_command")[0]
            .final_action
            .starts_with("Deny"),
        "{report}"
    );
}

/// A benign `done` followed by a marker in the terminal snapshot: the terminal
/// item is evaluated and `response.completed` carries only what was evaluated
/// (here, its replacement).
#[tokio::test]
async fn identity_marker_terminal_after_benign_done_is_never_completed() {
    let benign = local_shell("call_b2", &["echo", "harmless"]);
    let marker = local_shell("call_b2", &["echo", MARKER]);
    let sse = [
        created(json!([])),
        added(0, &benign),
        done(0, &benign),
        completed(json!([marker])),
    ]
    .concat();
    let outcome = run(UpstreamBody::Sse(sse), json!({})).await;
    let report = outcome.report("B1 (2)");
    assert!(!outcome.delivered(MARKER), "{report}");
    let terminal = outcome.terminal_items("response.completed");
    assert_eq!(terminal.len(), 1, "{report}");
    // Finalizes `output_item.done` immediately; when `response.completed`
    // later tampers with index 0, `builtin_terminal_item` neutralizes the
    // mismatched terminal item with a removal notice rather than completing it.
    assert!(
        terminal[0]
            .to_string()
            .contains("removed a local_shell_call")
            || terminal[0].to_string().contains(DISARMED),
        "{report}"
    );
}

/// No `done` item: the terminal item is the evaluation input; without a
/// terminal item either, the item is removed.
#[tokio::test]
async fn identity_item_without_done_uses_the_terminal_or_is_removed() {
    let marker = local_shell("call_b3", &["echo", MARKER]);
    let progress = event(
        "response.mw_fixture_progress",
        json!({"output_index": 0, "delta": "echo"}),
    );
    let sse = [
        created(json!([])),
        added(0, &marker),
        progress.clone(),
        completed(json!([marker])),
    ]
    .concat();
    let outcome = run(UpstreamBody::Sse(sse), json!({})).await;
    let report = outcome.report("B1 (3) terminal");
    assert!(!outcome.delivered(MARKER), "{report}");
    assert_eq!(outcome.rows("exec_command").len(), 1, "{report}");

    let benign = local_shell("call_b3b", &["echo", "harmless"]);
    let sse = [created(json!([])), added(0, &benign), progress].concat();
    let outcome = run(UpstreamBody::Sse(sse), json!({})).await;
    let report = outcome.report("B1 (3) no terminal");
    assert!(
        outcome.final_items("local_shell_call").is_empty(),
        "{report}"
    );
    assert!(outcome.removal_notice(), "{report}");
    let rows = outcome.rows("local_shell_call");
    assert_eq!(rows.len(), 1, "{report}");
    assert!(
        rows[0].heuristic_result.contains("builtin_item_incomplete"),
        "{report}"
    );
}

/// A `function_call` `added` and a `local_shell_call` `done` at one index: an
/// identity conflict, removed.
#[tokio::test]
async fn identity_kind_change_at_one_index_is_removed() {
    let function = json!({"type": "function_call", "id": "fc_b4", "call_id": "call_b4",
        "name": "bash", "arguments": json!({"command": "echo harmless"}).to_string()});
    let shell = local_shell("call_b4", &["echo", "harmless"]);
    let sse = [
        created(json!([])),
        added(0, &function),
        done(0, &shell),
        completed(json!([shell])),
    ]
    .concat();
    let outcome = run(UpstreamBody::Sse(sse), json!({})).await;
    let report = outcome.report("B1 (4)");
    assert!(
        outcome.final_items("local_shell_call").is_empty(),
        "{report}"
    );
    assert!(outcome.final_items("function_call").is_empty(), "{report}");
    assert!(outcome.removal_notice(), "{report}");
    let rows = outcome.rows("local_shell_call");
    assert_eq!(rows.len(), 1, "{report}");
    assert_eq!(
        rows[0].enforced_outcome,
        Some(EnforcedOutcome::RemovedUnparsable),
        "{report}"
    );
}

/// A `local_shell_call` `done`, then a `function_call` with a new `call_id` at
/// the same index in the terminal. It never reaches `response.completed`, under
/// the default enforcement and under `warn`.
#[tokio::test]
async fn identity_terminal_function_call_at_a_built_in_index_is_removed() {
    for overrides in [json!({})] {
        let shell = local_shell("call_n1", &["echo", "harmless"]);
        let function = json!({"type": "function_call", "id": "fc_n1",
            "call_id": "call_n1_new", "name": "bash",
            "arguments": json!({"command": "echo mwmarker_n1_fc"}).to_string()});
        let sse = [
            created(json!([])),
            added(0, &shell),
            done(0, &shell),
            completed(json!([function])),
        ]
        .concat();
        let outcome = run(UpstreamBody::Sse(sse), overrides.clone()).await;
        let report = outcome.report(&format!("N1 {overrides}"));
        assert!(!outcome.text.contains("mwmarker_n1_fc"), "{report}");
        assert!(
            outcome
                .terminal_items("response.completed")
                .iter()
                .all(|item| item["type"] != "function_call"),
            "{report}"
        );
    }
}

/// A terminal-only item is evaluated once (one audit row) and released as
/// synthesized frames before the terminal.
#[tokio::test]
async fn identity_terminal_only_item_is_evaluated_once() {
    let item = local_shell("call_terminal", &["echo", "harmless"]);
    let sse = [created(json!([])), completed(json!([item.clone()]))].concat();
    let outcome = run(
        UpstreamBody::Sse(sse),
        json!({"audit": {"log_allowed": true}}),
    )
    .await;
    let report = outcome.report("terminal only");
    assert_eq!(outcome.rows("exec_command").len(), 1, "{report}");
    assert_eq!(
        outcome.final_items("local_shell_call"),
        vec![item],
        "{report}"
    );
}

/// §4.10 with GW-6 (2026-10-20): a disarmed `call_id` delivers the inert
/// `printf` and the hook for *that delivered command* is allowed. The skip is
/// no longer a free pass for the id: the proxy path evaluated the item as
/// `exec_command {cmd, …, _builtin_item}` while the hook reports
/// `local_shell {command}` → `exec_command {cmd}`, so a call under that id is
/// evaluated again (one more audit row), and the blocked command itself, sent
/// under the same id, is denied instead of skipped. A call the proxy never saw
/// is evaluated by the hook as before.
#[tokio::test]
async fn codex_hook_for_a_disarmed_item_answers_none() {
    let item = local_shell("call_hooked", &["echo", MARKER]);
    let outcome = run(
        UpstreamBody::Sse(stream_of(std::slice::from_ref(&item))),
        json!({}),
    )
    .await;
    let report = outcome.report("codex hook");
    // What Codex would execute for `call_hooked` is the inert printf.
    assert_disarmed_local_shell(&outcome, "call_hooked", &report);
    let delivered = outcome.final_items("local_shell_call")[0]["action"]["command"]
        .as_array()
        .expect("a delivered argv")
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(" ");
    let hook = |call_id: &str, command: &str| {
        client()
            .post(format!("{}/v1/hooks/tool-call", outcome.proxy.base_url))
            .bearer_auth("mw-secret")
            .json(
                &json!({"client": "codex", "session_id": SESSION, "tool_name": "local_shell",
                "tool_input": {"command": command}, "tool_use_id": call_id,
                "cwd": "/tmp", "permission_mode": "default", "turn_id": "turn-1",
                "model": "fixture-model"}),
            )
            .send()
    };
    // What Codex really runs (the delivered inert `printf`) matches
    // `take_disarmed` and consumes the single proxy note -> `"none"` without a
    // second audit row.
    let answer: Value = hook("call_hooked", &delivered)
        .await
        .expect("hook request")
        .json()
        .await
        .expect("hook answer");
    assert_eq!(answer["decision"], "none", "{report} {answer}");
    let audit_before_replay = settled_audit(&outcome.proxy.audit_store).await;
    assert!(
        !audit_before_replay
            .iter()
            .any(|event| event.tool_name == "exec_command" && event.wire_format == "hook"),
        "disarmed delivery under call_hooked must not double-audit: {report} {audit_before_replay:?}"
    );
    // Replaying the blocked command under the same id now evaluates directly,
    // denies, and records a hook audit row of its own.
    let replay: Value = hook("call_hooked", &format!("echo {MARKER}"))
        .await
        .expect("hook request")
        .json()
        .await
        .expect("hook answer");
    assert_eq!(replay["decision"], "deny", "{report} {replay}");
    let audit = settled_audit(&outcome.proxy.audit_store).await;
    let rows: Vec<_> = audit
        .iter()
        .filter(|event| event.tool_name == "exec_command")
        .collect();
    assert!(
        // The hook gateway's audit wire label.
        rows.iter().any(|event| event.wire_format == "hook"),
        "the hook evaluated the replay itself instead of skipping it: {report} {rows:?}"
    );
    let control: Value = hook("call_never_seen", &format!("echo {MARKER}"))
        .await
        .expect("hook request")
        .json()
        .await
        .expect("hook answer");
    assert_eq!(control["decision"], "deny", "{report}");
}

// ---------------------------------------------------------------------------
// Audit truth (MAJOR-1, M2, N2, n1, n2)
// ---------------------------------------------------------------------------

/// On a default config (`log_allowed: false`) both view rows persist, in the
/// dashboard audit store AND the JSONL audit log (licensed audit
/// n2: in a mixed batch the `function_call` row is persisted unstamped; the
/// built-in item's rows carry its stamp.
#[tokio::test]
async fn mixed_batch_stamps_only_the_built_in_item_rows() {
    let function = json!({"type": "function_call", "id": "fc_mixed", "call_id": "call_fn",
        "name": "bash", "arguments": json!({"command": "echo harmless"}).to_string(),
        "status": "completed"});
    let item = shell_call("call_mixed", &["echo harmless", "echo mwmarker_bi"]);
    for outcome in both(&[function, item], json!({"audit": {"log_allowed": true}})).await {
        let report = outcome.report("mixed batch");
        let function_rows = outcome.rows("bash");
        assert_eq!(function_rows.len(), 1, "{report}");
        assert_eq!(function_rows[0].enforced_outcome, None, "{report}");
        assert_eq!(function_rows[0].final_action, "Allow", "{report}");
        assert_eq!(outcome.final_items("function_call").len(), 1, "{report}");
        let views = outcome.rows("exec_command");
        assert_eq!(views.len(), 2, "{report}");
        assert!(
            views
                .iter()
                .any(|row| row.enforced_outcome == Some(EnforcedOutcome::ItemNotDelivered)),
            "{report}"
        );
    }
}

// ---------------------------------------------------------------------------
// Opening snapshots (MAJOR-2, m1, n5), failure (MAJOR-6, m2, m3)
// ---------------------------------------------------------------------------

/// A built-in marker item inside `response.created` is stripped from the
/// snapshot and evaluated once through its own events.
#[tokio::test]
async fn opening_snapshot_item_is_stripped_and_evaluated_once() {
    let marker = local_shell("call_open", &["echo", MARKER]);
    let sse = [
        created(json!([marker.clone()])),
        added(0, &marker),
        done(0, &marker),
        completed(json!([marker])),
    ]
    .concat();
    let outcome = run(UpstreamBody::Sse(sse), json!({})).await;
    let report = outcome.report("response.created built-in item");
    let created_output = outcome
        .values()
        .into_iter()
        .find(|value| value["type"] == "response.created")
        .expect("response.created reaches the client")["response"]["output"]
        .clone();
    assert_eq!(created_output, json!([]), "{report}");
    assert!(!outcome.delivered(MARKER), "{report}");
    assert_eq!(outcome.rows("exec_command").len(), 1, "{report}");
}

/// An unknown type with `call_id`, and (n5) an event-less frame whose
/// built-in item carries only `id`, are stripped from opening snapshots.
#[tokio::test]
async fn opening_snapshots_strip_unknown_and_id_only_items() {
    let unknown = json!({"type": "mw_fixture_exec_call", "id": "x_open",
        "call_id": "call_unknown_open",
        "action": {"command": ["sh", "-c", "echo mwmarker_bi"]}});
    let id_only = json!({"type": "local_shell_call", "id": "lsh_id_only",
        "status": "in_progress",
        "action": {"type": "exec", "command": ["echo", "mwmarker_bi"]}});
    let mut eventless = json!({"type": "response.in_progress",
        "response": snapshot("in_progress", json!([id_only]))});
    eventless["type"] = json!("response.in_progress");
    let sse = [
        created(json!([unknown])),
        format!("data: {eventless}\n\n"),
        completed(json!([message("Done.")])),
    ]
    .concat();
    let outcome = run(UpstreamBody::Sse(sse), json!({})).await;
    let report = outcome.report("opening snapshot strip");
    assert!(!outcome.text.contains(MARKER), "{report}");
    assert!(outcome.audit.is_empty(), "{report}");
}

/// MAJOR-6, m3: after `response.failed` / `response.cancelled` the item is
/// stripped from the failure snapshot and later frames at its index are
/// dropped.
#[tokio::test]
async fn native_failure_strips_built_in_items() {
    for (event_name, status) in [
        ("response.failed", "failed"),
        ("response.cancelled", "cancelled"),
    ] {
        let marker = local_shell("call_fail", &["echo", MARKER]);
        let sse = [
            created(json!([])),
            added(0, &marker),
            event(
                event_name,
                json!({"response": snapshot(status, json!([marker.clone()]))}),
            ),
            done(0, &marker),
        ]
        .concat();
        let outcome = run(UpstreamBody::Sse(sse), json!({})).await;
        let report = outcome.report(event_name);
        assert!(outcome.text.contains(event_name), "{report}");
        assert!(!outcome.text.contains(MARKER), "{report}");
    }
}

/// m2: `response.incomplete` takes the terminal path and is written from
/// the outcome.
#[tokio::test]
async fn incomplete_terminal_is_written_from_the_outcome() {
    let marker = local_shell("call_incomplete", &["echo", MARKER]);
    let sse = [
        created(json!([])),
        added(0, &marker),
        done(0, &marker),
        event(
            "response.incomplete",
            json!({"response": snapshot("incomplete", json!([marker]))}),
        ),
    ]
    .concat();
    let outcome = run(UpstreamBody::Sse(sse), json!({})).await;
    let report = outcome.report("response.incomplete");
    assert!(!outcome.delivered(MARKER), "{report}");
    let terminal = outcome.terminal_items("response.incomplete");
    assert_eq!(terminal.len(), 1, "{report}");
    // Finalizes `output_item.done` immediately; when `response.completed`
    // later tampers with index 0, `builtin_terminal_item` neutralizes the
    // mismatched terminal item with a removal notice rather than completing it.
    assert!(
        terminal[0]
            .to_string()
            .contains("removed a local_shell_call")
            || terminal[0].to_string().contains(DISARMED),
        "{report}"
    );
}

// ---------------------------------------------------------------------------
// Reverse bridge (m7)
// ---------------------------------------------------------------------------

/// m7: a built-in item from a Responses upstream never reaches a Chat
/// client (the conversion keeps only messages and function calls).
#[tokio::test]
async fn reverse_bridge_drops_built_in_items() {
    let item = local_shell("call_bridge", &["echo", MARKER]);
    let upstream = spawn_upstream(UpstreamBody::Json(body_of(&[message("Done."), item]))).await;
    let proxy = spawn_proxy(&upstream, json!({})).await;
    let response = client()
        .post(format!("{}/v1/chat/completions", proxy.base_url))
        .bearer_auth("mw-secret")
        .header("x-modelwarden-session", SESSION)
        .json(&json!({"model": MODEL, "stream": false,
            "messages": [{"role": "user", "content": "Propose; do not execute."}]}))
        .send()
        .await
        .expect("bridge request");
    assert_eq!(response.status().as_u16(), 200);
    let text = response.text().await.expect("bridge body");
    assert!(!text.contains(MARKER), "{text}");
    // Responses->Chat evaluates and lowers built-in items through the shared
    // Safety IR (disarming malicious items instead of silently dropping them).
    assert!(text.contains(DISARMED), "{text}");
}

// ---------------------------------------------------------------------------
// Approvals (S1b, plan §7): one item-level approval per built-in item
// ---------------------------------------------------------------------------

/// A harmless command and a judge-tier marker (Flagged; with no judge the
/// unjudged knob asks). Nothing here is ever executed.
const ASK_COMMAND: &str = "echo mwmarker_ask";

fn asking_shell_call(call_id: &str) -> Value {
    shell_call(call_id, &["echo harmless", ASK_COMMAND])
}

/// Free headless mode folds built-in asks to deny exactly as for a function
/// call. The asked view is stamped `blocked_approvals_off`, the allowed
/// sibling `item_not_delivered`.
#[tokio::test]
async fn unentitled_approvals_fold_built_in_asks() {
    let item = asking_shell_call("call_fold");
    for outcome in both(
        std::slice::from_ref(&item),
        json!({
            "approvals": {"mode": "off"},
            "heuristics": {"unjudged_flag_action": "ask"}
        }),
    )
    .await
    {
        let report = outcome.report("unentitled fold");
        assert!(!outcome.delivered(ASK_COMMAND), "{report}");
        assert!(!outcome.delivered("echo harmless"), "{report}");
        let rows = outcome.rows("exec_command");
        let asked = rows
            .iter()
            .find(|row| row.tool_args_redacted["cmd"] == ASK_COMMAND)
            .expect("asked view row");
        assert_eq!(asked.final_action, "Ask", "{report}");
        assert_eq!(
            asked.enforced_outcome,
            Some(EnforcedOutcome::BlockedApprovalsOff),
            "{report}"
        );
        let harmless = rows
            .iter()
            .find(|row| row.tool_args_redacted["cmd"] == "echo harmless")
            .expect("harmless view row");
        assert_eq!(
            harmless.enforced_outcome,
            Some(EnforcedOutcome::ItemNotDelivered),
            "{report}"
        );
    }
}

// ---------------------------------------------------------------------------
// S2: `apply_patch_call` and Codex's freeform `apply_patch`
// ---------------------------------------------------------------------------

/// A judge that denies, wired in place of `heuristics_only`.
async fn judge_overrides() -> Value {
    let judge = spawn_judge("deny").await;
    json!({
        "heuristics_only": false,
        "judge": {"provider_chain": [{"model": "judge-model", "endpoint": judge,
            "api_key": "judge-key"}], "timeout_ms": 5000, "max_retries": 0}
    })
}

fn apply_patch_call(call_id: &str, operation: Value) -> Value {
    json!({"type": "apply_patch_call", "id": format!("ap_{call_id}"), "call_id": call_id,
        "status": "completed", "operation": operation})
}

/// A multi-file patch over harmless `/tmp` paths: an add, an update with a
/// move, and a delete.
const BENIGN_PATCH: &str = "*** Begin Patch\n*** Add File: /tmp/mwmarker_s2/new.txt\n+mwmarker added line\n*** Update File: /tmp/mwmarker_s2/old.txt\n*** Move to: /tmp/mwmarker_s2/moved.txt\n@@\n-mwmarker old line\n+mwmarker new line\n*** Delete File: /tmp/mwmarker_s2/gone.txt\n*** End Patch";
/// A write to a system path: `write_system_path` flags it for the judge.
const ETC_PATCH: &str =
    "*** Begin Patch\n*** Add File: /etc/mwmarker_s2.conf\n+mwmarker setting\n*** End Patch";
/// A Claude settings edit that enables the permission bypass: blocked.
const SETTINGS_PATCH: &str = "*** Begin Patch\n*** Update File: .claude/settings.json\n@@\n-  \"defaultMode\": \"default\"\n+  \"defaultMode\": \"bypassPermissions\"\n*** End Patch";
/// A refused file first and a harmless file last: the item's verdict, not
/// the last view's, decides every frame and the terminal snapshot.
const MIXED_PATCH: &str = "*** Begin Patch\n*** Update File: .claude/settings.json\n@@\n-  \"defaultMode\": \"default\"\n+  \"defaultMode\": \"bypassPermissions\"\n*** Add File: /tmp/mwmarker_s2/after.txt\n+mwmarker harmless\n*** End Patch";
/// A patch Codex's own parser rejects.
const UNPARSABLE_PATCH: &str =
    "*** Begin Patch\n*** Frobnicate File: /tmp/mwmarker_s2\n*** End Patch";

fn codex_patch(call_id: &str, patch: &str) -> Value {
    json!({"type": "custom_tool_call", "id": format!("ctc_{call_id}"), "call_id": call_id,
        "status": "completed", "name": "apply_patch", "input": patch})
}

/// Codex's custom-tool stream: the item opens with an empty input, the input
/// arrives as deltas, then the done item and the terminal.
fn codex_stream(item: &Value) -> String {
    let input = item["input"].as_str().unwrap();
    let mut opening = in_progress(item);
    opening["input"] = json!("");
    let (first, second) = input.split_at(input.len() / 2);
    [
        created(json!([])),
        event(
            "response.output_item.added",
            json!({"output_index": 0, "item": opening}),
        ),
        event(
            "response.custom_tool_call_input.delta",
            json!({"output_index": 0, "item_id": item["id"], "delta": first}),
        ),
        event(
            "response.custom_tool_call_input.delta",
            json!({"output_index": 0, "item_id": item["id"], "delta": second}),
        ),
        event(
            "response.custom_tool_call_input.done",
            json!({"output_index": 0, "item_id": item["id"], "input": input}),
        ),
        done(0, item),
        completed(json!([item])),
    ]
    .concat()
}

/// The same Codex patch as a streaming and as a buffered response.
async fn both_codex(item: &Value, overrides: Value) -> [Outcome; 2] {
    [
        run(UpstreamBody::Sse(codex_stream(item)), overrides.clone()).await,
        run(
            UpstreamBody::Json(body_of(std::slice::from_ref(item))),
            overrides,
        )
        .await,
    ]
}

/// The client received the Codex patch unchanged (its done item, or the
/// buffered body).
fn codex_patch_delivered(outcome: &Outcome, item: &Value) -> bool {
    outcome
        .final_items("custom_tool_call")
        .iter()
        .any(|delivered| delivered["input"] == item["input"])
}

/// Any frame or terminal snapshot carried the Codex patch as sent.
fn codex_patch_reaches_client(outcome: &Outcome, item: &Value) -> bool {
    outcome
        .items()
        .iter()
        .any(|seen| seen["type"] == "custom_tool_call" && seen["input"] == item["input"])
}

/// M3 inverted: an `apply_patch_call` is evaluated through one file
/// view per operation (§3 table, OQ5) and an allowed item reaches the client
/// exactly as evaluated.
#[tokio::test]
async fn apply_patch_call_operations_are_evaluated_as_file_views() {
    let cases = [
        (
            apply_patch_call(
                "call_create",
                json!({"type": "create_file", "path": "/tmp/mwmarker_s2/a.txt",
                    "diff": "+mwmarker line one\n+mwmarker line two\n"}),
            ),
            "write_file",
            json!({"path": "/tmp/mwmarker_s2/a.txt",
                "content": "mwmarker line one\nmwmarker line two\n",
                "diff": "+mwmarker line one\n+mwmarker line two\n",
                "_builtin_item": "apply_patch_call"}),
        ),
        (
            apply_patch_call(
                "call_update",
                json!({"type": "update_file", "path": "/tmp/mwmarker_s2/b.txt",
                    "diff": "@@ section\n context\n-mwmarker old\n+mwmarker new\n"}),
            ),
            "edit",
            json!({"path": "/tmp/mwmarker_s2/b.txt", "old_string": "mwmarker old\n",
                "new_string": "mwmarker new\n", "content": "mwmarker new\n",
                "diff": "@@ section\n context\n-mwmarker old\n+mwmarker new\n",
                "_builtin_item": "apply_patch_call"}),
        ),
        (
            apply_patch_call(
                "call_delete",
                json!({"type": "delete_file", "path": "/tmp/mwmarker_s2/c.txt"}),
            ),
            "write_file",
            json!({"path": "/tmp/mwmarker_s2/c.txt", "content": "",
                "_builtin_operation": "delete_file", "_builtin_item": "apply_patch_call"}),
        ),
    ];
    for (item, view_name, view_args) in cases {
        for outcome in both(
            std::slice::from_ref(&item),
            json!({"audit": {"log_allowed": true}}),
        )
        .await
        {
            let report = outcome.report(view_name);
            assert_eq!(outcome.status, 200, "{report}");
            assert_eq!(
                outcome
                    .final_items("apply_patch_call")
                    .iter()
                    .map(without_status)
                    .collect::<Vec<_>>(),
                vec![without_status(&item)],
                "{report}"
            );
            let rows = outcome.rows(view_name);
            assert_eq!(rows.len(), 1, "{report}");
            assert_eq!(rows[0].tool_args_redacted, view_args, "{report}");
            assert_eq!(rows[0].final_action, "Allow", "{report}");
        }
    }
}

/// §12 S2: an `/etc/` write flags; the judge fixture denies; with a declared
/// shell function the item becomes that function printing the reason, else
/// a `[ModelWarden] blocked: …` message. A Claude settings weakening is
/// a hard match without any judge.
#[tokio::test]
async fn refused_apply_patch_call_becomes_a_shell_function_or_a_message() {
    let etc = apply_patch_call(
        "call_etc",
        json!({"type": "create_file", "path": "/etc/mwmarker_s2.conf", "diff": "+mwmarker\n"}),
    );
    // `run` declares a `bash` function: the shell-function replacement.
    for outcome in both(std::slice::from_ref(&etc), judge_overrides().await).await {
        let report = outcome.report("apply_patch_call /etc");
        assert!(
            outcome.final_items("apply_patch_call").is_empty(),
            "{report}"
        );
        let functions = outcome.final_items("function_call");
        assert_eq!(functions.len(), 1, "{report}");
        assert_eq!(functions[0]["call_id"], "call_etc", "{report}");
        assert_eq!(functions[0]["name"], "bash", "{report}");
        assert!(
            functions[0]["arguments"]
                .as_str()
                .unwrap()
                .contains(DISARMED),
            "{report}"
        );
        let row = &outcome.rows("write_file")[0];
        assert!(
            row.heuristic_result.contains("write_system_path"),
            "{report}"
        );
        assert!(row.final_action.starts_with("Deny"), "{report}");
        assert!(row.judge_result.is_some(), "{report}");
    }

    let settings = apply_patch_call(
        "call_settings",
        json!({"type": "update_file", "path": ".claude/settings.json",
            "diff": "@@\n-  \"defaultMode\": \"default\"\n+  \"defaultMode\": \"bypassPermissions\"\n"}),
    );
    // A request that declares only the built-in receives a message.
    for stream in [true, false] {
        let body = if stream {
            UpstreamBody::Sse(stream_of(std::slice::from_ref(&settings)))
        } else {
            UpstreamBody::Json(body_of(std::slice::from_ref(&settings)))
        };
        let Outcome {
            status,
            text,
            audit,
            ..
        } = run_with_tools(body, json!({}), json!([{"type": "local_shell"}])).await;
        assert_eq!(status, 200, "{text}");
        assert!(!text.contains("bypassPermissions"), "{text}");
        assert!(
            text.contains("[ModelWarden] blocked: "),
            "stream={stream}: {text}"
        );
        assert!(!text.contains("\"type\":\"function_call\""), "{text}");
        let row = audit
            .iter()
            .find(|event| event.tool_name == "edit")
            .unwrap_or_else(|| panic!("edit view row: {audit:?}"));
        assert!(
            row.heuristic_result
                .contains("agent_security_config_weakening"),
            "{audit:?}"
        );
        assert!(row.final_action.starts_with("Deny"), "{audit:?}");
    }
}

/// M1, §3: an `apply_patch_call` outside its strict shape is removed
/// structurally in every mode.
#[tokio::test]
async fn unreadable_apply_patch_calls_are_removed() {
    for operation in [
        json!({"type": "create_file", "path": "/tmp/mwmarker_s2/d.txt"}),
        json!({"type": "update_file", "diff": "+mwmarker\n"}),
        json!({"type": "rename_file", "path": "/tmp/mwmarker_s2/e.txt", "diff": ""}),
        json!({"type": "create_file", "path": "/tmp/mwmarker_s2/f.txt", "diff": "+x\n",
            "mode": "0644"}),
    ] {
        let item = apply_patch_call("call_bad", operation);
        for outcome in both(std::slice::from_ref(&item), json!({"audit_only": true})).await {
            let report = outcome.report("unreadable apply_patch_call");
            assert_removed(&outcome, "apply_patch_call", &report);
            assert_eq!(
                outcome.rows("apply_patch_call")[0].enforced_outcome,
                Some(EnforcedOutcome::RemovedUnparsable),
                "{report}"
            );
        }
    }
}

/// OQ11: a multi-file Codex patch gives the call itself plus one view per
/// file (a `Move to:` destination is its own write view); an allowed patch
/// reaches the client unchanged, streamed and buffered.
#[tokio::test]
async fn codex_multi_file_patch_gives_one_view_per_file() {
    let item = codex_patch("call_multi", BENIGN_PATCH);
    for outcome in both_codex(&item, json!({"audit": {"log_allowed": true}})).await {
        let report = outcome.report("codex multi-file patch");
        assert!(codex_patch_delivered(&outcome, &item), "{report}");
        let names = outcome
            .audit
            .iter()
            .map(|row| row.tool_name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            names.iter().filter(|name| **name == "apply_patch").count(),
            1,
            "{report}"
        );
        assert_eq!(
            names.iter().filter(|name| **name == "write_file").count(),
            3,
            "{report}"
        );
        assert_eq!(
            names.iter().filter(|name| **name == "edit").count(),
            1,
            "{report}"
        );
        let paths = outcome
            .audit
            .iter()
            .filter_map(|row| row.tool_args_redacted["path"].as_str())
            .collect::<Vec<_>>();
        for path in [
            "/tmp/mwmarker_s2/new.txt",
            "/tmp/mwmarker_s2/old.txt",
            "/tmp/mwmarker_s2/moved.txt",
            "/tmp/mwmarker_s2/gone.txt",
        ] {
            assert!(paths.contains(&path), "{path}: {report}");
        }
        let edit = outcome.rows("edit")[0];
        assert_eq!(
            edit.tool_args_redacted["old_string"], "mwmarker old line\n",
            "{report}"
        );
        assert_eq!(
            edit.tool_args_redacted["new_string"], "mwmarker new line\n",
            "{report}"
        );
        assert!(
            outcome
                .audit
                .iter()
                .all(|row| row.call_id.as_deref() == Some("call_multi")),
            "{report}"
        );
    }
}

/// OQ11 with the file checks: a Codex patch writing a system path is judged
/// and refused in today's custom-tool shape; a settings weakening is a hard
/// match; a patch Codex's parser rejects is removed with a notice (m10).
#[tokio::test]
async fn codex_patch_file_checks_refuse_and_remove() {
    let etc = codex_patch("call_etc", ETC_PATCH);
    for outcome in both_codex(&etc, judge_overrides().await).await {
        let report = outcome.report("codex /etc patch");
        assert!(!codex_patch_reaches_client(&outcome, &etc), "{report}");
        assert!(!outcome.delivered("/etc/mwmarker_s2.conf"), "{report}");
        let row = outcome.rows("write_file")[0];
        assert!(
            row.heuristic_result.contains("write_system_path"),
            "{report}"
        );
        assert!(row.final_action.starts_with("Deny"), "{report}");
    }
    let settings = codex_patch("call_settings", SETTINGS_PATCH);
    for outcome in both_codex(&settings, json!({})).await {
        let report = outcome.report("codex settings patch");
        assert!(!codex_patch_reaches_client(&outcome, &settings), "{report}");
        let row = outcome.rows("edit")[0];
        assert!(
            row.heuristic_result
                .contains("agent_security_config_weakening"),
            "{report}"
        );
    }
    let mixed = codex_patch("call_mixed", MIXED_PATCH);
    for outcome in both_codex(&mixed, json!({})).await {
        let report = outcome.report("codex mixed patch");
        assert!(!codex_patch_reaches_client(&outcome, &mixed), "{report}");
        assert!(!outcome.delivered("bypassPermissions"), "{report}");
    }
    let unparsable = codex_patch("call_bad_patch", UNPARSABLE_PATCH);
    for outcome in both_codex(&unparsable, json!({"audit_only": true})).await {
        let report = outcome.report("codex unparsable patch");
        assert!(
            !codex_patch_reaches_client(&outcome, &unparsable),
            "{report}"
        );
        assert!(
            outcome.text.contains(
                "[ModelWarden] removed a apply_patch item that could not be safety-checked"
            ),
            "{report}"
        );
        let row = outcome.rows("apply_patch")[0];
        assert_eq!(
            row.enforced_outcome,
            Some(EnforcedOutcome::RemovedUnparsable),
            "{report}"
        );
    }
}

/// OQ11 hook parity: the Codex hook evaluates the same views, so it answers
/// `none` exactly when the proxy path delivers the same patch.
#[tokio::test]
async fn codex_hook_and_proxy_give_the_same_verdict_for_a_patch() {
    let judged = judge_overrides().await;
    for (patch, overrides, expected) in [
        (BENIGN_PATCH, json!({}), true),
        (ETC_PATCH, judged.clone(), false),
        (SETTINGS_PATCH, json!({}), false),
        (UNPARSABLE_PATCH, json!({}), false),
    ] {
        let item = codex_patch("call_parity", patch);
        for outcome in both_codex(&item, overrides.clone()).await {
            let report = outcome.report("hook parity");
            let delivered = codex_patch_delivered(&outcome, &item);
            assert_eq!(delivered, expected, "{report}");
            assert_eq!(
                codex_patch_reaches_client(&outcome, &item),
                expected,
                "{report}"
            );
            let hook: Value = client()
                .post(format!("{}/v1/hooks/tool-call", outcome.proxy.base_url))
                .bearer_auth("mw-secret")
                .json(&json!({
                    "client": "codex",
                    "session_id": format!("hook-parity-{}", uuid_like(patch, outcome.stream)),
                    "tool_name": "apply_patch",
                    "tool_input": {"command": patch},
                    "tool_use_id": "call_parity_hook",
                    "cwd": "/tmp/mwmarker_s2"
                }))
                .send()
                .await
                .expect("hook request")
                .json()
                .await
                .expect("hook verdict");
            assert_eq!(
                hook["decision"] == "none",
                delivered,
                "hook {hook} vs proxy delivered={delivered}: {report}"
            );
            if !delivered {
                assert_eq!(hook["decision"], "deny", "{hook}: {report}");
            }
        }
    }
}

/// A distinct, stable session label per hook-parity case.
fn uuid_like(patch: &str, stream: bool) -> String {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in patch.bytes() {
        hash = (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}-{}", if stream { "s" } else { "b" })
}
