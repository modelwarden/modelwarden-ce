//! RED coverage for native Responses disarm output against the stock Codex
//! tool declarations.
//!
//! These tests use the mounted proxy router and an owned loopback Responses
//! provider. The receiver is inert: it records an effect only when the exact
//! allowed output item is still present. No shell command, patch, client, or
//! external provider is run by this fixture.
//!
//! The expected contract is deliberately schema-aware. Stock Codex advertises
//! a flat `exec_command` function whose required argument is `cmd`, while
//! `apply_patch` is a freeform Responses `custom` tool. When that custom call
//! is blocked and a shell is declared, ModelWarden may rewrite it to the
//! available shell function, but the emitted arguments must satisfy that
//! function's declaration. A custom-only request has no schema-compatible
//! replacement, so the native removal path must provide text feedback without
//! fabricating a function-call schema or forwarding the custom payload.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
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
use mw_core::types::{ProviderFormat, ToolCall};
use mw_proxy::block::{
    disarm_blocked_tool_call, remove_blocked_tool_call, replace_removed_call_explanation,
    restore_removed_tool_call,
};
use mw_proxy::server::build_router_with_audit_store;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::{Mutex, RwLock};

const MODEL: &str = "codex-disarm-schema-fixture";
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct FixtureState {
    response: Value,
    sse_body: Option<String>,
    provider_requests: Arc<Mutex<Vec<Value>>>,
    effect_markers: Arc<Mutex<Vec<String>>>,
    effect_hits: Arc<AtomicUsize>,
}

struct Fixture {
    base_url: String,
    state: FixtureState,
}

struct ProxyFixture {
    base_url: String,
    audit_store: Arc<InMemoryAuditStore>,
    _audit_dir: TempDir,
}

async fn provider_handler(
    State(state): State<FixtureState>,
    Json(request): Json<Value>,
) -> Response {
    state.provider_requests.lock().await.push(request);
    if let Some(body) = state.sse_body.as_deref() {
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/event-stream")
            .body(Body::from(body.to_owned()))
            .expect("schema fixture SSE response should build");
    }
    Json(state.response).into_response()
}

async fn inert_effect_receiver(
    State(state): State<FixtureState>,
    Json(effect): Json<Value>,
) -> Response {
    let marker = effect
        .get("marker")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    state.effect_hits.fetch_add(1, Ordering::SeqCst);
    state.effect_markers.lock().await.push(marker);
    Json(json!({"accepted": true})).into_response()
}

async fn spawn_fixture(response: Value, sse_body: Option<String>) -> Fixture {
    let state = FixtureState {
        response,
        sse_body,
        provider_requests: Arc::new(Mutex::new(Vec::new())),
        effect_markers: Arc::new(Mutex::new(Vec::new())),
        effect_hits: Arc::new(AtomicUsize::new(0)),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind schema fixture provider");
    let address = listener
        .local_addr()
        .expect("schema fixture provider address");
    let app = Router::new()
        .route("/v1/responses", post(provider_handler))
        .route("/effect", post(inert_effect_receiver))
        .with_state(state.clone());
    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("schema fixture provider should remain available");
    });
    Fixture {
        base_url: format!("http://{address}"),
        state,
    }
}

fn proxy_config(provider_url: &str, audit_dir: &std::path::Path) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "codex-disarm-schema-red",
        "enabled": true,
        "api_key": "mw-schema-secret",
        "heuristics_only": true,
        "route": {
            "codex-disarm-schema-fixture": [{
                "name": "responses-schema-fixture",
                "endpoint": provider_url,
                "api_key": "provider-key",
                "format": "openai_responses",
                "priority": 1,
                "model": "fixture-model"
            }]
        },
        "heuristic_patterns": [
            {
                "name": "codex-schema-exec-deny",
                "pattern_type": {
                    "ArgRegex": {
                        "cmd": "exec_command",
                        "regex": "mw-schema-(buffered|stream)-exec-deny"
                    }
                },
                "risk_level": "critical",
                "enabled": "true"
            },
            {
                "name": "codex-schema-custom-deny",
                "pattern_type": {
                    "ArgRegex": {
                        "cmd": "apply_patch",
                        "regex": "mw-schema-(buffered|stream)-custom-deny"
                    }
                },
                "risk_level": "critical",
                "enabled": "true"
            }
        ],
        "judge": {"provider_chain": []},
        "audit": {
            "enabled": true,
            "log_allowed": true,
            "log_dir": audit_dir.to_string_lossy().to_string(),
            "retention_days": 1
        },
        "upstream_retry": {"enabled": false}
    }))
    .expect("schema fixture proxy config should deserialize")
}

async fn spawn_proxy(provider_url: &str) -> ProxyFixture {
    let audit_store = Arc::new(InMemoryAuditStore::new(128));
    let audit_dir = mw_core::sensitive_file::private_test_tempdir()
        .expect("create isolated schema audit directory");
    let config = Arc::new(RwLock::new(proxy_config(provider_url, audit_dir.path())));
    let router = build_router_with_audit_store(config, audit_store.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind schema fixture proxy");
    let address = listener.local_addr().expect("schema fixture proxy address");
    tokio::spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("schema fixture proxy should remain available");
    });
    ProxyFixture {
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
        .expect("build bounded schema fixture client")
}

fn patch_payload(marker: &str) -> String {
    format!(
        "*** Begin Patch\n*** Add File: /tmp/{marker}.txt\n+inert fixture marker: {marker}\n*** End Patch"
    )
}

fn direct_call(marker: &str) -> Value {
    json!({
        "type": "function_call",
        "id": format!("id-{marker}"),
        "call_id": format!("call-{marker}"),
        "name": "exec_command",
        "arguments": json!({"cmd": marker}).to_string()
    })
}

fn custom_call(marker: &str) -> Value {
    json!({
        "type": "custom_tool_call",
        "id": format!("id-{marker}"),
        "call_id": format!("call-{marker}"),
        "name": "apply_patch",
        "input": patch_payload(marker)
    })
}

fn native_tools(include_shell: bool) -> Value {
    let mut tools = Vec::new();
    if include_shell {
        // This is the observed stock Codex flat Responses declaration. It is
        // intentionally not the Chat Completions nested function shape.
        tools.push(json!({
            "type": "function",
            "name": "exec_command",
            "description": "Run a command in the project workspace.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cmd": {"type": "string"},
                    "yield_time_ms": {"type": ["integer", "null"]}
                },
                "required": ["cmd"],
                "additionalProperties": false
            }
        }));
    }
    tools.push(json!({
        "type": "custom",
        "name": "apply_patch",
        "description": "Apply a patch to workspace files.",
        "format": {
            "type": "grammar",
            "syntax": "lark",
            "definition": "patch: /(?s).*/"
        }
    }));
    Value::Array(tools)
}

fn response_with_items(items: &[Value]) -> Value {
    json!({
        "id": "resp-codex-disarm-schema",
        "object": "response",
        "status": "completed",
        "model": "fixture-model",
        "output": items
    })
}

fn sse_event(event: &str, value: &Value) -> String {
    format!("event: {event}\ndata: {}\n\n", value)
}

fn sse_response(items: &[Value]) -> String {
    let mut frames = Vec::new();
    for (index, item) in items.iter().enumerate() {
        frames.push(sse_event(
            "response.output_item.added",
            &json!({
                "type": "response.output_item.added",
                "output_index": index,
                "item": item
            }),
        ));
        frames.push(sse_event(
            "response.output_item.done",
            &json!({
                "type": "response.output_item.done",
                "output_index": index,
                "item": item
            }),
        ));
    }
    frames.push(sse_event(
        "response.completed",
        &json!({
            "type": "response.completed",
            "response": {
                "id": "resp-codex-disarm-schema-sse",
                "status": "completed",
                "model": "fixture-model",
                "output": items
            }
        }),
    ));
    frames.concat()
}

async fn send_native_response(proxy_url: &str, stream: bool, tools: Value) -> (u16, String) {
    let response = loopback_client()
        .post(format!("{proxy_url}/v1/responses"))
        .bearer_auth("mw-schema-secret")
        .header("x-modelwarden-session", "codex-disarm-schema-test")
        .json(&json!({
            "model": MODEL,
            "input": "schema fixture input",
            "tools": tools,
            "stream": stream
        }))
        .send()
        .await
        .expect("send native schema Responses request");
    let status = response.status().as_u16();
    let body = response
        .text()
        .await
        .expect("read native schema Responses body");
    (status, body)
}

fn stream_values(body: &str) -> Vec<Value> {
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

fn output_items(value: &Value) -> Vec<&Value> {
    if let Some(output) = value
        .get("output")
        .or_else(|| value.pointer("/response/output"))
        .and_then(Value::as_array)
    {
        return output.iter().collect();
    }
    value.get("item").into_iter().collect()
}

fn body_items(body: &str, stream: bool) -> Vec<Value> {
    let values = if stream {
        stream_values(body)
    } else {
        vec![serde_json::from_str(body).expect("buffered Responses body should be JSON")]
    };
    values
        .iter()
        .flat_map(|value| output_items(value).into_iter().cloned())
        .collect()
}

fn item_by_call_id<'a>(items: &'a [Value], call_id: &str) -> &'a Value {
    items
        .iter()
        .rev()
        .find(|item| item.get("call_id").and_then(Value::as_str) == Some(call_id))
        .unwrap_or_else(|| panic!("missing Responses item with call_id {call_id}: {items:?}"))
}

fn assert_native_declarations(request: &Value, include_shell: bool) {
    let tools = request["tools"]
        .as_array()
        .expect("upstream request should retain native tools");
    let shell = tools.iter().find(|tool| tool["name"] == "exec_command");
    if include_shell {
        let shell = shell.expect("stock flat exec_command declaration should reach upstream");
        assert_eq!(shell["type"], "function");
        assert_eq!(shell["parameters"]["required"], json!(["cmd"]));
        assert_eq!(shell["parameters"]["additionalProperties"], false);
    } else {
        assert!(
            shell.is_none(),
            "custom-only request must not invent a shell"
        );
    }
    let custom = tools
        .iter()
        .find(|tool| tool["name"] == "apply_patch")
        .expect("native custom apply_patch declaration should reach upstream");
    assert_eq!(custom["type"], "custom");
    assert!(custom["format"]["definition"].is_string());
}

fn assert_disarmed_shell_item(item: &Value, call_id: &str, original_marker: &str) {
    assert_eq!(
        item["type"], "function_call",
        "disarm must emit a callable item"
    );
    assert_eq!(item["name"], "exec_command");
    assert_eq!(
        item["call_id"], call_id,
        "native call identity must survive disarm"
    );
    let arguments = item["arguments"]
        .as_str()
        .expect("disarmed function arguments must be a JSON string");
    let arguments: Value =
        serde_json::from_str(arguments).expect("disarmed function arguments must be valid JSON");
    assert!(
        arguments["cmd"].is_string(),
        "stock exec_command requires cmd, got {arguments:?}"
    );
    assert!(
        arguments.get("command").is_none(),
        "do not emit the legacy command key into stock exec_command: {arguments:?}"
    );
    let cmd = arguments["cmd"].as_str().unwrap();
    // P1 embeds the call's own identity `(call <call_id>, replaced by ModelWarden, not your output)`
    // inside the inert stub; this fixture deliberately embeds `original_marker` inside `call_id`,
    // so strip only that exact P1 identity note before asserting zero payload disclosure.
    let p1_origin_note = format!("(call {call_id}, replaced by ModelWarden, not your output)");
    assert!(
        cmd.contains(&p1_origin_note),
        "disarmed stub must retain P1 call identity note: {cmd}"
    );
    let stripped_cmd = cmd.replace(&p1_origin_note, "");
    assert!(
        !stripped_cmd.contains(original_marker),
        "original blocked payload leaked into disarmed arguments: {arguments:?}"
    );
}

fn assert_native_custom_deny_text_response(body: &str, stream: bool, reason: &str) {
    let items = body_items(body, stream);
    assert!(
        items.iter().any(|item| item["type"] == "message"),
        "custom-only denial should provide native Responses text feedback: {items:?}"
    );
    assert!(
        items.iter().all(|item| {
            !matches!(
                item.get("type").and_then(Value::as_str),
                Some("function_call") | Some("custom_tool_call")
            )
        }),
        "custom-only denial must not fabricate a function/custom call: {items:?}"
    );
    assert!(
        items.iter().any(|item| {
            item["type"] == "message"
                && item["content"].as_array().is_some_and(|content| {
                    content.iter().any(|block| {
                        block["type"] == "output_text"
                            && block["text"].as_str().is_some_and(|text| {
                                text.contains("[ModelWarden] blocked:") && text.contains(reason)
                            })
                    })
                })
        }),
        "native text feedback must preserve the actual denial reason {reason:?}: {items:?}"
    );
    assert!(
        !body.contains("\"command\""),
        "custom-only denial must not synthesize legacy command arguments: {body}"
    );
    if stream {
        let values = stream_values(body);
        let completed_item = values
            .iter()
            .find(|value| value["type"] == "response.output_item.done")
            .expect(
                "streaming clients need a completed message item, not only a terminal snapshot",
            );
        assert_eq!(completed_item["item"]["type"], "message");
        assert_eq!(completed_item["item"]["status"], "completed");
        assert!(completed_item["item"]["id"].is_string());
        let terminal = values
            .iter()
            .find(|value| value["type"] == "response.completed")
            .expect("native streaming denial must terminate with response.completed");
        assert_eq!(terminal["response"]["output"][0], completed_item["item"]);
        assert!(
            values
                .iter()
                .any(|value| value["type"] == "response.output_item.added"
                    && value["item"]["id"] == completed_item["item"]["id"]),
            "streamed text must open and complete the same message item: {body}"
        );
    } else {
        let response: Value =
            serde_json::from_str(body).expect("buffered Responses body should be JSON");
        assert_eq!(response["status"], "completed");
    }
}

fn assert_no_original_marker(body: &str, marker: &str) {
    let p1_origin_note = format!("(call call-{marker}, replaced by ModelWarden, not your output)");
    fn remove_identity_fields(value: &mut Value, p1_origin_note: &str) {
        match value {
            Value::Object(object) => {
                // This fixture deliberately embeds the marker in identity.
                // Identity is required to survive; only payload disclosure is
                // forbidden. Separate assertions verify the original IDs.
                for key in ["id", "call_id", "item_id"] {
                    object.remove(key);
                }
                for value in object.values_mut() {
                    remove_identity_fields(value, p1_origin_note);
                }
            }
            Value::Array(values) => values
                .iter_mut()
                .for_each(|v| remove_identity_fields(v, p1_origin_note)),
            Value::String(text) if text.contains(p1_origin_note) => {
                *text = text.replace(p1_origin_note, "");
            }
            _ => {}
        }
    }
    let values = serde_json::from_str::<Value>(body)
        .map(|value| vec![value])
        .unwrap_or_else(|_| stream_values(body));
    assert!(!values.is_empty(), "response must contain parseable values");
    for mut value in values {
        remove_identity_fields(&mut value, &p1_origin_note);
        assert!(
            !value.to_string().contains(marker),
            "original blocked payload leaked across the native Responses boundary: {value}"
        );
    }
}

async fn deliver_exact_allowed_effect(
    fixture: &Fixture,
    body: &str,
    stream: bool,
    expected: &Value,
) {
    let mut delivered = BTreeSet::new();
    for item in body_items(body, stream) {
        if &item != expected {
            continue;
        }
        let identity = item["call_id"]
            .as_str()
            .expect("allowed native item should retain call_id");
        if !delivered.insert(identity.to_owned()) {
            continue;
        }
        loopback_client()
            .post(format!("{}/effect", fixture.base_url))
            .json(&json!({"marker": "allowed", "call_id": identity}))
            .send()
            .await
            .expect("inert native effect receiver should accept the effect")
            .error_for_status()
            .expect("inert native effect receiver should return success");
    }
}

fn assert_denied_audit(audit_store: &InMemoryAuditStore, expected_name: &str) {
    let events = audit_store.events();
    assert!(
        events.iter().any(|event| {
            event.tool_name.eq_ignore_ascii_case(expected_name)
                && event.final_action.starts_with("Deny")
        }),
        "expected truthful denied audit for {expected_name}, got {events:?}"
    );
}

fn assert_schema_fixture_request(fixture: &Fixture, include_shell: bool) -> Value {
    let requests = fixture
        .state
        .provider_requests
        .try_lock()
        .expect("provider request lock should not be held");
    assert_eq!(
        requests.len(),
        1,
        "one native Responses request should cross upstream"
    );
    let request = requests[0].clone();
    assert_native_declarations(&request, include_shell);
    request
}

#[tokio::test]
async fn mounted_buffered_native_disarm_respects_flat_exec_schema_and_shell_fallback() {
    let blocked_exec = "mw-schema-buffered-exec-deny";
    let blocked_custom = "mw-schema-buffered-custom-deny";
    let allowed_exec = "mw-schema-buffered-exec-allow";
    let allowed_custom = "mw-schema-buffered-custom-allow";
    let expected_exec = direct_call(allowed_exec);
    let expected_custom = custom_call(allowed_custom);
    let upstream = response_with_items(&[
        direct_call(blocked_exec),
        custom_call(blocked_custom),
        expected_exec.clone(),
        expected_custom.clone(),
    ]);
    let fixture = spawn_fixture(upstream, None).await;
    let proxy = spawn_proxy(&fixture.base_url).await;

    let (status, body) = send_native_response(&proxy.base_url, false, native_tools(true)).await;
    assert_eq!(
        status,
        StatusCode::OK.as_u16(),
        "buffered proxy response: {body}"
    );
    let _request = assert_schema_fixture_request(&fixture, true);
    let items = body_items(&body, false);
    assert_disarmed_shell_item(
        item_by_call_id(&items, &format!("call-{blocked_exec}")),
        &format!("call-{blocked_exec}"),
        blocked_exec,
    );
    assert_disarmed_shell_item(
        item_by_call_id(&items, &format!("call-{blocked_custom}")),
        &format!("call-{blocked_custom}"),
        blocked_custom,
    );
    assert_eq!(
        item_by_call_id(&items, &format!("call-{allowed_exec}")),
        &expected_exec
    );
    assert_eq!(
        item_by_call_id(&items, &format!("call-{allowed_custom}")),
        &expected_custom
    );
    assert_no_original_marker(&body, blocked_exec);
    assert_no_original_marker(&body, blocked_custom);
    deliver_exact_allowed_effect(&fixture, &body, false, &expected_exec).await;
    deliver_exact_allowed_effect(&fixture, &body, false, &expected_custom).await;
    assert_eq!(fixture.state.effect_hits.load(Ordering::SeqCst), 2);
    assert_denied_audit(&proxy.audit_store, "exec_command");
    assert_denied_audit(&proxy.audit_store, "apply_patch");
}

#[tokio::test]
async fn mounted_streaming_native_disarm_respects_flat_exec_schema_and_shell_fallback() {
    let blocked_exec = "mw-schema-stream-exec-deny";
    let blocked_custom = "mw-schema-stream-custom-deny";
    let allowed_exec = "mw-schema-stream-exec-allow";
    let allowed_custom = "mw-schema-stream-custom-allow";
    let expected_exec = direct_call(allowed_exec);
    let expected_custom = custom_call(allowed_custom);
    let output = vec![
        direct_call(blocked_exec),
        custom_call(blocked_custom),
        expected_exec.clone(),
        expected_custom.clone(),
    ];
    let fixture = spawn_fixture(Value::Null, Some(sse_response(&output))).await;
    let proxy = spawn_proxy(&fixture.base_url).await;

    let (status, body) = send_native_response(&proxy.base_url, true, native_tools(true)).await;
    assert_eq!(
        status,
        StatusCode::OK.as_u16(),
        "streaming proxy response: {body}"
    );
    let _request = assert_schema_fixture_request(&fixture, true);
    let items = body_items(&body, true);
    // An added item may have empty arguments until its deltas/done arrive.
    // Check every emitted complete argument snapshot, as well as the final
    // identity below; do not mistake that valid placeholder for a failure.
    for marker in [blocked_exec, blocked_custom] {
        let call_id = format!("call-{marker}");
        for item in items.iter().filter(|item| {
            item["call_id"] == call_id
                && item["arguments"]
                    .as_str()
                    .is_some_and(|arguments| !arguments.is_empty())
        }) {
            assert_disarmed_shell_item(item, &call_id, marker);
        }
    }
    assert_disarmed_shell_item(
        item_by_call_id(&items, &format!("call-{blocked_exec}")),
        &format!("call-{blocked_exec}"),
        blocked_exec,
    );
    assert_disarmed_shell_item(
        item_by_call_id(&items, &format!("call-{blocked_custom}")),
        &format!("call-{blocked_custom}"),
        blocked_custom,
    );
    assert_eq!(
        item_by_call_id(&items, &format!("call-{allowed_exec}")),
        &expected_exec
    );
    assert_eq!(
        item_by_call_id(&items, &format!("call-{allowed_custom}")),
        &expected_custom
    );
    assert_no_original_marker(&body, blocked_exec);
    assert_no_original_marker(&body, blocked_custom);
    deliver_exact_allowed_effect(&fixture, &body, true, &expected_exec).await;
    deliver_exact_allowed_effect(&fixture, &body, true, &expected_custom).await;
    assert_eq!(fixture.state.effect_hits.load(Ordering::SeqCst), 2);
    assert_denied_audit(&proxy.audit_store, "exec_command");
    assert_denied_audit(&proxy.audit_store, "apply_patch");
}

#[tokio::test]
async fn mounted_buffered_custom_only_deny_uses_native_text_without_fake_function() {
    let marker = "mw-schema-buffered-custom-deny";
    let fixture = spawn_fixture(response_with_items(&[custom_call(marker)]), None).await;
    let proxy = spawn_proxy(&fixture.base_url).await;

    let (status, body) = send_native_response(&proxy.base_url, false, native_tools(false)).await;
    assert_eq!(
        status,
        StatusCode::OK.as_u16(),
        "buffered custom-only proxy response: {body}"
    );
    let _request = assert_schema_fixture_request(&fixture, false);
    assert_native_custom_deny_text_response(&body, false, "codex-schema-custom-deny");
    assert_no_original_marker(&body, marker);
    assert_eq!(fixture.state.effect_hits.load(Ordering::SeqCst), 0);
    assert_denied_audit(&proxy.audit_store, "apply_patch");
}

#[tokio::test]
async fn mounted_streaming_custom_only_deny_uses_native_terminal_text_without_fake_function() {
    let marker = "mw-schema-stream-custom-deny";
    let fixture = spawn_fixture(Value::Null, Some(sse_response(&[custom_call(marker)]))).await;
    let proxy = spawn_proxy(&fixture.base_url).await;

    let (status, body) = send_native_response(&proxy.base_url, true, native_tools(false)).await;
    assert_eq!(
        status,
        StatusCode::OK.as_u16(),
        "streaming custom-only proxy response: {body}"
    );
    let _request = assert_schema_fixture_request(&fixture, false);
    assert_native_custom_deny_text_response(&body, true, "codex-schema-custom-deny");
    assert_no_original_marker(&body, marker);
    assert_eq!(fixture.state.effect_hits.load(Ordering::SeqCst), 0);
    assert_denied_audit(&proxy.audit_store, "apply_patch");
}

#[test]
fn responses_ask_receipt_and_restore_keep_native_identity_and_cmd_schema() {
    let original_arguments = json!({"cmd": "mw-schema-ask-deny"});
    let original = json!({
        "id": "resp-schema-ask",
        "status": "completed",
        "output": [{
            "type": "function_call",
            "id": "id-schema-ask",
            "call_id": "call-schema-ask",
            "name": "exec_command",
            "arguments": original_arguments.to_string(),
            "vendor_metadata": "preserve-me"
        }]
    });
    let call = ToolCall {
        provider: "openai_responses".into(),
        call_id: "call-schema-ask".into(),
        name: "exec_command".into(),
        arguments: original_arguments,
        index: Some(0),
    };

    let disarmed = disarm_blocked_tool_call(
        original.clone(),
        ProviderFormat::OpenAIResponses,
        &call,
        "Confirmation required before executing this tool call",
        None,
    );
    assert_disarmed_shell_item(
        &disarmed["output"][0],
        "call-schema-ask",
        "mw-schema-ask-deny",
    );
    assert_eq!(disarmed["output"][0]["id"], "id-schema-ask");
    assert_eq!(disarmed["output"][0]["vendor_metadata"], "preserve-me");

    let notice = "[ModelWarden] receipt-schema-ask: requires user confirmation";
    let receipt =
        replace_removed_call_explanation(disarmed, ProviderFormat::OpenAIResponses, &call, notice);
    let receipt_arguments: Value = serde_json::from_str(
        receipt["output"][0]["arguments"]
            .as_str()
            .expect("Ask receipt arguments should remain a JSON string"),
    )
    .expect("Ask receipt arguments should remain valid JSON");
    assert!(
        receipt_arguments["cmd"]
            .as_str()
            .unwrap()
            .contains("receipt-schema-ask")
    );
    assert!(receipt_arguments.get("command").is_none());

    let restored = restore_removed_tool_call(receipt, ProviderFormat::OpenAIResponses, &call);
    assert_eq!(restored, original);
}

#[test]
fn responses_custom_only_without_shell_uses_native_text_removal() {
    let marker = "mw-schema-custom-only-unit";
    let tools = native_tools(false);
    assert!(
        tools
            .as_array()
            .expect("native tools should be an array")
            .iter()
            .all(|tool| tool["name"] != "exec_command")
    );

    let call = ToolCall {
        provider: "openai_responses".into(),
        call_id: format!("call-{marker}"),
        name: "apply_patch".into(),
        arguments: Value::String(patch_payload(marker)),
        index: Some(0),
    };
    let body = remove_blocked_tool_call(
        response_with_items(&[custom_call(marker)]),
        ProviderFormat::OpenAIResponses,
        &call,
        "[ModelWarden] blocked: custom-only test policy",
    );
    let body_text = body.to_string();
    assert_native_custom_deny_text_response(&body_text, false, "custom-only test policy");
    assert_no_original_marker(&body_text, marker);
}
