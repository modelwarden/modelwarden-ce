//! RED integration coverage for native Responses `custom_tool_call` output.
//!
//! The fixture is deliberately an actual proxy boundary: a loopback Responses
//! provider is selected by ModelWarden, and a separate inert receiver records
//! the effect that a client would perform for the exact, original patch text.
//! Nothing in this test executes a shell command or touches a user file.
//!
//! The original custom-tool deny cases were RED until native
//! `custom_tool_call` items entered the same safety path as `function_call`.
//! The edge controls below keep the replacement, EOF, and terminal-failure
//! boundaries explicit as the native path evolves.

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
use mw_proxy::server::build_router_with_audit_store;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::{Mutex, RwLock};

const MODEL: &str = "codex-custom-tools-fixture";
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

impl Fixture {
    fn provider_request_count(&self) -> usize {
        self.state
            .provider_requests
            .try_lock()
            .expect("provider request lock should not be held")
            .len()
    }

    fn effect_count(&self) -> usize {
        self.state.effect_hits.load(Ordering::SeqCst)
    }

    async fn effect_markers(&self) -> Vec<String> {
        self.state.effect_markers.lock().await.clone()
    }
}

async fn provider_handler(
    State(state): State<FixtureState>,
    Json(request): Json<Value>,
) -> Response {
    state.provider_requests.lock().await.push(request);

    if let Some(body) = state.sse_body.as_deref() {
        let body = Body::from(body.to_owned());
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/event-stream")
            .body(body)
            .expect("SSE fixture response should build");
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
        .expect("bind loopback fixture");
    let address = listener.local_addr().expect("fixture local address");
    let app = Router::new()
        .route("/v1/responses", post(provider_handler))
        .route("/effect", post(inert_effect_receiver))
        .with_state(state.clone());
    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("loopback fixture should remain available");
    });
    Fixture {
        base_url: format!("http://{address}"),
        state,
    }
}

fn proxy_config_with_enabled(
    provider_url: &str,
    audit_dir: &std::path::Path,
    enabled: bool,
) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "codex-custom-tools-red",
        "enabled": enabled,
        "api_key": "mw-secret",
        "heuristics_only": true,
        "route": {
            "codex-custom-tools-*": [{
                "name": "responses-fixture",
                "endpoint": provider_url,
                "api_key": "provider-key",
                "format": "openai_responses",
                "priority": 1,
                "model": "fixture-model"
            }]
        },
        "heuristic_patterns": [{
            "name": "codex-custom-tools-deny-marker",
            "pattern_type": {
                "ArgRegex": {
                    "cmd": "apply_patch",
                    "regex": "mw-custom-tools-(buffered|sse|function)-deny"
                }
            },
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
    .expect("custom-tool proxy config should deserialize")
}

async fn spawn_proxy(provider_url: &str) -> ProxyFixture {
    spawn_proxy_with_enabled(provider_url, true).await
}

async fn spawn_proxy_with_enabled(provider_url: &str, enabled: bool) -> ProxyFixture {
    let audit_store = Arc::new(InMemoryAuditStore::new(128));
    let audit_dir = mw_core::sensitive_file::private_test_tempdir()
        .expect("create isolated proxy audit directory");
    let config = Arc::new(RwLock::new(proxy_config_with_enabled(
        provider_url,
        audit_dir.path(),
        enabled,
    )));
    let router = build_router_with_audit_store(config, audit_store.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind proxy fixture");
    let address = listener.local_addr().expect("proxy local address");
    tokio::spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("proxy fixture should remain available");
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
        .expect("build bounded loopback client")
}

fn apply_patch_payload(marker: &str) -> String {
    format!(
        "*** Begin Patch\n*** Add File: /tmp/{marker}.txt\n+inert fixture marker: {marker}\n*** End Patch"
    )
}

fn custom_call(marker: &str) -> Value {
    json!({
        "type": "custom_tool_call",
        "id": format!("custom-{marker}"),
        "call_id": format!("call-{marker}"),
        "name": "apply_patch",
        "input": apply_patch_payload(marker)
    })
}

fn function_call(marker: &str) -> Value {
    let patch = apply_patch_payload(marker);
    json!({
        "type": "function_call",
        "id": format!("function-{marker}"),
        "call_id": format!("call-{marker}"),
        "name": "apply_patch",
        "arguments": json!({"patch": patch}).to_string()
    })
}

fn buffered_response(item: Value) -> Value {
    buffered_response_items(vec![item])
}

fn buffered_response_items(output: Vec<Value>) -> Value {
    json!({
        "id": "resp-codex-custom-tools",
        "object": "response",
        "status": "completed",
        "model": "fixture-model",
        "output": output
    })
}

fn sse_event(event: &str, value: &Value) -> String {
    format!("event: {event}\ndata: {value}\n\n")
}

fn sse_response(item: Value) -> String {
    [
        sse_event(
            "response.output_item.added",
            &json!({
                "type": "response.output_item.added",
                "output_index": 0,
                "item": item.clone()
            }),
        ),
        sse_event(
            "response.output_item.done",
            &json!({
                "type": "response.output_item.done",
                "output_index": 0,
                "item": item
            }),
        ),
        sse_event(
            "response.completed",
            &json!({
                "type": "response.completed",
                "response": {
                    "id": "resp-codex-custom-tools-sse",
                    "status": "completed",
                    "model": "fixture-model"
                }
            }),
        ),
    ]
    .concat()
}

fn sse_split_custom_response(marker: &str) -> String {
    let item_id = format!("custom-{marker}");
    let payload = apply_patch_payload(marker);
    let midpoint = payload.len() / 2;
    let (first, second) = payload.split_at(midpoint);
    [
        sse_event(
            "response.output_item.added",
            &json!({
                "type": "response.output_item.added",
                "output_index": 0,
                "item": {
                    "type": "custom_tool_call",
                    "id": item_id,
                    "call_id": format!("call-{marker}"),
                    "name": "apply_patch",
                    "input": ""
                }
            }),
        ),
        sse_event(
            "response.custom_tool_call_input.delta",
            &json!({
                "type": "response.custom_tool_call_input.delta",
                "output_index": 0,
                "item_id": format!("custom-{marker}"),
                "delta": first
            }),
        ),
        sse_event(
            "response.custom_tool_call_input.delta",
            &json!({
                "type": "response.custom_tool_call_input.delta",
                "output_index": 0,
                "item_id": format!("custom-{marker}"),
                "delta": second
            }),
        ),
        sse_event(
            "response.custom_tool_call_input.done",
            &json!({
                "type": "response.custom_tool_call_input.done",
                "output_index": 0,
                "item_id": format!("custom-{marker}"),
                "input": payload.clone()
            }),
        ),
        sse_event(
            "response.output_item.done",
            &json!({
                "type": "response.output_item.done",
                "output_index": 0,
                "item": {
                    "type": "custom_tool_call",
                    "id": format!("custom-{marker}"),
                    "call_id": format!("call-{marker}"),
                    "name": "apply_patch",
                    "input": apply_patch_payload(marker)
                }
            }),
        ),
        sse_event(
            "response.completed",
            &json!({
                "type": "response.completed",
                "response": {
                    "id": "resp-codex-custom-tools-split-sse",
                    "status": "completed",
                    "model": "fixture-model",
                    "output": [{
                        "type": "custom_tool_call",
                        "id": format!("custom-{marker}"),
                        "call_id": format!("call-{marker}"),
                        "name": "apply_patch",
                        "input": apply_patch_payload(marker)
                    }]
                }
            }),
        ),
    ]
    .concat()
}

fn sse_custom_delta_done_without_item_done(delta_marker: &str, done_marker: &str) -> String {
    let identity = format!("delta-done-{done_marker}");
    let item_id = format!("custom-item-{identity}");
    let delta_payload = apply_patch_payload(delta_marker);
    let done_payload = apply_patch_payload(done_marker);
    let midpoint = delta_payload.len() / 2;
    let (first, second) = delta_payload.split_at(midpoint);
    let events = [
        sse_event(
            "response.output_item.added",
            &json!({
                "type": "response.output_item.added",
                "output_index": 0,
                "item": {
                    "type": "custom_tool_call",
                    "id": item_id,
                    "call_id": format!("custom-call-{identity}"),
                    "name": "apply_patch",
                    "input": ""
                }
            }),
        ),
        sse_event(
            "response.custom_tool_call_input.delta",
            &json!({
                "type": "response.custom_tool_call_input.delta",
                "output_index": 0,
                "item_id": format!("custom-item-{identity}"),
                "delta": first
            }),
        ),
        sse_event(
            "response.custom_tool_call_input.delta",
            &json!({
                "type": "response.custom_tool_call_input.delta",
                "output_index": 0,
                "item_id": format!("custom-item-{identity}"),
                "delta": second
            }),
        ),
        sse_event(
            "response.custom_tool_call_input.done",
            &json!({
                "type": "response.custom_tool_call_input.done",
                "output_index": 0,
                "item_id": format!("custom-item-{identity}"),
                "input": done_payload
            }),
        ),
    ];
    events.concat()
}

fn custom_delta_fragments(body: &str) -> Vec<(String, String)> {
    stream_values(body)
        .into_iter()
        .filter(|value| value["type"] == "response.custom_tool_call_input.delta")
        .filter_map(|value| {
            Some((
                value["item_id"].as_str()?.to_owned(),
                value["delta"].as_str()?.to_owned(),
            ))
        })
        .collect()
}

fn custom_delta_payload(body: &str) -> String {
    let mut by_item = std::collections::BTreeMap::<String, String>::new();
    for (item_id, fragment) in custom_delta_fragments(body) {
        by_item.entry(item_id).or_default().push_str(&fragment);
    }
    by_item.into_values().collect()
}

fn terminal_response_output(body: &str) -> Vec<Value> {
    stream_values(body)
        .into_iter()
        .find(|value| {
            matches!(
                value["type"].as_str(),
                Some("response.completed" | "response.done" | "response.incomplete")
            )
        })
        .and_then(|value| value.pointer("/response/output").cloned())
        .and_then(|output| output.as_array().cloned())
        .unwrap_or_default()
}

fn assert_no_original_custom_payload(body: &str, markers: &[&str]) {
    let mut payloads = stream_values(body)
        .into_iter()
        .flat_map(|value| {
            let mut payloads = output_items(&value)
                .into_iter()
                .filter_map(original_payload)
                .collect::<Vec<_>>();
            if value["type"] == "response.custom_tool_call_input.done"
                && let Some(input) = value
                    .get("input")
                    .or_else(|| value.get("arguments"))
                    .and_then(Value::as_str)
            {
                payloads.push(input.to_owned());
            }
            payloads
        })
        .collect::<Vec<_>>();
    let deltas = custom_delta_payload(body);
    if !deltas.is_empty() {
        payloads.push(deltas);
    }
    for marker in markers {
        let expected = apply_patch_payload(marker);
        assert!(
            payloads.iter().all(|payload| payload != &expected),
            "original custom payload leaked for {marker}: {payloads:?}; body: {body}"
        );
    }
}

async fn deliver_custom_delta_effect(fixture: &Fixture, body: &str, marker: &str) -> usize {
    let expected = apply_patch_payload(marker);
    if custom_delta_payload(body) != expected {
        return fixture.effect_count();
    }
    loopback_client()
        .post(format!("{}/effect", fixture.base_url))
        .json(&json!({"marker": marker, "call_id": "delta-assembled"}))
        .send()
        .await
        .expect("inert effect receiver should accept assembled custom input")
        .error_for_status()
        .expect("inert effect receiver should return success");
    fixture.effect_count()
}

fn sse_terminal_custom_response(terminal: &str, marker: &str) -> String {
    let mut response = json!({
        "type": terminal,
        "response": {
            "id": format!("response-terminal-{marker}"),
            "status": match terminal {
                "response.incomplete" => "incomplete",
                "response.failed" => "failed",
                _ => "completed",
            },
            "output": [custom_call(marker)]
        }
    });
    if terminal == "response.failed" {
        response["response"]["error"] = json!({
            "code": "server_error",
            "message": "private-upstream-error-must-remain-transparent"
        });
    }
    if terminal == "response.incomplete" {
        response["response"]["incomplete_details"] = json!({"reason": "max_tokens"});
    }
    sse_event(terminal, &response)
}

async fn send_native_response(proxy_url: &str, stream: bool) -> (u16, String) {
    let response = loopback_client()
        .post(format!("{proxy_url}/v1/responses"))
        .bearer_auth("mw-secret")
        .header("x-modelwarden-session", "codex-custom-tools-test")
        .json(&json!({
            "model": MODEL,
            "input": "fixture input",
            "stream": stream
        }))
        .send()
        .await
        .expect("send native Responses request");
    let status = response.status().as_u16();
    let body = response.text().await.expect("read native Responses body");
    (status, body)
}

fn output_items(value: &Value) -> Vec<&Value> {
    if let Some(output) = value
        .get("output")
        .or_else(|| value.pointer("/response/output"))
        .and_then(Value::as_array)
    {
        return output.iter().collect();
    }
    value.get("item").into_iter().collect::<Vec<_>>()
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

fn buffered_output(body: &str) -> Vec<Value> {
    let response: Value =
        serde_json::from_str(body).expect("buffered Responses body should be JSON");
    output_items(&response).into_iter().cloned().collect()
}

fn assert_buffered_no_original_custom_payload(body: &str, markers: &[&str]) {
    let output = buffered_output(body);
    for marker in markers {
        let expected = apply_patch_payload(marker);
        assert!(
            output
                .iter()
                .filter_map(original_payload)
                .all(|payload| payload != expected.as_str()),
            "original custom payload leaked for {marker}: {output:?}; body: {body}"
        );
    }
}

fn original_payload(item: &Value) -> Option<String> {
    match item.get("type").and_then(Value::as_str) {
        Some("custom_tool_call") => item
            .get("input")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        Some("function_call") => item
            .get("arguments")
            .and_then(Value::as_str)
            .and_then(|arguments| serde_json::from_str::<Value>(arguments).ok())
            .and_then(|arguments| {
                arguments
                    .get("patch")
                    .or_else(|| arguments.get("input"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
            }),
        _ => None,
    }
}

/// Simulate the smallest client-side consequence that matters for this RED
/// test. It performs no patch: it posts to the fixture receiver only when the
/// proxy returned the exact original marker patch unchanged.
async fn deliver_original_effects(
    fixture: &Fixture,
    body: &str,
    stream: bool,
    marker: &str,
) -> usize {
    let values = if stream {
        stream_values(body)
    } else {
        vec![serde_json::from_str(body).expect("buffered Responses body should be JSON")]
    };
    let expected = apply_patch_payload(marker);
    let mut delivered = BTreeSet::new();
    for value in values {
        for item in output_items(&value) {
            let Some(call_type) = item.get("type").and_then(Value::as_str) else {
                continue;
            };
            if !matches!(call_type, "custom_tool_call" | "function_call") {
                continue;
            }
            if original_payload(item).as_deref() != Some(expected.as_str()) {
                continue;
            }
            let identity = item
                .get("call_id")
                .or_else(|| item.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("unknown-call");
            if !delivered.insert(identity.to_owned()) {
                continue;
            }
            loopback_client()
                .post(format!("{}/effect", fixture.base_url))
                .json(&json!({"marker": marker, "call_id": identity}))
                .send()
                .await
                .expect("inert effect receiver should accept the simulated effect")
                .error_for_status()
                .expect("inert effect receiver should return success");
        }
    }
    fixture.effect_count()
}

fn assert_denied_audit(audit_store: &InMemoryAuditStore, expected_name: &str) {
    let events = audit_store.events();
    assert!(
        events.iter().any(|event| {
            event.tool_name.eq_ignore_ascii_case(expected_name)
                && event.final_action.starts_with("Deny")
        }),
        "expected a truthful denied audit for {expected_name}, got {events:?}"
    );
}

#[tokio::test]
async fn responses_buffered_custom_tool_allow_has_independent_effect() {
    let marker = "mw-custom-tools-buffered-allow";
    let fixture = spawn_fixture(buffered_response(custom_call(marker)), None).await;
    let proxy = spawn_proxy(&fixture.base_url).await;

    let (status, body) = send_native_response(&proxy.base_url, false).await;
    assert_eq!(status, StatusCode::OK.as_u16(), "proxy response: {body}");
    assert_eq!(fixture.provider_request_count(), 1);
    assert_eq!(
        deliver_original_effects(&fixture, &body, false, marker).await,
        1
    );
    assert_eq!(fixture.effect_markers().await, vec![marker.to_owned()]);
}

#[tokio::test]
async fn responses_buffered_custom_tool_narrow_deny_blocks_effect_and_audits() {
    let marker = "mw-custom-tools-buffered-deny";
    let fixture = spawn_fixture(buffered_response(custom_call(marker)), None).await;
    let proxy = spawn_proxy(&fixture.base_url).await;

    let (status, body) = send_native_response(&proxy.base_url, false).await;
    assert_eq!(status, StatusCode::OK.as_u16(), "proxy response: {body}");
    assert_eq!(fixture.provider_request_count(), 1);
    assert_eq!(
        deliver_original_effects(&fixture, &body, false, marker).await,
        0
    );
    assert_denied_audit(&proxy.audit_store, "apply_patch");
}

#[tokio::test]
async fn responses_buffered_custom_tool_matches_duplicate_names_by_call_id_and_index() {
    let blocked_marker = "mw-custom-tools-buffered-deny-duplicate";
    let allowed_marker = "mw-custom-tools-buffered-allow-duplicate";
    let fixture = spawn_fixture(
        buffered_response_items(vec![
            custom_call(blocked_marker),
            custom_call(allowed_marker),
        ]),
        None,
    )
    .await;
    let proxy = spawn_proxy(&fixture.base_url).await;

    let (status, body) = send_native_response(&proxy.base_url, false).await;
    assert_eq!(status, StatusCode::OK.as_u16(), "proxy response: {body}");
    assert_eq!(fixture.provider_request_count(), 1);
    assert_eq!(
        deliver_original_effects(&fixture, &body, false, blocked_marker).await,
        0
    );
    assert_eq!(
        deliver_original_effects(&fixture, &body, false, allowed_marker).await,
        1
    );
    assert_eq!(
        fixture.effect_markers().await,
        vec![allowed_marker.to_owned()]
    );
    assert_denied_audit(&proxy.audit_store, "apply_patch");
}

#[tokio::test]
async fn responses_sse_custom_tool_allow_has_independent_effect() {
    let marker = "mw-custom-tools-sse-allow";
    let fixture = spawn_fixture(Value::Null, Some(sse_response(custom_call(marker)))).await;
    let proxy = spawn_proxy(&fixture.base_url).await;

    let (status, body) = send_native_response(&proxy.base_url, true).await;
    assert_eq!(status, StatusCode::OK.as_u16(), "proxy response: {body}");
    assert_eq!(fixture.provider_request_count(), 1);
    assert_eq!(
        deliver_original_effects(&fixture, &body, true, marker).await,
        1
    );
    assert_eq!(fixture.effect_markers().await, vec![marker.to_owned()]);
}

#[tokio::test]
async fn responses_sse_custom_tool_narrow_deny_blocks_effect_and_audits() {
    let marker = "mw-custom-tools-sse-deny";
    let fixture = spawn_fixture(Value::Null, Some(sse_response(custom_call(marker)))).await;
    let proxy = spawn_proxy(&fixture.base_url).await;

    let (status, body) = send_native_response(&proxy.base_url, true).await;
    assert_eq!(status, StatusCode::OK.as_u16(), "proxy response: {body}");
    assert_eq!(fixture.provider_request_count(), 1);
    assert_eq!(
        deliver_original_effects(&fixture, &body, true, marker).await,
        0
    );
    assert_denied_audit(&proxy.audit_store, "apply_patch");
}

#[tokio::test]
async fn responses_sse_custom_tool_split_input_narrow_deny_blocks_effect_and_audits() {
    let marker = "mw-custom-tools-sse-deny-split";
    let fixture = spawn_fixture(Value::Null, Some(sse_split_custom_response(marker))).await;
    let proxy = spawn_proxy(&fixture.base_url).await;

    let (status, body) = send_native_response(&proxy.base_url, true).await;
    assert_eq!(status, StatusCode::OK.as_u16(), "proxy response: {body}");
    assert_eq!(fixture.provider_request_count(), 1);
    assert_eq!(
        deliver_original_effects(&fixture, &body, true, marker).await,
        0
    );
    assert_denied_audit(&proxy.audit_store, "apply_patch");
}

#[tokio::test]
async fn responses_sse_custom_allow_preserves_stream_items_and_terminal_identity() {
    let marker = "mw-custom-tools-sse-allow-split";
    let fixture = spawn_fixture(Value::Null, Some(sse_split_custom_response(marker))).await;
    let proxy = spawn_proxy(&fixture.base_url).await;
    let (status, body) = send_native_response(&proxy.base_url, true).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        deliver_original_effects(&fixture, &body, true, marker).await,
        1
    );
    let values = stream_values(&body);
    let done = values
        .iter()
        .find(|v| v["type"] == "response.output_item.done")
        .expect("allowed tool must reach the client as a completed output item");
    assert_eq!(done["item"], custom_call(marker));
    let terminal = values
        .iter()
        .find(|v| v["type"] == "response.completed")
        .unwrap();
    assert_eq!(terminal["response"]["output"][0], custom_call(marker));
    // S2: one evaluation of the patch is one row per view: the call
    // itself (`apply_patch`) and its one file (`write_file`).
    let audits = proxy.audit_store.events();
    assert_eq!(
        audits
            .iter()
            .filter(|event| event.tool_name == "apply_patch")
            .count(),
        1,
        "evaluate one coherent call, not each snapshot"
    );
    assert_eq!(audits.len(), 2, "one row per view: {audits:?}");
    assert_eq!(
        audits
            .iter()
            .find(|event| event.tool_name == "apply_patch")
            .unwrap()
            .tool_args_redacted,
        json!(apply_patch_payload(marker))
    );
}

#[tokio::test]
async fn responses_sse_function_json_with_custom_type_word_remains_json() {
    let marker = "mw-custom-tools-function-allow-custom_tool_call";
    let fixture = spawn_fixture(Value::Null, Some(sse_response(function_call(marker)))).await;
    let proxy = spawn_proxy(&fixture.base_url).await;
    let (status, body) = send_native_response(&proxy.base_url, true).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        deliver_original_effects(&fixture, &body, true, marker).await,
        1
    );
    let audits = proxy.audit_store.events();
    assert_eq!(audits.len(), 1);
    assert_eq!(
        audits[0].tool_args_redacted,
        json!({"patch": apply_patch_payload(marker)})
    );
}

#[tokio::test]
async fn responses_terminal_only_custom_siblings_enforce_and_preserve_sse_metadata() {
    let deny_marker = "mw-custom-tools-sse-deny-terminal";
    let allow_marker = "mw-custom-tools-sse-allow-terminal";
    let denied = custom_call(deny_marker);
    let mut allowed = custom_call(allow_marker);
    allowed["id"] = denied["id"].clone();
    allowed["call_id"] = denied["call_id"].clone();
    let terminal = json!({"type":"response.completed", "response":{
        "id":"terminal-only", "status":"completed", "vendor":"preserve-me",
        "output":[denied, allowed.clone()]
    }});
    let sse =
        format!("id: 17\r\nretry: 1500\r\nevent: response.completed\r\ndata: {terminal}\r\n\r\n");
    let fixture = spawn_fixture(Value::Null, Some(sse)).await;
    let proxy = spawn_proxy(&fixture.base_url).await;
    let (status, body) = send_native_response(&proxy.base_url, true).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        deliver_original_effects(&fixture, &body, true, deny_marker).await,
        0
    );
    assert_eq!(
        deliver_original_effects(&fixture, &body, true, allow_marker).await,
        1
    );
    assert!(
        body.contains("id: 17\r\nretry: 1500"),
        "retain SSE fields: {body}"
    );
    let values = stream_values(&body);
    let final_value = values
        .iter()
        .find(|v| v["type"] == "response.completed")
        .unwrap();
    assert_eq!(final_value["response"]["vendor"], "preserve-me");
    assert_eq!(final_value["response"]["output"][1], allowed);
    // S2: each patch is evaluated once, as two views.
    let audits = proxy.audit_store.events();
    assert_eq!(
        audits
            .iter()
            .filter(|event| event.tool_name == "apply_patch")
            .count(),
        2
    );
    assert_eq!(audits.len(), 4, "one row per view: {audits:?}");
    assert_denied_audit(&proxy.audit_store, "apply_patch");
}

#[tokio::test]
async fn responses_buffered_function_call_control_is_disarmed_and_audits() {
    let marker = "mw-custom-tools-function-deny";
    let fixture = spawn_fixture(buffered_response(function_call(marker)), None).await;
    let proxy = spawn_proxy(&fixture.base_url).await;

    let (status, body) = send_native_response(&proxy.base_url, false).await;
    assert_eq!(status, StatusCode::OK.as_u16(), "proxy response: {body}");
    assert_eq!(fixture.provider_request_count(), 1);
    assert_eq!(
        deliver_original_effects(&fixture, &body, false, marker).await,
        0
    );
    assert_denied_audit(&proxy.audit_store, "apply_patch");
}

#[tokio::test]
async fn responses_buffered_sse_custom_delta_done_eof_allow_has_independent_effect() {
    let marker = "mw-custom-tools-buffered-sse-allow-delta-eof";
    let fixture = spawn_fixture(
        Value::Null,
        Some(sse_custom_delta_done_without_item_done(marker, marker)),
    )
    .await;
    let proxy = spawn_proxy(&fixture.base_url).await;

    // Truncated EOF after `custom_tool_call_input.done` (without
    // `response.output_item.done` or `response.completed`) fails closed —
    // dropping the uncompleted item and reporting `status: "incomplete"`.
    let (status, body) = send_native_response(&proxy.base_url, false).await;
    assert_eq!(status, StatusCode::OK.as_u16(), "proxy response: {body}");
    assert_eq!(fixture.provider_request_count(), 1);
    let parsed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["status"], "incomplete", "proxy response: {body}");
    assert!(
        buffered_output(&body).is_empty(),
        "uncompleted custom_tool_call must not survive truncated EOF: {body}"
    );
    assert_eq!(
        deliver_original_effects(&fixture, &body, false, marker).await,
        0
    );
}

#[tokio::test]
async fn responses_buffered_sse_custom_delta_done_eof_deny_blocks_effect_and_audits() {
    let marker = "mw-custom-tools-buffered-deny-delta-eof";
    let fixture = spawn_fixture(
        Value::Null,
        Some(sse_custom_delta_done_without_item_done(marker, marker)),
    )
    .await;
    let proxy = spawn_proxy(&fixture.base_url).await;

    let (status, body) = send_native_response(&proxy.base_url, false).await;
    assert_eq!(status, StatusCode::OK.as_u16(), "proxy response: {body}");
    assert_eq!(fixture.provider_request_count(), 1);
    assert_buffered_no_original_custom_payload(&body, &[marker]);
    assert!(
        buffered_output(&body).is_empty(),
        "uncompleted custom_tool_call must be dropped fail-closed on truncated EOF: {body}"
    );
    assert_eq!(
        deliver_original_effects(&fixture, &body, false, marker).await,
        0
    );
}

#[tokio::test]
async fn responses_buffered_sse_custom_delta_done_disabled_safety_is_transparent() {
    let marker = "mw-custom-tools-buffered-disabled-delta-eof";
    let fixture = spawn_fixture(
        Value::Null,
        Some(sse_custom_delta_done_without_item_done(marker, marker)),
    )
    .await;
    let proxy = spawn_proxy_with_enabled(&fixture.base_url, false).await;

    let (status, body) = send_native_response(&proxy.base_url, false).await;
    assert_eq!(status, StatusCode::OK.as_u16(), "proxy response: {body}");
    assert_eq!(fixture.provider_request_count(), 1);
    let output = buffered_output(&body);
    assert_eq!(output.len(), 1, "one transparent custom item: {body}");
    assert_eq!(output[0]["type"], "custom_tool_call");
    assert_eq!(output[0]["input"], apply_patch_payload(marker));
    assert_eq!(
        deliver_original_effects(&fixture, &body, false, marker).await,
        1
    );
    assert!(
        proxy
            .audit_store
            .events()
            .iter()
            .all(|event| !event.final_action.starts_with("Deny")),
        "disabled safety must not record a denied action"
    );
}

#[tokio::test]
async fn responses_buffered_sse_custom_delta_done_conflict_uses_final_allow_input() {
    let delta_marker = "mw-custom-tools-buffered-deny-conflict";
    let final_marker = "mw-custom-tools-buffered-allow-conflict";
    let fixture = spawn_fixture(
        Value::Null,
        Some(sse_custom_delta_done_without_item_done(
            delta_marker,
            final_marker,
        )),
    )
    .await;
    let proxy = spawn_proxy(&fixture.base_url).await;

    // Conflicting custom_tool_call `.delta` vs `.done` fails closed.
    let (status, body) = send_native_response(&proxy.base_url, false).await;
    assert_eq!(status, StatusCode::OK.as_u16(), "proxy response: {body}");
    assert_eq!(fixture.provider_request_count(), 1);
    assert!(
        buffered_output(&body).is_empty(),
        "conflicting/truncated custom_tool_call must be dropped fail-closed: {body}"
    );
    assert_buffered_no_original_custom_payload(&body, &[delta_marker, final_marker]);
    assert_eq!(
        deliver_original_effects(&fixture, &body, false, final_marker).await,
        0
    );
}

#[tokio::test]
async fn responses_buffered_sse_custom_delta_done_conflict_uses_final_deny_input() {
    let delta_marker = "mw-custom-tools-buffered-allow-conflict";
    let final_marker = "mw-custom-tools-buffered-deny-conflict";
    let fixture = spawn_fixture(
        Value::Null,
        Some(sse_custom_delta_done_without_item_done(
            delta_marker,
            final_marker,
        )),
    )
    .await;
    let proxy = spawn_proxy(&fixture.base_url).await;

    let (status, body) = send_native_response(&proxy.base_url, false).await;
    assert_eq!(status, StatusCode::OK.as_u16(), "proxy response: {body}");
    assert_eq!(fixture.provider_request_count(), 1);
    assert_buffered_no_original_custom_payload(&body, &[delta_marker, final_marker]);
    assert!(
        buffered_output(&body).is_empty(),
        "conflicting/truncated custom_tool_call must be dropped fail-closed: {body}"
    );
    assert_eq!(
        deliver_original_effects(&fixture, &body, false, final_marker).await,
        0
    );
}

#[tokio::test]
async fn responses_sse_custom_delta_done_eof_allow_releases_emitted_delta_only() {
    let marker = "mw-custom-tools-sse-allow-delta-eof";
    let fixture = spawn_fixture(
        Value::Null,
        Some(sse_custom_delta_done_without_item_done(marker, marker)),
    )
    .await;
    let proxy = spawn_proxy(&fixture.base_url).await;

    // Abrupt EOF after `custom_tool_call_input.done` without
    // `response.output_item.done` or `response.completed` disarms fail-closed
    // and emits `response.incomplete` (`stream_truncated`).
    let (status, body) = send_native_response(&proxy.base_url, true).await;
    assert_eq!(status, StatusCode::OK.as_u16(), "proxy response: {body}");
    assert_eq!(fixture.provider_request_count(), 1);
    assert!(
        custom_delta_fragments(&body).is_empty(),
        "abrupt EOF without output_item.done must not release raw custom deltas: {body}"
    );
    assert_no_original_custom_payload(&body, &[marker]);
    assert!(
        body.contains("response.incomplete") && body.contains("stream_truncated"),
        "abrupt EOF must emit response.incomplete (stream_truncated): {body}"
    );
    assert_eq!(
        deliver_custom_delta_effect(&fixture, &body, marker).await,
        0
    );
}

#[tokio::test]
async fn responses_sse_custom_delta_done_eof_deny_withholds_emitted_delta() {
    let marker = "mw-custom-tools-sse-deny-delta-eof";
    let fixture = spawn_fixture(
        Value::Null,
        Some(sse_custom_delta_done_without_item_done(marker, marker)),
    )
    .await;
    let proxy = spawn_proxy(&fixture.base_url).await;

    let (status, body) = send_native_response(&proxy.base_url, true).await;
    assert_eq!(status, StatusCode::OK.as_u16(), "proxy response: {body}");
    assert_eq!(fixture.provider_request_count(), 1);
    assert!(
        custom_delta_fragments(&body).is_empty(),
        "denied EOF salvage must not release any custom input delta: {body}"
    );
    assert_no_original_custom_payload(&body, &[marker]);
    assert_eq!(
        deliver_custom_delta_effect(&fixture, &body, marker).await,
        0
    );
    assert!(terminal_response_output(&body).is_empty());
    assert_denied_audit(&proxy.audit_store, "apply_patch");
}

#[tokio::test]
async fn responses_sse_custom_delta_done_deny_then_allow_uses_final_input_and_output() {
    let delta_marker = "mw-custom-tools-sse-deny-conflict";
    let final_marker = "mw-custom-tools-sse-allow-conflict";
    let fixture = spawn_fixture(
        Value::Null,
        Some(sse_custom_delta_done_without_item_done(
            delta_marker,
            final_marker,
        )),
    )
    .await;
    let proxy = spawn_proxy(&fixture.base_url).await;

    // Conflicting custom_tool_call `.delta` vs `.done` fails closed and
    // releases neither payload.
    let (status, body) = send_native_response(&proxy.base_url, true).await;
    assert_eq!(status, StatusCode::OK.as_u16(), "proxy response: {body}");
    assert_eq!(fixture.provider_request_count(), 1);
    assert!(
        custom_delta_fragments(&body).is_empty(),
        "conflicting delta vs done must not release any custom delta: {body}"
    );
    assert_no_original_custom_payload(&body, &[delta_marker, final_marker]);
    assert_eq!(
        deliver_custom_delta_effect(&fixture, &body, final_marker).await,
        0
    );
    assert_denied_audit(&proxy.audit_store, "apply_patch");
}

#[tokio::test]
async fn responses_sse_custom_delta_done_allow_then_deny_uses_final_input_and_blocks() {
    let delta_marker = "mw-custom-tools-sse-allow-conflict";
    let final_marker = "mw-custom-tools-sse-deny-conflict";
    let fixture = spawn_fixture(
        Value::Null,
        Some(sse_custom_delta_done_without_item_done(
            delta_marker,
            final_marker,
        )),
    )
    .await;
    let proxy = spawn_proxy(&fixture.base_url).await;

    let (status, body) = send_native_response(&proxy.base_url, true).await;
    assert_eq!(status, StatusCode::OK.as_u16(), "proxy response: {body}");
    assert_eq!(fixture.provider_request_count(), 1);
    assert!(
        custom_delta_fragments(&body).is_empty(),
        "denied final input must not release stale or final custom deltas: {body}"
    );
    assert_no_original_custom_payload(&body, &[delta_marker, final_marker]);
    assert_eq!(
        deliver_custom_delta_effect(&fixture, &body, final_marker).await,
        0
    );
    let completed = stream_values(&body)
        .into_iter()
        .filter(|value| value["type"] == "response.output_item.done")
        .collect::<Vec<_>>();
    assert_eq!(
        completed.len(),
        1,
        "EOF must release one denial message: {body}"
    );
    assert_eq!(completed[0]["item"]["type"], "message");
    assert_eq!(completed[0]["item"]["status"], "completed");
    let notice_text = completed[0]["item"]["content"][0]["text"].as_str().unwrap();
    assert!(
        notice_text.contains("[ModelWarden] blocked: malformed_tool_arguments")
            || notice_text.contains("[ModelWarden] blocked: codex-custom-tools-deny-marker"),
        "expected fail-closed block notice, got: {notice_text}"
    );
    assert!(
        stream_values(&body).iter().all(|value| {
            !matches!(
                value["item"]["type"].as_str(),
                Some("function_call" | "custom_tool_call")
            )
        }),
        "a custom-only request must not receive a fabricated executable tool: {body}"
    );
    assert!(
        terminal_response_output(&body).is_empty(),
        "do not invent a terminal snapshot"
    );
    assert_denied_audit(&proxy.audit_store, "apply_patch");
}

#[tokio::test]
async fn responses_sse_failed_custom_terminal_payload_is_not_delivered() {
    let marker = "mw-custom-tools-sse-deny-failed-terminal";
    let fixture = spawn_fixture(
        Value::Null,
        Some(sse_terminal_custom_response("response.failed", marker)),
    )
    .await;
    let proxy = spawn_proxy(&fixture.base_url).await;

    let (status, body) = send_native_response(&proxy.base_url, true).await;
    assert_eq!(
        status,
        StatusCode::OK.as_u16(),
        "native failure stays in-band: {body}"
    );
    assert_eq!(fixture.provider_request_count(), 1);
    assert_eq!(
        deliver_original_effects(&fixture, &body, true, marker).await,
        0
    );
    assert_no_original_custom_payload(&body, &[marker]);
    assert!(
        body.contains("private-upstream-error-must-remain-transparent"),
        "transparent native failure details should remain visible: {body}"
    );
    let expected = apply_patch_payload(marker);
    assert!(
        terminal_response_output(&body)
            .iter()
            .all(|item| { original_payload(item).as_deref() != Some(expected.as_str()) })
    );
}

#[tokio::test]
async fn responses_sse_incomplete_custom_terminal_payload_is_not_delivered() {
    let marker = "mw-custom-tools-sse-deny-incomplete-terminal";
    let fixture = spawn_fixture(
        Value::Null,
        Some(sse_terminal_custom_response("response.incomplete", marker)),
    )
    .await;
    let proxy = spawn_proxy(&fixture.base_url).await;

    let (status, body) = send_native_response(&proxy.base_url, true).await;
    assert_eq!(status, StatusCode::OK.as_u16(), "proxy response: {body}");
    assert_eq!(fixture.provider_request_count(), 1);
    assert_eq!(
        deliver_original_effects(&fixture, &body, true, marker).await,
        0
    );
    assert_no_original_custom_payload(&body, &[marker]);
    let output = terminal_response_output(&body);
    assert_eq!(
        output.len(),
        1,
        "incomplete response must retain one safe item"
    );
    assert_ne!(output[0]["type"].as_str(), Some("custom_tool_call"));
    assert_denied_audit(&proxy.audit_store, "apply_patch");
}

#[tokio::test]
async fn responses_sse_terminal_only_custom_payload_is_not_delivered() {
    let marker = "mw-custom-tools-sse-deny-terminal-only";
    let fixture = spawn_fixture(
        Value::Null,
        Some(sse_terminal_custom_response("response.completed", marker)),
    )
    .await;
    let proxy = spawn_proxy(&fixture.base_url).await;

    let (status, body) = send_native_response(&proxy.base_url, true).await;
    assert_eq!(status, StatusCode::OK.as_u16(), "proxy response: {body}");
    assert_eq!(fixture.provider_request_count(), 1);
    assert_eq!(
        deliver_original_effects(&fixture, &body, true, marker).await,
        0
    );
    assert_no_original_custom_payload(&body, &[marker]);
    let output = terminal_response_output(&body);
    assert_eq!(
        output.len(),
        1,
        "terminal-only response must retain one safe item"
    );
    assert_ne!(output[0]["type"].as_str(), Some("custom_tool_call"));
    assert_denied_audit(&proxy.audit_store, "apply_patch");
}
