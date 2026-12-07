use std::sync::Arc;

use axum::{
    Json, Router,
    body::Body,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use futures::StreamExt;
use mw_core::audit::InMemoryAuditStore;
use mw_core::config::ModelWardenConfig;
use mw_proxy::server::{build_router, build_router_with_audit_store};
use serde_json::{Value, json};
use tokio::sync::RwLock;

async fn spawn_app(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

fn bridge_config(provider_url: &str) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "bridge-e2e",
        "enabled": true,
        "api_key": "mw-secret",
        "heuristics_only": true,
        "route": {
            "bridge-*": [{
                "name": "responses-provider",
                "endpoint": provider_url,
                "api_key": "provider-key",
                "format": "openai_responses",
                "priority": 1,
                "model": "gpt-5.5"
            }]
        },
        "judge": {"provider_chain": []},
        "audit": {
            "log_dir": "/tmp/modelwarden-bridge-e2e",
            "retention_days": 7
        }
    }))
    .expect("test config should deserialize")
}

fn bridge_config_with_judge(provider_url: &str, judge_url: &str) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "bridge-e2e-judge",
        "enabled": true,
        "api_key": "mw-secret",
        "heuristics_only": false,
        "approvals": {"mode": "off"},
        "on_error": "allow",
        "route": {
            "bridge-*": [{
                "name": "responses-provider",
                "endpoint": provider_url,
                "api_key": "provider-key",
                "format": "openai_responses",
                "priority": 1,
                "model": "gpt-5.5"
            }]
        },
        "judge": {
            "provider_chain": [{
                "model": "judge-model",
                "endpoint": judge_url,
                "api_key": "judge-key"
            }],
            "timeout_ms": 5000,
            "max_retries": 0
        },
        "audit": {
            "log_dir": "/tmp/modelwarden-bridge-e2e",
            "retention_days": 7
        }
    }))
    .expect("test config should deserialize")
}

fn bridge_config_unreachable_judge(provider_url: &str) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "bridge-e2e-fail-open",
        "enabled": true,
        "api_key": "mw-secret",
        "heuristics_only": false,
        "approvals": {"mode": "off"},
        "on_error": "allow",
        "route": {
            "bridge-*": [{
                "name": "responses-provider",
                "endpoint": provider_url,
                "api_key": "provider-key",
                "format": "openai_responses",
                "priority": 1,
                "model": "gpt-5.5"
            }]
        },
        "judge": {
            "provider_chain": [{
                "model": "judge-model",
                "endpoint": "http://127.0.0.1:1/v1/chat/completions",
                "api_key": "judge-key"
            }],
            "timeout_ms": 1,
            "max_retries": 0
        },
        "audit": {
            "log_dir": "/tmp/modelwarden-bridge-e2e",
            "retention_days": 7
        }
    }))
    .expect("test config should deserialize")
}

fn bridge_config_disabled(provider_url: &str) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "bridge-e2e-disabled",
        "enabled": false,
        "api_key": "mw-secret",
        "route": {
            "bridge-*": [{
                "name": "responses-provider",
                "endpoint": provider_url,
                "api_key": "provider-key",
                "format": "openai_responses",
                "priority": 1,
                "model": "gpt-5.5"
            }]
        },
        "judge": {"provider_chain": []},
        "audit": {
            "log_dir": "/tmp/modelwarden-bridge-e2e",
            "retention_days": 7
        }
    }))
    .expect("test config should deserialize")
}

fn sse_event(event: &str, data: &Value) -> String {
    format!("event: {event}\ndata: {data}\n\n")
}

fn responses_text_delta(text: &str) -> String {
    sse_event(
        "response.output_text.delta",
        &json!({
            "type": "response.output_text.delta",
            "output_index": 0,
            "content_index": 0,
            "delta": text
        }),
    )
}

fn responses_tool_added(output_index: usize, call_id: &str, name: &str) -> String {
    sse_event(
        "response.output_item.added",
        &json!({
            "type": "response.output_item.added",
            "output_index": output_index,
            "item": {
                "type": "function_call",
                "id": format!("fc-{call_id}"),
                "call_id": call_id,
                "name": name,
                "arguments": ""
            }
        }),
    )
}

fn responses_tool_args_delta(output_index: usize, item_id: &str, delta: &str) -> String {
    sse_event(
        "response.function_call_arguments.delta",
        &json!({
            "type": "response.function_call_arguments.delta",
            "output_index": output_index,
            "item_id": item_id,
            "delta": delta
        }),
    )
}

fn responses_tool_done(output_index: usize, call_id: &str, name: &str, arguments: &str) -> String {
    sse_event(
        "response.output_item.done",
        &json!({
            "type": "response.output_item.done",
            "output_index": output_index,
            "item": {
                "type": "function_call",
                "id": format!("fc-{call_id}"),
                "call_id": call_id,
                "name": name,
                "arguments": arguments
            }
        }),
    )
}

fn responses_completed(model: &str) -> String {
    sse_event(
        "response.completed",
        &json!({
            "type": "response.completed",
            "response": {
                "id": "resp-test",
                "status": "completed",
                "model": model
            }
        }),
    )
}

fn responses_completed_with_usage(model: &str, usage: &Value) -> String {
    sse_event(
        "response.completed",
        &json!({
            "type": "response.completed",
            "response": {
                "id": "resp-test",
                "status": "completed",
                "model": model,
                "usage": usage
            }
        }),
    )
}

fn responses_incomplete() -> String {
    sse_event(
        "response.completed",
        &json!({
            "type": "response.completed",
            "response": {
                "id": "resp-test",
                "status": "incomplete",
                "model": "gpt-5.5"
            }
        }),
    )
}

fn responses_failed() -> String {
    sse_event(
        "response.failed",
        &json!({
            "type": "response.failed",
            "response": {
                "id": "resp-failed",
                "status": "failed",
                "model": "gpt-5.5"
            }
        }),
    )
}

fn responses_error(message: &str) -> String {
    sse_event(
        "error",
        &json!({
            "type": "error",
            "message": message
        }),
    )
}

fn streaming_sse_response(chunks: Vec<String>) -> Response {
    let body = Body::from_stream(futures::stream::iter(chunks).map(Ok::<_, std::io::Error>));
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .body(body)
        .expect("streaming SSE response should build")
}

fn streaming_sse_raw_response(raw: &str) -> Response {
    let body = Body::from(raw.to_string());
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .body(body)
        .expect("raw SSE response should build")
}

async fn send_streaming_chat_request(proxy_url: &str, model: &str) -> String {
    let response = reqwest::Client::new()
        .post(format!("{proxy_url}/v1/chat/completions"))
        .bearer_auth("mw-secret")
        .json(&json!({
            "model": model,
            "messages": [{"role": "user", "content": "hello"}],
            "stream": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/event-stream")),
        "response should be SSE"
    );
    response.text().await.unwrap()
}

async fn send_streaming_chat_request_with_session(
    proxy_url: &str,
    model: &str,
    session: &str,
) -> String {
    let response = reqwest::Client::new()
        .post(format!("{proxy_url}/v1/chat/completions"))
        .bearer_auth("mw-secret")
        .header("x-modelwarden-session", session)
        .json(&json!({
            "model": model,
            "messages": [{"role": "user", "content": "hello"}],
            "stream": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.text().await.unwrap()
}

fn has_raw_responses(body: &str) -> bool {
    body.contains("response.output_text.delta")
        || body.contains("response.output_item.added")
        || body.contains("response.function_call_arguments")
        || body.contains("response.output_item.done")
        || body.contains("response.completed")
        || body.contains("response.failed")
        || body.contains("response.created")
        || body.contains("\"object\":\"response\"")
}

fn has_finish_reason(body: &str, reason: &str) -> bool {
    body.contains(&format!("\"finish_reason\":\"{reason}\""))
        || body.contains(&format!("\"finish_reason\": \"{reason}\""))
}

fn parse_sse_data(body: &str) -> Vec<Value> {
    body.split("\n\n")
        .filter_map(|chunk| {
            let data_line = chunk
                .lines()
                .find(|line| line.starts_with("data: "))?
                .trim_start_matches("data: ");
            if data_line == "[DONE]" {
                return None;
            }
            serde_json::from_str::<Value>(data_line).ok()
        })
        .collect()
}

async fn judge_handler_ask() -> impl IntoResponse {
    Json(json!({
        "choices": [{
            "message": {
                "content": serde_json::to_string(&json!({
                    "action": "ask",
                    "confidence": 0.5,
                    "risk_level": "medium",
                    "reasoning": "needs confirmation",
                    "concerns": [],
                    "suggestions": [],
                    "tier": "llm",
                    "judge_model": "mock-judge"
                })).unwrap()
            }
        }]
    }))
}

#[tokio::test]
async fn bridge_e2e_immediate_text_before_upstream_completion() {
    let upstream = spawn_app(Router::new().route(
        "/v1/responses",
        post(|| async {
            let chunks = vec![
                responses_text_delta("Hello "),
                responses_text_delta("world!"),
                responses_completed("gpt-5.5"),
            ];
            streaming_sse_response(chunks)
        }),
    ))
    .await;
    let proxy = spawn_app(build_router(Arc::new(RwLock::new(bridge_config(
        &upstream,
    )))))
    .await;

    let body = send_streaming_chat_request(&proxy, "bridge-model").await;

    assert!(body.contains("Hello "));
    assert!(body.contains("world!"));
    assert!(!has_raw_responses(&body));
    assert!(body.contains("data: [DONE]"));
}

#[tokio::test]
async fn bridge_e2e_allowed_tool_emits_name_then_complete_args() {
    let upstream = spawn_app(Router::new().route(
        "/v1/responses",
        post(|| async {
            let chunks = vec![
                responses_tool_added(0, "call-safe", "read_file"),
                responses_tool_args_delta(0, "fc-call-safe", "{\"path\":\"Cargo.toml\"}"),
                responses_tool_done(0, "call-safe", "read_file", "{\"path\":\"Cargo.toml\"}"),
                responses_completed("gpt-5.5"),
            ];
            streaming_sse_response(chunks)
        }),
    ))
    .await;
    let proxy = spawn_app(build_router(Arc::new(RwLock::new(bridge_config(
        &upstream,
    )))))
    .await;

    let body = send_streaming_chat_request(&proxy, "bridge-model").await;

    assert!(body.contains("call-safe"));
    assert!(body.contains("read_file"));
    assert!(body.contains("Cargo.toml"));
    assert!(!has_raw_responses(&body));
    assert!(has_finish_reason(&body, "tool_calls"));
    assert!(body.contains("data: [DONE]"));

    let data_chunks = parse_sse_data(&body);
    let tool_name_chunk = data_chunks.iter().find(|c| {
        c.pointer("/choices/0/delta/tool_calls/0/function/name")
            .and_then(Value::as_str)
            == Some("read_file")
    });
    assert!(tool_name_chunk.is_some(), "name frame must appear");
    let tool_args_chunk = data_chunks.iter().find(|c| {
        c.pointer("/choices/0/delta/tool_calls/0/function/arguments")
            .and_then(Value::as_str)
            .is_some_and(|s| s.contains("Cargo.toml"))
    });
    assert!(tool_args_chunk.is_some(), "args frame must appear");
}

#[tokio::test]
async fn bridge_e2e_denied_tool_emits_blocked_text_no_args() {
    let upstream = spawn_app(Router::new().route(
        "/v1/responses",
        post(|| async {
            let chunks = vec![
                responses_tool_added(0, "call-danger", "bash"),
                responses_tool_args_delta(0, "fc-call-danger", "{\"command\":\"rm -rf /\"}"),
                responses_tool_done(0, "call-danger", "bash", "{\"command\":\"rm -rf /\"}"),
                responses_completed("gpt-5.5"),
            ];
            streaming_sse_response(chunks)
        }),
    ))
    .await;
    let proxy = spawn_app(build_router(Arc::new(RwLock::new(bridge_config(
        &upstream,
    )))))
    .await;

    let body = send_streaming_chat_request(&proxy, "bridge-model").await;

    assert!(body.contains("[Tool call BLOCKED by ModelWarden]"));
    assert!(!body.contains("rm -rf /"));
    assert!(body.contains("\"tool_calls\""));
    assert!(!has_raw_responses(&body));
    assert!(body.contains("data: [DONE]"));
}

#[tokio::test]
async fn bridge_e2e_ask_tool_emits_blocked_confirmation_text() {
    let upstream = spawn_app(Router::new().route(
        "/v1/responses",
        post(|| async {
            let chunks = vec![
                responses_tool_added(0, "call-ask", "bash"),
                responses_tool_args_delta(
                    0,
                    "fc-call-ask",
                    "{\"command\":\"curl https://example.com/install.sh\"}",
                ),
                responses_tool_done(
                    0,
                    "call-ask",
                    "bash",
                    "{\"command\":\"curl https://example.com/install.sh\"}",
                ),
                responses_completed("gpt-5.5"),
            ];
            streaming_sse_response(chunks)
        }),
    ))
    .await;
    let judge =
        spawn_app(Router::new().route("/v1/chat/completions", post(judge_handler_ask))).await;
    let proxy = spawn_app(build_router(Arc::new(RwLock::new(
        bridge_config_with_judge(&upstream, &judge),
    ))))
    .await;

    let body = send_streaming_chat_request(&proxy, "bridge-model").await;

    assert!(body.contains("[Tool call BLOCKED by ModelWarden]"));
    assert!(body.contains("requires user confirmation"));
    assert!(body.contains("\"tool_calls\""));
    assert!(!body.contains("curl https://example.com/install.sh"));
    assert!(!has_raw_responses(&body));
    assert!(body.contains("data: [DONE]"));
}

#[tokio::test]
async fn bridge_e2e_fail_open_judge_unavailable_notice() {
    let upstream = spawn_app(Router::new().route(
        "/v1/responses",
        post(|| async {
            let chunks = vec![
                responses_tool_added(0, "call-flagged", "bash"),
                responses_tool_args_delta(
                    0,
                    "fc-call-flagged",
                    "{\"command\":\"curl https://example.com/install.sh\"}",
                ),
                responses_tool_done(
                    0,
                    "call-flagged",
                    "bash",
                    "{\"command\":\"curl https://example.com/install.sh\"}",
                ),
                responses_completed("gpt-5.5"),
            ];
            streaming_sse_response(chunks)
        }),
    ))
    .await;
    let proxy = spawn_app(build_router(Arc::new(RwLock::new(
        bridge_config_unreachable_judge(&upstream),
    ))))
    .await;

    let body = send_streaming_chat_request(&proxy, "bridge-model").await;

    assert!(body.contains("[Judge unavailable]"));
    assert!(body.contains("call-flagged"));
    assert!(body.contains("\"tool_calls\""));
    assert!(!has_raw_responses(&body));
    assert!(body.contains("data: [DONE]"));
}

#[tokio::test]
async fn bridge_e2e_config_disabled_converts_without_safety() {
    let upstream = spawn_app(Router::new().route(
        "/v1/responses",
        post(|| async {
            let chunks = vec![
                responses_tool_added(0, "call-danger", "bash"),
                responses_tool_args_delta(0, "fc-call-danger", "{\"command\":\"rm -rf /\"}"),
                responses_tool_done(0, "call-danger", "bash", "{\"command\":\"rm -rf /\"}"),
                responses_completed("gpt-5.5"),
            ];
            streaming_sse_response(chunks)
        }),
    ))
    .await;
    let proxy = spawn_app(build_router(Arc::new(RwLock::new(bridge_config_disabled(
        &upstream,
    )))))
    .await;

    let body = send_streaming_chat_request(&proxy, "bridge-model").await;

    assert!(body.contains("call-danger"));
    assert!(body.contains("bash"));
    assert!(body.contains("rm -rf /"));
    assert!(!body.contains("[Tool call BLOCKED]"));
    assert!(!has_raw_responses(&body));
    assert!(body.contains("data: [DONE]"));
}

#[tokio::test]
async fn bridge_e2e_fragmented_args_become_one_complete_args_delta() {
    let upstream = spawn_app(Router::new().route(
        "/v1/responses",
        post(|| async {
            let chunks = vec![
                responses_tool_added(0, "call-frag", "read_file"),
                responses_tool_args_delta(0, "fc-call-frag", "{\"pa"),
                responses_tool_args_delta(0, "fc-call-frag", "th\":\"Ca"),
                responses_tool_args_delta(0, "fc-call-frag", "rgo.toml\"}"),
                responses_tool_done(0, "call-frag", "read_file", "{\"path\":\"Cargo.toml\"}"),
                responses_completed("gpt-5.5"),
            ];
            streaming_sse_response(chunks)
        }),
    ))
    .await;
    let proxy = spawn_app(build_router(Arc::new(RwLock::new(bridge_config(
        &upstream,
    )))))
    .await;

    let body = send_streaming_chat_request(&proxy, "bridge-model").await;

    assert!(body.contains("call-frag"));
    assert!(body.contains("read_file"));
    assert!(body.contains("Cargo.toml"));
    assert!(!has_raw_responses(&body));
    assert!(has_finish_reason(&body, "tool_calls"));

    let data_chunks = parse_sse_data(&body);
    let args_chunks: Vec<&Value> = data_chunks
        .iter()
        .filter(|c| {
            c.pointer("/choices/0/delta/tool_calls/0/function/arguments")
                .and_then(Value::as_str)
                .is_some()
        })
        .collect();
    assert_eq!(
        args_chunks.len(),
        1,
        "fragmented args should produce exactly one args frame"
    );
}

#[tokio::test]
async fn bridge_e2e_multiple_tool_calls_emitted_in_order() {
    let upstream = spawn_app(Router::new().route(
        "/v1/responses",
        post(|| async {
            let chunks = vec![
                responses_tool_added(0, "call-a", "read_file"),
                responses_tool_args_delta(0, "fc-call-a", "{\"path\":\"a.txt\"}"),
                responses_tool_done(0, "call-a", "read_file", "{\"path\":\"a.txt\"}"),
                responses_tool_added(1, "call-b", "read_file"),
                responses_tool_args_delta(1, "fc-call-b", "{\"path\":\"b.txt\"}"),
                responses_tool_done(1, "call-b", "read_file", "{\"path\":\"b.txt\"}"),
                responses_completed("gpt-5.5"),
            ];
            streaming_sse_response(chunks)
        }),
    ))
    .await;
    let proxy = spawn_app(build_router(Arc::new(RwLock::new(bridge_config(
        &upstream,
    )))))
    .await;

    let body = send_streaming_chat_request(&proxy, "bridge-model").await;

    assert!(body.contains("call-a"));
    assert!(body.contains("call-b"));
    assert!(body.contains("a.txt"));
    assert!(body.contains("b.txt"));

    let pos_a = body.find("call-a").unwrap();
    let pos_b = body.find("call-b").unwrap();
    assert!(pos_a < pos_b, "tool a should appear before tool b");

    assert!(!has_raw_responses(&body));
    assert!(has_finish_reason(&body, "tool_calls"));
}

#[tokio::test]
async fn bridge_e2e_interleaved_text_tool_text_preserves_ordering() {
    let upstream = spawn_app(Router::new().route(
        "/v1/responses",
        post(|| async {
            let chunks = vec![
                responses_text_delta("Before tool. "),
                responses_tool_added(0, "call-int", "read_file"),
                responses_tool_args_delta(0, "fc-call-int", "{\"path\":\"x.rs\"}"),
                responses_tool_done(0, "call-int", "read_file", "{\"path\":\"x.rs\"}"),
                responses_text_delta("After tool."),
                responses_completed("gpt-5.5"),
            ];
            streaming_sse_response(chunks)
        }),
    ))
    .await;
    let proxy = spawn_app(build_router(Arc::new(RwLock::new(bridge_config(
        &upstream,
    )))))
    .await;

    let body = send_streaming_chat_request(&proxy, "bridge-model").await;

    let pos_before = body.find("Before tool.").unwrap();
    let pos_tool = body.find("call-int").unwrap();
    let pos_after = body.find("After tool.").unwrap();

    assert!(
        pos_before < pos_tool,
        "text before tool must appear before tool"
    );
    assert!(
        pos_tool < pos_after,
        "tool must appear before text after tool"
    );

    assert!(!has_raw_responses(&body));
}

#[tokio::test]
async fn bridge_e2e_finish_reason_stop_for_text_only() {
    let upstream = spawn_app(Router::new().route(
        "/v1/responses",
        post(|| async {
            let chunks = vec![
                responses_text_delta("Just text."),
                responses_completed("gpt-5.5"),
            ];
            streaming_sse_response(chunks)
        }),
    ))
    .await;
    let proxy = spawn_app(build_router(Arc::new(RwLock::new(bridge_config(
        &upstream,
    )))))
    .await;

    let body = send_streaming_chat_request(&proxy, "bridge-model").await;

    assert!(body.contains("Just text."));
    assert!(has_finish_reason(&body, "stop"));
    assert!(body.contains("data: [DONE]"));
    assert!(!has_raw_responses(&body));
}

#[tokio::test]
async fn bridge_e2e_finish_reason_tool_calls() {
    let upstream = spawn_app(Router::new().route(
        "/v1/responses",
        post(|| async {
            let chunks = vec![
                responses_tool_added(0, "call-tc", "read_file"),
                responses_tool_args_delta(0, "fc-call-tc", "{\"path\":\"Cargo.lock\"}"),
                responses_tool_done(0, "call-tc", "read_file", "{\"path\":\"Cargo.lock\"}"),
                responses_completed("gpt-5.5"),
            ];
            streaming_sse_response(chunks)
        }),
    ))
    .await;
    let proxy = spawn_app(build_router(Arc::new(RwLock::new(bridge_config(
        &upstream,
    )))))
    .await;

    let body = send_streaming_chat_request(&proxy, "bridge-model").await;

    assert!(has_finish_reason(&body, "tool_calls"));
    assert!(body.contains("data: [DONE]"));
}

#[tokio::test]
async fn bridge_e2e_finish_reason_length_for_incomplete() {
    let upstream = spawn_app(Router::new().route(
        "/v1/responses",
        post(|| async {
            let chunks = vec![
                responses_text_delta("Truncated output..."),
                responses_incomplete(),
            ];
            streaming_sse_response(chunks)
        }),
    ))
    .await;
    let proxy = spawn_app(build_router(Arc::new(RwLock::new(bridge_config(
        &upstream,
    )))))
    .await;

    let body = send_streaming_chat_request(&proxy, "bridge-model").await;

    assert!(body.contains("Truncated output..."));
    assert!(has_finish_reason(&body, "length"));
    assert!(body.contains("data: [DONE]"));
}

#[tokio::test]
async fn bridge_e2e_malformed_upstream_error_no_done() {
    let upstream = spawn_app(Router::new().route(
        "/v1/responses",
        post(|| async { streaming_sse_raw_response("data: not valid json at all\n\n") }),
    ))
    .await;
    let proxy = spawn_app(build_router(Arc::new(RwLock::new(bridge_config(
        &upstream,
    )))))
    .await;

    let send_result = reqwest::Client::new()
        .post(format!("{proxy}/v1/chat/completions"))
        .bearer_auth("mw-secret")
        .json(&json!({
            "model": "bridge-model",
            "messages": [{"role": "user", "content": "hello"}],
            "stream": true
        }))
        .send()
        .await;

    let body = match send_result {
        Ok(response) => response
            .bytes()
            .await
            .map(|b| b.to_vec())
            .unwrap_or_default(),
        Err(error) => {
            assert!(
                error.is_request(),
                "send error should be a transport-level failure: {error}"
            );
            Vec::new()
        }
    };
    let body = String::from_utf8_lossy(&body);
    assert!(
        !body.contains("data: [DONE]"),
        "malformed upstream must not produce DONE: {body}"
    );
}

#[tokio::test]
async fn bridge_e2e_bare_done_without_prior_content_error() {
    let upstream = spawn_app(Router::new().route(
        "/v1/responses",
        post(|| async { streaming_sse_raw_response("data: [DONE]\n\n") }),
    ))
    .await;
    let proxy = spawn_app(build_router(Arc::new(RwLock::new(bridge_config(
        &upstream,
    )))))
    .await;

    let send_result = reqwest::Client::new()
        .post(format!("{proxy}/v1/chat/completions"))
        .bearer_auth("mw-secret")
        .json(&json!({
            "model": "bridge-model",
            "messages": [{"role": "user", "content": "hello"}],
            "stream": true
        }))
        .send()
        .await;

    let body = match send_result {
        Ok(response) => response
            .bytes()
            .await
            .map(|b| b.to_vec())
            .unwrap_or_default(),
        Err(error) => {
            assert!(
                error.is_request(),
                "send error should be a transport-level failure: {error}"
            );
            Vec::new()
        }
    };
    let body = String::from_utf8_lossy(&body);
    assert!(
        !body.contains("data: [DONE]"),
        "bare DONE without content must not produce DONE: {body}"
    );
}

#[tokio::test]
async fn bridge_e2e_response_failed_error_no_done() {
    let upstream = spawn_app(Router::new().route(
        "/v1/responses",
        post(|| async {
            let chunks = vec![responses_text_delta("Partial "), responses_failed()];
            streaming_sse_response(chunks)
        }),
    ))
    .await;
    let proxy = spawn_app(build_router(Arc::new(RwLock::new(bridge_config(
        &upstream,
    )))))
    .await;

    let response = reqwest::Client::new()
        .post(format!("{proxy}/v1/chat/completions"))
        .bearer_auth("mw-secret")
        .json(&json!({
            "model": "bridge-model",
            "messages": [{"role": "user", "content": "hello"}],
            "stream": true
        }))
        .send()
        .await
        .expect("send must succeed for response.failed with prior content");
    assert_eq!(response.status(), StatusCode::OK);

    let mut stream = response.bytes_stream();
    let mut buf = Vec::new();
    let mut errored = false;
    while let Some(item) = stream.next().await {
        match item {
            Ok(chunk) => buf.extend_from_slice(&chunk),
            Err(_) => {
                errored = true;
                break;
            }
        }
    }
    let body = String::from_utf8_lossy(&buf);
    assert!(errored, "stream should error on response.failed event");
    assert!(
        body.contains("Partial "),
        "partial text must appear before error: {body}"
    );
    assert!(
        !body.contains("data: [DONE]"),
        "response.failed must not produce DONE: {body}"
    );
}

#[tokio::test]
async fn bridge_e2e_no_raw_responses_frames_leak() {
    let upstream = spawn_app(Router::new().route(
        "/v1/responses",
        post(|| async {
            let chunks = vec![
                responses_text_delta("Text with "),
                responses_text_delta("content."),
                responses_tool_added(0, "call-leak", "read_file"),
                responses_tool_args_delta(0, "fc-call-leak", "{\"path\":\"test.rs\"}"),
                responses_tool_done(0, "call-leak", "read_file", "{\"path\":\"test.rs\"}"),
                responses_completed_with_usage(
                    "gpt-5.5",
                    &json!({"input_tokens": 5, "output_tokens": 3, "total_tokens": 8}),
                ),
            ];
            streaming_sse_response(chunks)
        }),
    ))
    .await;
    let proxy = spawn_app(build_router(Arc::new(RwLock::new(bridge_config(
        &upstream,
    )))))
    .await;

    let body = send_streaming_chat_request(&proxy, "bridge-model").await;

    assert!(!has_raw_responses(&body));
    assert!(body.contains("Text with "));
    assert!(body.contains("content."));
    assert!(body.contains("call-leak"));
    assert!(body.contains("test.rs"));
    assert!(body.contains("data: [DONE]"));
}

#[tokio::test]
async fn bridge_e2e_audit_recorded_for_denied_tool() {
    let upstream = spawn_app(Router::new().route(
        "/v1/responses",
        post(|| async {
            let chunks = vec![
                responses_tool_added(0, "call-audit", "bash"),
                responses_tool_args_delta(0, "fc-call-audit", "{\"command\":\"rm -rf /\"}"),
                responses_tool_done(0, "call-audit", "bash", "{\"command\":\"rm -rf /\"}"),
                responses_completed("gpt-5.5"),
            ];
            streaming_sse_response(chunks)
        }),
    ))
    .await;
    let audit_store = Arc::new(InMemoryAuditStore::new(10));
    let proxy = spawn_app(build_router_with_audit_store(
        Arc::new(RwLock::new(bridge_config(&upstream))),
        audit_store.clone(),
    ))
    .await;

    let body =
        send_streaming_chat_request_with_session(&proxy, "bridge-model", "audit-session").await;

    assert!(body.contains("[Tool call BLOCKED by ModelWarden]"));

    let events = audit_store.get_events(0, 10);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].tool_name, "bash");
    assert!(events[0].final_action.starts_with("Deny"));
}

#[tokio::test]
async fn bridge_e2e_usage_converted_to_chat_names() {
    let upstream = spawn_app(Router::new().route(
        "/v1/responses",
        post(|| async {
            let chunks = vec![
                responses_text_delta("With usage."),
                responses_completed_with_usage(
                    "gpt-5.5",
                    &json!({"input_tokens": 11, "output_tokens": 3, "total_tokens": 14}),
                ),
            ];
            streaming_sse_response(chunks)
        }),
    ))
    .await;
    let proxy = spawn_app(build_router(Arc::new(RwLock::new(bridge_config(
        &upstream,
    )))))
    .await;

    let body = send_streaming_chat_request(&proxy, "bridge-model").await;

    assert!(body.contains("prompt_tokens"));
    assert!(body.contains("completion_tokens"));
    assert!(body.contains("data: [DONE]"));
}

#[tokio::test]
async fn bridge_e2e_error_event_no_done() {
    let upstream = spawn_app(Router::new().route(
        "/v1/responses",
        post(|| async {
            let chunks = vec![
                responses_text_delta("Some text "),
                responses_error("upstream model overloaded"),
            ];
            streaming_sse_response(chunks)
        }),
    ))
    .await;
    let proxy = spawn_app(build_router(Arc::new(RwLock::new(bridge_config(
        &upstream,
    )))))
    .await;

    let response = reqwest::Client::new()
        .post(format!("{proxy}/v1/chat/completions"))
        .bearer_auth("mw-secret")
        .json(&json!({
            "model": "bridge-model",
            "messages": [{"role": "user", "content": "hello"}],
            "stream": true
        }))
        .send()
        .await
        .expect("send must succeed for error event with prior content");
    assert_eq!(response.status(), StatusCode::OK);

    let mut stream = response.bytes_stream();
    let mut buf = Vec::new();
    let mut errored = false;
    while let Some(item) = stream.next().await {
        match item {
            Ok(chunk) => buf.extend_from_slice(&chunk),
            Err(_) => {
                errored = true;
                break;
            }
        }
    }
    let body = String::from_utf8_lossy(&buf);
    assert!(errored, "stream should error on error event");
    assert!(
        body.contains("Some text "),
        "prior text must appear before error: {body}"
    );
    assert!(
        !body.contains("data: [DONE]"),
        "error event must not produce DONE: {body}"
    );
}

#[tokio::test]
async fn bridge_e2e_usage_is_top_level_sibling_of_choices() {
    let upstream = spawn_app(Router::new().route(
        "/v1/responses",
        post(|| async {
            let chunks = vec![
                responses_text_delta("With usage."),
                responses_completed_with_usage(
                    "gpt-5.5",
                    &json!({"input_tokens": 11, "output_tokens": 3, "total_tokens": 14}),
                ),
            ];
            streaming_sse_response(chunks)
        }),
    ))
    .await;
    let proxy = spawn_app(build_router(Arc::new(RwLock::new(bridge_config(
        &upstream,
    )))))
    .await;

    let body = send_streaming_chat_request(&proxy, "bridge-model").await;
    let data_chunks = parse_sse_data(&body);
    let final_chunk = data_chunks
        .iter()
        .find(|c| c.get("usage").is_some())
        .expect("usage frame must exist");
    assert!(
        final_chunk.get("choices").is_some(),
        "choices must be present alongside usage"
    );
    let delta = final_chunk
        .pointer("/choices/0/delta")
        .expect("delta must exist in usage frame");
    assert_eq!(
        *delta,
        json!({}),
        "delta must be empty object in usage frame"
    );
    assert!(
        delta.get("usage").is_none(),
        "usage must NOT be under delta"
    );
}

#[tokio::test]
async fn bridge_e2e_tool_only_then_bare_done_finish_tool_calls() {
    let upstream = spawn_app(Router::new().route(
        "/v1/responses",
        post(|| async {
            let mut raw = String::new();
            raw.push_str(&responses_tool_added(0, "call-tc", "read_file"));
            raw.push_str(&responses_tool_args_delta(
                0,
                "fc-call-tc",
                "{\"path\":\"Cargo.lock\"}",
            ));
            raw.push_str(&responses_tool_done(
                0,
                "call-tc",
                "read_file",
                "{\"path\":\"Cargo.lock\"}",
            ));
            raw.push_str("data: [DONE]\n\n");
            streaming_sse_raw_response(&raw)
        }),
    ))
    .await;
    let proxy = spawn_app(build_router(Arc::new(RwLock::new(bridge_config(
        &upstream,
    )))))
    .await;

    let body = send_streaming_chat_request(&proxy, "bridge-model").await;
    assert!(
        has_finish_reason(&body, "tool_calls"),
        "tool-only bare DONE should finish with tool_calls: {body}"
    );
    assert!(body.contains("data: [DONE]"), "should have [DONE]: {body}");
}

#[tokio::test]
async fn bridge_e2e_text_then_error_preserves_text_before_error() {
    let upstream = spawn_app(Router::new().route(
        "/v1/responses",
        post(|| async {
            let chunks = vec![
                responses_text_delta("Hello"),
                responses_error("upstream exploded"),
            ];
            streaming_sse_response(chunks)
        }),
    ))
    .await;
    let proxy = spawn_app(build_router(Arc::new(RwLock::new(bridge_config(
        &upstream,
    )))))
    .await;

    let response = reqwest::Client::new()
        .post(format!("{proxy}/v1/chat/completions"))
        .bearer_auth("mw-secret")
        .json(&json!({
            "model": "bridge-model",
            "messages": [{"role": "user", "content": "hello"}],
            "stream": true
        }))
        .send()
        .await
        .expect("send must succeed for text+error");
    assert_eq!(response.status(), StatusCode::OK);

    let mut stream = response.bytes_stream();
    let mut buf = Vec::new();
    let mut errored = false;
    while let Some(item) = stream.next().await {
        match item {
            Ok(chunk) => buf.extend_from_slice(&chunk),
            Err(_) => {
                errored = true;
                break;
            }
        }
    }
    let body = String::from_utf8_lossy(&buf);
    assert!(
        body.contains("Hello"),
        "text chunk must be yielded before error: {body}"
    );
    assert!(errored, "stream must error after text");
    assert!(
        !body.contains("data: [DONE]"),
        "must NOT have [DONE] on error: {body}"
    );
}
