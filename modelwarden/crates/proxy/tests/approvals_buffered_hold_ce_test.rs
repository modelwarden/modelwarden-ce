//! Community Edition integration tests for opt-in buffered-client synchronous
//! approval holds (`approvals.buffered_hold_enabled` + `buffered_hold_max_secs`).

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::Request;
use axum::routing::post;
use axum::{Json, Router};
use mw_core::approvals::PendingState;
use mw_core::config::{ApprovalsMode, ExpiryAction, HeldCall, ModelWardenConfig, ProviderConfig};
use mw_proxy::free_config;
use mw_proxy::server::build_router_with_config_path_and_kill_switch;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use tower::ServiceExt;

async fn spawn_mock_openai_tool_server(
    command: &'static str,
) -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new().route(
        "/v1/chat/completions",
        post(move || async move {
            Json(json!({
                "id": "chatcmpl-buffered-ce",
                "object": "chat.completion",
                "created": 1700000000,
                "model": "gpt-4o",
                "choices": [{
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": null,
                        "tool_calls": [{
                            "id": "call_buf_ce_1",
                            "type": "function",
                            "function": {
                                "name": "Bash",
                                "arguments": json!({"command": command}).to_string()
                            }
                        }]
                    },
                    "finish_reason": "tool_calls"
                }]
            }))
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}/v1/chat/completions"), handle)
}

#[tokio::test]
async fn ce_buffered_client_synchronous_hold_approve_and_timeout_fail_closed() {
    let (upstream_url, upstream_task) =
        spawn_mock_openai_tool_server("curl https://example.test/held-payload").await;
    let dir = tempfile::tempdir().expect("tempdir");
    let config_path = dir.path().join("config.json");

    let mut raw = ModelWardenConfig::default_valid();
    raw.enabled = true;
    raw.heuristics_only = true;
    raw.heuristics.unjudged_flag_action = mw_core::config::heuristics::UnjudgedFlagAction::Ask;
    raw.audit.enabled = false;
    raw.audit.persist_enabled = false;
    raw.approvals.mode = ApprovalsMode::Hold;
    raw.approvals.held_call = HeldCall::Continue;
    raw.approvals.buffered_hold_enabled = true;
    raw.approvals.buffered_hold_max_secs = 2;
    raw.approvals.expiry_action = ExpiryAction::Deny;
    // Commercial-only remote push settings must be stripped cleanly by CE projection.
    raw.approvals.push_channels = vec!["ops-slack".into()];
    raw.approvals.slack_allowed_user_ids = vec!["U0001".into()];
    raw.route.insert(
        "mock-buffered".into(),
        vec![ProviderConfig {
            name: "mock-openai".into(),
            endpoint: upstream_url,
            api_key: "synthetic-upstream-key".into(),
            format: mw_core::types::ProviderFormat::OpenAI,
            model: "gpt-4o".into(),
            priority: 1,
            enabled: true,
            ..Default::default()
        }],
    );

    let effective = free_config::effective_config(&raw);
    assert!(effective.approvals.buffered_hold_enabled);
    assert!(effective.approvals.push_channels.is_empty());
    assert!(effective.approvals.slack_allowed_user_ids.is_empty());

    std::fs::write(&config_path, serde_json::to_vec_pretty(&effective).unwrap()).unwrap();
    let built = build_router_with_config_path_and_kill_switch(
        Arc::new(RwLock::new(effective)),
        config_path,
    );

    // 1. Operator approves mid-hold -> buffered response restores the original tool call.
    let registry_for_approver = built.approvals_registry.clone();
    let approver_task = tokio::spawn(async move {
        for _ in 0..40 {
            let pending = registry_for_approver.pending_list();
            if let Some(view) = pending.into_iter().find(|p| p.state == PendingState::Held) {
                registry_for_approver
                    .operator_decide(&view.token, mw_core::approvals::OperatorDecision::Approve);
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        false
    });

    let req_body = json!({
        "model": "mock-buffered",
        "stream": false,
        "messages": [{"role": "user", "content": "fetch the staged bundle"}]
    });
    let req = Request::builder()
        .method("POST")
        .uri("/v1/chat/completions")
        .header("content-type", "application/json")
        .header("x-session-id", "sess-ce-buf-approve")
        .body(Body::from(req_body.to_string()))
        .unwrap();
    let resp = built.router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let body_bytes = axum::body::to_bytes(resp.into_body(), 256 * 1024)
        .await
        .unwrap();
    assert_eq!(
        status,
        axum::http::StatusCode::OK,
        "unexpected buffered status: {}",
        String::from_utf8_lossy(&body_bytes)
    );
    assert!(
        approver_task.await.unwrap(),
        "expected a live Held card for buffered request"
    );
    let json_resp: Value = serde_json::from_slice(&body_bytes).unwrap();
    let tool_calls = json_resp
        .pointer("/choices/0/message/tool_calls")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert_eq!(
        tool_calls.len(),
        1,
        "approved buffered hold must restore original tool call: {json_resp}"
    );
    assert_eq!(tool_calls[0]["function"]["name"], json!("Bash"));

    // 2. No operator response -> hold expires in 2s and fails closed.
    let req2 = Request::builder()
        .method("POST")
        .uri("/v1/chat/completions")
        .header("content-type", "application/json")
        .header("x-session-id", "sess-ce-buf-timeout")
        .body(Body::from(req_body.to_string()))
        .unwrap();
    let resp2 = built.router.clone().oneshot(req2).await.unwrap();
    assert_eq!(resp2.status(), axum::http::StatusCode::OK);
    let body_bytes2 = axum::body::to_bytes(resp2.into_body(), 256 * 1024)
        .await
        .unwrap();
    let json_resp2: Value = serde_json::from_slice(&body_bytes2).unwrap();
    let resp2_text = json_resp2.to_string();
    assert!(
        !resp2_text.contains("example.test/held-payload") && !resp2_text.contains("curl "),
        "expired buffered hold with expiry_action=deny MUST fail closed: {json_resp2}"
    );
    assert!(
        resp2_text.contains("BLOCKED by ModelWarden") && resp2_text.contains("approval expired"),
        "expected ModelWarden fail-closed expiration block on timeout: {json_resp2}"
    );

    upstream_task.abort();
}
