//! C7: a thinking level bridged to an Anthropic
//! Messages binding reaches the upstream as the provider's own field
//! (`output_config.effort`) or as a thinking-token budget, and sends nothing at
//! all while `proxy.native_thinking_budgets` is off.
//!
//! Helpers replicate the file-local pattern of `capability_routing_test.rs`
//! (no shared fixture module).

use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
};
use mw_core::config::ModelWardenConfig;
use serde_json::{Value, json};
use tokio::sync::RwLock;

#[derive(Clone)]
struct UpstreamCapture {
    requests: Arc<Mutex<Vec<Value>>>,
}

async fn messages_handler(
    State(state): State<UpstreamCapture>,
    Json(body): Json<Value>,
) -> Response {
    state.requests.lock().unwrap().push(body);
    Json(json!({
        "id": "msg-thinking-wire-test",
        "type": "message",
        "role": "assistant",
        "model": "claude-fixture",
        "content": [{"type": "text", "text": "ok"}],
        "stop_reason": "end_turn"
    }))
    .into_response()
}

async fn spawn_messages_upstream() -> (String, UpstreamCapture) {
    let capture = UpstreamCapture {
        requests: Arc::new(Mutex::new(Vec::new())),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = capture.clone();
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new()
                .route("/v1/messages", post(messages_handler))
                .with_state(state),
        )
        .await
        .unwrap();
    });
    (format!("http://{addr}"), capture)
}

/// One route `thinking-route` with one Anthropic (Messages) binding whose
/// upstream model id is a real Claude id from the C7 table.
fn build_config(endpoint: &str, upstream_model: &str, budgets: bool) -> ModelWardenConfig {
    let mut config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "thinking-wire-test",
        // A rewriting test needs the proxy enabled: `enabled: false` is a
        // byte-transparent pipe, which is exactly what C7 must not change.
        "enabled": true,
        "api_key": "mw-secret",
        "route": {"thinking-route": [{"provider_ref": "anthropic", "priority": 1}]},
        "judge": {"provider_chain": []},
        "audit": {
            "enabled": false,
            "log_dir": "/tmp/modelwarden-thinking-wire-test",
            "retention_days": 7
        },
    }))
    .unwrap();
    config.provider_accounts = [(
        "anthropic".to_string(),
        serde_json::from_value(json!({
            "api_key": "provider-key",
            "transports": {
                "chat": {
                    "endpoint": endpoint,
                    "format": "anthropic",
                    "auth_style": "x_api_key"
                }
            }
        }))
        .unwrap(),
    )]
    .into_iter()
    .collect();
    config.provider_models = [(
        "anthropic".to_string(),
        serde_json::from_value(json!({
            "account_ref": "anthropic",
            "transport_ref": "chat",
            "model": upstream_model
        }))
        .unwrap(),
    )]
    .into_iter()
    .collect();
    config.upstream_retry.enabled = false;
    config.proxy.native_thinking_budgets = budgets;
    config
}

async fn spawn_proxy(config: ModelWardenConfig) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = mw_proxy::server::build_router(Arc::new(RwLock::new(config)));
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{addr}")
}

/// A Chat client asking for a canonical level, with a reply allowance.
fn level_request(effort: &str, max_tokens: u64) -> Value {
    json!({
        "model": "thinking-route",
        "max_tokens": max_tokens,
        "reasoning_effort": effort,
        "messages": [{"role": "user", "content": "think about this"}]
    })
}

async fn post_chat(proxy: &str, body: &Value) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!("{proxy}/v1/chat/completions"))
        .bearer_auth("mw-secret")
        .json(body)
        .send()
        .await
        .unwrap()
}

/// The single Messages body the fake upstream received.
async fn captured(capture: &UpstreamCapture) -> Value {
    let requests = capture.requests.lock().unwrap();
    assert_eq!(requests.len(), 1, "exactly one upstream call");
    requests[0].clone()
}

/// A model that takes a level: the level reaches the upstream as
/// `output_config.effort`, and a level the model lacks rounds first (Opus 4.6
/// has no `xhigh`, so `xhigh` becomes `max`).
#[tokio::test]
async fn messages_effort_reaches_the_anthropic_upstream() {
    let (endpoint, capture) = spawn_messages_upstream().await;
    let proxy = spawn_proxy(build_config(&endpoint, "claude-opus-4-6", true)).await;

    let response = post_chat(&proxy, &level_request("xhigh", 64_000)).await;
    assert_eq!(response.status(), StatusCode::OK);

    let body = captured(&capture).await;
    assert_eq!(
        body["output_config"],
        json!({"effort": "max"}),
        "Opus 4.6 has no xhigh: xhigh rounds up to max"
    );
    assert!(
        body.get("reasoning_effort").is_none(),
        "the Chat-level field must not reach an Anthropic upstream"
    );
    assert!(body.get("thinking").is_none());
}

/// A legacy budget model: the level becomes a share of `max_tokens`.
#[tokio::test]
async fn messages_budget_reaches_the_anthropic_upstream() {
    let (endpoint, capture) = spawn_messages_upstream().await;
    let proxy = spawn_proxy(build_config(&endpoint, "claude-sonnet-4-5", true)).await;

    let response = post_chat(&proxy, &level_request("high", 64_000)).await;
    assert_eq!(response.status(), StatusCode::OK);

    let body = captured(&capture).await;
    assert_eq!(
        body["thinking"],
        json!({"type": "enabled", "budget_tokens": 51_200}),
        "high is 80% of a 64,000-token reply"
    );
    assert!(body.get("output_config").is_none());
    assert!(body.get("reasoning_effort").is_none());
}

/// `off` uses the model's own form, and a model that cannot turn thinking off
/// falls back to its weakest level.
#[tokio::test]
async fn messages_off_uses_the_models_own_form() {
    // Sonnet 5.5 turns thinking off with `between_tools`.
    let (endpoint, capture) = spawn_messages_upstream().await;
    let proxy = spawn_proxy(build_config(&endpoint, "claude-sonnet-5-5", true)).await;
    let response = post_chat(&proxy, &level_request("off", 64_000)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        captured(&capture).await["thinking"],
        json!({"type": "between_tools"})
    );

    // Opus 5.5 cannot turn thinking off: `off` becomes its lowest level.
    let (endpoint, capture) = spawn_messages_upstream().await;
    let proxy = spawn_proxy(build_config(&endpoint, "claude-opus-5-5", true)).await;
    let response = post_chat(&proxy, &level_request("off", 64_000)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        captured(&capture).await["output_config"],
        json!({"effort": "low"})
    );
}

/// With `proxy.native_thinking_budgets` off, nothing is sent: the Messages body
/// is exactly what the bridge produced before C7.
#[tokio::test]
async fn switch_off_sends_no_thinking_field() {
    let (endpoint, capture) = spawn_messages_upstream().await;
    let proxy = spawn_proxy(build_config(&endpoint, "claude-opus-4-6", false)).await;

    let response = post_chat(&proxy, &level_request("high", 64_000)).await;
    assert_eq!(response.status(), StatusCode::OK);

    let body = captured(&capture).await;
    assert!(body.get("output_config").is_none());
    assert!(body.get("thinking").is_none());
    assert!(body.get("reasoning_effort").is_none());
    // The rest of the request is untouched.
    assert_eq!(body["max_tokens"], json!(64_000));
    assert_eq!(body["messages"][0]["role"], "user");
}
