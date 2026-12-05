//! D1 default-flip integration coverage: omitted
//! `drop_historical_image_fallback` key behaves as auto-drop `true`; the
//! explicit `false` strict opt-out is preserved; text-only baseline and
//! tool-derived historical images behave per D2d; plus the mandatory
//! serde/license-merge default assertions (authored in-file, no new module).
//!
//! Helpers replicate `tests/image_fallback_test.rs` file-local pattern.

use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
};
use mw_core::config::ModelWardenConfig;
use mw_proxy::server::build_router;
use serde_json::{Value, json};
use tokio::sync::RwLock;

#[derive(Clone)]
struct UpstreamCapture {
    requests: Arc<Mutex<Vec<Value>>>,
    status: StatusCode,
}

async fn chat_handler(State(state): State<UpstreamCapture>, Json(body): Json<Value>) -> Response {
    state.requests.lock().unwrap().push(body);
    if state.status == StatusCode::OK {
        Json(json!({
            "id": "chatcmpl-default-test",
            "object": "chat.completion",
            "created": 1,
            "model": "upstream-model",
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": "ok"},
                "finish_reason": "stop"
            }]
        }))
        .into_response()
    } else {
        (state.status, Json(json!({"error": "unavailable"}))).into_response()
    }
}

async fn spawn_upstream(status: StatusCode) -> (String, UpstreamCapture) {
    let capture = UpstreamCapture {
        requests: Arc::new(Mutex::new(Vec::new())),
        status,
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = capture.clone();
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new()
                .route("/v1/chat/completions", post(chat_handler))
                .with_state(state),
        )
        .await
        .unwrap();
    });
    (format!("http://{addr}"), capture)
}

/// Tier `None` omits the capability declaration entirely.
type TierSpec<'a> = (&'a str, &'a str, Option<bool>);

fn build_config_tiered_without_drop_key(
    providers: &[TierSpec<'_>],
    explicit_drop_override: Option<bool>,
) -> ModelWardenConfig {
    // Deep D7 variant: omitting the drop key entirely must exercise the
    // flipped serde default; callers may still pin an explicit value.
    let route: Vec<Value> = providers
        .iter()
        .enumerate()
        .map(|(i, (name, _, _))| json!({"provider_ref": name, "priority": i + 1}))
        .collect();
    let mut config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "historical-default-test",
        "enabled": false,
        "api_key": "mw-secret",
        "route": {"image-test": route},
        "judge": {"provider_chain": []},
        "audit": {
            "enabled": false,
            "log_dir": "/tmp/modelwarden-historical-default-test",
            "retention_days": 7
        },
    }))
    .unwrap();
    config.provider_accounts = providers
        .iter()
        .map(|(name, endpoint, _)| {
            (
                (*name).to_string(),
                serde_json::from_value(json!({
                    "api_key": "provider-key",
                    "transports": {
                        "chat": {
                            "endpoint": endpoint,
                            "format": "openai",
                            "auth_style": "bearer"
                        }
                    }
                }))
                .unwrap(),
            )
        })
        .collect();
    config.provider_models = providers
        .iter()
        .map(|(name, _, tier)| {
            let mut model = json!({
                "account_ref": name,
                "transport_ref": "chat",
                "model": "upstream-model",
            });
            if let Some(image) = tier {
                model["capabilities"] = json!({
                    "input": {"image": image},
                    "output": {}
                });
            }
            ((*name).to_string(), serde_json::from_value(model).unwrap())
        })
        .collect();
    if let Some(explicit) = explicit_drop_override {
        config.proxy.drop_historical_image_fallback = explicit;
    }
    // Ride-through is disabled here: this suite validates the IMAGE fallback
    // contract (single-attempt semantics, stage markers). Retry behavior is
    // covered by the retry_* integration tests.
    config.upstream_retry.enabled = false;
    config
}

async fn spawn_proxy(config: ModelWardenConfig) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_router(Arc::new(RwLock::new(config)));
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{addr}")
}

fn historical_image_request() -> Value {
    json!({
        "model": "image-test",
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "old request"},
                    {"type": "image_url", "image_url": {"url": "https://example.test/old.png"}}
                ]
            },
            {"role": "assistant", "content": "old response"},
            {"role": "user", "content": "latest text request"}
        ]
    })
}

fn tool_image_historical_request() -> Value {
    json!({
        "model": "image-test",
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": "run it"}]},
            {"role": "assistant", "content": "ok"},
            {"role": "tool", "content": [{"type": "image_url", "image_url": {"url": "https://example.test/tool-shot.png"}}]},
            {"role": "user", "content": "what happened?"}
        ]
    })
}

async fn post_chat(proxy_url: &str, body: &Value) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!("{proxy_url}/v1/chat/completions"))
        .bearer_auth("mw-secret")
        .json(body)
        .send()
        .await
        .unwrap()
}

/// S5a (mandatory, serde level): a fully-valid config whose `proxy` section
/// is omitted entirely yields auto-drop true under the flipped default;
/// explicit false survives.
#[test]
fn serde_default_for_missing_drop_key_is_auto_drop_true() {
    let skeleton_without_proxy = json!({
        "version": "serde-omit-probe",
        "enabled": false,
        "api_key": "mw-secret",
        "route": {"image-test": []},
        "judge": {"provider_chain": []},
        "audit": {
            "enabled": false,
            "log_dir": "/tmp/modelwarden-serde-omit-probe",
            "retention_days": 7
        },
    });
    let omitted: ModelWardenConfig =
        serde_json::from_value(skeleton_without_proxy.clone()).unwrap();
    assert!(
        omitted.proxy.drop_historical_image_fallback,
        "D1 flip regression: omitted key must deserialize to auto-drop true"
    );
    let mut with_false = skeleton_without_proxy.clone();
    with_false["proxy"] = json!({"drop_historical_image_fallback": false});
    let explicit_false: ModelWardenConfig = serde_json::from_value(with_false).unwrap();
    assert!(!explicit_false.proxy.drop_historical_image_fallback);
    assert!(
        ModelWardenConfig::default_valid()
            .proxy
            .drop_historical_image_fallback
    );
}

/// S2 — explicit false keeps strict byte-equal forwarding (opt-out).
#[tokio::test]
async fn explicit_false_preserves_original_body_byte_equal() {
    let (endpoint, capture) = spawn_upstream(StatusCode::OK).await;
    let proxy_url = spawn_proxy(build_config_tiered_without_drop_key(
        &[("text-provider", endpoint.as_str(), Some(false))],
        Some(false),
    ))
    .await;
    let request = historical_image_request();

    let response = post_chat(&proxy_url, &request).await;

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let forwarded = capture.requests.lock().unwrap();
    assert_eq!(forwarded.len(), 1);
    assert_eq!(forwarded[0]["messages"], request["messages"]);
}

/// S3 — text-only baseline routing unchanged under the flipped default.
#[tokio::test]
async fn text_only_baseline_unaffected_by_default_flip() {
    let (endpoint, capture) = spawn_upstream(StatusCode::OK).await;
    let proxy_url = spawn_proxy(build_config_tiered_without_drop_key(
        &[("text-provider", endpoint.as_str(), Some(false))],
        None,
    ))
    .await;

    let request = json!({
        "model": "image-test",
        "messages": [{"role": "user", "content": "plain text"}]
    });
    let response = post_chat(&proxy_url, &request).await;

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let forwarded = capture.requests.lock().unwrap();
    assert_eq!(forwarded.len(), 1);
    assert_eq!(forwarded[0]["messages"], request["messages"]);
}

/// S4 — tool-derived historical images are dropped under the default too
/// (Chat role:"tool" trailing shape; D2d + Task 4 detection parity).
#[tokio::test]
async fn tool_derived_trailing_images_dropped_under_default() {
    let (endpoint, capture) = spawn_upstream(StatusCode::OK).await;
    let proxy_url = spawn_proxy(build_config_tiered_without_drop_key(
        &[("text-provider", endpoint.as_str(), Some(false))],
        None,
    ))
    .await;
    let request = tool_image_historical_request();

    let response = post_chat(&proxy_url, &request).await;

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let forwarded = capture.requests.lock().unwrap();
    assert_eq!(forwarded.len(), 1);
    let tool_content = forwarded[0]["messages"][2]["content"].as_array().unwrap();
    assert!(
        tool_content.is_empty(),
        "trailing role:'tool' image part must be stripped: {tool_content:?}"
    );
    assert_eq!(
        forwarded[0]["messages"][3]["content"],
        json!("what happened?"),
        "latest user turn untouched"
    );
}
