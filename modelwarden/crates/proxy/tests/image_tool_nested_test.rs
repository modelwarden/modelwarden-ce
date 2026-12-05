//! D4 inbound tool-result-nested and bridge-drop
//! behavior end-to-end on the Anthropic Messages protocol.
//!
//! Helpers replicate `tests/image_fallback_test.rs` file-local pattern per
//! the plan (no shared fixture module).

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
            "id": "chatcmpl-tool-nested",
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

async fn messages_handler(
    State(state): State<UpstreamCapture>,
    Json(body): Json<Value>,
) -> Response {
    state.requests.lock().unwrap().push(body);
    if state.status == StatusCode::OK {
        Json(json!({
            "id": "msg-tool-nested",
            "type": "message",
            "role": "assistant",
            "model": "upstream-model",
            "content": [{"type": "text", "text": "ok"}],
            "stop_reason": "end_turn"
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
                .route("/v1/messages", post(messages_handler))
                .with_state(state),
        )
        .await
        .unwrap();
    });
    (format!("http://{addr}"), capture)
}

/// Tier `None` omits the capability declaration entirely.
type TierSpec<'a> = (&'a str, &'a str, &'a str, Option<bool>);

fn build_config_tiered_format(providers: &[TierSpec<'_>]) -> ModelWardenConfig {
    // The toggle is left UNSET here intentionally: under the D1 flip the
    // omitted key exercises the auto-drop default path.
    let route: Vec<Value> = providers
        .iter()
        .enumerate()
        .map(|(i, (name, _, _, _))| json!({"provider_ref": name, "priority": i + 1}))
        .collect();
    let mut config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "tool-nested-test",
        "enabled": false,
        "api_key": "mw-secret",
        "route": {"image-test": route},
        "judge": {"provider_chain": []},
        "audit": {
            "enabled": false,
            "log_dir": "/tmp/modelwarden-tool-nested-test",
            "retention_days": 7
        },
    }))
    .unwrap();
    config.provider_accounts = providers
        .iter()
        .map(|(name, endpoint, format, _)| {
            (
                (*name).to_string(),
                serde_json::from_value(json!({
                    "api_key": "provider-key",
                    "transports": {
                        "chat": {
                            "endpoint": endpoint,
                            "format": format,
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
        .map(|(name, _, _, tier)| {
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

fn nested_image_block() -> Value {
    json!({
        "type": "image",
        "source": {"type": "base64", "media_type": "image/png", "data": "aGVsbG8="}
    })
}

fn tool_result(content: Value) -> Value {
    json!({"type": "tool_result", "tool_use_id": "tu_1", "content": content})
}

/// Latest Anthropic user message carries ONLY a tool_result with a nested
/// image — no direct image anywhere. Under D2d this must classify as
/// historical-only, i.e., auto-droppable rather than hard-required.
fn messages_nested_only_request() -> Value {
    json!({
        "model": "image-test",
        "max_tokens": 64,
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": "take a shot"}]},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "tu_1", "name": "screenshot", "input": {}}]},
            {"role": "user", "content": [
                tool_result(json!([
                    {"type": "text", "text": "screenshot analysis"},
                    nested_image_block()
                ])),
                {"type": "text", "text": "what happened?"}
            ]}
        ]
    })
}

async fn post_messages(proxy_url: &str, body: &Value) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!("{proxy_url}/v1/messages"))
        .header("x-api-key", "mw-secret")
        .json(body)
        .send()
        .await
        .unwrap()
}

/// S1+S2+S5 combined flow: nested tool_result image inside the LATEST user
/// message classifies as HISTORICAL (droppable — never hard-requires a
/// capable provider); stripping removes only image blocks while preserving
/// sibling text blocks and an older DIRECT image also gets stripped.
#[tokio::test]
async fn nested_tool_result_images_route_as_droppable_history() {
    let (endpoint, capture) = spawn_upstream(StatusCode::OK).await;
    let proxy_url = spawn_proxy(build_config_tiered_format(&[(
        "text-provider",
        endpoint.as_str(),
        "anthropic",
        Some(false),
    )]))
    .await;
    let request = messages_nested_only_request();

    let response = post_messages(&proxy_url, &request).await;

    // If tool-nested images had been mis-classified as CURRENT, this
    // single-incapable route would have 400'd without any upstream contact.
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let forwarded = capture.requests.lock().unwrap();
    assert_eq!(forwarded.len(), 1);

    let tool_block = &forwarded[0]["messages"][2]["content"][0];
    assert_eq!(tool_block["type"], json!("tool_result"));
    assert_eq!(tool_block["tool_use_id"], json!("tu_1"));
    let inner = tool_block["content"].as_array().unwrap();
    assert_eq!(
        inner
            .iter()
            .map(|p| p["type"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["text"],
        "nested image stripped, sibling text preserved"
    );
    assert_eq!(inner[0]["text"], json!("screenshot analysis"));

    // Trailing direct text part of the latest message untouched.
    assert_eq!(
        forwarded[0]["messages"][2]["content"][1]["text"],
        json!("what happened?")
    );

    // No image block survives anywhere in the forwarded payload.
    let raw = serde_json::to_string(&forwarded[0]).unwrap();
    assert!(
        !raw.contains("\"source\""),
        "no image source block should reach the incapable upstream: {raw}"
    );
}

/// S3 — malformed NESTED base64 must fail validation pre-forward:
/// 400 with zero upstream requests.
#[tokio::test]
async fn malformed_nested_base64_rejected_before_any_upstream_contact() {
    let (endpoint, capture) = spawn_upstream(StatusCode::OK).await;
    let proxy_url = spawn_proxy(build_config_tiered_format(&[(
        "text-provider",
        endpoint.as_str(),
        "anthropic",
        Some(false),
    )]))
    .await;

    let bad_media_type = json!({
        "model": "image-test",
        "max_tokens": 64,
        "messages": [{
            "role": "user",
            "content": [tool_result(json!([
                {"type": "image", "source": {"type": "base64", "media_type": "application/pdf", "data": "aGVsbG8="}}
            ]))]
        }]
    });

    let response = post_messages(&proxy_url, &bad_media_type).await;

    assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
    assert!(capture.requests.lock().unwrap().is_empty());
}

/// S4 — documented-behavior regression pins: bridge conversion DROPS
/// tool-derived images in BOTH directions (chat role:"tool" ↔ messages
/// tool_result) via `content_as_text`. If conversion ever starts preserving
/// cross-protocol tool images, these assertions must be revisited together
/// with `docs/notes/image-routing-hardening/decisions.md`.
#[tokio::test]
async fn bridge_conversion_drops_tool_images_both_directions() {
    struct Case {
        label: &'static str,
        inbound_path: &'static str,
        anthropic_auth: bool,
        target_format: &'static str,
        body: Value,
    }

    // Chat inbound: trailing role:"tool" image turns into an Anthropic
    // tool_result whose stringified content cannot carry images.
    let cases = [
        Case {
            label: "chat->messages",
            inbound_path: "/v1/chat/completions",
            anthropic_auth: false,
            target_format: "anthropic",
            body: json!({
                "model": "image-test",
                "messages": [
                    {"role": "user", "content": [{"type": "text", "text": "run it"}]},
                    {"role": "assistant", "content": null, "tool_calls": [{
                        "id": "tu_1",
                        "type": "function",
                        "function": {"name": "screenshot", "arguments": "{}"}
                    }]},
                    {"role": "tool", "tool_call_id": "tu_1", "content": [
                        {"type": "text", "text": "shot result"},
                        {"type": "image_url", "image_url": {"url": "https://example.test/tool.png"}}
                    ]},
                    {"role": "user", "content": "what happened?"}
                ]
            }),
        },
        Case {
            label: "messages->chat",
            inbound_path: "/v1/messages",
            anthropic_auth: true,
            target_format: "openai",
            body: {
                let mut body = messages_nested_only_request();
                // Direct (non-nested) sibling image too: the flattened shape
                // drops BOTH nested and top-level non-text parts.
                body["messages"][2]["content"].as_array_mut().unwrap()[1]["content"] =
                    json!("some tool prose");
                body
            },
        },
    ];

    for case in cases {
        let (endpoint, capture) = spawn_upstream(StatusCode::OK).await;
        let proxy_url = spawn_proxy(build_config_tiered_format(&[(
            "bridged",
            endpoint.as_str(),
            case.target_format,
            None,
        )]))
        .await;

        let client = reqwest::Client::new();
        let mut request = client
            .post(format!("{proxy_url}{}", case.inbound_path))
            .json(&case.body);
        if case.anthropic_auth {
            request = request.header("x-api-key", "mw-secret");
        } else {
            request = request.bearer_auth("mw-secret");
        }
        let response = request.send().await.unwrap();

        assert_eq!(
            response.status(),
            reqwest::StatusCode::OK,
            "{}: bridged request must succeed through the single (declared-image-capable-by-omission) provider",
            case.label
        );
        let forwarded = capture.requests.lock().unwrap();
        assert_eq!(forwarded.len(), 1, "{}", case.label);
        let raw = serde_json::to_string(&forwarded[0]).unwrap();
        assert!(
            !raw.contains("\"type\":\"image\"") && !raw.contains("\"type\": \"image\""),
            "{}: no image block may survive conversion, got {}",
            case.label,
            raw
        );
        assert!(
            !raw.contains("\"image_url\""),
            "{}: no image_url part may survive conversion",
            case.label
        );
    }
}

/// Extra integrative pin: older DIRECT image + nested tool_result
/// image stripped together while the latest direct TEXT survives.
#[tokio::test]
async fn mixed_direct_and_nested_historical_images_strip_together() {
    let (endpoint, capture) = spawn_upstream(StatusCode::OK).await;
    let proxy_url = spawn_proxy(build_config_tiered_format(&[(
        "text-provider",
        endpoint.as_str(),
        "anthropic",
        Some(false),
    )]))
    .await;

    let request = json!({
        "model": "image-test",
        "max_tokens": 64,
        "messages": [
            {"role": "user", "content": [nested_image_block()]},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "tu_1", "name": "shot", "input": {}}]},
            {"role": "user", "content": [tool_result(json!([nested_image_block(), {"type": "text", "text": "kept analysis"}]))]},
            {"role": "user", "content": [{"type": "text", "text": "final question"}]}
        ]
    });

    let response = post_messages(&proxy_url, &request).await;

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let forwarded = capture.requests.lock().unwrap();
    assert_eq!(forwarded.len(), 1);
    assert!(
        forwarded[0]["messages"][0]["content"]
            .as_array()
            .unwrap()
            .is_empty(),
        "older direct image stripped"
    );
    let inner = forwarded[0]["messages"][2]["content"][0]["content"]
        .as_array()
        .unwrap();
    assert_eq!(inner.len(), 1);
    assert_eq!(inner[0]["text"], json!("kept analysis"));
    assert_eq!(
        forwarded[0]["messages"][3]["content"][0]["text"],
        json!("final question")
    );
}
