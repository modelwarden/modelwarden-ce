use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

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

struct PrivateTestStorage(PathBuf);

impl Drop for PrivateTestStorage {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn storage_root_path(prefix: &str) -> String {
    std::env::temp_dir()
        .join(format!("{prefix}-{}", uuid::Uuid::new_v4()))
        .to_string_lossy()
        .into_owned()
}

fn prepare_private_test_storage(path: &str) -> Option<PrivateTestStorage> {
    let configured_path = Path::new(path);
    let temp_dir = std::env::temp_dir();
    let root = configured_path.ancestors().find(|candidate| {
        candidate.parent() == Some(temp_dir.as_path())
            && candidate.file_name().is_some_and(|name| {
                name.to_string_lossy()
                    .starts_with("modelwarden-image-fallback-")
            })
    })?;
    mw_core::sensitive_file::create_private_directory(root)
        .expect("create private image fallback test storage root");
    if configured_path != root {
        mw_core::sensitive_file::create_private_directory(configured_path)
            .expect("create private image fallback test storage directory");
    }
    Some(PrivateTestStorage(root.to_path_buf()))
}

#[derive(Clone)]
struct UpstreamCapture {
    requests: Arc<Mutex<Vec<Value>>>,
    status: StatusCode,
}

async fn chat_handler(State(state): State<UpstreamCapture>, Json(body): Json<Value>) -> Response {
    state.requests.lock().unwrap().push(body);
    if state.status == StatusCode::OK {
        Json(json!({
            "id": "chatcmpl-fallback-test",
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
            "id": "msg-fallback-test",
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

async fn responses_handler(
    State(state): State<UpstreamCapture>,
    Json(body): Json<Value>,
) -> Response {
    state.requests.lock().unwrap().push(body);
    if state.status == StatusCode::OK {
        Json(json!({
            "id": "resp-fallback-test",
            "object": "response",
            "status": "completed",
            "model": "upstream-model",
            "output": [{
                "id": "msg-fallback-test",
                "type": "message",
                "status": "completed",
                "role": "assistant",
                "content": [{"type": "output_text", "text": "ok", "annotations": []}]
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
                .route("/v1/messages", post(messages_handler))
                .route("/v1/responses", post(responses_handler))
                .with_state(state),
        )
        .await
        .unwrap();
    });
    (format!("http://{addr}"), capture)
}

fn build_config(providers: &[(&str, &str, bool)], drop_historical: bool) -> ModelWardenConfig {
    build_config_with_format(providers, drop_historical, "openai")
}

fn build_config_with_format(
    providers: &[(&str, &str, bool)],
    drop_historical: bool,
    format: &str,
) -> ModelWardenConfig {
    let route: Vec<Value> = providers
        .iter()
        .enumerate()
        .map(|(i, (name, _, _))| json!({"provider_ref": name, "priority": i + 1}))
        .collect();
    let storage_path = storage_root_path("modelwarden-image-fallback-test");
    let mut config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "image-fallback-test",
        "enabled": false,
        "api_key": "mw-secret",
        "route": {"image-test": route},
        "judge": {"provider_chain": []},
        "audit": {
            "enabled": false,
            "log_dir": storage_path.clone(),
            "retention_days": 7
        },
        "logging": {
            "folder": storage_path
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
        .map(|(name, _, image_capable)| {
            (
                (*name).to_string(),
                serde_json::from_value(json!({
                    "account_ref": name,
                    "transport_ref": "chat",
                    "model": "upstream-model",
                    "capabilities": {
                        "input": {"image": image_capable},
                        "output": {}
                    }
                }))
                .unwrap(),
            )
        })
        .collect();
    config.proxy.drop_historical_image_fallback = drop_historical;
    // Ride-through is disabled here: this suite validates the IMAGE fallback
    // contract (single-attempt semantics, stage markers). Retry behavior is
    // covered by the retry_* integration tests.
    config.upstream_retry.enabled = false;
    config
}

async fn spawn_proxy(config: ModelWardenConfig) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let storage = prepare_private_test_storage(&config.audit.log_dir);
    let router = build_router(Arc::new(RwLock::new(config)));
    tokio::spawn(async move {
        let _storage = storage;
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{addr}")
}

fn current_image_request() -> Value {
    json!({
        "model": "image-test",
        "messages": [{
            "role": "user",
            "content": [
                {"type": "text", "text": "describe this"},
                {"type": "image_url", "image_url": {"url": "https://example.test/current.png"}}
            ]
        }]
    })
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

fn text_only_request() -> Value {
    json!({
        "model": "image-test",
        "messages": [{"role": "user", "content": "plain text"}]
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

async fn error_groups(proxy_url: &str) -> Vec<Value> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let login = client
        .post(format!("{proxy_url}/admin/login"))
        .form(&[("password", "mw-secret")])
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::OK);
    let cookie = login
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .unwrap()
        .to_string();
    client
        .get(format!("{proxy_url}/admin/api/v1/errors?severity=all"))
        .header(reqwest::header::COOKIE, cookie)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["groups"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

#[tokio::test]
async fn invalid_same_protocol_images_never_attempt_or_cool_down_providers() {
    let cases = [
        (
            "openai",
            "/v1/chat/completions",
            json!({
                "model": "image-test",
                "messages": [{"role": "user", "content": [{
                    "type": "image_url", "image_url": {"url": "ftp://invalid.test/image.png"}
                }]}]
            }),
            text_only_request(),
            false,
        ),
        (
            "anthropic",
            "/v1/messages",
            json!({
                "model": "image-test",
                "messages": [{"role": "user", "content": [{
                    "type": "image", "source": {"type": "base64", "media_type": "text/plain", "data": "aGVsbG8="}
                }]}]
            }),
            json!({"model": "image-test", "messages": [{"role": "user", "content": "plain text"}]}),
            true,
        ),
        (
            "openai_responses",
            "/v1/responses",
            json!({
                "model": "image-test",
                "input": [{"role": "user", "content": [{
                    "type": "input_image", "image_url": 7
                }]}]
            }),
            json!({"model": "image-test", "input": "plain text"}),
            false,
        ),
    ];

    for (format, path, invalid, valid, messages_auth) in cases {
        let (priority_one_endpoint, priority_one_capture) = spawn_upstream(StatusCode::OK).await;
        let (priority_two_endpoint, priority_two_capture) = spawn_upstream(StatusCode::OK).await;
        let proxy_url = spawn_proxy(build_config_with_format(
            &[
                ("priority-one", priority_one_endpoint.as_str(), true),
                ("priority-two", priority_two_endpoint.as_str(), true),
            ],
            false,
            format,
        ))
        .await;
        let client = reqwest::Client::new();
        let request = client.post(format!("{proxy_url}{path}")).json(&invalid);
        let invalid_response = if messages_auth {
            request
                .header("x-api-key", "mw-secret")
                .send()
                .await
                .unwrap()
        } else {
            request.bearer_auth("mw-secret").send().await.unwrap()
        };

        assert_eq!(invalid_response.status(), reqwest::StatusCode::BAD_REQUEST);
        assert!(priority_one_capture.requests.lock().unwrap().is_empty());
        assert!(priority_two_capture.requests.lock().unwrap().is_empty());

        let request = client.post(format!("{proxy_url}{path}")).json(&valid);
        let valid_response = if messages_auth {
            request
                .header("x-api-key", "mw-secret")
                .send()
                .await
                .unwrap()
        } else {
            request.bearer_auth("mw-secret").send().await.unwrap()
        };
        assert_eq!(valid_response.status(), reqwest::StatusCode::OK);
        assert_eq!(priority_one_capture.requests.lock().unwrap().len(), 1);
        assert!(priority_two_capture.requests.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn current_image_no_capable_provider_returns_400() {
    let (endpoint, capture) = spawn_upstream(StatusCode::OK).await;
    let proxy_url = spawn_proxy(build_config(
        &[("text-only", endpoint.as_str(), false)],
        false,
    ))
    .await;

    let response = post_chat(&proxy_url, &current_image_request()).await;
    let status = response.status();
    let body: Value = response.json().await.unwrap();

    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["type"], "invalid_request_error");
    assert_eq!(body["error"]["code"], "invalid_request");
    assert_eq!(
        body["error"]["message"],
        "No provider for model image-test supports image input"
    );
    assert_eq!(body.as_object().map(|object| object.len()), Some(1));
    assert!(capture.requests.lock().unwrap().is_empty());
    let groups = error_groups(&proxy_url).await;
    assert!(
        groups.iter().any(|group| {
            group["severity"] == "Warning"
                && group["message"]
                    .as_str()
                    .is_some_and(|message| message.contains("no capable provider"))
        }),
        "expected unsupported-image warning: {groups:?}"
    );
    assert!(
        groups.iter().all(|group| group["severity"] != "Error"),
        "unsupported image validation must not create an Error: {groups:?}"
    );
}

#[tokio::test]
async fn current_image_all_capable_fail_never_uses_non_capable_last_resort() {
    let (capable_endpoint, capable_capture) = spawn_upstream(StatusCode::TOO_MANY_REQUESTS).await;
    let (text_endpoint, text_capture) = spawn_upstream(StatusCode::OK).await;
    let proxy_url = spawn_proxy(build_config(
        &[
            ("capable", capable_endpoint.as_str(), true),
            ("text-only", text_endpoint.as_str(), false),
        ],
        false,
    ))
    .await;

    let response = post_chat(&proxy_url, &current_image_request()).await;

    // D5: upstream attempts happened → retryable 503 wire envelope (house
    // convention) whose `message` preserves the alert-contract prefix.
    assert_eq!(response.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("30"),
        "Retry-After must advertise the provider-health cooldown"
    );
    assert!(text_capture.requests.lock().unwrap().is_empty());
    let capable_hits = capable_capture.requests.lock().unwrap().len();
    assert_eq!(capable_hits, 1);
    let body: serde_json::Value = response.json().await.unwrap();
    assert_eq!(body["error"]["type"], "server_error");
    assert_eq!(body["error"]["code"], "provider_unavailable");
    assert_eq!(body.as_object().map(|object| object.len()), Some(1));
    let message = body["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.starts_with("No provider for model image-test supports image input"),
        "prefix contract violated: {message}"
    );
    assert!(
        message.contains("[image-routing:current]"),
        "stage marker missing: {message}"
    );
    assert!(
        message.contains("capable: "),
        "attempt chain (provider: error) missing: {message}"
    );
}

#[tokio::test]
async fn historical_image_with_fallback_disabled_preserves_original_body() {
    let (endpoint, capture) = spawn_upstream(StatusCode::OK).await;
    let proxy_url = spawn_proxy(build_config(
        &[("text-only", endpoint.as_str(), false)],
        false,
    ))
    .await;
    let request = historical_image_request();

    let response = post_chat(&proxy_url, &request).await;

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let forwarded = capture.requests.lock().unwrap();
    assert_eq!(forwarded.len(), 1);
    assert_eq!(forwarded[0]["model"], "upstream-model");
    assert_eq!(
        forwarded[0]["messages"], request["messages"],
        "original body with historical images should be preserved when fallback is disabled"
    );
}

#[tokio::test]
async fn text_only_request_preserves_baseline_routing() {
    let (endpoint, capture) = spawn_upstream(StatusCode::OK).await;
    let proxy_url = spawn_proxy(build_config(
        &[("text-only", endpoint.as_str(), false)],
        true,
    ))
    .await;
    let request = text_only_request();

    let response = post_chat(&proxy_url, &request).await;

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let forwarded = capture.requests.lock().unwrap();
    assert_eq!(forwarded.len(), 1);
    assert_eq!(forwarded[0]["model"], "upstream-model");
    assert_eq!(forwarded[0]["messages"], request["messages"]);
}

fn build_config_with_rate_limit(
    providers: &[(&str, &str, bool)],
    format: &str,
    requests_per_minute: u32,
) -> ModelWardenConfig {
    let mut config = build_config_with_format(providers, false, format);
    config.rate_limit.requests_per_minute = requests_per_minute;
    // Ride-through is disabled here: this suite validates the IMAGE fallback
    // contract (single-attempt semantics, stage markers). Retry behavior is
    // covered by the retry_* integration tests.
    config.upstream_retry.enabled = false;
    config
}

fn build_config_with_provider_formats(
    providers: &[(&str, &str, &str, bool)],
    drop_historical: bool,
) -> ModelWardenConfig {
    let route: Vec<Value> = providers
        .iter()
        .enumerate()
        .map(|(i, (name, _, _, _))| json!({"provider_ref": name, "priority": i + 1}))
        .collect();
    let storage_path = storage_root_path("modelwarden-image-fallback-bridged-test");
    let mut config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "image-fallback-bridged-test",
        "enabled": false,
        "api_key": "mw-secret",
        "route": {"image-test": route},
        "judge": {"provider_chain": []},
        "audit": {
            "enabled": false,
            "log_dir": storage_path.clone(),
            "retention_days": 7
        },
        "logging": {
            "folder": storage_path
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
        .map(|(name, _, _, image_capable)| {
            (
                (*name).to_string(),
                serde_json::from_value(json!({
                    "account_ref": name,
                    "transport_ref": "chat",
                    "model": "upstream-model",
                    "capabilities": {
                        "input": {"image": image_capable},
                        "output": {}
                    }
                }))
                .unwrap(),
            )
        })
        .collect();
    config.proxy.drop_historical_image_fallback = drop_historical;
    config
}

async fn post_protocol(
    proxy_url: &str,
    path: &str,
    body: &Value,
    use_anthropic_auth: bool,
) -> reqwest::Response {
    let client = reqwest::Client::new();
    let request = client.post(format!("{proxy_url}{path}")).json(body);
    if use_anthropic_auth {
        request
            .header("x-api-key", "mw-secret")
            .send()
            .await
            .unwrap()
    } else {
        request.bearer_auth("mw-secret").send().await.unwrap()
    }
}

fn chat_text_request() -> Value {
    json!({"model": "image-test", "messages": [{"role": "user", "content": "plain text"}]})
}

fn messages_text_request() -> Value {
    json!({"model": "image-test", "messages": [{"role": "user", "content": "plain text"}]})
}

fn responses_text_request() -> Value {
    json!({"model": "image-test", "input": "plain text"})
}

fn chat_malformed_image() -> Value {
    json!({
        "model": "image-test",
        "messages": [{"role": "user", "content": [
            {"type": "image_url", "image_url": {"url": "ftp://invalid.test/image.png"}}
        ]}]
    })
}

fn messages_malformed_image() -> Value {
    json!({
        "model": "image-test",
        "messages": [{"role": "user", "content": [
            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": 7}}
        ]}]
    })
}

fn responses_malformed_image() -> Value {
    json!({
        "model": "image-test",
        "input": [{"role": "user", "content": [
            {"type": "input_image", "image_url": 7}
        ]}]
    })
}

#[tokio::test]
async fn chat_malformed_image_returns_400_even_under_exhausted_rate_bucket() {
    let (priority1, capture1) = spawn_upstream(StatusCode::OK).await;
    let (priority2, capture2) = spawn_upstream(StatusCode::OK).await;
    let proxy_url = spawn_proxy(build_config_with_rate_limit(
        &[
            ("priority-one", priority1.as_str(), true),
            ("priority-two", priority2.as_str(), true),
        ],
        "openai",
        1,
    ))
    .await;

    let client = reqwest::Client::new();
    let session_header = ("x-modelwarden-session", "rate-test-session");

    let first = client
        .post(format!("{proxy_url}/v1/chat/completions"))
        .bearer_auth("mw-secret")
        .header(session_header.0, session_header.1)
        .json(&chat_text_request())
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), reqwest::StatusCode::OK);
    assert_eq!(capture1.requests.lock().unwrap().len(), 1);

    let second = client
        .post(format!("{proxy_url}/v1/chat/completions"))
        .bearer_auth("mw-secret")
        .header(session_header.0, session_header.1)
        .json(&chat_text_request())
        .send()
        .await
        .unwrap();
    assert_eq!(
        second.status(),
        reqwest::StatusCode::TOO_MANY_REQUESTS,
        "rate bucket should be exhausted now"
    );

    let malformed = client
        .post(format!("{proxy_url}/v1/chat/completions"))
        .bearer_auth("mw-secret")
        .header(session_header.0, session_header.1)
        .json(&chat_malformed_image())
        .send()
        .await
        .unwrap();
    assert_eq!(
        malformed.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "malformed image must return 400 even when rate bucket would deny"
    );
    assert_eq!(
        capture1.requests.lock().unwrap().len(),
        1,
        "malformed request must not reach any upstream"
    );
    assert_eq!(
        capture2.requests.lock().unwrap().len(),
        0,
        "malformed request must not reach any upstream"
    );
}

#[tokio::test]
async fn bridged_malformed_images_return_400_with_zero_upstream_requests() {
    struct BridgeCase {
        label: &'static str,
        inbound_path: &'static str,
        inbound_uses_anthropic_auth: bool,
        target_format: &'static str,
        invalid: Value,
        valid: Value,
    }
    let cases = [
        BridgeCase {
            label: "chat->messages",
            inbound_path: "/v1/chat/completions",
            inbound_uses_anthropic_auth: false,
            target_format: "anthropic",
            invalid: chat_malformed_image(),
            valid: chat_text_request(),
        },
        BridgeCase {
            label: "chat->responses",
            inbound_path: "/v1/chat/completions",
            inbound_uses_anthropic_auth: false,
            target_format: "openai_responses",
            invalid: chat_malformed_image(),
            valid: chat_text_request(),
        },
        BridgeCase {
            label: "messages->chat",
            inbound_path: "/v1/messages",
            inbound_uses_anthropic_auth: true,
            target_format: "openai",
            invalid: messages_malformed_image(),
            valid: messages_text_request(),
        },
        BridgeCase {
            label: "messages->responses",
            inbound_path: "/v1/messages",
            inbound_uses_anthropic_auth: true,
            target_format: "openai_responses",
            invalid: messages_malformed_image(),
            valid: messages_text_request(),
        },
        BridgeCase {
            label: "responses->chat",
            inbound_path: "/v1/responses",
            inbound_uses_anthropic_auth: false,
            target_format: "openai",
            invalid: responses_malformed_image(),
            valid: responses_text_request(),
        },
        BridgeCase {
            label: "responses->messages",
            inbound_path: "/v1/responses",
            inbound_uses_anthropic_auth: false,
            target_format: "anthropic",
            invalid: responses_malformed_image(),
            valid: responses_text_request(),
        },
    ];
    for case in cases {
        let (priority1, capture1) = spawn_upstream(StatusCode::OK).await;
        let (priority2, capture2) = spawn_upstream(StatusCode::OK).await;
        let proxy_url = spawn_proxy(build_config_with_provider_formats(
            &[
                ("priority-one", priority1.as_str(), case.target_format, true),
                ("priority-two", priority2.as_str(), case.target_format, true),
            ],
            false,
        ))
        .await;

        let invalid_response = post_protocol(
            &proxy_url,
            case.inbound_path,
            &case.invalid,
            case.inbound_uses_anthropic_auth,
        )
        .await;
        assert_eq!(
            invalid_response.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "{}: malformed image must return 400",
            case.label
        );
        assert_eq!(
            capture1.requests.lock().unwrap().len(),
            0,
            "{}: malformed request must not reach priority1",
            case.label
        );
        assert_eq!(
            capture2.requests.lock().unwrap().len(),
            0,
            "{}: malformed request must not reach priority2",
            case.label
        );

        let valid_response = post_protocol(
            &proxy_url,
            case.inbound_path,
            &case.valid,
            case.inbound_uses_anthropic_auth,
        )
        .await;
        assert_eq!(
            valid_response.status(),
            reqwest::StatusCode::OK,
            "{}: valid request after malformed must reach upstream",
            case.label
        );
        assert_eq!(
            capture1.requests.lock().unwrap().len(),
            1,
            "{}: valid request should reach priority1",
            case.label
        );
        assert_eq!(
            capture2.requests.lock().unwrap().len(),
            0,
            "{}: priority2 should not be used when priority1 succeeds",
            case.label
        );
    }
}
