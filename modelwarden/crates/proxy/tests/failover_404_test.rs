//! Missing-model responses and health for the sole live Free binding.
//!
//! A 404 for a fixed model records a 600-second cooldown. The same binding
//! remains available for the next request. A legacy inline binding with an
//! empty model passes the client's model and its 404 through without cooling.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    body::Bytes,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use mw_core::config::ModelWardenConfig;
use mw_proxy::{route::ProviderHealthStore, server::build_router_with_config_path_and_listener};
use serde_json::{Value, json};
use tokio::sync::RwLock;

struct PrivateTestStorage(PathBuf);

impl Drop for PrivateTestStorage {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn storage_root_path() -> String {
    std::env::temp_dir()
        .join(format!(
            "modelwarden-failover-404-test-{}",
            uuid::Uuid::new_v4()
        ))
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
                    .starts_with("modelwarden-failover-404-test-")
            })
    })?;
    mw_core::sensitive_file::create_private_directory(root)
        .expect("create private failover-404 test storage root");
    if configured_path != root {
        mw_core::sensitive_file::create_private_directory(configured_path)
            .expect("create private failover-404 test storage directory");
    }
    Some(PrivateTestStorage(root.to_path_buf()))
}

/// What one fake upstream does and what it saw.
#[derive(Clone)]
struct Upstream {
    status: StatusCode,
    /// The message its 404 body carries.
    message: String,
    requests: Arc<Mutex<Vec<Value>>>,
}

impl Upstream {
    fn calls(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
}

/// The body a missing model answers with (Anthropic's shape; the Gemini fake
/// uses the same object, the proxy passes the bytes through).
fn missing_model_body(model: &str) -> Value {
    json!({
        "type": "error",
        "error": {
            "type": "not_found_error",
            "message": format!("model: {model}")
        }
    })
}

async fn upstream_handler(
    State(state): State<Upstream>,
    method: axum::http::Method,
    body: Bytes,
) -> Response {
    if method != axum::http::Method::POST {
        // The proxy discovers the upstream's models at startup; answer with a
        // list so the discovery succeeds, and do not count it as a generation
        // request.
        return Json(json!({
            "data": [{"id": "upstream-model", "type": "model", "object": "model"}],
            "has_more": false
        }))
        .into_response();
    }
    let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    state.requests.lock().unwrap().push(parsed);
    if state.status == StatusCode::OK {
        return Json(json!({
            "id": "msg-failover-404-test",
            "type": "message",
            "role": "assistant",
            "model": "upstream-model",
            "content": [{"type": "text", "text": "from the working binding"}],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 1, "output_tokens": 1}
        }))
        .into_response();
    }
    (
        state.status,
        Json(json!({
            "type": "error",
            "error": {"type": "not_found_error", "message": state.message}
        })),
    )
        .into_response()
}

async fn spawn_upstream(status: StatusCode) -> (String, Upstream) {
    spawn_upstream_with_message(status, "model: gone-model".to_owned()).await
}

async fn spawn_upstream_with_message(status: StatusCode, message: String) -> (String, Upstream) {
    let upstream = Upstream {
        status,
        message,
        requests: Arc::new(Mutex::new(Vec::new())),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = upstream.clone();
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new().fallback(upstream_handler).with_state(state),
        )
        .await
        .unwrap();
    });
    (format!("http://{addr}"), upstream)
}

/// One binding: name, upstream base, wire format, the model the binding
/// carries ("" = it passes the client's model through).
struct Binding {
    name: &'static str,
    endpoint: String,
    format: &'static str,
    model: &'static str,
}

fn anthropic(name: &'static str, endpoint: &str, model: &'static str) -> Binding {
    Binding {
        name,
        endpoint: endpoint.to_owned(),
        format: "anthropic",
        model,
    }
}

/// A route `failover-route` with the given bindings, in priority order.
fn build_config(bindings: &[Binding]) -> (ModelWardenConfig, PathBuf) {
    let route: Vec<Value> = bindings
        .iter()
        .enumerate()
        .map(|(index, binding)| json!({"provider_ref": binding.name, "priority": index + 1}))
        .collect();
    let storage_path = storage_root_path();
    let mut config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "failover-404-test",
        "enabled": false,
        "api_key": "mw-secret",
        "route": {"failover-route": route},
        "judge": {"provider_chain": []},
        "audit": {
            "enabled": false,
            "log_dir": storage_path.clone(),
            "retention_days": 7
        },
        "logging": {"folder": storage_path},
    }))
    .unwrap();
    config.provider_accounts = bindings
        .iter()
        .map(|binding| {
            (
                binding.name.to_string(),
                serde_json::from_value(json!({
                    "api_key": "provider-key",
                    "transports": {"chat": {"endpoint": binding.endpoint, "format": binding.format}}
                }))
                .unwrap(),
            )
        })
        .collect();
    config.provider_models = bindings
        .iter()
        .map(|binding| {
            (
                binding.name.to_string(),
                serde_json::from_value(json!({
                    "account_ref": binding.name,
                    "transport_ref": "chat",
                    "model": binding.model
                }))
                .unwrap(),
            )
        })
        .collect();
    config.upstream_retry.enabled = false;
    let log_dir = PathBuf::from(&config.audit.log_dir);
    (config, log_dir)
}

async fn spawn_proxy(config: ModelWardenConfig) -> String {
    spawn_proxy_with_health(config).await.0
}

async fn spawn_proxy_with_health(mut config: ModelWardenConfig) -> (String, ProviderHealthStore) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let storage =
        prepare_private_test_storage(&config.audit.log_dir).expect("private fixture root");
    config.kill_switch.sentinel_path = storage.0.join("sentinel").display().to_string();
    let built = build_router_with_config_path_and_listener(
        Arc::new(RwLock::new(config)),
        storage.0.join("config.json"),
        "127.0.0.1",
    );
    assert!(built.operator_auth_ready && built.client_key_ready);
    built.start_bound_listener(addr, false).await.unwrap();
    let router = built.router;
    let discovery = built.client_discovery;
    let health = built.provider_health;
    tokio::spawn(async move {
        let _storage = storage;
        let _discovery = discovery;
        axum::serve(listener, router).await.unwrap();
    });
    (format!("http://{addr}"), health)
}

fn messages_request(stream: bool) -> Value {
    json!({
        "model": "failover-route",
        "max_tokens": 64,
        "stream": stream,
        "messages": [{"role": "user", "content": "hello"}]
    })
}

async fn post_messages(proxy: &str, body: &Value) -> (StatusCode, Value) {
    let response = reqwest::Client::new()
        .post(format!("{proxy}/v1/messages"))
        .header("x-api-key", "mw-secret")
        .json(body)
        .send()
        .await
        .expect("the proxy answers");
    let status = response.status();
    let parsed: Value = response.json().await.unwrap_or(Value::Null);
    (status, parsed)
}

#[tokio::test]
async fn a_binding_without_its_own_model_passes_the_404_through() {
    // The binding passes the client's model string through: the 404 is the
    // client's typo, so it goes back with no failover and no cooldown.
    let (passthrough_url, passthrough) = spawn_upstream(StatusCode::NOT_FOUND).await;
    let (working_url, working) = spawn_upstream(StatusCode::OK).await;
    let (mut config, _log_dir) =
        build_config(&[anthropic("working-binding", &working_url, "working-model")]);
    // A legacy inline route may pass the requested model through. Catalog
    // models require a configured model ID.
    config.route.get_mut("failover-route").unwrap().insert(
        0,
        serde_json::from_value(json!({
            "name": "passthrough-binding",
            "endpoint": passthrough_url,
            "format": "anthropic",
            "api_key": "provider-key",
            "priority": 0,
        }))
        .unwrap(),
    );
    let (proxy, health) = spawn_proxy_with_health(config).await;

    let (status, body) = post_messages(&proxy, &messages_request(false)).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "the upstream 404 passes through"
    );
    assert_eq!(body["error"]["type"], "not_found_error");
    assert_eq!(working.calls(), 0, "there is no failover");
    assert_eq!(passthrough.calls(), 1);
    assert_eq!(
        passthrough.requests.lock().unwrap()[0]["model"],
        "failover-route"
    );
    assert_eq!(
        health.cooldown_remaining("passthrough-binding", None, Instant::now()),
        None,
        "a client-selected model's 404 leaves the binding healthy"
    );

    let (status, _) = post_messages(&proxy, &messages_request(false)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        passthrough.calls(),
        2,
        "the second request reaches the same binding"
    );
    assert_eq!(working.calls(), 0);
}

#[tokio::test]
async fn a_single_binding_hands_the_404_and_its_body_back() {
    let (gone_url, _gone) = spawn_upstream(StatusCode::NOT_FOUND).await;
    let (config, _log_dir) = build_config(&[anthropic("gone-binding", &gone_url, "gone-model")]);
    let proxy = spawn_proxy(config).await;

    let (status, body) = post_messages(&proxy, &messages_request(false)).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "never a 502 or a 503: {body}"
    );
    assert_eq!(
        body,
        missing_model_body("gone-model"),
        "the upstream's own body, unchanged"
    );
}

#[tokio::test]
async fn a_400_and_a_422_pass_through_with_no_cooldown() {
    for status in [StatusCode::BAD_REQUEST, StatusCode::UNPROCESSABLE_ENTITY] {
        let (failing_url, failing) = spawn_upstream(status).await;
        let (working_url, working) = spawn_upstream(StatusCode::OK).await;
        let (config, _log_dir) = build_config(&[
            anthropic("failing-binding", &failing_url, "fixed-model"),
            anthropic("working-binding", &working_url, "working-model"),
        ]);
        let (proxy, health) = spawn_proxy_with_health(config).await;

        let (served, _) = post_messages(&proxy, &messages_request(false)).await;
        assert_eq!(served, status, "the {status} passes through");
        assert_eq!(working.calls(), 0, "no failover for {status}");
        assert_eq!(
            health.cooldown_remaining("failing-binding", Some("failing-binding"), Instant::now(),),
            None,
            "the {status} does not start a binding cooldown"
        );
        let (served, _) = post_messages(&proxy, &messages_request(false)).await;
        assert_eq!(served, status);
        assert_eq!(failing.calls(), 2);
    }
}

#[tokio::test]
async fn a_missing_model_cools_for_at_least_six_hundred_seconds() {
    const NAME: &str = "gone-binding";
    const MODEL: &str = "gone-model";
    let floor = Duration::from_secs(600);

    for (label, format, stream) in [
        ("buffered Anthropic", "anthropic", false),
        ("streamed Anthropic", "anthropic", true),
        ("native Gemini", "gemini", false),
    ] {
        let (upstream_url, upstream) = spawn_upstream(StatusCode::NOT_FOUND).await;
        let endpoint = if format == "gemini" {
            format!("{upstream_url}/v1beta/models")
        } else {
            upstream_url
        };
        let (mut config, _log_dir) = build_config(&[Binding {
            name: NAME,
            endpoint,
            format,
            model: MODEL,
        }]);
        config.enabled = true;
        config.heuristics_only = true;
        config.upstream_timeouts.provider_health_cooldown_secs = 17;
        let (proxy, health) = spawn_proxy_with_health(config).await;

        let before = Instant::now();
        assert_eq!(health.cooldown_remaining(NAME, Some(NAME), before), None);
        let (status, body) = post_messages(&proxy, &messages_request(stream)).await;
        let after = Instant::now();
        assert_eq!(status, StatusCode::NOT_FOUND, "{label}: {body}");
        assert_eq!(upstream.calls(), 1, "{label}: one initial upstream POST");
        if format == "anthropic" {
            assert_eq!(body, missing_model_body(MODEL), "{label}");
            assert_eq!(upstream.requests.lock().unwrap()[0]["model"], MODEL);
        } else {
            assert_eq!(body["type"], "error", "{label}: {body}");
            assert!(body["error"]["message"].as_str().unwrap().contains(MODEL));
            assert!(upstream.requests.lock().unwrap()[0]["contents"].is_array());
        }

        // Read the actual record at the request bounds. This checks the
        // shifted expiry window without waiting for the cooldown to elapse.
        let from_before = health
            .cooldown_remaining(NAME, Some(NAME), before)
            .expect("the live request recorded a cooldown");
        let from_after = health
            .cooldown_remaining(NAME, Some(NAME), after)
            .expect("the recorded cooldown is still active");
        assert!(from_before >= floor, "{label}: {from_before:?}");
        assert!(from_after <= floor, "{label}: {from_after:?}");
        assert_eq!(
            health.cooldown_remaining(NAME, Some(NAME), after + floor + Duration::from_millis(1),),
            None,
            "{label}: the record expires"
        );

        // The sole live binding remains the last resort while cooled.
        let (status, body) = post_messages(&proxy, &messages_request(false)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{label}: {body}");
        assert_eq!(
            upstream.calls(),
            2,
            "{label}: the second request reached the cooled binding"
        );
    }
}

/// A Chat Completions request to the same route.
fn chat_request() -> Value {
    json!({
        "model": "failover-route",
        "max_tokens": 64,
        "messages": [{"role": "user", "content": "hello"}]
    })
}

async fn post_chat(proxy: &str, body: &Value) -> (StatusCode, Value) {
    let response = reqwest::Client::new()
        .post(format!("{proxy}/v1/chat/completions"))
        .bearer_auth("mw-secret")
        .json(body)
        .send()
        .await
        .expect("the proxy answers");
    let status = response.status();
    let parsed: Value = response.json().await.unwrap_or(Value::Null);
    (status, parsed)
}

#[tokio::test]
async fn a_chat_client_gets_the_404_in_its_own_envelope() {
    // Cross-wire: the client speaks Chat Completions, the last binding speaks
    // Anthropic. The upstream's message arrives in the Chat error envelope,
    // not as the foreign body.
    let (gone_url, _gone) = spawn_upstream_with_message(
        StatusCode::NOT_FOUND,
        "model: gone-model at https://api.example.test/v1".to_owned(),
    )
    .await;
    let (config, _log_dir) = build_config(&[anthropic("gone-binding", &gone_url, "gone-model")]);
    let proxy = spawn_proxy(config).await;

    let (status, body) = post_chat(&proxy, &chat_request()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        body["error"]["type"], "invalid_request_error",
        "the client's own envelope: {body}"
    );
    assert_eq!(body["error"]["code"], "model_not_found");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("model: gone-model")),
        "the upstream's message is carried: {body}"
    );
    assert!(
        body.get("type").is_none(),
        "the Anthropic body is not passed through on another wire: {body}"
    );
}

#[tokio::test]
async fn a_cross_wire_upstream_message_comes_back_redacted() {
    // A credential-shaped string in the upstream's message never reaches the
    // client on another wire.
    const FAKE_KEY: &str = concat!("sk-a", "nt-api03-EXAMPLEONLY0000000000000000000000000000");
    let (gone_url, _gone) = spawn_upstream_with_message(
        StatusCode::NOT_FOUND,
        format!("model: gone-model; auth was {FAKE_KEY}"),
    )
    .await;
    let (config, _log_dir) = build_config(&[anthropic("gone-binding", &gone_url, "gone-model")]);
    let proxy = spawn_proxy(config).await;

    let (status, body) = post_chat(&proxy, &chat_request()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let message = body["error"]["message"].as_str().unwrap_or_default();
    assert!(
        !message.contains(FAKE_KEY),
        "the fake key is redacted: {message}"
    );
    assert!(
        message.contains("<redacted>"),
        "the redaction marker is there: {message}"
    );
}

#[tokio::test]
async fn a_cross_wire_upstream_message_is_capped() {
    // A 10 KB upstream message is capped to about 2 KB in the client's
    // envelope.
    let long = "x".repeat(10_000);
    let (gone_url, _gone) = spawn_upstream_with_message(StatusCode::NOT_FOUND, long.clone()).await;
    let (config, _log_dir) = build_config(&[anthropic("gone-binding", &gone_url, "gone-model")]);
    let proxy = spawn_proxy(config).await;

    let (status, body) = post_chat(&proxy, &chat_request()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let message = body["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.len() <= 2_048 + '…'.len_utf8(),
        "about 2 KB, got {} bytes",
        message.len()
    );
    assert!(message.ends_with('…'), "the truncation is marked");
}
