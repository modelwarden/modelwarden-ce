//! DeepSeek thinking-mode failover: a conversation served by another provider
//! carries its reasoning under that provider's field (`reasoning` for MiniMax on
//! Ollama). When the next binding is DeepSeek, the history must carry
//! `reasoning_content`; the proxy maps the existing content at the DeepSeek
//! boundary. Requests that already carry the field stay byte-identical.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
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

fn storage_root_path() -> String {
    std::env::temp_dir()
        .join(format!(
            "modelwarden-reasoning-failover-test-{}",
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
                    .starts_with("modelwarden-reasoning-failover-test-")
            })
    })?;
    mw_core::sensitive_file::create_private_directory(root)
        .expect("create private reasoning failover test storage root");
    if configured_path != root {
        mw_core::sensitive_file::create_private_directory(configured_path)
            .expect("create private reasoning failover test storage directory");
    }
    Some(PrivateTestStorage(root.to_path_buf()))
}

#[derive(Clone)]
struct Upstream {
    requests: Arc<Mutex<Vec<Value>>>,
    delay: Option<Duration>,
    require_reasoning_content: bool,
}

async fn chat_handler(State(state): State<Upstream>, Json(body): Json<Value>) -> Response {
    state.requests.lock().unwrap().push(body.clone());
    if let Some(delay) = state.delay {
        tokio::time::sleep(delay).await;
    }
    if state.require_reasoning_content {
        let missing = body["messages"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|message| message["role"] == "assistant")
            .any(|message| {
                message
                    .get("reasoning")
                    .and_then(Value::as_str)
                    .is_some_and(|reasoning| !reasoning.is_empty())
                    && message.get("reasoning_content").and_then(Value::as_str)
                        != message.get("reasoning").and_then(Value::as_str)
            });
        if missing {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": {
                    "message": "[invalid_request_error] The reasoning_content in the thinking mode must be passed back to the API",
                    "type": "invalid_request_error",
                    "code": "invalid_request_error"
                }})),
            )
                .into_response();
        }
    }
    Json(json!({
        "id": "chatcmpl-reasoning-test",
        "object": "chat.completion",
        "created": 1,
        "model": body["model"],
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": "ok"},
            "finish_reason": "stop"
        }]
    }))
    .into_response()
}

async fn spawn_upstream(
    delay: Option<Duration>,
    require_reasoning_content: bool,
) -> (String, Upstream) {
    let capture = Upstream {
        requests: Arc::new(Mutex::new(Vec::new())),
        delay,
        require_reasoning_content,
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

/// One route `reasoning-route`; `providers` are (name, endpoint, upstream model).
fn build_config(providers: &[(&str, &str, &str)]) -> ModelWardenConfig {
    let route: Vec<Value> = providers
        .iter()
        .enumerate()
        .map(|(i, (name, _, _))| json!({"provider_ref": name, "priority": i + 1}))
        .collect();
    let storage_path = storage_root_path();
    let mut config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "reasoning-content-failover-test",
        "enabled": false,
        "api_key": "mw-secret",
        "route": {"reasoning-route": route},
        "judge": {"provider_chain": []},
        "upstream_timeouts": {"response_header_timeout_secs": 1},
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
        .map(|(name, _, model)| {
            (
                (*name).to_string(),
                serde_json::from_value(json!({
                    "account_ref": name,
                    "transport_ref": "chat",
                    "model": model,
                    "capabilities": {"toolcall": true}
                }))
                .unwrap(),
            )
        })
        .collect();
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

/// A pi-shaped agent history: MiniMax served the assistant turn and pi resends
/// its thinking under the field it observed, `reasoning`.
fn minimax_history_request() -> Value {
    json!({
        "model": "reasoning-route",
        "stream": false,
        "messages": [
            {"role": "user", "content": "list the files"},
            {
                "role": "assistant",
                "content": null,
                "reasoning": "I should list the files first.",
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "list_files", "arguments": "{}"}
                }]
            },
            {"role": "tool", "tool_call_id": "call_1", "content": "a.txt"},
            {"role": "user", "content": "now summarize them"}
        ],
        "tools": [{
            "type": "function",
            "function": {
                "name": "list_files",
                "parameters": {"type": "object", "properties": {}}
            }
        }]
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

#[tokio::test]
async fn a_deepseek_request_that_already_carries_reasoning_content_is_unchanged() {
    let (endpoint, deepseek) = spawn_upstream(None, true).await;
    let proxy = spawn_proxy(build_config(&[(
        "deepseek",
        endpoint.as_str(),
        "deepseek-v4.1-flash",
    )]))
    .await;

    let mut request = minimax_history_request();
    // pi's DeepSeek turns already carry the exact field.
    request["messages"][1]
        .as_object_mut()
        .unwrap()
        .remove("reasoning");
    request["messages"][1]["reasoning_content"] =
        Value::String("I should list the files first.".into());
    let response = post_chat(&proxy, &request).await;
    assert_eq!(response.status(), StatusCode::OK);
    let captured = deepseek
        .requests
        .lock()
        .unwrap()
        .first()
        .cloned()
        .expect("DeepSeek binding was attempted");
    // The proxy rewrites `model` to the binding's upstream model today; every
    // other byte must match the client body (no added reasoning_content).
    let mut expected = request;
    expected["model"] = json!("deepseek-v4.1-flash");
    assert_eq!(
        captured, expected,
        "a request that already carries reasoning_content must pass through unchanged"
    );
}

#[tokio::test]
async fn a_non_deepseek_binding_does_not_gain_reasoning_content() {
    let (endpoint, upstream) = spawn_upstream(None, false).await;
    let proxy = spawn_proxy(build_config(&[(
        "minimax",
        endpoint.as_str(),
        "minimax-m3.1-flash",
    )]))
    .await;

    let request = minimax_history_request();
    let response = post_chat(&proxy, &request).await;
    assert_eq!(response.status(), StatusCode::OK);
    let captured = upstream
        .requests
        .lock()
        .unwrap()
        .first()
        .cloned()
        .expect("binding was attempted");
    let mut expected = request;
    expected["model"] = json!("minimax-m3.1-flash");
    assert_eq!(
        captured, expected,
        "only DeepSeek targets may gain reasoning_content"
    );
}
