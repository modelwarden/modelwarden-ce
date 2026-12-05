//! Request-time capability routing: a request that needs tool definitions or
//! document input skips bindings that explicitly declare the capability
//! absent, keeps unknown bindings, and falls back to trying every binding when
//! none remains.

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

fn prepare_private_test_storage(path: &str, prefix: &str) -> Option<PrivateTestStorage> {
    let configured_path = Path::new(path);
    let temp_dir = std::env::temp_dir();
    let root = configured_path.ancestors().find(|candidate| {
        candidate.parent() == Some(temp_dir.as_path())
            && candidate
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with(prefix))
    })?;
    mw_core::sensitive_file::create_private_directory(root)
        .expect("create private capability-routing test storage root");
    if configured_path != root {
        mw_core::sensitive_file::create_private_directory(configured_path)
            .expect("create private capability-routing test storage directory");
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
            "id": "chatcmpl-capability-test",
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
            "id": "msg-capability-test",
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

/// Declared capabilities for one binding: `None` omits the field (unknown).
#[derive(Clone, Copy, Default)]
struct Declared {
    toolcall: Option<bool>,
    pdf: Option<bool>,
    temperature: Option<bool>,
}

fn capability_json(declared: Declared) -> Option<Value> {
    if declared.toolcall.is_none() && declared.pdf.is_none() && declared.temperature.is_none() {
        return None;
    }
    let mut capabilities = serde_json::Map::new();
    if let Some(toolcall) = declared.toolcall {
        capabilities.insert("toolcall".into(), json!(toolcall));
    }
    if let Some(pdf) = declared.pdf {
        capabilities.insert("input".into(), json!({"text": true, "pdf": pdf}));
    }
    if let Some(temperature) = declared.temperature {
        capabilities.insert("temperature".into(), json!(temperature));
    }
    Some(Value::Object(capabilities))
}

/// One route `cap-route`; `providers` are (name, endpoint, declaration).
fn build_config(providers: &[(&str, &str, Declared)]) -> ModelWardenConfig {
    let route: Vec<Value> = providers
        .iter()
        .enumerate()
        .map(|(i, (name, _, _))| json!({"provider_ref": name, "priority": i + 1}))
        .collect();
    let storage_path = storage_root_path("modelwarden-capability-routing-test");
    let mut config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "capability-routing-test",
        "enabled": false,
        "api_key": "mw-secret",
        "route": {"cap-route": route},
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
        .map(|(name, _, declared)| {
            let capabilities = capability_json(*declared);
            let mut model = json!({
                "account_ref": name,
                "transport_ref": "chat",
                "model": "upstream-model"
            });
            if let Some(capabilities) = capabilities {
                model["capabilities"] = capabilities;
            }
            ((*name).to_string(), serde_json::from_value(model).unwrap())
        })
        .collect();
    config.upstream_retry.enabled = false;
    config
}

async fn spawn_proxy(config: ModelWardenConfig) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let storage =
        prepare_private_test_storage(&config.audit.log_dir, "modelwarden-capability-routing-");
    let router = build_router(Arc::new(RwLock::new(config)));
    tokio::spawn(async move {
        let _storage = storage;
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{addr}")
}

fn tools_request() -> Value {
    json!({
        "model": "cap-route",
        "messages": [{"role": "user", "content": "list the files"}],
        "tools": [{
            "type": "function",
            "function": {
                "name": "list_files",
                "description": "List files in a directory",
                "parameters": {"type": "object", "properties": {}}
            }
        }]
    })
}

fn text_request() -> Value {
    json!({
        "model": "cap-route",
        "messages": [{"role": "user", "content": "just talk"}]
    })
}

fn temperature_request() -> Value {
    json!({
        "model": "cap-route",
        "messages": [{"role": "user", "content": "just talk"}],
        "temperature": 0.2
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
async fn a_request_without_tools_still_uses_the_incapable_binding() {
    let (first_endpoint, first) = spawn_upstream(StatusCode::OK).await;
    let (second_endpoint, second) = spawn_upstream(StatusCode::OK).await;
    let proxy = spawn_proxy(build_config(&[
        (
            "no-tools",
            first_endpoint.as_str(),
            Declared {
                toolcall: Some(false),
                pdf: None,
                temperature: None,
            },
        ),
        (
            "tools",
            second_endpoint.as_str(),
            Declared {
                toolcall: Some(true),
                pdf: None,
                temperature: None,
            },
        ),
    ]))
    .await;

    let response = post_chat(&proxy, &text_request()).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(first.requests.lock().unwrap().len(), 1);
    assert!(second.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_all_incapable_tools_route_falls_back_to_trying_every_binding() {
    let (first_endpoint, first) = spawn_upstream(StatusCode::OK).await;
    let (second_endpoint, second) = spawn_upstream(StatusCode::OK).await;
    let proxy = spawn_proxy(build_config(&[
        (
            "no-tools-a",
            first_endpoint.as_str(),
            Declared {
                toolcall: Some(false),
                pdf: None,
                temperature: None,
            },
        ),
        (
            "no-tools-b",
            second_endpoint.as_str(),
            Declared {
                toolcall: Some(false),
                pdf: None,
                temperature: None,
            },
        ),
    ]))
    .await;

    let response = post_chat(&proxy, &tools_request()).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        first.requests.lock().unwrap().len(),
        1,
        "with no capable binding left, the request falls back to today's first binding"
    );
    assert!(second.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_temperature_incapable_binding_receives_the_request_without_it() {
    let (first_endpoint, first) = spawn_upstream(StatusCode::OK).await;
    let (second_endpoint, second) = spawn_upstream(StatusCode::OK).await;
    let proxy = spawn_proxy(build_config(&[
        (
            "no-temperature",
            first_endpoint.as_str(),
            Declared {
                toolcall: None,
                pdf: None,
                temperature: Some(false),
            },
        ),
        (
            "temperature",
            second_endpoint.as_str(),
            Declared {
                toolcall: None,
                pdf: None,
                temperature: Some(true),
            },
        ),
    ]))
    .await;

    let response = post_chat(&proxy, &temperature_request()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let requests = first.requests.lock().unwrap();
    assert_eq!(
        requests.len(),
        1,
        "temperature is not a routing skip; the first binding still runs"
    );
    assert!(
        requests[0].get("temperature").is_none(),
        "the explicitly temperature-incapable binding must not receive it: {}",
        requests[0]
    );
    assert!(second.requests.lock().unwrap().is_empty());
}
