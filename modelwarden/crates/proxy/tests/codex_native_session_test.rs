//! Mounted Responses coverage for native Codex session metadata.
//!
//! The loopback provider and proxy are owned by this test. The provider emits
//! one harmless function call so the proxy's actual audit path records the
//! session selected from the request. No tool or external provider is run.

use std::sync::Arc;
use std::time::Duration;

use axum::{Json, Router, extract::State, response::IntoResponse, routing::post};
use mw_core::audit::InMemoryAuditStore;
use mw_core::config::ModelWardenConfig;
use mw_proxy::server::build_router_with_audit_store;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::{Mutex, RwLock};

const MODEL: &str = "native-session-fixture";
const CLIENT_API_KEY: &str = "mw-native-session-secret";
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct UpstreamState {
    response: Value,
    requests: Arc<Mutex<Vec<Value>>>,
}

struct UpstreamFixture {
    base_url: String,
    requests: Arc<Mutex<Vec<Value>>>,
}

struct ProxyFixture {
    base_url: String,
    audit_store: Arc<InMemoryAuditStore>,
    _audit_dir: TempDir,
}

async fn upstream_handler(
    State(state): State<UpstreamState>,
    Json(request): Json<Value>,
) -> impl IntoResponse {
    state.requests.lock().await.push(request);
    Json(state.response)
}

async fn spawn_upstream(response: Value) -> UpstreamFixture {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let state = UpstreamState {
        response,
        requests: requests.clone(),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind native session upstream");
    let address = listener
        .local_addr()
        .expect("native session upstream address");
    tokio::spawn(async move {
        let router = Router::new()
            .route("/v1/responses", post(upstream_handler))
            .with_state(state);
        axum::serve(listener, router)
            .await
            .expect("native session upstream should remain available");
    });
    UpstreamFixture {
        base_url: format!("http://{address}"),
        requests,
    }
}

fn proxy_config(provider_url: &str, audit_dir: &std::path::Path) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "codex-native-session-test",
        "enabled": true,
        "api_key": CLIENT_API_KEY,
        "heuristics_only": true,
        "route": {
            (MODEL): [{
                "name": "native-session-upstream",
                "endpoint": provider_url,
                "api_key": "native-session-provider-key",
                "format": "openai_responses",
                "priority": 1,
                "model": "fixture-model"
            }]
        },
        "heuristic_patterns": [],
        "judge": {"provider_chain": []},
        "audit": {
            "enabled": true,
            "log_allowed": true,
            "log_dir": audit_dir.to_string_lossy().to_string(),
            "retention_days": 1
        },
        "upstream_retry": {"enabled": false}
    }))
    .expect("native session proxy config should deserialize")
}

async fn spawn_proxy(provider_url: &str) -> ProxyFixture {
    let audit_store = Arc::new(InMemoryAuditStore::new(128));
    let audit_dir = mw_core::sensitive_file::private_test_tempdir()
        .expect("create native session audit directory");
    let config = Arc::new(RwLock::new(proxy_config(provider_url, audit_dir.path())));
    let router = build_router_with_audit_store(config, audit_store.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind native session proxy");
    let address = listener.local_addr().expect("native session proxy address");
    tokio::spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("native session proxy should remain available");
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
        .expect("build bounded native session client")
}

fn provider_response() -> Value {
    json!({
        "id": "resp-native-session-fixture",
        "object": "response",
        "status": "completed",
        "model": "fixture-model",
        "output": [{
            "type": "function_call",
            "id": "native-session-call",
            "call_id": "native-session-call",
            "name": "apply_patch",
            "arguments": "{\"patch\":\"inert native session fixture\"}"
        }]
    })
}

async fn send_response_raw(
    proxy: &ProxyFixture,
    client_metadata: Value,
    header_session: Option<&str>,
) -> (reqwest::StatusCode, Value) {
    let mut request = loopback_client()
        .post(format!("{}/v1/responses", proxy.base_url))
        .bearer_auth(CLIENT_API_KEY)
        .json(&json!({
            "model": MODEL,
            "input": "native session fixture input",
            "stream": false,
            "client_metadata": client_metadata
        }));
    if let Some(session_id) = header_session {
        request = request.header("x-modelwarden-session", session_id);
    }
    let response = request
        .send()
        .await
        .expect("send mounted native Responses request");
    let status = response.status();
    let body = response
        .text()
        .await
        .expect("read mounted native Responses response");
    let parsed = serde_json::from_str(&body).unwrap_or_else(|err| {
        panic!("native Responses response should be JSON ({status}): {err}: {body}")
    });
    (status, parsed)
}

async fn send_response(
    proxy: &ProxyFixture,
    client_metadata: Value,
    header_session: Option<&str>,
) -> Value {
    let (status, body) = send_response_raw(proxy, client_metadata, header_session).await;
    assert!(
        status.is_success(),
        "native Responses request failed: {status} {body}"
    );
    body
}

fn audit_sessions(proxy: &ProxyFixture) -> Vec<String> {
    proxy
        .audit_store
        .events()
        .iter()
        .map(|event| event.session_id.clone())
        .collect()
}

#[tokio::test]
async fn mounted_native_sessions_are_distinct_and_turns_stay_in_one_session() {
    let upstream = spawn_upstream(provider_response()).await;
    let proxy = spawn_proxy(&upstream.base_url).await;

    send_response(
        &proxy,
        json!({
            "session_id": "native-session-a",
            "thread_id": "native-thread-a",
            "turn_id": "turn-a-1",
            "root_turn_id": "turn-a-1"
        }),
        None,
    )
    .await;
    send_response(
        &proxy,
        json!({
            "session_id": "native-session-a",
            "thread_id": "native-thread-a",
            "turn_id": "turn-a-2",
            "root_turn_id": "turn-a-1"
        }),
        None,
    )
    .await;
    send_response(
        &proxy,
        json!({
            "session_id": "native-session-b",
            "thread_id": "native-thread-b",
            "turn_id": "turn-b-1",
            "root_turn_id": "turn-b-1"
        }),
        None,
    )
    .await;

    assert_eq!(
        audit_sessions(&proxy),
        vec![
            "native-session-a".to_owned(),
            "native-session-a".to_owned(),
            "native-session-b".to_owned()
        ]
    );
    let requests = upstream.requests.lock().await;
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0]["client_metadata"]["turn_id"], "turn-a-1");
    assert_eq!(requests[1]["client_metadata"]["turn_id"], "turn-a-2");
}

#[tokio::test]
async fn mounted_native_session_validation_preserves_header_precedence_and_fallbacks() {
    let upstream = spawn_upstream(provider_response()).await;
    let proxy = spawn_proxy(&upstream.base_url).await;
    let oversized = "x".repeat(257);

    // Valid header precedence over valid body session_id.
    send_response(
        &proxy,
        json!({
            "session_id": "body-session",
            "thread_id": "body-thread",
            "turn_id": "body-turn",
            "root_turn_id": "body-root"
        }),
        Some("header-session"),
    )
    .await;
    // Absent/null session_id falls back cleanly to valid thread_id.
    send_response(
        &proxy,
        json!({
            "session_id": null,
            "thread_id": "fallback-thread",
            "turn_id": "null-session-turn",
            "root_turn_id": "null-session-root"
        }),
        None,
    )
    .await;
    // Valid body session_id wins over thread_id.
    send_response(
        &proxy,
        json!({
            "session_id": "session-wins",
            "thread_id": "conflicting-thread",
            "turn_id": "conflicting-turn",
            "root_turn_id": "conflicting-root"
        }),
        None,
    )
    .await;
    // Absent/null session_id and thread_id fall back to model:<model> without using turn_id.
    send_response(
        &proxy,
        json!({
            "turn_id": "must-not-be-session",
            "root_turn_id": "must-not-be-session-either"
        }),
        None,
    )
    .await;

    // Commit 373a960d1 (Wave 7, EC-1 / #30390) validates present string session IDs
    // in `client_metadata` strictly and fails closed with 400 Bad Request instead of
    // silently falling back.
    for invalid_metadata in [
        json!({
            "session_id": "   ",
            "thread_id": "fallback-thread",
            "turn_id": "invalid-session-turn",
            "root_turn_id": "invalid-session-root"
        }),
        json!({
            "session_id": oversized,
            "thread_id": "oversized-fallback-thread",
            "turn_id": "oversized-turn",
            "root_turn_id": "oversized-root"
        }),
        json!({
            "session_id": "\n",
            "thread_id": "\t",
            "turn_id": "must-not-be-session",
            "root_turn_id": "must-not-be-session-either"
        }),
    ] {
        let (status, body) = send_response_raw(&proxy, invalid_metadata, None).await;
        assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "invalid_request", "{body}");
    }

    assert_eq!(
        audit_sessions(&proxy),
        vec![
            "header-session".to_owned(),
            "fallback-thread".to_owned(),
            "session-wins".to_owned(),
            "model:native-session-fixture".to_owned()
        ]
    );
}
