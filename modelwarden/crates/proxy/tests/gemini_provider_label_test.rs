//! Gemini "defect 6", settled as a misreading: an audit row's `provider` is the
//! wire ModelWarden parsed the call in, never the upstream; a native Gemini
//! answer is read as Chat inside ModelWarden, so it says `openai` for a Chat
//! and a Messages client alike. The upstream is named by `wire_format` and
//! `upstream_provider_name`. These tests pin exactly that for a native Gemini
//! binding, so the upstream fields stay right and nobody turns `provider` into
//! the upstream for one format. Written by Reviewer's DS4 helper; assertions
//! re-aimed by Reviewer.
//!
//! The fake upstream and config follow `tests/gemini_thinking_test.rs` (copied,
//! not shared); the audit rows are read from the in-memory store.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Router,
    http::{StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use mw_core::{audit::InMemoryAuditStore, config::ModelWardenConfig, types::AuditEvent};
use serde_json::{Value, json};
use tokio::sync::RwLock;

const ANSWER: &str = r#"{"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"name":"list_files","args":{"path":"."}}}]},"finishReason":"STOP","index":0}],"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":1,"totalTokenCount":6}}"#;

type Seen = Arc<Mutex<Vec<Value>>>;

async fn native_reply(
    axum::extract::State(seen): axum::extract::State<Seen>,
    uri: Uri,
    body: axum::body::Bytes,
) -> Response {
    if uri.path().ends_with(":generateContent") {
        seen.lock()
            .unwrap()
            .push(serde_json::from_slice(&body).unwrap_or(Value::Null));
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            ANSWER,
        )
            .into_response();
    }
    (StatusCode::NOT_FOUND, "unexpected path").into_response()
}

async fn spawn_upstream() -> (String, Seen) {
    let seen: Seen = Arc::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = seen.clone();
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new().fallback(native_reply).with_state(state),
        )
        .await
        .unwrap();
    });
    (format!("http://{addr}/v1beta/models"), seen)
}

/// One route `label-route` served by a native Gemini binding (`plain`, so no
/// thinking profile is involved).
fn config(endpoint: &str) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "gemini-provider-label-test",
        "enabled": true,
        "api_key": "mw-secret",
        "route": {"label-route": [{"provider_ref": "gemini-plain", "priority": 1}]},
        "judge": {"provider_chain": []},
        "audit": {
            "enabled": true,
            "log_allowed": true,
            "log_denied": true,
            "log_dir": format!("/tmp/modelwarden-gemini-label-test-{}", std::process::id()),
            "retention_days": 7
        },
        "provider_accounts": {
            "gemini-native": {
                "api_key": "k",
                "transports": {"native": {"endpoint": endpoint, "format": "gemini", "auth_style": "bearer"}}
            }
        },
        "provider_models": {
            "gemini-plain": {
                "account_ref": "gemini-native",
                "transport_ref": "native",
                "model": "gemini-lab-unlisted",
                "capabilities": {"input": {"text": true}, "output": {}}
            }
        }
    }))
    .unwrap()
}

async fn spawn_proxy(config: ModelWardenConfig, audit_store: Arc<InMemoryAuditStore>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router =
        mw_proxy::server::build_router_with_audit_store(Arc::new(RwLock::new(config)), audit_store);
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{addr}")
}

async fn send(proxy: &str, path: &str, body: &Value) -> StatusCode {
    let response = reqwest::Client::new()
        .post(format!("{proxy}{path}"))
        .header("authorization", "Bearer mw-secret")
        .header("x-api-key", "mw-secret")
        .header("anthropic-version", "2023-06-01")
        .json(body)
        .send()
        .await
        .unwrap();
    StatusCode::from_u16(response.status().as_u16()).unwrap()
}

/// Wait for the audit row of the request just made.
async fn audit_row(audit_store: &InMemoryAuditStore) -> AuditEvent {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let events = audit_store.events();
        if let Some(event) = events.last().cloned() {
            return event;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no audit row was recorded"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn a_native_gemini_row_for_a_chat_client_names_the_gemini_upstream() {
    let (endpoint, _seen) = spawn_upstream().await;
    let audit_store = Arc::new(InMemoryAuditStore::new(64));
    let proxy = spawn_proxy(config(&endpoint), audit_store.clone()).await;

    // A Chat Completions client: its own wire is "openai".
    let status = send(
        &proxy,
        "/v1/chat/completions",
        &json!({"model": "label-route", "max_tokens": 64,
                "messages": [{"role": "user", "content": "list the files"}],
                "tools": [{"type": "function", "function": {"name": "list_files",
                           "parameters": {"type": "object", "properties": {}}}}]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let event = audit_row(&audit_store).await;
    assert_eq!(
        event.provider, "openai",
        "`provider` is the wire MW parsed the call in (Chat): {event:?}"
    );
    assert_eq!(event.wire_format, "gemini", "the upstream wire");
    assert_eq!(event.upstream_provider_name, "gemini-plain", "the binding");
}

#[tokio::test]
async fn a_native_gemini_row_for_a_messages_client_names_the_gemini_upstream() {
    let (endpoint, _seen) = spawn_upstream().await;
    let audit_store = Arc::new(InMemoryAuditStore::new(64));
    let proxy = spawn_proxy(config(&endpoint), audit_store.clone()).await;

    let status = send(
        &proxy,
        "/v1/messages",
        &json!({"model": "label-route", "max_tokens": 64,
                "messages": [{"role": "user", "content": "list the files"}],
                "tools": [{"type": "function", "function": {"name": "list_files",
                           "parameters": {"type": "object", "properties": {}}}}]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let event = audit_row(&audit_store).await;
    assert_eq!(
        event.provider, "openai",
        "a Messages client too: MW reads a native Gemini answer as Chat: {event:?}"
    );
    assert_eq!(event.wire_format, "gemini", "the upstream wire");
    assert_eq!(event.upstream_provider_name, "gemini-plain", "the binding");
}
