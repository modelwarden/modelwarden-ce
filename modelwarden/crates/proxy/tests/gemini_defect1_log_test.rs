//! The defect-1 drop logs the field
//! **names** it removed and never their values. A canary in `metadata` and in
//! `user` must not reach the log line (it may be an operator's note, a tenant id
//! or anything else the operator expects the proxy to keep out of its logs).
//!
//! One test in its own target: the capture subscriber is process-global, and
//! `gemini_thinking_test.rs` must keep running without one.

use std::{
    io::Write,
    sync::{Arc, Mutex},
};

use axum::{
    Router,
    http::{StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use mw_core::config::ModelWardenConfig;
use serde_json::json;
use tokio::sync::RwLock;
use tracing_subscriber::prelude::*;

const ANSWER: &str = r#"{"candidates":[{"content":{"role":"model","parts":[{"text":"OK"}]},"finishReason":"STOP","index":0}],"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":1,"totalTokenCount":6}}"#;

const METADATA_CANARY: &str = "canary-7d1f-metadata";
const USER_CANARY: &str = "canary-7d1f-user";

#[derive(Clone, Default)]
struct TraceCapture(Arc<Mutex<Vec<u8>>>);

struct TraceWriter(Arc<Mutex<Vec<u8>>>);

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for TraceCapture {
    type Writer = TraceWriter;

    fn make_writer(&'a self) -> Self::Writer {
        TraceWriter(self.0.clone())
    }
}

impl Write for TraceWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Capture only the native Gemini transport's own records, so nothing else the
/// proxy logs can supply either a canary or a matching name.
fn install_capture() -> TraceCapture {
    let traces = TraceCapture::default();
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(traces.clone())
            .with_filter(tracing_subscriber::filter::Targets::new().with_target(
                "mw_proxy::native_gemini::transport",
                tracing::level_filters::LevelFilter::DEBUG,
            )),
    );
    tracing::subscriber::set_global_default(subscriber)
        .expect("one capture subscriber in this test target");
    traces
}

async fn native_reply(uri: Uri) -> Response {
    if uri.path().ends_with(":generateContent") {
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            ANSWER,
        )
            .into_response();
    }
    (StatusCode::NOT_FOUND, "unexpected path").into_response()
}

async fn spawn_upstream() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, Router::new().fallback(native_reply))
            .await
            .unwrap();
    });
    format!("http://{addr}/v1beta/models")
}

fn config(endpoint: &str) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "gemini-defect1-log-test",
        "enabled": true,
        "api_key": "mw-secret",
        "route": {"plain": [{"provider_ref": "gemini-plain", "priority": 1}]},
        "judge": {"provider_chain": []},
        "audit": {"enabled": false, "log_dir": "/tmp/modelwarden-gemini-defect1-log-test", "retention_days": 7},
        "provider_accounts": {
            "gemini-native": {
                "api_key": "k",
                "transports": {"native": {"endpoint": endpoint, "format": "gemini", "auth_style": "bearer"}}
            }
        },
        "provider_models": {
            "gemini-plain": {
                "account_ref": "gemini-native", "transport_ref": "native", "model": "gemini-lab-unlisted",
                "capabilities": {"input": {"text": true}, "output": {}}
            }
        }
    }))
    .unwrap()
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

/// `metadata` and `user` are dropped, both are named in the debug line, and
/// neither canary value appears in it.
#[tokio::test]
async fn the_drop_names_the_fields_and_never_their_values() {
    let traces = install_capture();
    let endpoint = spawn_upstream().await;
    let proxy = spawn_proxy(config(&endpoint)).await;
    let body = json!({
        "model": "plain",
        "messages": [{"role": "user", "content": "hi"}],
        "metadata": {"canary": METADATA_CANARY},
        "user": USER_CANARY,
    });
    let response = reqwest::Client::new()
        .post(format!("{proxy}/v1/chat/completions"))
        .header("authorization", "Bearer mw-secret")
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = StatusCode::from_u16(response.status().as_u16()).unwrap();
    let text = response.text().await.unwrap();
    assert_eq!(status, StatusCode::OK, "{text}");

    let logs = String::from_utf8(
        traces
            .0
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone(),
    )
    .unwrap();
    assert!(
        logs.contains("dropped Chat controls the native Gemini adapter cannot express"),
        "the drop was not logged: {logs}"
    );
    for name in ["metadata", "user"] {
        assert!(logs.contains(name), "{name} is not named: {logs}");
    }
    for canary in [METADATA_CANARY, USER_CANARY] {
        assert!(
            !logs.contains(canary),
            "the log carried a value, not just names: {logs}"
        );
    }
}
