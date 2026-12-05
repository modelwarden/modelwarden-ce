//! Prompt-cache counts crossed a bridged wire either way.
//!
//! A Messages client of a Chat-family upstream is told the cached part of its
//! prompt separately (`cache_read_input_tokens`, with `input_tokens` holding
//! only the rest), and a Chat client of an Anthropic upstream gets the whole
//! prompt in `prompt_tokens` with the cached part beside it in
//! `prompt_tokens_details.cached_tokens`.
//!
//! Both directions are checked end to end through the production router, on
//! the streamed wire as well: that is the wire ModelWarden re-encodes from the
//! collapsed body, so a mapping fixed only for buffered answers would still
//! hand a live client the old numbers. Anthropic repeats cumulative input and
//! cache fields in `message_delta` on some upstreams, so the usage must be
//! taken as the last value seen, never added up across events.
//!
//! ModelWarden's own record and spend read the upstream body before this
//! conversion (`token_usage.rs`, `pricing.rs`), so nothing here changes what
//! is audited or priced.

use std::sync::Arc;
use std::time::Duration;

use axum::{
    Json, Router,
    body::Body,
    http::{StatusCode, header},
    response::Response,
    routing::post,
};
use mw_core::audit::InMemoryAuditStore;
use mw_core::config::ModelWardenConfig;
use mw_proxy::server::build_router_with_audit_store;
use serde_json::{Value, json};
use tokio::sync::RwLock;

const ROUTE: &str = "cache-usage-fixture";
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

async fn sse_handler(
    axum::extract::State(text): axum::extract::State<String>,
    Json(_request): Json<Value>,
) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .body(Body::from(text))
        .expect("SSE fixture response should build")
}

async fn spawn_upstream(path: &str, text: &str) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback upstream");
    let address = listener.local_addr().expect("upstream address");
    let app = Router::new()
        .route(path, post(sse_handler))
        .with_state(text.to_string());
    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("loopback upstream should remain available");
    });
    format!("http://{address}")
}

fn proxy_config(upstream_url: &str, format: &str) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "cache-usage-bridge",
        "enabled": true,
        "api_key": "mw-secret",
        "heuristics_only": true,
        "route": {
            "cache-usage-*": [{
                "name": "cache-usage-fixture",
                "endpoint": upstream_url,
                "api_key": "provider-key",
                "format": format,
                "priority": 1,
                "model": "fixture-model"
            }]
        },
        "judge": {"provider_chain": []},
        "audit": {"enabled": false, "log_dir": "/tmp/modelwarden-cache-usage-bridge", "retention_days": 7}
    }))
    .expect("cache-usage proxy config should deserialize")
}

/// Run one streaming client request on `client_path` against a `format`
/// upstream mounted on `upstream_path`, and return the client's SSE frames.
async fn stream_through(
    format: &str,
    client_path: &str,
    upstream_path: &str,
    upstream: &str,
    request: Value,
) -> Vec<Value> {
    let upstream_url = spawn_upstream(upstream_path, upstream).await;
    let config = Arc::new(RwLock::new(proxy_config(&upstream_url, format)));
    let router = build_router_with_audit_store(config, Arc::new(InMemoryAuditStore::new(8)));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind proxy");
    let address = listener.local_addr().expect("proxy address");
    tokio::spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("proxy should remain available");
    });
    let client = reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .no_proxy()
        .build()
        .expect("bounded loopback client")
        .post(format!("http://{address}{client_path}"))
        .header("x-modelwarden-session", "cache-usage-bridge")
        .header("x-api-key", "mw-secret")
        .bearer_auth("mw-secret")
        .header("anthropic-version", "2023-06-01")
        .json(&request);
    let response = client.send().await.expect("proxy request");
    let status = response.status();
    let text = response.text().await.expect("proxy response body");
    assert_eq!(status, StatusCode::OK, "{text}");
    text.replace("\r\n", "\n")
        .split("\n\n")
        .filter_map(|frame| {
            frame
                .lines()
                .find_map(|line| line.strip_prefix("data: "))
                .filter(|data| *data != "[DONE]")
                .and_then(|data| serde_json::from_str(data).ok())
        })
        .collect()
}

/// Pin 4: a Messages **streaming** client of a Chat-family upstream whose
/// usage carries cached tokens sees the same split as a buffered client, in
/// the `message_start` snapshot and the terminal `message_delta` usage.
#[tokio::test]
async fn streamed_messages_client_of_a_chat_upstream_splits_cached_tokens() {
    let upstream = concat!(
        "data: {\"id\":\"chatcmpl-cache\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"fixture-model\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"ok\"},\"finish_reason\":null}],\"usage\":null}\n\n",
        "data: {\"id\":\"chatcmpl-cache\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"fixture-model\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":null}\n\n",
        "data: {\"id\":\"chatcmpl-cache\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"fixture-model\",\"choices\":[],\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":50,\"total_tokens\":1050,\"prompt_tokens_details\":{\"cached_tokens\":800}}}\n\n",
        "data: [DONE]\n\n",
    );
    let frames = stream_through(
        "openai",
        "/v1/messages",
        "/v1/chat/completions",
        upstream,
        json!({
            "model": ROUTE,
            "max_tokens": 64,
            "stream": true,
            "messages": [{"role": "user", "content": "hi"}]
        }),
    )
    .await;

    let start = frames
        .iter()
        .find(|frame| frame["type"] == "message_start")
        .expect("a message_start frame");
    assert_eq!(
        start.pointer("/message/usage"),
        Some(&json!({
            "input_tokens": 200,
            "cache_read_input_tokens": 800,
            "cache_creation_input_tokens": 0,
            "output_tokens": 50
        })),
        "message_start usage: {start}"
    );

    let delta = frames
        .iter()
        .find(|frame| frame["type"] == "message_delta")
        .expect("a message_delta frame");
    assert_eq!(
        delta["usage"]["input_tokens"], 200,
        "message_delta usage: {delta}"
    );
    assert_eq!(
        delta["usage"]["cache_read_input_tokens"], 800,
        "message_delta usage: {delta}"
    );
    assert!(
        frames.iter().any(|frame| frame["type"] == "message_stop"),
        "the stream ends with message_stop: {frames:?}"
    );
}

/// Pin 7: an Anthropic SSE whose `message_delta` **repeats** the cumulative
/// `input_tokens` and `cache_read_input_tokens` from `message_start` gives a
/// Chat client the same numbers as the buffered answer, not doubled, and the
/// finish frame carrying usage still comes before `[DONE]`.
#[tokio::test]
async fn streamed_chat_client_of_an_anthropic_upstream_does_not_double_the_prompt() {
    let upstream = concat!(
        "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_cache\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"fixture-model\",\"content\":[],\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{\"input_tokens\":200,\"cache_read_input_tokens\":800,\"cache_creation_input_tokens\":100,\"output_tokens\":0}}}\n\n",
        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n",
        "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        // Some upstreams repeat the cumulative input and cache fields here.
        "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"input_tokens\":200,\"cache_read_input_tokens\":800,\"cache_creation_input_tokens\":100,\"output_tokens\":50}}\n\n",
        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
    );
    let frames = stream_through(
        "anthropic",
        "/v1/chat/completions",
        "/v1/messages",
        upstream,
        json!({
            "model": ROUTE,
            "stream": true,
            "stream_options": {"include_usage": true},
            "messages": [{"role": "user", "content": "hi"}]
        }),
    )
    .await;

    let finish = frames
        .iter()
        .find(|frame| {
            frame
                .pointer("/choices/0/finish_reason")
                .is_some_and(Value::is_string)
        })
        .unwrap_or_else(|| panic!("a finish frame: {frames:?}"));
    assert_eq!(
        finish["usage"],
        json!({
            "prompt_tokens": 1100,
            "completion_tokens": 50,
            "total_tokens": 1150,
            "prompt_tokens_details": {"cached_tokens": 800}
        }),
        "finish-frame usage must equal the buffered mapping, not double it: {finish}"
    );

    // The usage rides the finish frame, which precedes `[DONE]`; there is no
    // second usage frame and no frame after the terminator's data chunks.
    let with_usage = frames
        .iter()
        .filter(|frame| frame.get("usage").is_some_and(|usage| !usage.is_null()))
        .count();
    assert_eq!(with_usage, 1, "exactly one usage frame: {frames:?}");
}
