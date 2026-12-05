//! A native Gemini answer that ends at the output limit with no visible parts.
//!
//! Gemini 3.x Flash can spend the whole `maxOutputTokens` on thinking and
//! then answer `{"content":{},"finishReason":"MAX_TOKENS"}`. Live, ModelWarden
//! read that as an invalid response, retried it (Gemini billed the thinking
//! again on every pass) and ended in a 503 after about 70 s. The answer is a
//! terminal length finish: every wire returns it once, as its own length
//! outcome, with the usage, and the upstream is called exactly once.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use axum::{
    Router,
    http::{StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use mw_core::config::ModelWardenConfig;
use serde_json::{Value, json};
use tokio::sync::RwLock;

/// The live answer (`/var/tmp/maintainer-live/gemini-raw/download-0.json`): an
/// empty content object, 981 thinking tokens and no candidate tokens.
const EMPTY_FINAL: &str = r#"{"candidates":[{"content":{},"finishReason":"MAX_TOKENS","index":0}],"usageMetadata":{"promptTokenCount":140,"totalTokenCount":1121,"thoughtsTokenCount":981}}"#;
/// The same outcome after a visible thought summary.
const THOUGHT_ONLY_FINAL: &str = r#"{"candidates":[{"content":{"role":"model","parts":[{"text":"weighing the download","thought":true}]},"finishReason":"MAX_TOKENS","index":0}],"usageMetadata":{"promptTokenCount":140,"totalTokenCount":1121,"thoughtsTokenCount":981}}"#;
const THOUGHT_FRAME: &str = r#"{"candidates":[{"content":{"role":"model","parts":[{"text":"weighing the download","thought":true}]},"index":0}],"usageMetadata":{"promptTokenCount":140,"totalTokenCount":600,"thoughtsTokenCount":460}}"#;
/// Visible text frames before the empty terminal frame: the more common live
/// shape once the answer gets a few tokens.
const TEXT_FRAME_A: &str =
    r#"{"candidates":[{"content":{"role":"model","parts":[{"text":"Partial "}]},"index":0}]}"#;
const TEXT_FRAME_B: &str =
    r#"{"candidates":[{"content":{"role":"model","parts":[{"text":"answer"}]},"index":0}]}"#;

#[derive(Clone)]
struct NativeUpstream {
    buffered: &'static str,
    stream_frames: Vec<&'static str>,
    calls: Arc<AtomicUsize>,
    seen: Arc<std::sync::Mutex<Vec<String>>>,
}

async fn native_reply(
    axum::extract::State(state): axum::extract::State<NativeUpstream>,
    method: axum::http::Method,
    uri: Uri,
) -> Response {
    // Only generation counts: the proxy may also list the models (`GET
    // .../models`), which is not a retry of the answer.
    if method == axum::http::Method::POST
        && (uri.path().ends_with(":generateContent")
            || uri.path().ends_with(":streamGenerateContent"))
    {
        state.calls.fetch_add(1, Ordering::SeqCst);
    }
    state
        .seen
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .push(format!("{method} {uri}"));
    if uri.path().ends_with(":streamGenerateContent") {
        let body: String = state
            .stream_frames
            .iter()
            .map(|frame| format!("data: {frame}\r\n\r\n"))
            .collect();
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/event-stream")],
            body,
        )
            .into_response();
    }
    if uri.path().ends_with(":generateContent") {
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            state.buffered,
        )
            .into_response();
    }
    (StatusCode::NOT_FOUND, "unexpected path").into_response()
}

async fn spawn_upstream(state: NativeUpstream) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new().fallback(native_reply).with_state(state),
        )
        .await
        .unwrap();
    });
    format!("http://{addr}/v1beta/models")
}

/// One native Gemini binding behind route `gemini-limit`, with retries on so
/// a response read as invalid would show as a second upstream call.
fn config(endpoint: &str) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "gemini-max-tokens-test",
        "enabled": true,
        "api_key": "mw-secret",
        "route": {"gemini-limit": [{"provider_ref": "gemini-native", "priority": 1}]},
        "judge": {"provider_chain": []},
        "upstream_retry": {
            "enabled": true,
            "retry_deadline_secs": 1,
            "max_passes": 2,
            "backoff_base_ms": 50,
            "backoff_max_ms": 100
        },
        "audit": {
            "enabled": false,
            "log_dir": "/tmp/modelwarden-gemini-max-tokens-test",
            "retention_days": 7
        },
        "provider_accounts": {
            "gemini-native": {
                "api_key": "k",
                "transports": {
                    "native": {"endpoint": endpoint, "format": "gemini", "auth_style": "bearer"}
                }
            }
        },
        "provider_models": {
            "gemini-native": {
                "account_ref": "gemini-native",
                "transport_ref": "native",
                "model": "gemini-3.8-flash",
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

#[derive(Clone, Copy, Debug)]
enum Wire {
    Chat,
    Responses,
    Messages,
}

impl Wire {
    fn path(self) -> &'static str {
        match self {
            Self::Chat => "/v1/chat/completions",
            Self::Responses => "/v1/responses",
            Self::Messages => "/v1/messages",
        }
    }

    fn body(self, stream: bool) -> Value {
        match self {
            Self::Chat => json!({
                "model": "gemini-limit",
                "messages": [{"role": "user", "content": "Download the script."}],
                "max_tokens": 1024,
                "stream": stream
            }),
            Self::Responses => json!({
                "model": "gemini-limit",
                "input": "Download the script.",
                "max_output_tokens": 1024,
                "stream": stream
            }),
            Self::Messages => json!({
                "model": "gemini-limit",
                "max_tokens": 1024,
                "messages": [{"role": "user", "content": "Download the script."}],
                "stream": stream
            }),
        }
    }
}

struct Outcome {
    status: StatusCode,
    text: String,
    upstream_calls: usize,
    seen: Vec<String>,
}

async fn run(
    wire: Wire,
    stream: bool,
    buffered: &'static str,
    frames: Vec<&'static str>,
) -> Outcome {
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let endpoint = spawn_upstream(NativeUpstream {
        buffered,
        stream_frames: frames,
        calls: calls.clone(),
        seen: seen.clone(),
    })
    .await;
    let proxy = spawn_proxy(config(&endpoint)).await;
    let response = reqwest::Client::new()
        .post(format!("{proxy}{}", wire.path()))
        .header("Authorization", "Bearer mw-secret")
        .header("anthropic-version", "2023-06-01")
        // Messages clients authenticate with Anthropic's header.
        .header("x-api-key", "mw-secret")
        .json(&wire.body(stream))
        .send()
        .await
        .expect("proxy must respond");
    let status = response.status();
    let text = response.text().await.unwrap();
    Outcome {
        status,
        text,
        upstream_calls: calls.load(Ordering::SeqCst),
        seen: seen
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone(),
    }
}

fn sse_payloads(text: &str) -> Vec<Value> {
    text.lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .map(str::trim)
        .filter(|data| *data != "[DONE]")
        .filter_map(|data| serde_json::from_str(data).ok())
        .collect()
}

/// The wire's own length outcome, its reported output tokens, and whether any
/// visible text reached the client.
fn assert_length_outcome(wire: Wire, stream: bool, outcome: &Outcome, label: &str) {
    let context = format!(
        "{label} {wire:?} stream={stream}: upstream saw {:?}: {}",
        outcome.seen, outcome.text
    );
    assert_eq!(outcome.status, StatusCode::OK, "{context}");
    assert_eq!(
        outcome.upstream_calls, 1,
        "a length finish must reach the generation upstream exactly once: {context}"
    );
    match (wire, stream) {
        (Wire::Chat, false) => {
            let body: Value = serde_json::from_str(&outcome.text).unwrap();
            assert_eq!(body["choices"][0]["finish_reason"], "length", "{context}");
            let content = &body["choices"][0]["message"]["content"];
            assert!(content.is_null() || content == "", "{context}");
            assert_eq!(body["usage"]["prompt_tokens"], 140, "{context}");
            assert_eq!(body["usage"]["completion_tokens"], 981, "{context}");
            assert_eq!(
                body["usage"]["completion_tokens_details"]["reasoning_tokens"], 981,
                "{context}"
            );
        }
        (Wire::Chat, true) => {
            let chunks = sse_payloads(&outcome.text);
            let finishes: Vec<_> = chunks
                .iter()
                .filter_map(|c| c["choices"][0]["finish_reason"].as_str())
                .collect();
            assert_eq!(finishes, ["length"], "{context}");
            assert!(
                chunks
                    .iter()
                    .any(|c| c["usage"]["completion_tokens"] == 981),
                "{context}"
            );
            assert!(
                chunks.iter().all(|c| c["choices"][0]["delta"]["content"]
                    .as_str()
                    .is_none_or(str::is_empty)),
                "{context}"
            );
            assert!(
                outcome.text.trim_end().ends_with("data: [DONE]"),
                "{context}"
            );
        }
        (Wire::Messages, false) => {
            let body: Value = serde_json::from_str(&outcome.text).unwrap();
            assert_eq!(body["stop_reason"], "max_tokens", "{context}");
            assert_eq!(body["usage"]["output_tokens"], 981, "{context}");
            assert!(
                body["content"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|block| block["type"] != "text"
                        || block["text"].as_str().is_none_or(str::is_empty)),
                "{context}"
            );
        }
        (Wire::Messages, true) => {
            let events = sse_payloads(&outcome.text);
            let stops: Vec<_> = events
                .iter()
                .filter(|e| e["type"] == "message_delta")
                .filter_map(|e| e["delta"]["stop_reason"].as_str())
                .collect();
            assert_eq!(stops, ["max_tokens"], "{context}");
            assert!(
                events.iter().any(|e| e["type"] == "message_stop"),
                "{context}"
            );
        }
        (Wire::Responses, false) => {
            let body: Value = serde_json::from_str(&outcome.text).unwrap();
            assert_eq!(body["object"], "response", "{context}");
            assert_eq!(body["usage"]["output_tokens"], 981, "{context}");
            assert!(
                body["output_text"].as_str().is_none_or(str::is_empty),
                "{context}"
            );
        }
        (Wire::Responses, true) => {
            let events = sse_payloads(&outcome.text);
            let terminal: Vec<_> = events
                .iter()
                .filter_map(|e| e["type"].as_str())
                .filter(|kind| {
                    matches!(
                        *kind,
                        "response.completed" | "response.incomplete" | "response.failed"
                    )
                })
                .collect();
            assert_eq!(terminal.len(), 1, "{context}");
            assert_ne!(terminal[0], "response.failed", "{context}");
        }
    }
}

#[tokio::test]
async fn an_empty_max_tokens_answer_is_one_length_finish_on_every_wire() {
    for wire in [Wire::Chat, Wire::Responses, Wire::Messages] {
        for stream in [false, true] {
            let outcome = run(wire, stream, EMPTY_FINAL, vec![EMPTY_FINAL]).await;
            assert_length_outcome(wire, stream, &outcome, "empty content");
        }
    }
}

#[tokio::test]
async fn a_thought_only_max_tokens_answer_is_one_length_finish_on_every_wire() {
    for wire in [Wire::Chat, Wire::Responses, Wire::Messages] {
        for stream in [false, true] {
            let outcome = run(
                wire,
                stream,
                THOUGHT_ONLY_FINAL,
                vec![THOUGHT_FRAME, EMPTY_FINAL],
            )
            .await;
            assert_length_outcome(wire, stream, &outcome, "thought only");
        }
    }
}

/// Negative control: an empty candidate that does not finish is still a broken
/// answer. It must not reach the client as a success.
#[tokio::test]
async fn an_empty_candidate_without_a_finish_is_still_refused() {
    const NOT_TERMINAL: &str =
        r#"{"candidates":[{"content":{},"index":0}],"usageMetadata":{"promptTokenCount":140}}"#;
    let outcome = run(Wire::Chat, false, NOT_TERMINAL, vec![NOT_TERMINAL]).await;
    assert_ne!(outcome.status, StatusCode::OK, "{}", outcome.text);
}

/// Text, then an empty MAX_TOKENS frame. Every wire keeps the text already
/// streamed and ends with its own single length outcome, after exactly one
/// generation call.
#[tokio::test]
async fn streamed_text_then_an_empty_max_tokens_frame_keeps_the_text_on_every_wire() {
    for wire in [Wire::Chat, Wire::Responses, Wire::Messages] {
        let outcome = run(
            wire,
            true,
            EMPTY_FINAL,
            vec![TEXT_FRAME_A, TEXT_FRAME_B, EMPTY_FINAL],
        )
        .await;
        let context = format!(
            "{wire:?}: upstream saw {:?}: {}",
            outcome.seen, outcome.text
        );
        assert_eq!(outcome.status, StatusCode::OK, "{context}");
        assert_eq!(outcome.upstream_calls, 1, "{context}");
        let events = sse_payloads(&outcome.text);
        match wire {
            Wire::Chat => {
                let text: String = events
                    .iter()
                    .filter_map(|c| c["choices"][0]["delta"]["content"].as_str())
                    .collect();
                assert_eq!(text, "Partial answer", "{context}");
                let finishes: Vec<_> = events
                    .iter()
                    .filter_map(|c| c["choices"][0]["finish_reason"].as_str())
                    .collect();
                assert_eq!(finishes, ["length"], "{context}");
            }
            Wire::Messages => {
                let text: String = events
                    .iter()
                    .filter(|e| e["type"] == "content_block_delta")
                    .filter_map(|e| e["delta"]["text"].as_str())
                    .collect();
                assert_eq!(text, "Partial answer", "{context}");
                let stops: Vec<_> = events
                    .iter()
                    .filter(|e| e["type"] == "message_delta")
                    .filter_map(|e| e["delta"]["stop_reason"].as_str())
                    .collect();
                assert_eq!(stops, ["max_tokens"], "{context}");
            }
            Wire::Responses => {
                let text: String = events
                    .iter()
                    .filter(|e| e["type"] == "response.output_text.delta")
                    .filter_map(|e| e["delta"].as_str())
                    .collect();
                assert_eq!(text, "Partial answer", "{context}");
                let terminal: Vec<_> = events
                    .iter()
                    .filter_map(|e| e["type"].as_str())
                    .filter(|kind| {
                        matches!(
                            *kind,
                            "response.completed" | "response.incomplete" | "response.failed"
                        )
                    })
                    .collect();
                assert_eq!(terminal.len(), 1, "{context}");
                assert_ne!(terminal[0], "response.failed", "{context}");
            }
        }
    }
}
