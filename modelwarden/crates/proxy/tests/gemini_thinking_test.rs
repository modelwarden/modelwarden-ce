//! The native Gemini adapter takes a reasoning level from every client wire
//! (Chat `reasoning_effort`, Responses `reasoning.effort`, Messages
//! `output_config.effort`) and sends it as `generationConfig.thinkingConfig`. A
//! level needs no `proxy.native_thinking_budgets`; a numeric budget does.
//! Without a profile the client's fields are dropped, never refused, and Claude
//! Code's `thinking` shapes never cause a 400. Live before (3B lab
//! Every wire answered 400 "request control is not supported by the native
//! Gemini adapter".

use std::sync::{Arc, Mutex};

use axum::{
    Router,
    http::{StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use mw_core::config::ModelWardenConfig;
use serde_json::{Value, json};
use tokio::sync::RwLock;

const ANSWER: &str = r#"{"candidates":[{"content":{"role":"model","parts":[{"text":"OK"}]},"finishReason":"STOP","index":0}],"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":1,"thoughtsTokenCount":7,"cachedContentTokenCount":2,"totalTokenCount":13}}"#;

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

/// Three native Gemini routes: `levels` (Gemini 3's level row), `budget`
/// (Gemini 2.5 Pro's budget table) and `plain` (no row, no catalog: no
/// profile).
fn config(endpoint: &str, native_thinking_budgets: bool) -> ModelWardenConfig {
    let model = |name: &str| {
        json!({"account_ref": "gemini-native", "transport_ref": "native", "model": name,
               "capabilities": {"input": {"text": true}, "output": {}}})
    };
    serde_json::from_value(json!({
        "version": "gemini-thinking-test",
        "enabled": true,
        "api_key": "mw-secret",
        "proxy": {"native_thinking_budgets": native_thinking_budgets},
        "route": {
            "levels": [{"provider_ref": "gemini-levels", "priority": 1}],
            "budget": [{"provider_ref": "gemini-budget", "priority": 1}],
            "plain": [{"provider_ref": "gemini-plain", "priority": 1}]
        },
        "judge": {"provider_chain": []},
        "audit": {"enabled": false, "log_dir": "/tmp/modelwarden-gemini-thinking-test", "retention_days": 7},
        "provider_accounts": {
            "gemini-native": {
                "api_key": "k",
                "transports": {"native": {"endpoint": endpoint, "format": "gemini", "auth_style": "bearer"}}
            }
        },
        "provider_models": {
            "gemini-levels": model("gemini-3-flash"),
            "gemini-budget": model("gemini-2.5-pro"),
            "gemini-plain": model("gemini-lab-unlisted")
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
    const ALL: [Wire; 3] = [Wire::Chat, Wire::Responses, Wire::Messages];

    fn path(self) -> &'static str {
        match self {
            Self::Chat => "/v1/chat/completions",
            Self::Responses => "/v1/responses",
            Self::Messages => "/v1/messages",
        }
    }

    /// The wire's own request with its own effort field.
    fn body(self, route: &str, effort: &str) -> Value {
        match self {
            Self::Chat => json!({"model": route, "max_tokens": 64000, "reasoning_effort": effort,
                                 "messages": [{"role": "user", "content": "hi"}]}),
            Self::Responses => json!({"model": route, "max_output_tokens": 64000, "input": "hi",
                                      "reasoning": {"effort": effort, "summary": "auto"}}),
            Self::Messages => {
                json!({"model": route, "max_tokens": 64000, "output_config": {"effort": effort},
                                     "messages": [{"role": "user", "content": "hi"}]})
            }
        }
    }
}

async fn send(proxy: &str, path: &str, body: &Value) -> (StatusCode, String) {
    let response = reqwest::Client::new()
        .post(format!("{proxy}{path}"))
        .header("authorization", "Bearer mw-secret")
        .header("x-api-key", "mw-secret")
        .header("anthropic-version", "2023-06-01")
        .json(body)
        .send()
        .await
        .unwrap();
    let status = StatusCode::from_u16(response.status().as_u16()).unwrap();
    (status, response.text().await.unwrap())
}

/// A Messages client of the native Gemini adapter sees the fixture's cached
/// prompt tokens the way the Messages wire names them:
/// `cachedContentTokenCount` 2 of a 5-token prompt is `cache_read_input_tokens`
/// 2 and `input_tokens` 3, so the client's input + cache_read sums back to the
/// 5 prompt tokens upstream reported.
#[tokio::test]
async fn native_gemini_cached_tokens_reach_a_messages_client() {
    let (endpoint, _seen) = spawn_upstream().await;
    let proxy = spawn_proxy(config(&endpoint, false)).await;
    let (status, text) = send(
        &proxy,
        Wire::Messages.path(),
        &Wire::Messages.body("levels", "high"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let messages: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(messages["usage"]["cache_read_input_tokens"], 2, "{text}");
    assert_eq!(messages["usage"]["input_tokens"], 3, "{text}");
    assert_eq!(messages["usage"]["output_tokens"], 8, "{text}");
}

/// The last native body the upstream received, and that none of the client's
/// reasoning fields reached it.
fn last_native(seen: &Seen) -> Value {
    let body = seen
        .lock()
        .unwrap()
        .last()
        .cloned()
        .expect("an upstream call");
    for key in ["reasoning_effort", "reasoning", "output_config", "thinking"] {
        assert!(
            body.get(key).is_none(),
            "{key} reached the native body: {body}"
        );
    }
    body
}

fn thinking_config(body: &Value) -> Option<Value> {
    body.pointer("/generationConfig/thinkingConfig").cloned()
}

/// Gemini's thinking and cached counts reach a non-streamed Responses client
/// exactly as they reach a Chat client.
#[tokio::test]
async fn reasoning_and_cached_tokens_reach_chat_and_responses_clients() {
    let (endpoint, _seen) = spawn_upstream().await;
    let proxy = spawn_proxy(config(&endpoint, false)).await;
    let (status, text) = send(
        &proxy,
        Wire::Chat.path(),
        &Wire::Chat.body("levels", "high"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let chat: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(chat["usage"]["completion_tokens"], 8, "{text}");
    assert_eq!(
        chat["usage"]["completion_tokens_details"]["reasoning_tokens"], 7,
        "{text}"
    );
    assert_eq!(
        chat["usage"]["prompt_tokens_details"]["cached_tokens"], 2,
        "{text}"
    );

    let (status, text) = send(
        &proxy,
        Wire::Responses.path(),
        &Wire::Responses.body("levels", "high"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let responses: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(responses["usage"]["output_tokens"], 8, "{text}");
    assert_eq!(
        responses["usage"]["output_tokens_details"]["reasoning_tokens"], 7,
        "{text}"
    );
    assert_eq!(
        responses["usage"]["input_tokens_details"]["cached_tokens"], 2,
        "{text}"
    );
}

#[tokio::test]
async fn every_wire_sends_its_level_as_thinking_level_without_the_switch() {
    for switch in [false, true] {
        let (endpoint, seen) = spawn_upstream().await;
        let proxy = spawn_proxy(config(&endpoint, switch)).await;
        for wire in Wire::ALL {
            for effort in ["low", "high"] {
                let (status, text) = send(&proxy, wire.path(), &wire.body("levels", effort)).await;
                assert_eq!(
                    status,
                    StatusCode::OK,
                    "{wire:?} {effort} switch {switch}: {text}"
                );
                assert_eq!(
                    thinking_config(&last_native(&seen)),
                    Some(json!({"thinkingLevel": effort})),
                    "{wire:?} {effort} switch {switch}"
                );
            }
        }
    }
}

#[tokio::test]
async fn a_budget_only_model_needs_the_switch_for_its_number() {
    let (endpoint, seen) = spawn_upstream().await;
    let proxy = spawn_proxy(config(&endpoint, false)).await;
    let (status, text) = send(
        &proxy,
        Wire::Chat.path(),
        &Wire::Chat.body("budget", "high"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(
        thinking_config(&last_native(&seen)),
        None,
        "no invented budget without the switch"
    );

    let (endpoint, seen) = spawn_upstream().await;
    let proxy = spawn_proxy(config(&endpoint, true)).await;
    let (status, text) = send(
        &proxy,
        Wire::Chat.path(),
        &Wire::Chat.body("budget", "high"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(
        thinking_config(&last_native(&seen)),
        Some(json!({"thinkingBudget": 24_576}))
    );
}

#[tokio::test]
async fn without_a_profile_every_wire_is_answered_without_thinking_config() {
    for switch in [false, true] {
        let (endpoint, seen) = spawn_upstream().await;
        let proxy = spawn_proxy(config(&endpoint, switch)).await;
        for wire in Wire::ALL {
            let (status, text) = send(&proxy, wire.path(), &wire.body("plain", "high")).await;
            assert_eq!(status, StatusCode::OK, "{wire:?} switch {switch}: {text}");
            assert_eq!(
                thinking_config(&last_native(&seen)),
                None,
                "{wire:?} switch {switch}"
            );
        }
    }
}

/// Claude Code's `thinking` shapes: `adaptive` alone is the provider default,
/// with `output_config.effort` it is that level; `enabled` with a budget is
/// dropped for now; `disabled` is off and wins over an effort beside it. Off is
/// `thinkingLevel: low`, not `None`: this Gemini 3 profile has no off, so off
/// is its lowest level. Do not "fix" it to no `thinkingConfig`, which would let
/// Gemini think at its default after the client turned thinking off.
#[tokio::test]
async fn claude_code_thinking_shapes_never_refuse() {
    let (endpoint, seen) = spawn_upstream().await;
    let proxy = spawn_proxy(config(&endpoint, false)).await;
    let messages = |extra: Value| {
        let mut body = json!({"model": "levels", "max_tokens": 64000,
                              "messages": [{"role": "user", "content": "hi"}]});
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        body
    };
    for (extra, expected) in [
        (json!({"thinking": {"type": "adaptive"}}), None),
        (
            json!({"thinking": {"type": "adaptive"}, "output_config": {"effort": "low"}}),
            Some(json!({"thinkingLevel": "low"})),
        ),
        (
            json!({"thinking": {"type": "enabled", "budget_tokens": 8000}}),
            None,
        ),
        (
            json!({"thinking": {"type": "disabled"}}),
            Some(json!({"thinkingLevel": "low"})),
        ),
        (
            json!({"thinking": {"type": "disabled"}, "output_config": {"effort": "high"}}),
            Some(json!({"thinkingLevel": "low"})),
        ),
    ] {
        let (status, text) = send(&proxy, Wire::Messages.path(), &messages(extra.clone())).await;
        assert_eq!(status, StatusCode::OK, "{extra}: {text}");
        assert_eq!(thinking_config(&last_native(&seen)), expected, "{extra}");
    }
    let (status, _) = send(
        &proxy,
        Wire::Messages.path(),
        &messages(json!({"thinking": {"type": "unknown-shape"}})),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "an unknown thinking shape is still refused"
    );
}

/// Two effort fields on one request: one level (the first by
/// `requested_level`'s order, `reasoning_effort` before `output_config`), one
/// `thinkingConfig`.
#[tokio::test]
async fn two_effort_fields_send_one_level() {
    let (endpoint, seen) = spawn_upstream().await;
    let proxy = spawn_proxy(config(&endpoint, false)).await;
    let mut body = Wire::Messages.body("levels", "high");
    body["reasoning_effort"] = json!("low");
    let (status, text) = send(&proxy, Wire::Messages.path(), &body).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(
        thinking_config(&last_native(&seen)),
        Some(json!({"thinkingLevel": "low"}))
    );
}

/// The captured OpenCode Chat shape (`store:false`,
/// `stream_options.include_usage`, `max_completion_tokens`, a `strict:false`
/// tool, a verbosity-only `text`) used to be a 400 from a native Gemini
/// binding. It is answered now, and none of the dropped keys reach the upstream
/// body.
#[tokio::test]
async fn opencode_chat_shape_is_answered_and_stripped_on_native_gemini() {
    let (endpoint, seen) = spawn_upstream().await;
    let proxy = spawn_proxy(config(&endpoint, false)).await;
    let body = json!({"model": "levels", "stream": false, "store": false,
        "stream_options": {"include_usage": true},
        "max_completion_tokens": 32000,
        "text": {"verbosity": "low"},
        "messages": [{"role": "user", "content": "hi"}],
        "tools": [{"type": "function", "function": {"name": "read_file", "strict": false,
            "parameters": {"type": "object", "properties": {"path": {"type": "string"}}}}}]});
    let (status, text) = send(&proxy, Wire::Chat.path(), &body).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let native = seen
        .lock()
        .unwrap()
        .last()
        .cloned()
        .expect("an upstream call");
    let mut keys: Vec<&str> = native
        .as_object()
        .expect("native body")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, ["contents", "generationConfig", "tools"], "{native}");
    assert_eq!(native["generationConfig"]["maxOutputTokens"], 32000);
    assert!(
        native["tools"][0]["functionDeclarations"][0]
            .get("strict")
            .is_none(),
        "the tool flag reached Gemini: {native}"
    );
}

/// A value that asks for something Gemini cannot do is refused with the
/// adapter's own message, and nothing is sent.
#[tokio::test]
async fn logprobs_true_is_refused_with_the_adapter_message() {
    let (endpoint, seen) = spawn_upstream().await;
    let proxy = spawn_proxy(config(&endpoint, false)).await;
    let mut body = Wire::Chat.body("levels", "high");
    body["logprobs"] = json!(true);
    let (status, text) = send(&proxy, Wire::Chat.path(), &body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    assert!(
        text.contains("request control is not supported by the native Gemini adapter"),
        "{text}"
    );
    assert!(
        seen.lock().unwrap().is_empty(),
        "a refused body reached the upstream"
    );
}
