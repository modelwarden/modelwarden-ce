//! Free context-fit wire acceptance controls against a production router
//! and isolated scripted upstreams. The assertions observe actual forwarded
//! caps, explicit budgets, client bytes/events and in-memory audit effects.
//! No tracing entitlement or trace store is part of the fixture.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use mw_core::audit::InMemoryAuditStore;
use mw_core::config::ModelWardenConfig;
use mw_proxy::server::build_router_with_audit_store;
use serde_json::{Value, json};
use tokio::sync::RwLock;

/// The prompt is sized so the ascii/3 estimate lands near 850K tokens on a
/// 1,048,576-token binding: 2,550,000 ASCII bytes of content.
const BIG_PROMPT_CHARS: usize = 2_550_000;
/// The cap the clients ask for in this suite.
const STATED_CAP: u64 = 384_000;
/// The binding's configured context window.
const WINDOW: u64 = 1_048_576;
/// A prompt-too-long 400 as OpenAI-compatible upstreams write it.
const PROMPT_TOO_LONG_400: &str = r#"{"error":{"message":"This model's maximum context length is 1048576 tokens. However, your messages resulted in 1200000 tokens.","type":"invalid_request_error","code":"context_length_exceeded"}}"#;
const CHAT_OK: &str = r#"{"id":"chatcmpl-ok","object":"chat.completion","created":1,"model":"upstream-model","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":1,"total_tokens":11}}"#;
const MESSAGES_OK: &str = r#"{"id":"msg_ok","type":"message","role":"assistant","model":"upstream-model","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":10,"output_tokens":1}}"#;

/// Scripted upstream: answers with `reply`, counts calls and keeps every
/// received body so a test can read the exact cap that was forwarded.
#[derive(Clone)]
struct Upstream {
    calls: Arc<AtomicUsize>,
    bodies: Arc<std::sync::Mutex<Vec<Value>>>,
    reply: Arc<(StatusCode, &'static str, bool)>,
}

impl Default for Upstream {
    fn default() -> Self {
        Self::new(StatusCode::OK, CHAT_OK, false)
    }
}

impl Upstream {
    fn new(status: StatusCode, body: &'static str, stream: bool) -> Self {
        Self {
            calls: Arc::new(AtomicUsize::new(0)),
            bodies: Arc::new(std::sync::Mutex::new(Vec::new())),
            reply: Arc::new((status, body, stream)),
        }
    }

    fn streaming(body: &'static str) -> Self {
        Self::new(StatusCode::OK, body, true)
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn bodies(&self) -> Vec<Value> {
        self.bodies
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }
}

async fn answered(State(state): State<Upstream>, body: Bytes) -> Response {
    state.calls.fetch_add(1, Ordering::SeqCst);
    if let Ok(parsed) = serde_json::from_slice(&body) {
        state
            .bodies
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(parsed);
    }
    let (status, reply, stream) = *state.reply;
    if stream {
        let frame = format!("data: {reply}\n\n");
        return Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "text/event-stream")
            .body(Body::from(frame))
            .expect("SSE fixture response");
    }
    (status, reply.to_string()).into_response()
}

/// One upstream serving every path this suite needs, including the native
/// Gemini (`.../models/<m>:generateContent`) and Ollama (`/api/chat`) shapes.
async fn spawn_upstream(upstream: Upstream) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new()
                .route("/v1/chat/completions", post(answered))
                .route("/v1/messages", post(answered))
                .route("/v1/responses", post(answered))
                .route("/api/chat", post(answered))
                .route("/api/show", post(|| async { StatusCode::NOT_FOUND }))
                .route(
                    "/api/tags",
                    axum::routing::get(|| async { StatusCode::NOT_FOUND }),
                )
                .fallback(post(answered))
                .layer(DefaultBodyLimit::disable())
                .with_state(upstream),
        )
        .await
        .unwrap();
    });
    format!("http://{addr}")
}

/// A route with one binding: `format` is the upstream wire the fixture serves.
fn config_for(route: &str, endpoint: &str, format: &str, window: Option<u64>) -> ModelWardenConfig {
    let endpoint_path = match format {
        "gemini" => format!("{endpoint}/v1beta/models"),
        "ollama" => format!("{endpoint}/api/chat"),
        "anthropic" => format!("{endpoint}/v1/messages"),
        _ => format!("{endpoint}/v1/chat/completions"),
    };
    let mut config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "context-fit-test",
        "enabled": true,
        "api_key": "mw-secret",
        "route": {route: [{"provider_ref": route, "priority": 1}]},
        "judge": {"provider_chain": []},
        "upstream_retry": {"enabled": false},
        "audit": {
            "enabled": false
        }
    }))
    .unwrap();
    config.provider_accounts = [(
        route.to_string(),
        serde_json::from_value(json!({
            "api_key": "k",
            "transports": {"chat": {"endpoint": endpoint_path, "format": format, "auth_style": "bearer"}}
        }))
        .unwrap(),
    )]
    .into_iter()
    .collect();
    config.provider_models = [(
        route.to_string(),
        serde_json::from_value(json!({
            "account_ref": route,
            "transport_ref": "chat",
            "model": "upstream-model",
            "capabilities": {"input": {"text": true}, "output": {}},
            "context_window": window,
        }))
        .unwrap(),
    )]
    .into_iter()
    .collect();
    config
}

struct Proxy {
    url: String,
    audit_store: Arc<InMemoryAuditStore>,
    _directory: tempfile::TempDir,
}

/// Serve the production Free router with audit and component files in the fixture directory.
async fn spawn_proxy(mut config: ModelWardenConfig) -> Proxy {
    let directory = tempfile::tempdir().expect("private context-fit fixture");
    config.audit.log_dir = directory.path().join("audit").display().to_string();
    config.logging.folder = directory.path().join("logs").display().to_string();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let config = Arc::new(RwLock::new(config));
    let audit_store = Arc::new(InMemoryAuditStore::new(64));
    let router = build_router_with_audit_store(config, audit_store.clone());
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    Proxy {
        url: format!("http://{addr}"),
        audit_store,
        _directory: directory,
    }
}

impl Proxy {
    async fn post(&self, path: &str, body: &Value) -> (StatusCode, String) {
        let response = reqwest::Client::new()
            .post(format!("{}{path}", self.url))
            .header("Authorization", "Bearer mw-secret")
            .header("x-api-key", "mw-secret")
            .header("anthropic-version", "2023-06-01")
            .json(body)
            .send()
            .await
            .expect("the proxy answers");
        let status = response.status();
        (status, response.text().await.unwrap_or_default())
    }
}

fn chat_request(route: &str, prompt_chars: usize, cap: u64, stream: bool) -> Value {
    json!({
        "model": route,
        "stream": stream,
        "max_completion_tokens": cap,
        "messages": [{"role": "user", "content": "a".repeat(prompt_chars)}]
    })
}

fn messages_request(route: &str, prompt_chars: usize, cap: u64) -> Value {
    json!({
        "model": route,
        "max_tokens": cap,
        "messages": [{"role": "user", "content": "a".repeat(prompt_chars)}]
    })
}

/// The agreement's estimate, recomputed here over the body the upstream
/// received, independently of the production estimator.
fn forwarded_estimate(body: &Value) -> (u64, u64) {
    let bytes = serde_json::to_vec(body).expect("the forwarded body serializes");
    let ascii = bytes.iter().filter(|byte| byte.is_ascii()).count() as u64;
    let non_ascii = bytes.len() as u64 - ascii;
    let estimate = ascii.div_ceil(3) + non_ascii;
    (estimate, (estimate / 10).max(8_192))
}

fn cap_of(body: &Value, keys: &[&str]) -> Option<u64> {
    keys.iter()
        .find_map(|key| body.get(*key).and_then(Value::as_u64))
}

/// Reconstruct the body at the fitting boundary: the forwarder changes the
/// model afterwards, and the cap itself must be restored before estimating.
fn assert_fitted_cap(forwarded: &Value, keys: &[&str]) -> u64 {
    let (key, cap) = keys
        .iter()
        .find_map(|key| {
            forwarded
                .get(*key)
                .and_then(Value::as_u64)
                .map(|cap| (*key, cap))
        })
        .expect("one stated cap reaches the upstream");
    let mut before_fit = forwarded.clone();
    before_fit["model"] = json!("fit-route");
    before_fit[key] = json!(STATED_CAP);
    let (estimate, margin) = forwarded_estimate(&before_fit);
    assert!(
        (800_000..900_000).contains(&estimate),
        "fixture estimate {estimate}"
    );
    assert_eq!(cap, STATED_CAP.min(WINDOW - estimate - margin));
    assert!(cap < STATED_CAP);
    assert!(cap >= 1_024);
    let (wire_estimate, _) = forwarded_estimate(forwarded);
    assert!(
        estimate.abs_diff(wire_estimate) <= 16,
        "model/cap substitutions stay within the original wire-estimate tolerance"
    );
    cap
}

fn assert_chat_client_event(body: &str) {
    let events = body
        .lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .filter_map(|data| serde_json::from_str::<Value>(data.trim()).ok())
        .collect::<Vec<_>>();
    assert!(
        events.iter().any(|event| {
            event
                .pointer("/choices/0/message/content")
                .or_else(|| event.pointer("/choices/0/delta/content"))
                == Some(&json!("ok"))
        }),
        "the client receives the upstream answer: {body}"
    );
    assert!(
        events.iter().any(
            |event| event.pointer("/usage/prompt_tokens") == Some(&json!(10))
                && event.pointer("/usage/completion_tokens") == Some(&json!(1))
        ),
        "raw upstream usage is preserved on the client wire: {body}"
    );
}

// ── Pin 7 ──

#[tokio::test]
async fn a_chat_client_sends_the_exact_lowered_cap() {
    let upstream = Upstream::default();
    let endpoint = spawn_upstream(upstream.clone()).await;
    let proxy = spawn_proxy(config_for("fit-route", &endpoint, "openai", Some(WINDOW))).await;
    let (status, body) = proxy
        .post(
            "/v1/chat/completions",
            &chat_request("fit-route", BIG_PROMPT_CHARS, STATED_CAP, false),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(upstream.call_count(), 1, "one attempt");
    assert_fitted_cap(
        &upstream.bodies().pop().unwrap(),
        &["max_completion_tokens"],
    );
}

// ── Pin 8 ──

#[tokio::test]
async fn the_same_request_streamed_gets_the_same_cap() {
    let upstream = Upstream::streaming(CHAT_OK);
    let endpoint = spawn_upstream(upstream.clone()).await;
    let proxy = spawn_proxy(config_for("fit-route", &endpoint, "openai", Some(WINDOW))).await;
    let (status, body) = proxy
        .post(
            "/v1/chat/completions",
            &chat_request("fit-route", BIG_PROMPT_CHARS, STATED_CAP, true),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(upstream.call_count(), 1);
    assert_fitted_cap(
        &upstream.bodies().pop().unwrap(),
        &["max_completion_tokens"],
    );
    assert_chat_client_event(&body);
}

// ── Pin 9 ──

#[tokio::test]
async fn a_messages_client_bridged_to_a_chat_family_upstream_is_lowered_too() {
    let upstream = Upstream::default();
    let endpoint = spawn_upstream(upstream.clone()).await;
    let proxy = spawn_proxy(config_for("fit-route", &endpoint, "openai", Some(WINDOW))).await;
    let (status, body) = proxy
        .post(
            "/v1/messages",
            &messages_request("fit-route", BIG_PROMPT_CHARS, STATED_CAP),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(upstream.call_count(), 1);
    let forwarded = upstream.bodies().pop().unwrap();
    assert!(
        forwarded.get("messages").is_some() && forwarded.get("system").is_none(),
        "the bridged body is Chat-shaped: {forwarded}"
    );
    assert_fitted_cap(&forwarded, &["max_completion_tokens", "max_tokens"]);
}

// ── Pin 10 ──

#[tokio::test]
async fn a_native_anthropic_binding_is_byte_identical() {
    let upstream = Upstream::new(StatusCode::OK, MESSAGES_OK, false);
    let endpoint = spawn_upstream(upstream.clone()).await;
    let proxy = spawn_proxy(config_for(
        "fit-route",
        &endpoint,
        "anthropic",
        Some(WINDOW),
    ))
    .await;

    let request = messages_request("fit-route", BIG_PROMPT_CHARS, STATED_CAP);
    let (status, body) = proxy.post("/v1/messages", &request).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let forwarded = upstream.bodies().pop().expect("the upstream saw the body");
    // Byte-identical to today's: the only field the forwarder substitutes is the
    // upstream model name, which it does for every binding.
    let mut expected = request.clone();
    expected["model"] = json!("upstream-model");
    assert_eq!(
        forwarded, expected,
        "a Messages client of a native Anthropic binding is untouched"
    );
    assert_eq!(
        cap_of(&forwarded, &["max_tokens"]),
        Some(STATED_CAP),
        "the client's cap is forwarded as stated"
    );
    assert_eq!(upstream.call_count(), 1);
}

#[tokio::test]
async fn a_native_gemini_binding_forwards_its_cap_unchanged() {
    // The pin is the FORWARDED REQUEST: a native binding's body is produced by
    // its own adapter before `prepare_request`, so the fit never touches it.
    // (The fixture's Gemini response frame is not the subject of this pin.)
    let upstream = Upstream::default();
    let endpoint = spawn_upstream(upstream.clone()).await;
    let proxy = spawn_proxy(config_for("fit-route", &endpoint, "gemini", Some(WINDOW))).await;

    let request = chat_request("fit-route", BIG_PROMPT_CHARS, STATED_CAP, false);
    let _ = proxy.post("/v1/chat/completions", &request).await;

    let forwarded = upstream.bodies().pop().expect("the upstream saw the body");
    assert_eq!(
        forwarded
            .pointer("/generationConfig/maxOutputTokens")
            .and_then(Value::as_u64),
        Some(STATED_CAP),
        "a native Gemini binding forwards the client's cap unchanged"
    );
    assert_eq!(upstream.call_count(), 1);
}

#[tokio::test]
async fn a_native_ollama_binding_forwards_its_cap_unchanged() {
    // Same pin as the Gemini arm: the forwarded request is the subject, and a
    // native adapter builds it before any bridge preparation.
    const OLLAMA_OK: &str = r#"{"model":"upstream-model","message":{"role":"assistant","content":"ok"},"done":true,"done_reason":"stop"}"#;
    let upstream = Upstream::new(StatusCode::OK, OLLAMA_OK, false);
    let endpoint = spawn_upstream(upstream.clone()).await;
    let proxy = spawn_proxy(config_for("fit-route", &endpoint, "ollama", Some(WINDOW))).await;

    let request = chat_request("fit-route", BIG_PROMPT_CHARS, STATED_CAP, false);
    let _ = proxy.post("/v1/chat/completions", &request).await;

    let forwarded = upstream.bodies().pop().expect("the upstream saw the body");
    assert_eq!(
        forwarded
            .pointer("/options/num_predict")
            .and_then(Value::as_u64),
        Some(STATED_CAP),
        "the native Ollama output cap reaches the upstream"
    );
    let encoded = forwarded.to_string();
    assert!(
        encoded.contains(&STATED_CAP.to_string()),
        "a native Ollama binding forwards the client's cap unchanged: {encoded}"
    );
    assert_eq!(upstream.call_count(), 1);
}

// ── Pin 11 ──

#[tokio::test]
async fn an_under_estimate_reaches_the_providers_own_400_as_before() {
    let upstream = Upstream::new(StatusCode::BAD_REQUEST, PROMPT_TOO_LONG_400, false);
    let endpoint = spawn_upstream(upstream.clone()).await;
    let proxy = spawn_proxy(config_for("fit-route", &endpoint, "openai", Some(WINDOW))).await;

    let (status, body) = proxy
        .post(
            "/v1/chat/completions",
            &chat_request("fit-route", BIG_PROMPT_CHARS, STATED_CAP, false),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "the provider's 400 reaches the client: {body}"
    );
    assert_eq!(
        upstream.call_count(),
        1,
        "the fit never adds a retry or a second attempt"
    );

    let forwarded = upstream.bodies().pop().expect("the upstream saw the body");
    // The lowered cap on the wire proves the provider refusal did not raise it.
    let forwarded_cap =
        cap_of(&forwarded, &["max_completion_tokens"]).expect("the forwarded body states a cap");
    assert!(
        forwarded_cap < STATED_CAP,
        "the cap stays lowered after the 400: {forwarded_cap}"
    );
    assert!(
        forwarded_cap >= 1_024,
        "and never below the floor the fit refuses to cross"
    );
}

// ── Fitted tool-less responses retain the existing pipeline shortcut ──

/// A buffered, tool-less, fitted answer keeps master's shortcut. The proof that
/// the pipeline was not entered is behavioural, not structural: the fixture
/// answer's text is a command a config-declared heuristic flags, and this
/// config's `unjudged_flag_action` turns an unjudged flag into a deny. If the
/// pipeline ran, its text evaluation would append `[Dangerous text content
/// detected]` to the answer and record a synthetic `text_content` audit row.
/// Master's shortcut does neither, and neither does the fitted one.
///
/// Why this observable is reliable: it is decided by the response text and the
/// declared pattern only — no judge, no network, no clock, no licence state —
/// and both effects (the notice and the audit row) are produced by the
/// pipeline's own text evaluation and by nothing else.
#[tokio::test]
async fn a_fitted_tool_less_answer_keeps_the_shortcut_and_audit_empty() {
    const MARKER: &str = "mw_context_fit_marker --prove-the-pipeline-did-not-run";
    let answer = json!({
        "id": "chatcmpl-ok",
        "object": "chat.completion",
        "created": 1,
        "model": "upstream-model",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": MARKER}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 5, "completion_tokens": 1, "total_tokens": 6}
    });
    let upstream = Upstream::new(
        StatusCode::OK,
        Box::leak(answer.to_string().into_boxed_str()),
        false,
    );
    let endpoint = spawn_upstream(upstream.clone()).await;

    let mut config = config_for("fit-route", &endpoint, "openai", Some(WINDOW));
    config.audit.enabled = true;
    config.audit.log_denied = true;
    config.heuristic_patterns = vec![json!({
        "name": "context_fit_marker",
        "pattern_type": {"CommandMatch": ["mw_context_fit_marker"]},
        "risk_level": "low",
        "enabled": "judge",
        "allowed_dirs": null
    })];
    config.heuristics.unjudged_flag_action = mw_core::config::heuristics::UnjudgedFlagAction::Deny;
    let proxy = spawn_proxy(config).await;

    let (status, body) = proxy
        .post(
            "/v1/chat/completions",
            &chat_request("fit-route", BIG_PROMPT_CHARS, STATED_CAP, false),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    assert_eq!(upstream.call_count(), 1);
    let forwarded = upstream.bodies().pop().expect("the upstream saw the body");
    assert_fitted_cap(&forwarded, &["max_completion_tokens"]);

    // Nothing evaluated the answer: no notice, no audit row.
    let parsed: Value = serde_json::from_str(&body).expect("the answer is JSON");
    assert_eq!(
        parsed
            .pointer("/choices/0/message/content")
            .and_then(Value::as_str),
        Some(MARKER),
        "the answer text is untouched: {parsed}"
    );
    assert!(
        !body.contains("Dangerous text content detected"),
        "no dangerous-text notice was appended: {body}"
    );
    assert_eq!(
        proxy.audit_store.events().len(),
        0,
        "the pipeline's synthetic text audit row would be here if it had run"
    );
}

// ── The one place a fit cannot apply: no window, no cap, media, unknown ──

#[tokio::test]
async fn a_binding_without_a_configured_window_is_untouched() {
    let upstream = Upstream::default();
    let endpoint = spawn_upstream(upstream.clone()).await;
    let proxy = spawn_proxy(config_for("fit-route", &endpoint, "openai", None)).await;

    let (status, body) = proxy
        .post(
            "/v1/chat/completions",
            &chat_request("fit-route", BIG_PROMPT_CHARS, STATED_CAP, false),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let forwarded = upstream.bodies().pop().expect("the upstream saw the body");
    assert_eq!(
        cap_of(&forwarded, &["max_completion_tokens"]),
        Some(STATED_CAP),
        "an unknown window changes nothing"
    );
    assert_eq!(upstream.call_count(), 1);
    assert_eq!(body, CHAT_OK);
}

/// A streamed unfitted request preserves both the upstream cap and client
/// answer/usage frames through end of stream.
#[tokio::test]
async fn an_unfitted_tool_less_stream_preserves_cap_and_client_events() {
    let upstream = Upstream::streaming(CHAT_OK);
    let endpoint = spawn_upstream(upstream.clone()).await;
    let proxy = spawn_proxy(config_for("fit-route", &endpoint, "openai", None)).await;
    let (status, body) = proxy
        .post(
            "/v1/chat/completions",
            &chat_request("fit-route", BIG_PROMPT_CHARS, STATED_CAP, true),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(upstream.call_count(), 1);
    assert_eq!(
        cap_of(
            &upstream.bodies().pop().unwrap(),
            &["max_completion_tokens"]
        ),
        Some(STATED_CAP)
    );
    assert_chat_client_event(&body);
}

/// Fitted and unfitted requests must produce identical client response bytes;
/// captured upstream requests prove their caps differ as intended.
#[tokio::test]
async fn the_fitted_shortcut_returns_the_same_response_bytes_as_an_unfitted_one() {
    let upstream = Upstream::default();
    let endpoint = spawn_upstream(upstream.clone()).await;
    let fitted = spawn_proxy(config_for("fit-route", &endpoint, "openai", Some(WINDOW))).await;
    let plain = spawn_proxy(config_for("fit-route", &endpoint, "openai", None)).await;

    let request = chat_request("fit-route", BIG_PROMPT_CHARS, STATED_CAP, false);
    let (fitted_status, fitted_body) = fitted.post("/v1/chat/completions", &request).await;
    let (plain_status, plain_body) = plain.post("/v1/chat/completions", &request).await;

    assert_eq!(fitted_status, StatusCode::OK, "{fitted_body}");
    assert_eq!(plain_status, StatusCode::OK, "{plain_body}");
    assert_eq!(
        fitted_body, plain_body,
        "the answer is byte-identical with and without a fit"
    );
    assert_eq!(
        fitted_body, CHAT_OK,
        "and it is the upstream's answer verbatim"
    );

    assert_eq!(upstream.call_count(), 2);
    let sent = upstream.bodies();
    assert_fitted_cap(&sent[0], &["max_completion_tokens"]);
    assert_eq!(
        cap_of(&sent[1], &["max_completion_tokens"]),
        Some(STATED_CAP)
    );
}

// ── Pin 12 (round 5) ──

/// A client's own numeric reasoning budget is paid out of the same output cap,
/// so the fit needs more room than the budget and otherwise leaves the body
/// alone: the same prompt and cap that is fitted without a budget is forwarded
/// untouched with one, and the budget reaches the upstream byte-identical. (The exact room-equals-budget boundary is pinned at the unit
/// level, `protocol_bridge::context_fit_tests::a_stated_reasoning_budget_needs_more_room_than_itself`,
/// where the window can be sized to the token.)
#[tokio::test]
async fn a_stated_reasoning_budget_keeps_the_cap_and_reaches_the_upstream() {
    let upstream = Upstream::default();
    let endpoint = spawn_upstream(upstream.clone()).await;
    let proxy = spawn_proxy(config_for("fit-route", &endpoint, "openai", Some(WINDOW))).await;

    // Without a budget this prompt and cap are fitted (pin 7).
    let (status, body) = proxy
        .post(
            "/v1/chat/completions",
            &chat_request("fit-route", BIG_PROMPT_CHARS, STATED_CAP, false),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let fitted = upstream.bodies().pop().expect("the upstream saw the body");
    let fitted_cap = cap_of(&fitted, &["max_completion_tokens"]).expect("a cap was forwarded");
    assert!(
        fitted_cap < STATED_CAP,
        "the fixture prompt must force a fit"
    );
    assert_fitted_cap(&fitted, &["max_completion_tokens"]);

    // With a budget above that room, the request is forwarded untouched.
    let mut request = chat_request("fit-route", BIG_PROMPT_CHARS, STATED_CAP, false);
    request["thinking"] = json!({"type": "enabled", "budget_tokens": 200_000});
    let (status, body) = proxy.post("/v1/chat/completions", &request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let forwarded = upstream.bodies().pop().expect("the upstream saw the body");
    assert_eq!(
        cap_of(&forwarded, &["max_completion_tokens"]),
        Some(STATED_CAP),
        "a budget above the room leaves the cap untouched"
    );
    assert_eq!(
        forwarded["thinking"],
        json!({"type": "enabled", "budget_tokens": 200_000}),
        "the client's budget reaches the upstream byte-identical"
    );
    assert_eq!(upstream.call_count(), 2, "one attempt per request");
}
