//! Learned-transport acceptance suite.
//!
//! Proves the flip + persistence + precedence behaviors end-to-end:
//!
//! 1. Flip (W6.1): a chat-family call answered with an Anthropic-format
//!    error body retries ONCE with the messages family inside the same
//!    request and learns the fact (pre-pass retry, no failover pass).
//! 2. Precedence — learned > inferred: an inference-derived binding whose
//!    model has a learned family routes to that family on the FIRST attempt.
//! 3. Precedence — explicit authored > learned: an explicit transport is
//!    never overridden by the learned store.
//! 4. Admin surface (W6.2): GET lists learned entries; DELETE clears them.
//!
//! Persistence across restart and corrupt-file tolerance are covered at the
//! store level in `learned_transports.rs` unit tests (the store is
//! process-global; the binary hydrates it in `main.rs`).

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
};
use mw_core::{
    config::{ModelWardenConfig, ProviderConfig},
    credentials::{DashboardAuthenticationConfig, SecretReference, hash_password},
    sensitive_file::{private_test_tempdir, write_sensitive_file_sync},
};
use mw_proxy::{
    learned_transports::{LearnedTransport, global_learned_transports},
    server::build_router_with_config_path_and_listener,
};
use serde_json::{Value, json};
use tokio::sync::RwLock;

const CLIENT_KEY: &str = "mw-secret";
const ADMIN_BEARER: &str = "fixture-learned-transport-operator";

/// The learned-transport store is PROCESS-GLOBAL and the admin test clears
/// it, so tests in this binary serialize on this guard to stay deterministic.
static STORE_GUARD: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Two-path upstream with per-path call counters: `/v1/chat/completions`
/// (OpenAI chat family) and `/v1/messages` (Anthropic messages family).
#[derive(Clone)]
struct FamilyUpstream {
    chat_calls: Arc<AtomicUsize>,
    messages_calls: Arc<AtomicUsize>,
    chat_reply: (StatusCode, &'static str),
    messages_reply: (StatusCode, &'static str),
}

async fn chat_handler(State(state): State<FamilyUpstream>, Json(_): Json<Value>) -> Response {
    state.chat_calls.fetch_add(1, Ordering::SeqCst);
    (state.chat_reply.0, state.chat_reply.1.to_string()).into_response()
}

async fn messages_handler(State(state): State<FamilyUpstream>, Json(_): Json<Value>) -> Response {
    state.messages_calls.fetch_add(1, Ordering::SeqCst);
    (state.messages_reply.0, state.messages_reply.1.to_string()).into_response()
}

async fn spawn_family_upstream(behavior: FamilyUpstream) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new()
                .route("/v1/chat/completions", post(chat_handler))
                .route("/v1/messages", post(messages_handler))
                .with_state(behavior),
        )
        .await
        .unwrap();
    });
    format!("http://{addr}")
}

// ── Proxy fixtures ──

fn build_config(
    route_name: &str,
    upstream: &str,
    upstream_model: &str,
    transport_inferred: bool,
) -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.version = "learned-transports-test".into();
    config.audit.enabled = false;
    config.route.insert(
        route_name.into(),
        vec![ProviderConfig::reference("binding", 1)],
    );
    config.provider_accounts = [(
        "binding".to_string(),
        serde_json::from_value(json!({
            "api_key": "k",
            "transports": {
                "chat": {
                    "endpoint": upstream,
                    "format": "openai",
                    "auth_style": "bearer"
                }
            }
        }))
        .unwrap(),
    )]
    .into_iter()
    .collect();
    config.provider_models = [(
        "binding".to_string(),
        serde_json::from_value(json!({
            "account_ref": "binding",
            "transport_ref": "chat",
            "model": upstream_model,
            "transport_inferred": transport_inferred,
            "capabilities": {"input": {"text": true}, "output": {}}
        }))
        .unwrap(),
    )]
    .into_iter()
    .collect();
    config
}

async fn spawn_proxy(mut config: ModelWardenConfig) -> String {
    let directory = private_test_tempdir().unwrap();
    let bearer_path = directory.path().join("operator-bearer");
    write_sensitive_file_sync(&bearer_path, ADMIN_BEARER.as_bytes()).unwrap();
    config.api_key = CLIENT_KEY.into();
    config.audit.log_dir = directory.path().join("audit").display().to_string();
    config.logging.folder = directory.path().join("logs").display().to_string();
    config.kill_switch.sentinel_path = directory.path().join("sentinel").display().to_string();
    config.dashboard.authentication = Some(DashboardAuthenticationConfig {
        version: 1,
        password_verifier: hash_password("fixture-learned-transport-password").unwrap(),
        admin_bearer_ref: SecretReference::File { path: bearer_path },
        legacy_admin_bearer: false,
    });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let built = build_router_with_config_path_and_listener(
        Arc::new(RwLock::new(config)),
        directory.path().join("config.json"),
        "127.0.0.1",
    );
    assert!(built.operator_auth_ready && built.client_key_ready);
    built.start_bound_listener(addr, false).await.unwrap();

    let router = built.router;
    let discovery = built.client_discovery;
    tokio::spawn(async move {
        let _directory = directory;
        let _discovery = discovery;
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{addr}")
}

fn chat_request(model: &str) -> Value {
    json!({"model": model, "messages": [{"role": "user", "content": "hi"}]})
}

async fn post_chat(proxy_url: &str, body: &Value) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!("{proxy_url}/v1/chat/completions"))
        .bearer_auth(CLIENT_KEY)
        .json(body)
        .send()
        .await
        .expect("proxy must respond")
}

const ANTHROPIC_ERROR_400: &str = r#"{"type":"error","error":{"type":"not_found_error","message":"The model `upstream-model` does not exist"}}"#;
const ANTHROPIC_OK_200: &str = r#"{"id":"msg_1","type":"message","role":"assistant","model":"upstream-model","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}"#;

#[tokio::test]
async fn anthropic_error_body_on_chat_call_flips_and_retries_with_messages() {
    let _store_guard = STORE_GUARD.lock().await;
    let upstream = FamilyUpstream {
        chat_calls: Arc::new(AtomicUsize::new(0)),
        messages_calls: Arc::new(AtomicUsize::new(0)),
        chat_reply: (StatusCode::BAD_REQUEST, ANTHROPIC_ERROR_400),
        messages_reply: (StatusCode::OK, ANTHROPIC_OK_200),
    };
    let endpoint = spawn_family_upstream(upstream.clone()).await;
    let proxy_url = spawn_proxy(build_config("flip-test", &endpoint, "flip-model", false)).await;

    let response = post_chat(&proxy_url, &chat_request("flip-test")).await;

    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    assert_eq!(
        status,
        StatusCode::OK,
        "the flip retry must serve the request; body: {body}"
    );
    assert_eq!(
        upstream.chat_calls.load(Ordering::SeqCst),
        1,
        "exactly one chat-family attempt (the wrong-family one)"
    );
    assert_eq!(
        upstream.messages_calls.load(Ordering::SeqCst),
        1,
        "exactly one flipped messages-family retry"
    );
    assert_eq!(
        global_learned_transports().lookup_for_endpoint(&endpoint, "flip-model"),
        Some(LearnedTransport::Messages),
        "the flip is learned for the model and endpoint"
    );
}

#[tokio::test]
async fn learned_family_overrides_inferred_transport_on_the_first_attempt() {
    let _store_guard = STORE_GUARD.lock().await;
    let upstream = FamilyUpstream {
        chat_calls: Arc::new(AtomicUsize::new(0)),
        messages_calls: Arc::new(AtomicUsize::new(0)),
        chat_reply: (
            StatusCode::INTERNAL_SERVER_ERROR,
            "chat path must not be reached",
        ),
        messages_reply: (StatusCode::OK, ANTHROPIC_OK_200),
    };
    let endpoint = spawn_family_upstream(upstream.clone()).await;
    // transport_inferred = true: the learned store governs (learned > inferred).
    global_learned_transports().learn_for_endpoint(
        &endpoint,
        "override-model",
        LearnedTransport::Messages,
    );
    let proxy_url = spawn_proxy(build_config(
        "override-test",
        &endpoint,
        "override-model",
        true,
    ))
    .await;

    let response = post_chat(&proxy_url, &chat_request("override-test")).await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        upstream.chat_calls.load(Ordering::SeqCst),
        0,
        "learned override: the chat-family path is never tried"
    );
    assert_eq!(upstream.messages_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn explicit_authored_transport_ignores_the_learned_family() {
    let _store_guard = STORE_GUARD.lock().await;
    let upstream = FamilyUpstream {
        chat_calls: Arc::new(AtomicUsize::new(0)),
        messages_calls: Arc::new(AtomicUsize::new(0)),
        chat_reply: (
            StatusCode::OK,
            r#"{"id":"ok","created":1,"model":"upstream-model","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}"#,
        ),
        messages_reply: (StatusCode::OK, ANTHROPIC_OK_200),
    };
    let endpoint = spawn_family_upstream(upstream.clone()).await;
    // Explicit (authored) transport + a learned family that disagrees:
    // explicit authored ALWAYS wins.
    global_learned_transports().learn("authored-model", LearnedTransport::Messages);
    let proxy_url = spawn_proxy(build_config(
        "authored-test",
        &endpoint,
        "authored-model",
        false,
    ))
    .await;

    let response = post_chat(&proxy_url, &chat_request("authored-test")).await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        upstream.chat_calls.load(Ordering::SeqCst),
        1,
        "authored transport is never overridden by the learned store"
    );
    assert_eq!(upstream.messages_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn admin_list_and_clear_roundtrip() {
    let _store_guard = STORE_GUARD.lock().await;
    // Seed two entries, list them, clear, list empty.
    global_learned_transports().learn("admin-model-a", LearnedTransport::Messages);
    global_learned_transports().learn("admin-model-b", LearnedTransport::ChatCompletions);
    let config = ModelWardenConfig::default_valid();
    let proxy_url = spawn_proxy(config).await;
    let client = reqwest::Client::new();
    let url = format!("{proxy_url}/admin/api/v1/learned-transports");

    let list_resp = client
        .get(&url)
        .bearer_auth(ADMIN_BEARER)
        .send()
        .await
        .unwrap();
    let listed: Value = list_resp.json().await.unwrap();
    let entries = listed["learned_transports"].as_array().unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e["model"] == "admin-model-a" && e["transport"] == "messages"),
        "{listed}"
    );
    assert!(
        entries
            .iter()
            .any(|e| e["model"] == "admin-model-b" && e["transport"] == "chat completions"),
        "{listed}"
    );

    let cleared: Value = client
        .delete(&url)
        .bearer_auth(ADMIN_BEARER)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(cleared["cleared"].as_u64().unwrap() >= 2, "{cleared}");
    assert!(global_learned_transports().is_empty());

    let after: Value = client
        .get(&url)
        .bearer_auth(ADMIN_BEARER)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(after["learned_transports"].as_array().unwrap().is_empty());
}

/// I042.2: the admin API lists learned effort-level profiles with when they
/// were learned and whether they still outrank the built-in list
/// (`proxy.learned_thinking_max_age_days`, default 30). Admin bearer only.
#[tokio::test]
async fn admin_lists_learned_thinking_profiles_with_their_age() {
    use mw_core::thinking::{ThinkingProfile, WireLevel};
    use mw_core::thinking_learned::{global_learned_thinking_store, now_secs};

    let now = now_secs();
    let profile = || ThinkingProfile::from_pairs([("high", WireLevel::Str("max".into()))]);
    let store = global_learned_thinking_store();
    store.learn_at("admin-think-fresh", profile(), now - 86_400);
    store.learn_at("admin-think-stale", profile(), now - 40 * 86_400);
    let config = ModelWardenConfig::default_valid();
    let proxy_url = spawn_proxy(config).await;
    let client = reqwest::Client::new();
    let url = format!("{proxy_url}/admin/api/v1/learned-thinking-profiles");

    let refused = client.get(&url).send().await.unwrap();
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);

    let listed: Value = client
        .get(&url)
        .bearer_auth(ADMIN_BEARER)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed["max_age_days"], 30, "{listed}");
    let entry = |model: &str| {
        listed["learned_thinking_profiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["model"] == model)
            .cloned()
            .unwrap_or_else(|| panic!("{model} missing: {listed}"))
    };
    let fresh = entry("admin-think-fresh");
    assert_eq!(fresh["freshness"], "fresh", "{fresh}");
    assert_eq!(fresh["learned_at"], now - 86_400, "{fresh}");
    let stale = entry("admin-think-stale");
    assert_eq!(stale["freshness"], "stale", "{stale}");
    assert_eq!(stale["learned_at"], now - 40 * 86_400, "{stale}");
}
