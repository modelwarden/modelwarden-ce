//! Context-aware failover gate acceptance suite.
//!
//! Proves the two W5 behaviors end-to-end against a live proxy + fake
//! upstreams, per the plan's acceptance criteria:
//!
//! 1. Pre-flight gate: approximate input accounting remains advisory. A
//!    binding is skipped BEFORE dispatch only when a valid explicit output
//!    reserve (or deterministic bridge default) already exceeds its effective
//!    context window. An all-hard-skipped chain yields the immediate 503
//!    `context_exclusion` envelope with ZERO upstream calls.
//! 2. Reactive 400 floor (W5.2): an upstream 400 whose body matches a
//!    context-overflow signature advances to the next binding for the same
//!    request with NO cross-request cooldown; an ambiguous 400 is
//!    forwarded verbatim.

use std::path::Path;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
};
use mw_core::config::ModelWardenConfig;
use mw_proxy::provider_auth::{
    CHATGPT_CLIENT_ID, CHATGPT_TOKEN_URL, OpenAiOAuthCredential,
    save_openai_oauth_credential_to_path,
};
use mw_proxy::server::build_router;
use serde_json::{Value, json};
use tokio::sync::RwLock;

// ── Upstream fixtures ──

/// Scripted upstream: replies with the next (status, body) pair per call,
/// holding the last pair once the script is exhausted. `calls` counts
/// received requests so tests can prove a binding was never attempted.
#[derive(Clone)]
struct ScriptedUpstream {
    script: Arc<std::sync::Mutex<Vec<(StatusCode, &'static str)>>>,
    calls: Arc<AtomicUsize>,
    bodies: Arc<std::sync::Mutex<Vec<Value>>>,
}

impl ScriptedUpstream {
    fn new(script: Vec<(StatusCode, &'static str)>) -> Self {
        Self {
            script: Arc::new(std::sync::Mutex::new(script)),
            calls: Arc::new(AtomicUsize::new(0)),
            bodies: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

async fn scripted_chat(State(state): State<ScriptedUpstream>, body: Bytes) -> Response {
    state.calls.fetch_add(1, Ordering::SeqCst);
    if let Ok(body) = serde_json::from_slice(&body) {
        state
            .bodies
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(body);
    }
    let next = state.script.lock().unwrap_or_else(|e| e.into_inner()).pop();
    match next {
        Some((status, body)) => (status, body.to_string()).into_response(),
        None => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "script exhausted".to_string(),
        )
            .into_response(),
    }
}

async fn spawn_scripted_upstream(behavior: ScriptedUpstream) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new()
                .route("/v1/chat/completions", post(scripted_chat))
                .route("/v1/responses", post(scripted_chat))
                .route("/v1/messages", post(scripted_chat))
                .layer(DefaultBodyLimit::disable())
                .with_state(behavior),
        )
        .await
        .unwrap();
    });
    format!("http://{addr}")
}

#[derive(Clone, Default)]
struct CapturingUpstream {
    subscription_bodies: Arc<std::sync::Mutex<Vec<Value>>>,
    fallback_calls: Arc<AtomicUsize>,
}

async fn capture_context_overflow(State(state): State<CapturingUpstream>, body: Bytes) -> Response {
    state
        .subscription_bodies
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .push(serde_json::from_slice(&body).expect("forwarded subscription body must be JSON"));
    (StatusCode::BAD_REQUEST, CONTEXT_OVERFLOW_400).into_response()
}

async fn serve_responses_fallback(State(state): State<CapturingUpstream>) -> Response {
    state.fallback_calls.fetch_add(1, Ordering::SeqCst);
    (
        StatusCode::OK,
        r#"{"id":"resp_ok","object":"response","created_at":1,"model":"upstream-model","status":"completed","output":[{"id":"msg_ok","type":"message","status":"completed","role":"assistant","content":[{"type":"output_text","text":"ok","annotations":[]}]}],"usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}"#,
    )
        .into_response()
}

async fn spawn_capturing_subscription_upstream(state: CapturingUpstream) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new()
                .route(
                    "/backend-api/codex/responses",
                    post(capture_context_overflow),
                )
                .route("/v1/responses", post(serve_responses_fallback))
                .layer(DefaultBodyLimit::disable())
                .with_state(state),
        )
        .await
        .unwrap();
    });
    format!("http://{addr}")
}

// ── Proxy fixtures ──

/// One binding: provider account + model entry (with optional declared
/// context window) + route entry at `priority`.
struct Binding<'a> {
    name: &'a str,
    endpoint: String,
    priority: u32,
    context_window: Option<u64>,
}

fn build_config(route_name: &str, bindings: &[Binding<'_>]) -> ModelWardenConfig {
    let mut route_entries = Vec::new();
    for binding in bindings {
        route_entries.push(json!({
            "provider_ref": binding.name,
            "priority": binding.priority,
        }));
    }
    let isolated_log_dir = mw_core::sensitive_file::private_test_tempdir()
        .expect("private context gate log dir")
        .keep();
    let mut config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "context-gate-test",
        "enabled": false,
        "api_key": "mw-secret",
        "route": {route_name: route_entries},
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
            "log_dir": isolated_log_dir.to_string_lossy(),
            "retention_days": 7
        },
    }))
    .unwrap();
    config.provider_accounts = bindings
        .iter()
        .map(|binding| {
            (
                binding.name.to_string(),
                serde_json::from_value(json!({
                    "api_key": "k",
                    "transports": {
                        "chat": {
                            "endpoint": binding.endpoint,
                            "format": "openai",
                            "auth_style": "bearer"
                        }
                    }
                }))
                .unwrap(),
            )
        })
        .collect();
    config.provider_models = bindings
        .iter()
        .map(|binding| {
            (
                binding.name.to_string(),
                serde_json::from_value(json!({
                    "account_ref": binding.name,
                    "transport_ref": "chat",
                    "model": "upstream-model",
                    "capabilities": {"input": {"text": true}, "output": {}},
                    "context_window": binding.context_window,
                }))
                .unwrap(),
            )
        })
        .collect();
    config
}

async fn spawn_proxy(config: ModelWardenConfig) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_router(Arc::new(RwLock::new(config)));
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{addr}")
}

fn chat_request(model: &str, content_chars: usize) -> Value {
    json!({
        "model": model,
        "messages": [{"role": "user", "content": "a".repeat(content_chars)}]
    })
}

fn chat_request_with_output(model: &str, content_chars: usize, output_tokens: u64) -> Value {
    let mut request = chat_request(model, content_chars);
    request["max_completion_tokens"] = json!(output_tokens);
    request
}

async fn post_chat(proxy_url: &str, body: &Value) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!("{proxy_url}/v1/chat/completions"))
        .header("Authorization", "Bearer mw-secret")
        .json(body)
        .send()
        .await
        .expect("proxy must respond")
}

#[derive(Clone, Copy, Debug)]
enum ClientProtocol {
    Chat,
    Responses,
    Messages,
}

impl ClientProtocol {
    fn label(self) -> &'static str {
        match self {
            Self::Chat => "chat",
            Self::Responses => "responses",
            Self::Messages => "messages",
        }
    }

    fn path(self) -> &'static str {
        match self {
            Self::Chat => "/v1/chat/completions",
            Self::Responses => "/v1/responses",
            Self::Messages => "/v1/messages",
        }
    }

    fn request_with_output(self, route: &str, output_tokens: u64) -> Value {
        match self {
            Self::Chat => json!({
                "model": route,
                "messages": [{"role": "user", "content": "hello"}],
                "max_completion_tokens": output_tokens
            }),
            Self::Responses => json!({
                "model": route,
                "input": "hello",
                "max_output_tokens": output_tokens
            }),
            Self::Messages => json!({
                "model": route,
                "messages": [{"role": "user", "content": "hello"}],
                "max_tokens": output_tokens
            }),
        }
    }

    fn malformed_body(self) -> &'static str {
        match self {
            Self::Chat => r#"{"model":"gate-test","max_completion_tokens":999,"messages":["#,
            Self::Responses => r#"{"model":"gate-test","max_output_tokens":999,"input":["#,
            Self::Messages => r#"{"model":"gate-test","max_tokens":999,"messages":["#,
        }
    }
}

async fn post_protocol(
    proxy_url: &str,
    protocol: ClientProtocol,
    body: &Value,
) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!("{proxy_url}{}", protocol.path()))
        .bearer_auth("mw-secret")
        .header("x-api-key", "mw-secret")
        .header("anthropic-version", "2023-06-01")
        .json(body)
        .send()
        .await
        .expect("proxy must respond")
}

async fn post_protocol_raw(
    proxy_url: &str,
    protocol: ClientProtocol,
    body: &str,
) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!("{proxy_url}{}", protocol.path()))
        .bearer_auth("mw-secret")
        .header("x-api-key", "mw-secret")
        .header("anthropic-version", "2023-06-01")
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .expect("proxy must respond")
}

async fn failover_records(proxy_url: &str) -> Vec<Value> {
    use sha2::Digest;

    let dashboard_bearer = format!("{:x}", sha2::Sha256::digest(b"mw-secret"));
    let response = reqwest::Client::new()
        .get(format!("{proxy_url}/admin/api/v1/failovers?limit=100"))
        .bearer_auth(dashboard_bearer)
        .send()
        .await
        .expect("failover API must respond");
    assert_eq!(response.status(), StatusCode::OK);
    response.json::<Value>().await.unwrap()["failovers"]
        .as_array()
        .cloned()
        .expect("failover API must return rows")
}

const INCIDENT_SIZED_TOOL_TEXT: usize = 3_100_000;
const SUBSCRIPTION_CHILD_MODE: &str = "MODELWARDEN_CONTEXT_GATE_SUBSCRIPTION_CHILD";
const SUBSCRIPTION_CREDENTIAL_REF: &str = "synthetic-context-gate-subscription";

fn subscription_config(endpoint: &str) -> ModelWardenConfig {
    let origin = endpoint
        .strip_suffix("/backend-api")
        .expect("subscription endpoint must end in /backend-api");
    serde_json::from_value(json!({
        "version": "context-gate-subscription-test",
        "enabled": false,
        "api_key": "mw-secret",
        "provider_security": {"chatgpt_trusted_proxy_origins": [origin]},
        "provider_accounts": {
            "subscription-account": {
                "auth": {
                    "type": "openai_oauth",
                    "credential_ref": SUBSCRIPTION_CREDENTIAL_REF
                },
                "transports": {
                    "responses": {
                        "endpoint": endpoint,
                        "format": "openai_responses",
                        "auth_style": "bearer"
                    }
                }
            },
            "fallback-account": {
                "api_key": "synthetic-fallback-key",
                "transports": {
                    "responses": {
                        "endpoint": origin,
                        "format": "openai_responses",
                        "auth_style": "bearer"
                    }
                }
            }
        },
        "provider_models": {
            "subscription-model": {
                "account_ref": "subscription-account",
                "transport_ref": "responses",
                "model": "subscription-upstream",
                "context_window": 256,
                "capabilities": {"input": {"text": true}, "output": {"text": true}}
            },
            "fallback-model": {
                "account_ref": "fallback-account",
                "transport_ref": "responses",
                "model": "fallback-upstream",
                "context_window": 1024,
                "capabilities": {"input": {"text": true}, "output": {"text": true}}
            }
        },
        "route": {
            "subscription-route": [
                {"provider_ref": "subscription-model", "priority": 1},
                {"provider_ref": "fallback-model", "priority": 2}
            ]
        },
        "judge": {"provider_chain": []},
        "upstream_retry": {"enabled": false},
        "audit": {
            "enabled": false,
            "log_dir": "/tmp/modelwarden-context-gate-subscription-test",
            "retention_days": 7
        },
    }))
    .expect("subscription context-gate config must deserialize")
}

async fn write_subscription_credential(store_dir: &Path) {
    mw_core::sensitive_file::create_private_directory(store_dir)
        .expect("subscription OAuth store should be private");
    let openai_dir = store_dir.join("openai");
    mw_core::sensitive_file::create_private_directory(&openai_dir)
        .expect("subscription OpenAI OAuth directory should be private");
    let path = store_dir
        .join("openai")
        .join(format!("{SUBSCRIPTION_CREDENTIAL_REF}.json"));
    save_openai_oauth_credential_to_path(
        &path,
        &OpenAiOAuthCredential {
            access_token: "synthetic-context-gate-access-token".into(),
            refresh_token: "synthetic-context-gate-refresh-token".into(),
            token_url: CHATGPT_TOKEN_URL.into(),
            client_id: CHATGPT_CLIENT_ID.into(),
            client_secret: String::new(),
            expires_at: Some(4_102_444_800),
            refreshed_at: None,
            token_type: "Bearer".into(),
            scopes: vec!["openid".into()],
            account_label: "synthetic context gate".into(),
            workspace_id: "synthetic-context-gate-account".into(),
            plan_type: "plus".into(),
            account_email: "synthetic@example.invalid".into(),
            account_is_fedramp: false,
        },
    )
    .await
    .expect("synthetic subscription credential must be written");
}

// ── W5.1: pre-flight gate ──

#[tokio::test]
async fn all_undersized_chain_is_gated_pre_flight_for_all_protocols() {
    for protocol in [
        ClientProtocol::Chat,
        ClientProtocol::Responses,
        ClientProtocol::Messages,
    ] {
        let label = protocol.label();
        let route = format!("gate-test-{label}");
        let upstream = ScriptedUpstream::new(vec![(StatusCode::OK, "{}")]);
        let endpoint = spawn_scripted_upstream(upstream.clone()).await;
        let mut config = build_config(
            &route,
            &[Binding {
                name: "small",
                endpoint,
                priority: 1,
                context_window: Some(256),
            }],
        );
        config.enabled = true;
        let proxy_url = spawn_proxy(config).await;

        let response = post_protocol(
            &proxy_url,
            protocol,
            &protocol.request_with_output(&route, 257),
        )
        .await;

        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{label}"
        );
        assert_eq!(
            response.headers().get("retry-after").unwrap(),
            "30",
            "{label}"
        );
        let body: Value = response.json().await.unwrap();
        assert!(
            body["error"]["message"]
                .as_str()
                .unwrap_or_default()
                .contains(
                    "every candidate context window is smaller than the required output reserve"
                ),
            "{label}: {body}"
        );
        if matches!(protocol, ClientProtocol::Messages) {
            assert_eq!(body["type"], "error", "{label}");
            assert_eq!(body["error"]["type"], "overloaded_error", "{label}");
        } else {
            assert_eq!(body["error"]["type"], "server_error", "{label}");
            assert_eq!(body["error"]["code"], "service_unavailable", "{label}");
        }
        assert_eq!(upstream.call_count(), 0, "{label}: no upstream call");
    }
}

#[tokio::test]
async fn chat_to_messages_bridge_default_hard_skips_with_zero_upstream_calls() {
    let upstream = ScriptedUpstream::new(vec![(StatusCode::OK, "{}")]);
    let endpoint = spawn_scripted_upstream(upstream.clone()).await;
    let mut config = build_config(
        "bridge-default-gate",
        &[Binding {
            name: "anthropic-small",
            endpoint,
            priority: 1,
            context_window: Some(4_095),
        }],
    );
    config
        .provider_accounts
        .get_mut("anthropic-small")
        .unwrap()
        .transports
        .get_mut("chat")
        .unwrap()
        .format = mw_core::types::ProviderFormat::Anthropic;
    let proxy_url = spawn_proxy(config).await;

    let response = post_chat(&proxy_url, &chat_request("bridge-default-gate", 2)).await;

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers().get("retry-after").unwrap(), "30");
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["error"]["type"], "server_error");
    assert_eq!(body["error"]["code"], "service_unavailable");
    assert_eq!(
        upstream.call_count(),
        0,
        "bridge default gates before dispatch"
    );

    let matching: Vec<_> = failover_records(&proxy_url)
        .await
        .into_iter()
        .filter(|row| row["binding_name"] == "anthropic-small")
        .filter(|row| row["outcome"]["skipped"]["reason"]["context_too_small"].is_object())
        .collect();
    assert_eq!(matching.len(), 1, "{matching:?}");
    let reason = &matching[0]["outcome"]["skipped"]["reason"]["context_too_small"];
    assert_eq!(reason["limit"], 4_095);
    assert_eq!(reason["output_reserve"], 4_096);
    assert_eq!(reason["basis"], "bridge_output_default");
    assert_eq!(matching[0]["followed_by"], "no_attempt");
}

#[tokio::test]
async fn matching_generic_and_native_controls_hard_skip_before_dispatch() {
    for (label, format, endpoint_suffix) in [
        (
            "ollama",
            mw_core::types::ProviderFormat::Ollama,
            "/api/chat",
        ),
        (
            "gemini",
            mw_core::types::ProviderFormat::Gemini,
            "/models/native:generateContent",
        ),
    ] {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let route = format!("matching-native-{label}-{unique}");
        let binding_name = format!("matching-native-binding-{label}-{unique}");
        let upstream = ScriptedUpstream::new(vec![(StatusCode::OK, "{}")]);
        let endpoint = format!(
            "{}{endpoint_suffix}",
            spawn_scripted_upstream(upstream.clone()).await
        );
        let mut config = build_config(
            &route,
            &[Binding {
                name: &binding_name,
                endpoint,
                priority: 1,
                context_window: Some(256),
            }],
        );
        config.enabled = true;
        config
            .provider_accounts
            .get_mut(&binding_name)
            .unwrap()
            .transports
            .get_mut("chat")
            .unwrap()
            .format = format;
        let proxy_url = spawn_proxy(config).await;
        let mut request = chat_request_with_output(&route, 2, 257);
        if label == "ollama" {
            request["options"] = json!({"num_predict": 257});
        } else {
            request["generationConfig"] = json!({"maxOutputTokens": 257});
        }

        let response = post_chat(&proxy_url, &request).await;

        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{label}"
        );
        assert_eq!(
            response.headers().get("retry-after").unwrap(),
            "30",
            "{label}"
        );
        assert_eq!(
            upstream.call_count(),
            0,
            "{label}: native upstream contacted"
        );
        let matching: Vec<_> = failover_records(&proxy_url)
            .await
            .into_iter()
            .filter(|row| row["binding_name"] == binding_name)
            .filter(|row| row["outcome"]["skipped"]["reason"]["context_too_small"].is_object())
            .collect();
        assert_eq!(matching.len(), 1, "{label}: {matching:?}");
        let reason = &matching[0]["outcome"]["skipped"]["reason"]["context_too_small"];
        assert_eq!(reason["output_reserve"], 257, "{label}");
        assert_eq!(reason["basis"], "explicit_output_reserve", "{label}");
        assert_eq!(matching[0]["followed_by"], "no_attempt", "{label}");
    }
}

#[tokio::test]
async fn unknown_context_never_gates_no_matter_how_large_the_request() {
    // A binding with NO declared context window is never gated: a huge
    // request still attempts it (unknown = no gate).
    let upstream = ScriptedUpstream::new(vec![(
        StatusCode::OK,
        r#"{"id":"ok","created":1,"model":"upstream-model","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}"#,
    )]);
    let endpoint = spawn_scripted_upstream(upstream.clone()).await;
    let config = build_config(
        "gate-test",
        &[Binding {
            name: "undeclared",
            endpoint,
            priority: 1,
            context_window: None,
        }],
    );
    let proxy_url = spawn_proxy(config).await;

    let response = post_chat(
        &proxy_url,
        &chat_request_with_output("gate-test", INCIDENT_SIZED_TOOL_TEXT, u64::MAX),
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(upstream.call_count(), 1);
}

async fn run_subscription_stripped_reservation_child(store_dir: &Path) {
    let upstream = CapturingUpstream::default();
    let base = spawn_capturing_subscription_upstream(upstream.clone()).await;
    let endpoint = format!("{base}/backend-api");
    write_subscription_credential(store_dir).await;
    let proxy_url = spawn_proxy(subscription_config(&endpoint)).await;

    for protocol in [
        ClientProtocol::Chat,
        ClientProtocol::Responses,
        ClientProtocol::Messages,
    ] {
        for _ in 0..2 {
            let response = post_protocol(
                &proxy_url,
                protocol,
                &protocol.request_with_output("subscription-route", 257),
            )
            .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{protocol:?}");
        }
    }

    let bodies = upstream
        .subscription_bodies
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    assert_eq!(
        bodies.len(),
        6,
        "the subscription binding receives every request"
    );
    for body in bodies.iter() {
        for field in ["max_output_tokens", "max_completion_tokens", "max_tokens"] {
            assert!(
                body.get(field).is_none(),
                "subscription transport must strip {field}: {body}"
            );
        }
    }
    assert_eq!(
        upstream.fallback_calls.load(Ordering::SeqCst),
        0,
        "the Free router keeps the first subscription binding"
    );
}

#[tokio::test]
async fn chatgpt_subscription_stripped_reservations_stay_eligible_for_all_protocols() {
    if std::env::var_os(SUBSCRIPTION_CHILD_MODE).is_some() {
        let store_dir = std::env::var_os("MODELWARDEN_OAUTH_STORE_DIR")
            .expect("isolated child must receive an OAuth store directory");
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            run_subscription_stripped_reservation_child(Path::new(&store_dir)),
        )
        .await
        .expect("subscription context-gate fixture must finish");
        return;
    }

    let store_dir = mw_core::sensitive_file::private_test_tempdir()
        .expect("temporary OAuth store should be created");
    let mut command =
        tokio::process::Command::new(std::env::current_exe().expect("test executable path"));
    command
        .args([
            "--exact",
            "chatgpt_subscription_stripped_reservations_stay_eligible_for_all_protocols",
            "--nocapture",
        ])
        .env(SUBSCRIPTION_CHILD_MODE, "run")
        .env("MODELWARDEN_OAUTH_STORE_DIR", store_dir.path())
        .kill_on_drop(true);
    let output = tokio::time::timeout(std::time::Duration::from_secs(45), command.output())
        .await
        .expect("isolated context-gate child must finish before the parent deadline")
        .expect("isolated context-gate child should run");
    assert!(
        output.status.success(),
        "isolated context-gate child failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn malformed_json_is_rejected_before_context_admission_for_all_protocols() {
    for protocol in [
        ClientProtocol::Chat,
        ClientProtocol::Responses,
        ClientProtocol::Messages,
    ] {
        let label = protocol.label();
        let upstream = ScriptedUpstream::new(vec![(StatusCode::OK, "{}")]);
        let endpoint = spawn_scripted_upstream(upstream.clone()).await;
        let config = build_config(
            "gate-test",
            &[Binding {
                name: "tiny",
                endpoint,
                priority: 1,
                context_window: Some(1),
            }],
        );
        let proxy_url = spawn_proxy(config).await;

        let response = post_protocol_raw(&proxy_url, protocol, protocol.malformed_body()).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{label}");
        let body: Value = response.json().await.unwrap();
        if matches!(protocol, ClientProtocol::Messages) {
            assert_eq!(body["type"], "error", "{label}");
            assert_eq!(body["error"]["type"], "invalid_request_error", "{label}");
        } else {
            assert_eq!(body["error"]["type"], "invalid_request_error", "{label}");
        }
        assert_eq!(upstream.call_count(), 0, "{label}");
    }
}

// ── W5.2: reactive 400 floor ──

const CONTEXT_OVERFLOW_400: &str = r#"{"error":{"message":"This model's maximum context length is 8192 tokens. However, your messages resulted in 12000 tokens.","type":"invalid_request_error","code":"context_length_exceeded"}}"#;

#[tokio::test]
async fn matching_context_400_without_later_binding_passes_through_for_all_protocols() {
    for protocol in [
        ClientProtocol::Chat,
        ClientProtocol::Responses,
        ClientProtocol::Messages,
    ] {
        let label = protocol.label();
        let route = format!("last-context-400-{label}");
        let overflow = ScriptedUpstream::new(vec![(StatusCode::BAD_REQUEST, CONTEXT_OVERFLOW_400)]);
        let endpoint = spawn_scripted_upstream(overflow.clone()).await;
        let config = build_config(
            &route,
            &[Binding {
                name: "only-binding",
                endpoint,
                priority: 1,
                context_window: None,
            }],
        );
        let proxy_url = spawn_proxy(config).await;

        let response = post_protocol(
            &proxy_url,
            protocol,
            &protocol.request_with_output(&route, 32),
        )
        .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{label}");
        let body: Value = response.json().await.unwrap();
        assert_eq!(
            body["error"]["message"],
            "This model's maximum context length is 8192 tokens. However, your messages resulted in 12000 tokens.",
            "{label}"
        );
        assert_eq!(overflow.call_count(), 1, "{label}");
    }
}

#[tokio::test]
async fn ambiguous_and_rate_limit_400s_pass_through_for_all_protocols() {
    // A 400 whose body matches no context-overflow signature keeps the
    // pre-floor behavior: forwarded verbatim to the client, no binding hop.
    for (case, message, body) in [
        (
            "unrelated-field",
            "Invalid parameter: temperature must be between 0 and 2",
            r#"{"error":{"message":"Invalid parameter: temperature must be between 0 and 2"}}"#,
        ),
        (
            "output-budget-validation",
            "max_tokens must be at most 4096",
            r#"{"error":{"message":"max_tokens must be at most 4096"}}"#,
        ),
        (
            "field-prefix-rate-limit",
            "max_tokens_per_minute must be at most 100000",
            r#"{"error":{"message":"max_tokens_per_minute must be at most 100000"}}"#,
        ),
        (
            "context-noun-rate-limit",
            "you exceeded the maximum number of prompt tokens per minute",
            r#"{"error":{"message":"you exceeded the maximum number of prompt tokens per minute"}}"#,
        ),
        (
            "ambiguous-context-length",
            "invalid context length parameter",
            r#"{"error":{"message":"invalid context length parameter"}}"#,
        ),
        (
            "structured-code-mentioned-in-prose",
            "unknown error code context_length_exceeded",
            r#"{"error":{"message":"unknown error code context_length_exceeded"}}"#,
        ),
        (
            "structured-code-escaped-in-prose",
            r#"unknown payload "code":"context_length_exceeded""#,
            r#"{"error":{"message":"unknown payload \"code\":\"context_length_exceeded\""}}"#,
        ),
        (
            "output-budget-context-length",
            "max_tokens exceeds the model context length",
            r#"{"error":{"message":"max_tokens exceeds the model context length"}}"#,
        ),
        (
            "generic-output-tokens-context-window",
            "maximum output tokens for this context window is 4096",
            r#"{"error":{"message":"maximum output tokens for this context window is 4096"}}"#,
        ),
        (
            "mixed-prompt-output-budget",
            "prompt is too long or max_tokens is invalid",
            r#"{"error":{"message":"prompt is too long or max_tokens is invalid"}}"#,
        ),
        (
            "mixed-prompt-usage-cap",
            "prompt_too_long: usage cap reached",
            r#"{"error":{"message":"prompt_too_long: usage cap reached"}}"#,
        ),
        (
            "mixed-prompt-usage-exceeded",
            "prompt_too_long: usage exceeded",
            r#"{"error":{"message":"prompt_too_long: usage exceeded"}}"#,
        ),
        (
            "mixed-prompt-spending-cap",
            "prompt_too_long: spending cap reached",
            r#"{"error":{"message":"prompt_too_long: spending cap reached"}}"#,
        ),
        (
            "mixed-prompt-spending-exceeded",
            "prompt_too_long: spending exceeded",
            r#"{"error":{"message":"prompt_too_long: spending exceeded"}}"#,
        ),
    ] {
        for protocol in [
            ClientProtocol::Chat,
            ClientProtocol::Responses,
            ClientProtocol::Messages,
        ] {
            let label = protocol.label();
            let route = format!("passthrough-{case}-{label}");
            let ambiguous = ScriptedUpstream::new(vec![(StatusCode::BAD_REQUEST, body)]);
            let ambiguous_endpoint = spawn_scripted_upstream(ambiguous.clone()).await;
            let good = ScriptedUpstream::new(vec![(StatusCode::OK, "{}")]);
            let good_endpoint = spawn_scripted_upstream(good.clone()).await;
            let config = build_config(
                &route,
                &[
                    Binding {
                        name: "ambiguous",
                        endpoint: ambiguous_endpoint,
                        priority: 1,
                        context_window: None,
                    },
                    Binding {
                        name: "good",
                        endpoint: good_endpoint,
                        priority: 2,
                        context_window: None,
                    },
                ],
            );
            let proxy_url = spawn_proxy(config).await;
            let request = protocol.request_with_output(&route, 32);

            let response = post_protocol(&proxy_url, protocol, &request).await;

            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{case}/{label}");
            let response_body: Value = response.json().await.unwrap();
            assert_eq!(response_body["error"]["message"], message, "{case}/{label}");
            assert_eq!(ambiguous.call_count(), 1, "{case}/{label}");
            assert_eq!(
                good.call_count(),
                0,
                "{case}/{label}: no binding hop for an ambiguous or rate-limit 400"
            );
        }
    }
}
