//! `POST /v1/messages/count_tokens` through the proxy: Anthropic's token
//! counter, proxied to the binding that serves the route now when it is
//! Anthropic (owner: "make anthropic work"; Reviewer
//! ), behind the same request DLP as Messages.
//!
//! The upstream is a local axum server that records what it received.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{OriginalUri, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use mw_core::audit::InMemoryAuditStore;
use mw_core::config::ModelWardenConfig;
use mw_proxy::server::{build_router, build_router_with_audit_store};
use serde_json::{Value, json};
use tokio::sync::RwLock;

/// One binding of the route: its name, the upstream base, its format and its
/// authentication style.
struct Binding {
    name: &'static str,
    endpoint: String,
    format: &'static str,
    auth_style: Option<&'static str>,
    /// The account's key. Absent means the account carries none.
    api_key: Option<&'static str>,
    /// The account's OAuth credential, when it carries one.
    oauth_credential_ref: Option<&'static str>,
}

impl Binding {
    fn anthropic(name: &'static str, upstream: &str) -> Self {
        Self {
            name,
            endpoint: upstream.to_owned(),
            format: "anthropic",
            auth_style: None,
            api_key: Some("provider-key"),
            oauth_credential_ref: None,
        }
    }

    /// A keyless Anthropic-compatible gateway: the binding sends no
    /// credential at all.
    fn anthropic_without_auth(name: &'static str, upstream: &str) -> Self {
        Self {
            name,
            endpoint: upstream.to_owned(),
            format: "anthropic",
            auth_style: Some("none"),
            api_key: Some("provider-key"),
            oauth_credential_ref: None,
        }
    }

    /// A binding whose account carries no key at all.
    fn anthropic_without_key(name: &'static str, upstream: &str) -> Self {
        Self {
            name,
            endpoint: upstream.to_owned(),
            format: "anthropic",
            auth_style: None,
            api_key: None,
            oauth_credential_ref: None,
        }
    }

    /// A binding whose account carries an OAuth credential the Anthropic
    /// format cannot use.
    fn anthropic_with_oauth(name: &'static str, upstream: &str) -> Self {
        Self {
            name,
            endpoint: upstream.to_owned(),
            format: "anthropic",
            auth_style: None,
            api_key: None,
            oauth_credential_ref: Some("oauth-credential"),
        }
    }

    fn openai(name: &'static str, upstream: &str) -> Self {
        Self {
            name,
            endpoint: upstream.to_owned(),
            format: "openai",
            auth_style: None,
            api_key: Some("provider-key"),
            oauth_credential_ref: None,
        }
    }
}

/// What the fake upstream received.
#[derive(Clone)]
struct Captured {
    path: String,
    headers: HeaderMap,
    body: Value,
}

#[derive(Clone)]
struct Upstream {
    requests: Arc<Mutex<Vec<Captured>>>,
    status: StatusCode,
    /// Answer the count with this many bytes instead of the count.
    reply_bytes: Option<usize>,
}

async fn upstream_handler(
    State(state): State<Upstream>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = uri.path().to_owned();
    if !path.contains("count_tokens") {
        // The proxy discovers the upstream's models at startup. Answer with a
        // list so the discovery succeeds and does not cool the binding down.
        return (
            StatusCode::OK,
            Json(json!({
                "data": [{"id": "upstream-model", "type": "model", "object": "model"}],
                "has_more": false
            })),
        )
            .into_response();
    }
    let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    state.requests.lock().unwrap().push(Captured {
        path,
        headers,
        body: parsed,
    });
    if let Some(size) = state.reply_bytes {
        return (state.status, "x".repeat(size)).into_response();
    }
    if state.status.is_success() {
        (state.status, Json(json!({"input_tokens": 42}))).into_response()
    } else {
        (
            state.status,
            Json(json!({
                "type": "error",
                "error": {
                    "type": "invalid_request_error",
                    "message": "the upstream refuses this body"
                }
            })),
        )
            .into_response()
    }
}

/// Start the fake upstream. It answers on every path, so a wrong upstream
/// path shows up as the recorded path.
async fn spawn_upstream(status: StatusCode) -> (String, Upstream) {
    spawn_upstream_replying(status, None).await
}

async fn spawn_upstream_replying(
    status: StatusCode,
    reply_bytes: Option<usize>,
) -> (String, Upstream) {
    let upstream = Upstream {
        requests: Arc::new(Mutex::new(Vec::new())),
        status,
        reply_bytes,
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = upstream.clone();
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new().fallback(upstream_handler).with_state(state),
        )
        .await
        .unwrap();
    });
    (format!("http://{addr}"), upstream)
}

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
        .expect("create private count-tokens test storage root");
    if configured_path != root {
        mw_core::sensitive_file::create_private_directory(configured_path)
            .expect("create private count-tokens test storage directory");
    }
    Some(PrivateTestStorage(PathBuf::from(root)))
}

/// One route `count-route` with the given bindings, in priority order.
fn build_config(bindings: &[Binding]) -> ModelWardenConfig {
    let route: Vec<Value> = bindings
        .iter()
        .enumerate()
        .map(|(index, binding)| json!({"provider_ref": binding.name, "priority": index + 1}))
        .collect();
    let storage_path = storage_root_path("modelwarden-count-tokens-test");
    let mut config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "count-tokens-test",
        "enabled": false,
        "api_key": "mw-secret",
        "route": {"count-route": route},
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
    config.provider_accounts = bindings
        .iter()
        .map(|binding| {
            let mut transport = json!({
                "endpoint": binding.endpoint,
                "format": binding.format,
            });
            if let Some(auth_style) = binding.auth_style {
                transport["auth_style"] = json!(auth_style);
            }
            let mut account = json!({
                "transports": {"chat": transport}
            });
            if let Some(api_key) = binding.api_key {
                account["api_key"] = json!(api_key);
            }
            if let Some(credential_ref) = binding.oauth_credential_ref {
                account["auth"] = json!({
                    "type": "openai_oauth",
                    "credential_ref": credential_ref
                });
            }
            (
                binding.name.to_string(),
                serde_json::from_value(account).unwrap(),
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
                    "model": "upstream-model"
                }))
                .unwrap(),
            )
        })
        .collect();
    config.upstream_retry.enabled = false;
    config
}

async fn spawn_proxy(config: ModelWardenConfig) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let storage = prepare_private_test_storage(&config.audit.log_dir, "modelwarden-count-tokens-");
    let router = build_router(Arc::new(RwLock::new(config)));
    tokio::spawn(async move {
        let _storage = storage;
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{addr}")
}

/// The client's request, as an Anthropic SDK client sends it.
fn count_tokens_request() -> Value {
    json!({
        "model": "count-route",
        "messages": [{"role": "user", "content": "how many tokens is this?"}],
        "system": "be brief",
        "max_tokens": 64,
        "stream": false,
        "temperature": 0.2
    })
}

async fn post_count_tokens(proxy: &str, api_key: &str, body: &Value) -> (StatusCode, Value) {
    let response = reqwest::Client::new()
        .post(format!("{proxy}/v1/messages/count_tokens"))
        .header("x-api-key", api_key)
        .header("anthropic-beta", "fine-grained-tool-streaming-2025-05-14")
        .json(body)
        .send()
        .await
        .expect("the proxy answers");
    let status = response.status();
    let parsed: Value = response.json().await.unwrap_or(Value::Null);
    (status, parsed)
}

#[tokio::test]
async fn count_tokens_reaches_the_anthropic_binding_and_answers_the_count() {
    let (upstream_url, upstream) = spawn_upstream(StatusCode::OK).await;
    let config = build_config(&[Binding::anthropic("anthropic-binding", &upstream_url)]);
    let proxy = spawn_proxy(config).await;

    let (status, body) = post_count_tokens(&proxy, "mw-secret", &count_tokens_request()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"input_tokens": 42}));

    let requests = upstream.requests.lock().unwrap();
    assert_eq!(requests.len(), 1, "the upstream was called once");
    let request = &requests[0];
    assert_eq!(request.path, "/v1/messages/count_tokens");
    // The binding's key, never the client's own.
    assert_eq!(
        request
            .headers
            .get("x-api-key")
            .and_then(|value| value.to_str().ok()),
        Some("provider-key")
    );
    assert_eq!(
        request
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok()),
        None,
        "the client's own credentials never go upstream"
    );
    // Anthropic's format headers, and the client's beta header.
    assert_eq!(
        request
            .headers
            .get("anthropic-version")
            .and_then(|value| value.to_str().ok()),
        Some("2023-06-01")
    );
    assert_eq!(
        request
            .headers
            .get("anthropic-beta")
            .and_then(|value| value.to_str().ok()),
        Some("fine-grained-tool-streaming-2025-05-14")
    );
    // The upstream model, and no field count_tokens rejects.
    assert_eq!(request.body["model"], "upstream-model");
    assert!(request.body.get("max_tokens").is_none());
    assert!(request.body.get("stream").is_none());
    assert!(request.body.get("temperature").is_none());
    // What the counter needs is kept.
    assert_eq!(
        request.body["messages"][0]["content"],
        "how many tokens is this?"
    );
    assert_eq!(request.body["system"], "be brief");
}

/// The prompt never goes to a fallback provider the route would not send the
/// request to now. Route `mini`'s shape: another provider first, Anthropic
/// behind it.
#[tokio::test]
async fn count_tokens_never_counts_at_an_anthropic_fallback() {
    let (upstream_url, upstream) = spawn_upstream(StatusCode::OK).await;
    let config = build_config(&[
        Binding::openai("openai-binding", &upstream_url),
        Binding::anthropic("anthropic-binding", &upstream_url),
    ]);
    let proxy = spawn_proxy(config).await;

    let (status, body) = post_count_tokens(&proxy, "mw-secret", &count_tokens_request()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["type"], "invalid_request_error");
    assert_eq!(
        body["error"]["message"],
        "token counting needs the binding serving route 'count-route' now to be an Anthropic binding"
    );
    assert!(
        upstream.requests.lock().unwrap().is_empty(),
        "the Anthropic fallback was never called"
    );
}

/// The Anthropic binding that serves the route now counts, whatever follows it.
#[tokio::test]
async fn count_tokens_counts_at_an_anthropic_first_binding() {
    let (upstream_url, upstream) = spawn_upstream(StatusCode::OK).await;
    let config = build_config(&[
        Binding::anthropic("anthropic-binding", &upstream_url),
        Binding::openai("openai-binding", &upstream_url),
    ]);
    let proxy = spawn_proxy(config).await;

    let (status, body) = post_count_tokens(&proxy, "mw-secret", &count_tokens_request()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"input_tokens": 42}));
    assert_eq!(upstream.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn count_tokens_without_an_anthropic_binding_is_a_bad_request() {
    let (upstream_url, upstream) = spawn_upstream(StatusCode::OK).await;
    let config = build_config(&[Binding::openai("openai-binding", &upstream_url)]);
    let proxy = spawn_proxy(config).await;

    let (status, body) = post_count_tokens(&proxy, "mw-secret", &count_tokens_request()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["type"], "error");
    assert_eq!(body["error"]["type"], "invalid_request_error");
    assert_eq!(
        body["error"]["message"],
        "token counting needs the binding serving route 'count-route' now to be an Anthropic binding"
    );
    assert!(
        upstream.requests.lock().unwrap().is_empty(),
        "the upstream was never called"
    );
}

#[tokio::test]
async fn count_tokens_with_a_bad_client_key_is_unauthorized() {
    let (upstream_url, upstream) = spawn_upstream(StatusCode::OK).await;
    let config = build_config(&[Binding::anthropic("anthropic-binding", &upstream_url)]);
    let proxy = spawn_proxy(config).await;

    let (status, _) = post_count_tokens(&proxy, "wrong-key", &count_tokens_request()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        upstream.requests.lock().unwrap().is_empty(),
        "the upstream was never called"
    );
}

#[tokio::test]
async fn count_tokens_passes_an_upstream_error_through() {
    let (upstream_url, upstream) = spawn_upstream(StatusCode::BAD_REQUEST).await;
    let config = build_config(&[Binding::anthropic("anthropic-binding", &upstream_url)]);
    let proxy = spawn_proxy(config).await;

    let (status, body) = post_count_tokens(&proxy, "mw-secret", &count_tokens_request()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["type"], "error");
    assert_eq!(body["error"]["type"], "invalid_request_error");
    assert_eq!(
        body["error"]["message"], "the upstream refuses this body",
        "the upstream's body is passed through unchanged"
    );
    assert_eq!(upstream.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn count_tokens_reaches_the_same_path_with_and_without_a_versioned_base() {
    let (upstream_url, upstream) = spawn_upstream(StatusCode::OK).await;
    for base in [upstream_url.clone(), format!("{upstream_url}/v1")] {
        let config = build_config(&[Binding::anthropic("anthropic-binding", &base)]);
        let proxy = spawn_proxy(config).await;
        let (status, body) = post_count_tokens(&proxy, "mw-secret", &count_tokens_request()).await;
        assert_eq!(status, StatusCode::OK, "base {base}");
        assert_eq!(body, json!({"input_tokens": 42}), "base {base}");
    }
    let requests = upstream.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    for request in requests.iter() {
        assert_eq!(request.path, "/v1/messages/count_tokens");
    }
}

#[tokio::test]
async fn count_tokens_without_auth_reaches_the_upstream_with_no_credential() {
    // A keyless Anthropic-compatible gateway: the binding sends no
    // credential at all, exactly as a forwarded Messages request would.
    let (upstream_url, upstream) = spawn_upstream(StatusCode::OK).await;
    let config = build_config(&[Binding::anthropic_without_auth(
        "keyless-binding",
        &upstream_url,
    )]);
    let proxy = spawn_proxy(config).await;

    let (status, body) = post_count_tokens(&proxy, "mw-secret", &count_tokens_request()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"input_tokens": 42}));

    let requests = upstream.requests.lock().unwrap();
    assert_eq!(requests.len(), 1, "the upstream was called once");
    let request = &requests[0];
    assert_eq!(request.path, "/v1/messages/count_tokens");
    assert!(
        request.headers.get("x-api-key").is_none(),
        "no key is sent for a binding with auth_style none: {:?}",
        request.headers
    );
    assert!(
        request.headers.get(header::AUTHORIZATION).is_none(),
        "no authorization is sent either: {:?}",
        request.headers
    );
    // The format's headers still apply.
    assert_eq!(
        request
            .headers
            .get("anthropic-version")
            .and_then(|value| value.to_str().ok()),
        Some("2023-06-01")
    );
}

#[tokio::test]
async fn count_tokens_without_a_key_reaches_the_upstream_with_no_credential() {
    // A binding whose account carries no key: an empty credential is not sent
    // either — the upstream sees no key at all.
    let (upstream_url, upstream) = spawn_upstream(StatusCode::OK).await;
    let config = build_config(&[Binding::anthropic_without_key(
        "keyless-binding",
        &upstream_url,
    )]);
    let proxy = spawn_proxy(config).await;

    let (status, body) = post_count_tokens(&proxy, "mw-secret", &count_tokens_request()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"input_tokens": 42}));

    let requests = upstream.requests.lock().unwrap();
    assert_eq!(requests.len(), 1, "the upstream was called once");
    let request = &requests[0];
    assert_eq!(request.path, "/v1/messages/count_tokens");
    assert!(
        request.headers.get("x-api-key").is_none(),
        "an empty key is not sent: {:?}",
        request.headers
    );
    assert!(
        request.headers.get(header::AUTHORIZATION).is_none(),
        "no authorization is sent either: {:?}",
        request.headers
    );
}

#[tokio::test]
async fn count_tokens_refuses_a_credential_the_binding_cannot_use() {
    // An OAuth credential on an Anthropic binding is refused before any call:
    // the upstream is never reached, and the client gets a 502.
    let (upstream_url, upstream) = spawn_upstream(StatusCode::OK).await;
    let config = build_config(&[Binding::anthropic_with_oauth(
        "oauth-binding",
        &upstream_url,
    )]);
    let proxy = spawn_proxy(config).await;

    let (status, body) = post_count_tokens(&proxy, "mw-secret", &count_tokens_request()).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(body["type"], "error");
    assert_eq!(body["error"]["type"], "api_error");
    assert!(
        upstream.requests.lock().unwrap().is_empty(),
        "the upstream was never called"
    );
}

/// A token count is a few bytes. A reply over the 1 MiB cap is refused with a
/// 502 in Anthropic's shape instead of being buffered and passed on; a reply
/// just under it still passes through.
#[tokio::test]
async fn count_tokens_refuses_an_oversized_upstream_reply() {
    let (upstream_url, upstream) =
        spawn_upstream_replying(StatusCode::OK, Some(2 * 1024 * 1024)).await;
    let config = build_config(&[Binding::anthropic("anthropic-binding", &upstream_url)]);
    let proxy = spawn_proxy(config).await;

    let (status, body) = post_count_tokens(&proxy, "mw-secret", &count_tokens_request()).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(body["type"], "error");
    assert_eq!(upstream.requests.lock().unwrap().len(), 1);

    let (upstream_url, _upstream) =
        spawn_upstream_replying(StatusCode::OK, Some(1024 * 1024 - 1)).await;
    let config = build_config(&[Binding::anthropic("anthropic-binding", &upstream_url)]);
    let proxy = spawn_proxy(config).await;
    let response = reqwest::Client::new()
        .post(format!("{proxy}/v1/messages/count_tokens"))
        .header("x-api-key", "mw-secret")
        .header("anthropic-version", "2023-06-01")
        .json(&count_tokens_request())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.bytes().await.unwrap().len(), 1024 * 1024 - 1);
}

/// An upstream that cannot be reached answers 502 without saying where the
/// upstream lives: the error goes through the same sanitiser as every
/// forwarded request, so neither the endpoint URL, its host nor its
/// port reaches the client.
#[tokio::test]
async fn count_tokens_transport_failure_does_not_echo_the_upstream_address() {
    // A port that was just free and is now closed: the connection is refused.
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let upstream_url = format!("http://127.0.0.1:{port}");
    let config = build_config(&[Binding::anthropic("anthropic-binding", &upstream_url)]);
    let proxy = spawn_proxy(config).await;

    let (status, body) = post_count_tokens(&proxy, "mw-secret", &count_tokens_request()).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let text = body.to_string();
    assert!(
        text.contains("upstream request failed"),
        "the transport failure path answered: {text}"
    );
    let port_text = format!(":{port}");
    for leaked in [
        upstream_url.as_str(),
        "127.0.0.1",
        port_text.as_str(),
        "/v1/messages/count_tokens",
    ] {
        assert!(!text.contains(leaked), "{leaked:?} leaked: {text}");
    }
}

// ── Request DLP ───────────────────────────────────

/// The safety pipeline on, with this DLP policy, and the proxy's audit store.
async fn spawn_dlp_proxy(upstream: &str, dlp: Value) -> (String, Arc<InMemoryAuditStore>) {
    let mut config = build_config(&[Binding::anthropic("anthropic-binding", upstream)]);
    config.enabled = true;
    config.dlp = serde_json::from_value(dlp).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let storage = prepare_private_test_storage(&config.audit.log_dir, "modelwarden-count-tokens-");
    let audit_store = Arc::new(InMemoryAuditStore::new(1_000));
    let router = build_router_with_audit_store(Arc::new(RwLock::new(config)), audit_store.clone());
    tokio::spawn(async move {
        let _storage = storage;
        axum::serve(listener, router).await.unwrap();
    });
    (format!("http://{addr}"), audit_store)
}

fn dlp_events(audit_store: &InMemoryAuditStore) -> Vec<mw_core::types::AuditEvent> {
    audit_store
        .get_events(0, 100)
        .into_iter()
        .filter(|event| event.decision_source == "dlp")
        .collect()
}

fn request_with(content: &str) -> Value {
    json!({
        "model": "count-route",
        "messages": [{"role": "user", "content": content}],
        "max_tokens": 64
    })
}

/// A secret Messages blocks is blocked on a count too, and the upstream is
/// never called; the audit row says it was a count.
#[tokio::test]
async fn count_tokens_blocks_a_secret_before_the_upstream() {
    let (upstream_url, upstream) = spawn_upstream(StatusCode::OK).await;
    let (proxy, audit_store) = spawn_dlp_proxy(&upstream_url, json!({"enabled": true})).await;

    let (status, body) = post_count_tokens(
        &proxy,
        "mw-secret",
        &request_with(concat!("use key AKIA", "IOSFODNN7EXAMPLE please")),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    // Messages' own DLP block, in Anthropic's error shape.
    assert_eq!(body["error"]["type"], "invalid_request_error");
    assert!(
        body["error"]["message"].as_str().is_some_and(
            |message| message.starts_with("ModelWarden DLP blocked the request: secret")
        ),
        "{body}"
    );
    assert!(
        upstream.requests.lock().unwrap().is_empty(),
        "a blocked prompt never reaches the upstream"
    );
    let events = dlp_events(&audit_store);
    assert_eq!(events.len(), 1, "one request-scoped DLP row");
    assert_eq!(events[0].dlp_verdict.as_deref(), Some("blocked"));
    assert_eq!(
        events[0].tool_args_redacted["endpoint"], "count_tokens",
        "the row says it was a count, not a model call"
    );
}

/// Community Edition supports `block`, `flag`, and `off` DLP actions; Pro
/// `redact` is projected fail-closed to `block` by `free_config::effective_config`,
/// and `flag` records a DLP audit event while allowing token counting.
#[tokio::test]
async fn count_tokens_flags_secret_and_downgrades_pro_redact_action_to_block() {
    let mut raw = ModelWardenConfig::default_valid();
    raw.dlp = serde_json::from_value::<mw_core::config::DlpConfig>(json!({
        "enabled": true,
        "actions": {"secrets": "redact", "prompt_injection": "redact", "pii": "redact"},
        "scan_tool_results": true
    }))
    .expect("portable DLP config parses");
    let effective = mw_proxy::free_config::effective_config(&raw);
    assert_eq!(
        effective.dlp.actions.secrets,
        mw_core::config::DlpAction::Block
    );
    assert_eq!(
        effective.dlp.actions.prompt_injection,
        mw_core::config::DlpAction::Flag
    );
    assert_eq!(effective.dlp.actions.pii, mw_core::config::DlpAction::Off);
    assert!(!effective.dlp.scan_tool_results);

    // End-to-end: a config asking for secrets=redact blocks fail-closed in CE.
    let (redact_upstream_url, redact_upstream) = spawn_upstream(StatusCode::OK).await;
    let (redact_proxy, _) = spawn_dlp_proxy(
        &redact_upstream_url,
        json!({"enabled": true, "actions": {"secrets": "redact"}}),
    )
    .await;
    let (redact_status, _) = post_count_tokens(
        &redact_proxy,
        "mw-secret",
        &request_with(concat!("use key AKIA", "IOSFODNN7EXAMPLE please")),
    )
    .await;
    assert_eq!(redact_status, StatusCode::BAD_REQUEST);
    assert!(redact_upstream.requests.lock().unwrap().is_empty());

    let (upstream_url, upstream) = spawn_upstream(StatusCode::OK).await;
    let (proxy, audit_store) = spawn_dlp_proxy(
        &upstream_url,
        json!({"enabled": true, "actions": {"secrets": "flag"}}),
    )
    .await;

    let (status, body) = post_count_tokens(
        &proxy,
        "mw-secret",
        &request_with("use key sk-abcdefghijklmnopqrstuvwx please"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(upstream.requests.lock().unwrap().len(), 1);
    let events = dlp_events(&audit_store);
    assert_eq!(events.len(), 1, "one request-scoped DLP flag row");
    assert_eq!(events[0].dlp_verdict.as_deref(), Some("flagged"));
}

/// With DLP off the body goes upstream unchanged.
#[tokio::test]
async fn count_tokens_with_dlp_off_sends_the_body_unchanged() {
    let (upstream_url, upstream) = spawn_upstream(StatusCode::OK).await;
    let (proxy, audit_store) = spawn_dlp_proxy(&upstream_url, json!({"enabled": false})).await;

    let (status, body) = post_count_tokens(
        &proxy,
        "mw-secret",
        &request_with(concat!("use key AKIA", "IOSFODNN7EXAMPLE please")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let requests = upstream.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].body["messages"][0]["content"],
        concat!("use key AKIA", "IOSFODNN7EXAMPLE please")
    );
    assert!(
        dlp_events(&audit_store).is_empty(),
        "no DLP row with DLP off"
    );
}
