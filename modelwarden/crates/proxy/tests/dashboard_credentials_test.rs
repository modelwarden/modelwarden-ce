//! Runtime acceptance for operator authentication and startup refusal.
//!
//! All credentials and listeners are synthetic and local to each test.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use axum::{
    Json, Router,
    http::{HeaderMap, StatusCode, header},
    response::IntoResponse,
    routing::post,
};
use mw_core::{
    config::{ModelWardenConfig, ProviderConfig},
    credentials::{DashboardAuthenticationConfig, SecretReference, hash_password},
    observability::{ErrorCategory, ErrorReport, ErrorSeverity, ErrorStore},
    types::ProviderFormat,
};
use mw_proxy::server::{RouterBuildResult, build_router_with_config_path_and_kill_switch};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::sync::RwLock;

const PROTECTED_PASSWORD: &str = "synthetic protected dashboard password";
const INITIAL_ADMIN_BEARER: &str = "synthetic-explicit-admin-bearer-a";
const PROXY_CLIENT_KEY: &str = "synthetic-v1-client-key";
const PROVIDER_KEY: &str = "synthetic-upstream-provider-key";
const MODEL: &str = "credential-runtime-model";

struct ServerTask(tokio::task::JoinHandle<()>);

impl Drop for ServerTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Clone, Debug)]
struct UpstreamReceipt {
    authorization: Option<String>,
    model: Option<String>,
}

#[derive(Clone, Default)]
struct UpstreamState {
    receipts: Arc<Mutex<Vec<UpstreamReceipt>>>,
}

async fn upstream_chat_with_state(
    axum::extract::State(state): axum::extract::State<UpstreamState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    state
        .receipts
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .push(UpstreamReceipt {
            authorization: headers
                .get(header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned),
            model: body.get("model").and_then(Value::as_str).map(str::to_owned),
        });
    Json(json!({
        "id": "chatcmpl-dashboard-credentials",
        "object": "chat.completion",
        "created": 1,
        "model": MODEL,
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": "credential routing ok"},
            "finish_reason": "stop"
        }],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
    }))
}

async fn spawn_upstream() -> (String, UpstreamState, ServerTask) {
    let state = UpstreamState::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route("/v1/chat/completions", post(upstream_chat_with_state))
        .with_state(state.clone());
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (address, state, ServerTask(task))
}

async fn spawn_proxy(result: RouterBuildResult) -> (String, ServerTask) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, result.router).await.unwrap() });
    (address, ServerTask(task))
}

fn write_secret(path: &Path, value: &str) {
    std::fs::write(path, value).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn base_config(directory: &TempDir) -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.audit.enabled = false;
    config.audit.log_dir = directory.path().join("audit").display().to_string();
    config.logging.folder = directory.path().join("logs").display().to_string();
    config.cache.route_ttl_sec = 0;
    config.cache.provider_ttl_sec = 0;
    config.api_key = PROXY_CLIENT_KEY.into();
    config
}

fn protected_config(
    directory: &TempDir,
    bearer_path: PathBuf,
    upstream: Option<&str>,
) -> ModelWardenConfig {
    let mut config = base_config(directory);
    config.dashboard.authentication = Some(DashboardAuthenticationConfig {
        version: 1,
        password_verifier: hash_password(PROTECTED_PASSWORD).unwrap(),
        admin_bearer_ref: SecretReference::File { path: bearer_path },
        legacy_admin_bearer: false,
    });
    if let Some(upstream) = upstream {
        config.enabled = false;
        config.route.insert(
            MODEL.into(),
            vec![ProviderConfig {
                name: "credential-upstream".into(),
                endpoint: upstream.into(),
                api_key: PROVIDER_KEY.into(),
                format: ProviderFormat::OpenAI,
                priority: 1,
                model: MODEL.into(),
                ..ProviderConfig::default()
            }],
        );
    }
    config
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

async fn login(base: &str, password: &str) -> (StatusCode, Option<String>, String) {
    let response = client()
        .post(format!("{base}/admin/login"))
        .form(&[("password", password)])
        .send()
        .await
        .unwrap();
    let status = response.status();
    let cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let body = response.text().await.unwrap();
    (status, cookie, body)
}

fn cookie_pair(set_cookie: &str) -> &str {
    set_cookie.split(';').next().unwrap()
}

fn reports_with_fingerprint(store: &Arc<Mutex<ErrorStore>>, fingerprint: &str) -> Vec<ErrorReport> {
    store
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .all(0, usize::MAX)
        .into_iter()
        .filter(|report| report.fingerprint.as_deref() == Some(fingerprint))
        .cloned()
        .collect()
}

async fn raw_admin_status(base: &str, bearer: &str) -> StatusCode {
    client()
        .get(format!("{base}/admin/api/v1/failovers?limit=1"))
        .bearer_auth(bearer)
        .send()
        .await
        .unwrap()
        .status()
}

async fn native_operator_read(
    base: &str,
    cookie: Option<&str>,
    bearer: Option<&str>,
) -> reqwest::Response {
    let mut request = client().get(format!("{base}/admin/json_api/killswitch/status"));
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie_pair(cookie));
    }
    if let Some(bearer) = bearer {
        request = request.bearer_auth(bearer);
    }
    request.send().await.unwrap()
}

async fn assert_native_operator_rejected(base: &str, cookie: Option<&str>, bearer: Option<&str>) {
    let response = native_operator_read(base, cookie, bearer).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["error"], "session_expired");
}

#[tokio::test]
async fn protected_runtime_separates_login_admin_bearer_and_v1_client_key() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let bearer_path = directory.path().join("admin-bearer");
    write_secret(&bearer_path, INITIAL_ADMIN_BEARER);
    let (upstream_url, upstream, _upstream_task) = spawn_upstream().await;
    let config = protected_config(&directory, bearer_path, Some(&upstream_url));
    let verifier = config
        .dashboard
        .authentication
        .as_ref()
        .unwrap()
        .password_verifier
        .clone();
    let config_path = directory.path().join("config.json");
    mw_core::sensitive_file::write_sensitive_file_sync(
        &config_path,
        &serde_json::to_vec_pretty(&config).unwrap(),
    )
    .unwrap();
    let built =
        build_router_with_config_path_and_kill_switch(Arc::new(RwLock::new(config)), config_path);
    assert!(built.operator_auth_ready);
    let (base, _proxy_task) = spawn_proxy(built).await;

    let (wrong_status, wrong_cookie, _) = login(&base, "wrong password").await;
    assert_eq!(wrong_status, StatusCode::UNAUTHORIZED);
    assert!(wrong_cookie.is_none());
    let (login_status, cookie, login_body) = login(&base, PROTECTED_PASSWORD).await;
    assert_eq!(login_status, StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<Value>(&login_body).unwrap(),
        json!({"ok": true})
    );
    let cookie = cookie.unwrap();
    assert!(cookie.starts_with("mw_session=v2."));
    assert_eq!(
        native_operator_read(&base, Some(&cookie), None)
            .await
            .status(),
        StatusCode::OK
    );

    for rejected in [PROTECTED_PASSWORD, verifier.as_str(), PROXY_CLIENT_KEY] {
        assert_native_operator_rejected(&base, None, Some(rejected)).await;
        assert_eq!(
            raw_admin_status(&base, rejected).await,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        native_operator_read(&base, None, Some(INITIAL_ADMIN_BEARER))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        raw_admin_status(&base, INITIAL_ADMIN_BEARER).await,
        StatusCode::OK
    );

    let rejected = client()
        .post(format!("{base}/v1/chat/completions"))
        .bearer_auth(INITIAL_ADMIN_BEARER)
        .json(&json!({"model": MODEL, "messages": [{"role": "user", "content": "test"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
    assert!(upstream.receipts.lock().unwrap().is_empty());

    let accepted = client()
        .post(format!("{base}/v1/chat/completions"))
        .bearer_auth(PROXY_CLIENT_KEY)
        .json(&json!({"model": MODEL, "messages": [{"role": "user", "content": "test"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(accepted.status(), StatusCode::OK);
    let receipts = upstream
        .receipts
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    assert_eq!(receipts.len(), 1);
    assert_eq!(
        receipts[0].authorization.as_deref(),
        Some("Bearer synthetic-upstream-provider-key")
    );
    assert_eq!(receipts[0].model.as_deref(), Some(MODEL));
}

#[tokio::test]
async fn unavailable_protected_reference_locks_startup_without_legacy_fallback() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let missing = directory.path().join("missing-admin-bearer");
    let config = protected_config(&directory, missing, None);
    let legacy_fallback = format!("{:x}", Sha256::digest(PROXY_CLIENT_KEY.as_bytes()));
    let config_path = directory.path().join("config.json");
    mw_core::sensitive_file::write_sensitive_file_sync(
        &config_path,
        &serde_json::to_vec_pretty(&config).unwrap(),
    )
    .unwrap();
    let built =
        build_router_with_config_path_and_kill_switch(Arc::new(RwLock::new(config)), config_path);
    assert!(!built.operator_auth_ready);
    let startup_reports = reports_with_fingerprint(&built.error_store, "dashboard_auth:startup");
    assert_eq!(startup_reports.len(), 1);
    assert_eq!(startup_reports[0].category, ErrorCategory::ConfigError);
    assert_eq!(startup_reports[0].severity, ErrorSeverity::Error);
    assert_eq!(
        startup_reports[0].metadata.as_ref(),
        Some(&json!({
            "component": "dashboard_auth",
            "classification": "credential_source_unavailable",
            "terminal": true,
        }))
    );
    let safe_startup_report = serde_json::to_string(&startup_reports[0]).unwrap();
    assert!(!safe_startup_report.contains(PROTECTED_PASSWORD));
    assert!(!safe_startup_report.contains("missing-admin-bearer"));
    let (base, _proxy_task) = spawn_proxy(built).await;

    assert_eq!(
        login(&base, PROTECTED_PASSWORD).await.0,
        StatusCode::UNAUTHORIZED
    );
    for rejected in [PROXY_CLIENT_KEY, legacy_fallback.as_str()] {
        assert_native_operator_rejected(&base, None, Some(rejected)).await;
        assert_eq!(
            raw_admin_status(&base, rejected).await,
            StatusCode::UNAUTHORIZED
        );
    }
}
