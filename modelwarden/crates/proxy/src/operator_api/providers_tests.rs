use super::*;

use std::{
    future::{Future, poll_fn},
    path::Path,
    sync::Arc,
    task::Poll,
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request},
};
use mw_core::{
    config::{ProviderAccountConfig, ProviderModelConfig, ProviderTransportConfig},
    credentials::{DashboardAuthenticationConfig, SecretReference, hash_password},
    sensitive_file::{private_test_tempdir, write_sensitive_file_sync},
};
use serde_json::{Value, json};
use tokio::sync::RwLock;
use tower::ServiceExt;

use crate::{
    operator_auth::{OperatorAuthState, legacy_password_hash},
    provider_health_runtime::ProviderHealthRuntime,
};

const PROVIDERS: &str = "/admin/api/v1/providers";
const HEALTH: &str = "/admin/api/v1/providers/health";
const REFRESH: &str = "/admin/api/v1/providers/health/refresh";
const HOST: &str = "localhost:3758";
const PASSWORD: &str = "fixture-operator-password";
const ADMIN_BEARER: &str = "fixture-operator-bearer";
const CLIENT_KEY: &str = "fixture-client-key";

fn fixture(directory: &Path, mut config: ModelWardenConfig, monitored: bool) -> AppState {
    config.audit.log_dir = directory.join("audit").display().to_string();
    config.logging.folder = directory.join("logs").display().to_string();
    config.kill_switch.sentinel_path = directory.join("sentinel").display().to_string();
    let state = crate::server::config_write_state(
        Arc::new(RwLock::new(config)),
        directory.join("config.json"),
    );
    if monitored {
        let monitor = ProviderHealthRuntime::for_tests(&state, 0);
        assert!(state.provider_health_monitor.set(monitor).is_ok());
    }
    state
}

fn protected_config(directory: &Path) -> ModelWardenConfig {
    let bearer = directory.join("operator-bearer");
    write_sensitive_file_sync(&bearer, ADMIN_BEARER.as_bytes()).unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.api_key = CLIENT_KEY.into();
    config.dashboard.authentication = Some(DashboardAuthenticationConfig {
        version: 1,
        password_verifier: hash_password(PASSWORD).unwrap(),
        admin_bearer_ref: SecretReference::File { path: bearer },
        legacy_admin_bearer: false,
    });
    config
}

fn protected_router(state: AppState) -> Router {
    crate::operator_api::router(state, "127.0.0.1")
}

fn request(
    method: Method,
    path: &str,
    host: &str,
    bearer: Option<&str>,
    origin: Option<&str>,
) -> Request<Body> {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, host);
    if let Some(bearer) = bearer {
        request = request.header(header::AUTHORIZATION, format!("Bearer {bearer}"));
    }
    if let Some(origin) = origin {
        request = request.header(header::ORIGIN, origin);
    }
    request.body(Body::empty()).unwrap()
}

async fn session_request(
    state: &AppState,
    method: Method,
    path: &str,
    origin: Option<&str>,
) -> Request<Body> {
    let (cookie, csrf) = auth::test_login_session(state, PASSWORD).await.unwrap();
    let pair = cookie.split(';').next().unwrap();
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, HOST)
        .header(header::COOKIE, pair)
        .header(auth::CSRF_HEADER, csrf);
    if let Some(origin) = origin {
        request = request.header(header::ORIGIN, origin);
    }
    request.body(Body::empty()).unwrap()
}

async fn call(app: &Router, method: Method, path: &str, bearer: Option<&str>) -> Response {
    app.clone()
        .oneshot(request(method, path, HOST, bearer, None))
        .await
        .unwrap()
}

async fn json_body(response: Response) -> Value {
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn populate_providers(config: &mut ModelWardenConfig, directory: &Path) {
    config.cache.provider_ttl_sec = 71;
    config.cache.route_ttl_sec = 19;
    config.provider_accounts.insert(
        "private-account-marker".into(),
        ProviderAccountConfig {
            api_key_ref: Some(SecretReference::File {
                path: directory.join("missing-private-key-source"),
            }),
            transports: BTreeMap::from([(
                "private-transport-marker".into(),
                ProviderTransportConfig {
                    endpoint: "https://upstream.example.test/v1?api_key=private-query-marker"
                        .into(),
                    ..ProviderTransportConfig::default()
                },
            )]),
            ..ProviderAccountConfig::default()
        },
    );
    for provider_ref in ["catalog-fixture", "unassigned-fixture"] {
        config.provider_models.insert(
            provider_ref.into(),
            ProviderModelConfig {
                account_ref: "private-account-marker".into(),
                transport_ref: "private-transport-marker".into(),
                model: "catalog-model".into(),
                ..ProviderModelConfig::default()
            },
        );
    }
    config.route.insert(
        "catalog-route".into(),
        vec![ProviderConfig::reference("catalog-fixture", 7)],
    );
    config.route.insert(
        "inline-route".into(),
        vec![ProviderConfig {
            name: "inline-fixture".into(),
            endpoint: "https://alice:private-url-password@upstream.example.test/private-url-path"
                .into(),
            api_key: "private-api-key-marker".into(),
            model: "inline-model".into(),
            ..ProviderConfig::default()
        }],
    );
    config.route.insert(
        "oauth-route".into(),
        vec![ProviderConfig {
            name: "oauth-fixture".into(),
            endpoint: "https://upstream.example.test/v1".into(),
            model: "oauth-model".into(),
            auth: Some(ProviderAuthConfig::OpenAiOAuth {
                credential_ref: "private-oauth-reference".into(),
            }),
            ..ProviderConfig::default()
        }],
    );
}

#[tokio::test]
async fn provider_reads_keep_the_wire_shape_and_exclude_credential_and_catalog_details() {
    let directory = private_test_tempdir().unwrap();
    let mut config = protected_config(directory.path());
    populate_providers(&mut config, directory.path());
    let state = fixture(directory.path(), config, true);
    assert!(state.authentication.is_protected());
    let revision = state.provider_credentials.snapshot().revision().to_owned();
    let app = protected_router(state);

    let roster = call(&app, Method::GET, PROVIDERS, Some(ADMIN_BEARER)).await;
    assert_eq!(roster.status(), StatusCode::OK);
    assert_eq!(roster.headers()[header::CACHE_CONTROL], "no-store");
    let roster = json_body(roster).await;
    assert_eq!(
        roster,
        json!({
            "routes": [
                {"model": "catalog-route", "providers": [{
                    "name": "catalog-fixture", "format": "openai", "priority": 7,
                    "status": "configured", "auth": {"type": "api_key", "status": "unavailable"},
                    "chatgpt_subscription_mode": false
                }]},
                {"model": "inline-route", "providers": [{
                    "name": "inline-fixture", "format": "openai", "priority": 0,
                    "status": "configured", "auth": {"type": "api_key", "status": "configured"},
                    "chatgpt_subscription_mode": false
                }]},
                {"model": "oauth-route", "providers": [{
                    "name": "oauth-fixture", "format": "openai", "priority": 0,
                    "status": "configured", "auth": {"type": "openai_oauth", "status": "not_checked"},
                    "chatgpt_subscription_mode": false
                }]}
            ],
            "unassigned": [{
                "name": "unassigned-fixture", "format": "openai", "priority": 0,
                "status": "configured", "auth": {"type": "api_key", "status": "unavailable"},
                "chatgpt_subscription_mode": false
            }],
            "cache": {"provider_ttl_sec": 71, "route_ttl_sec": 19}
        })
    );

    let health = call(&app, Method::GET, HEALTH, Some(ADMIN_BEARER)).await;
    assert_eq!(health.status(), StatusCode::OK);
    assert_eq!(health.headers()[header::CACHE_CONTROL], "no-store");
    let health = json_body(health).await;
    let rows = health.as_array().unwrap();
    assert_eq!(rows.len(), 4);
    let inline = rows
        .iter()
        .find(|row| row["name"] == "inline-fixture")
        .unwrap();
    assert_eq!(
        inline,
        &json!({
            "identity": {"kind": "inline", "route_name": "inline-route", "index": 0},
            "provider_revision": revision, "name": "inline-fixture", "format": "openai",
            "auth_style": "format_default", "model": "inline-model", "status": "not_checked",
            "latency_ms": 0, "stale": false, "generation": 0
        })
    );
    let catalog = rows
        .iter()
        .find(|row| row["name"] == "catalog-fixture")
        .unwrap();
    assert_eq!(
        catalog["identity"],
        json!({"kind": "catalog", "provider_ref": "catalog-fixture"})
    );
    assert_eq!(catalog["provider_revision"], revision);
    for row in rows {
        for key in [
            "account_ref",
            "transport_ref",
            "endpoint",
            "detail",
            "credential_ref",
        ] {
            assert!(row.get(key).is_none(), "{key} must stay private");
        }
    }

    let rendered = [roster.to_string(), health.to_string()].join("\n");
    for marker in [
        "private-account-marker",
        "private-transport-marker",
        "missing-private-key-source",
        "private-query-marker",
        "private-url-password",
        "private-url-path",
        "private-api-key-marker",
        "private-oauth-reference",
    ] {
        assert!(!rendered.contains(marker), "{marker} leaked");
    }
    let credentials = "/admin/api/v1/providers/oauth/openai/credentials";
    assert_eq!(
        call(&app, Method::GET, credentials, Some(ADMIN_BEARER))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn routes_share_operator_auth_host_origin_and_one_refresh_generation() {
    let directory = private_test_tempdir().unwrap();
    let state = fixture(directory.path(), protected_config(directory.path()), true);
    let app = protected_router(state.clone());
    for (method, path) in [
        (Method::GET, PROVIDERS),
        (Method::GET, HEALTH),
        (Method::POST, REFRESH),
    ] {
        let missing = call(&app, method.clone(), path, None).await;
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
        let client = call(&app, method.clone(), path, Some(CLIENT_KEY)).await;
        assert_eq!(client.status(), StatusCode::UNAUTHORIZED);
        let wrong_host = app
            .clone()
            .oneshot(request(
                method,
                path,
                "other.example.test",
                Some(ADMIN_BEARER),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(wrong_host.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            json_body(wrong_host).await["error"],
            "operator_host_rejected"
        );
    }

    let wrong_origin = app
        .clone()
        .oneshot(request(
            Method::POST,
            REFRESH,
            HOST,
            Some(ADMIN_BEARER),
            Some("http://localhost:3759"),
        ))
        .await
        .unwrap();
    assert_eq!(wrong_origin.status(), StatusCode::FORBIDDEN);
    assert_eq!(json_body(wrong_origin).await["error"], "csrf_rejected");
    let wrong_method = call(&app, Method::GET, REFRESH, Some(ADMIN_BEARER)).await;
    assert_eq!(wrong_method.status(), StatusCode::METHOD_NOT_ALLOWED);

    // H165-02: agent-readable Bearer cannot trigger provider health refresh.
    let bearer_refused = call(&app, Method::POST, REFRESH, Some(ADMIN_BEARER)).await;
    assert_eq!(bearer_refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(bearer_refused).await["error"],
        auth::OPERATOR_SESSION_REQUIRED_CODE
    );

    // Interactive operator session with X-MW-CSRF triggers refresh.
    let (cookie, csrf) = auth::test_login_session(&state, PASSWORD).await.unwrap();
    let pair = cookie.split(';').next().unwrap();
    for generation in [1, 2] {
        let req = Request::builder()
            .method(Method::POST)
            .uri(REFRESH)
            .header(header::HOST, HOST)
            .header(header::COOKIE, pair)
            .header(auth::CSRF_HEADER, &csrf)
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            json_body(response).await,
            json!({"generation": generation, "status": "checking"})
        );
    }
}

#[tokio::test]
async fn legacy_client_key_fallback_reads_but_cannot_refresh() {
    let directory = private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.api_key = CLIENT_KEY.into();
    let digest = legacy_password_hash(&config).unwrap();
    let app = protected_router(fixture(directory.path(), config, true));

    let roster = call(&app, Method::GET, PROVIDERS, Some(&digest)).await;
    assert_eq!(roster.status(), StatusCode::OK);
    let refresh = call(&app, Method::POST, REFRESH, Some(&digest)).await;
    assert_eq!(refresh.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(refresh).await["error"],
        "operator_password_required"
    );
}

#[tokio::test]
async fn refresh_revalidates_the_original_grant_after_waiting_for_the_writer() {
    let directory = private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.dashboard.password = PASSWORD.into();
    let first = legacy_password_hash(&config).unwrap();
    let state = fixture(directory.path(), config.clone(), true);
    let app = protected_router(state.clone());
    let req = session_request(&state, Method::POST, REFRESH, None).await;
    let writer = state.config_write_lock.lock_owned().await;
    let mut queued = Box::pin(app.clone().oneshot(req));
    let blocked =
        poll_fn(|context| Poll::Ready(matches!(queued.as_mut().poll(context), Poll::Pending)))
            .await;
    assert!(
        blocked,
        "the routed refresh must wait for the existing writer"
    );

    config.dashboard.password = "rotated-fixture-password".into();
    let rotated = legacy_password_hash(&config).unwrap();
    state
        .authentication
        .apply(OperatorAuthState::prepare_legacy(Some(rotated)));
    state
        .authentication
        .apply(OperatorAuthState::prepare_legacy(Some(first.clone())));
    drop(writer);

    let rejected = queued.await.unwrap();
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        json_body(rejected).await["error"],
        "authentication_required"
    );
    let fresh_req = session_request(&state, Method::POST, REFRESH, None).await;
    let new_request = app.clone().oneshot(fresh_req).await.unwrap();
    assert_eq!(new_request.status(), StatusCode::ACCEPTED);
    assert_eq!(
        json_body(new_request).await,
        json!({"generation": 1, "status": "checking"})
    );
}

#[tokio::test]
async fn unavailable_monitor_returns_a_bounded_failure() {
    let directory = private_test_tempdir().unwrap();
    let state = fixture(directory.path(), protected_config(directory.path()), false);
    let app = protected_router(state.clone());
    for (method, path) in [(Method::GET, PROVIDERS), (Method::GET, HEALTH)] {
        let response = call(&app, method, path, Some(ADMIN_BEARER)).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            json_body(response).await,
            json!({
                "code": "provider_health_unavailable",
                "error": "Provider health monitoring is unavailable."
            })
        );
    }
    let response = app
        .clone()
        .oneshot(session_request(&state, Method::POST, REFRESH, None).await)
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        json_body(response).await,
        json!({
            "code": "provider_health_unavailable",
            "error": "Provider health monitoring is unavailable."
        })
    );
}

#[tokio::test]
async fn exhausted_refresh_generation_keeps_the_existing_error() {
    let directory = private_test_tempdir().unwrap();
    let state = fixture(directory.path(), protected_config(directory.path()), false);
    let monitor = ProviderHealthRuntime::for_tests(&state, u64::MAX);
    assert!(state.provider_health_monitor.set(monitor).is_ok());
    let app = protected_router(state.clone());

    let response = app
        .clone()
        .oneshot(session_request(&state, Method::POST, REFRESH, None).await)
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        json_body(response).await,
        json!({
            "code": "health_generation_exhausted",
            "error": "Provider health refresh generation is exhausted."
        })
    );
}
