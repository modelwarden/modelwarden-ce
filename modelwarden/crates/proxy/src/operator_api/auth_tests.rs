use super::*;
use crate::operator_auth::{
    AuthVia, OperatorAuthState, legacy_password_hash, secure_session_cookie,
};
use axum::http::HeaderValue;
use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    middleware,
    routing::{get, put},
};
use mw_core::{
    config::ModelWardenConfig,
    credentials::{DashboardAuthenticationConfig, SecretReference, hash_password},
    sensitive_file::{private_test_tempdir, write_sensitive_file_sync},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Notify, RwLock};
use tower::ServiceExt;

const PASSWORD: &str = "fixture-operator-password";
const ADMIN_BEARER: &str = "fixture-operator-token";
const CLIENT_KEY: &str = "fixture-proxy-client-key";
const LOGIN: &str = "/admin/login";
const LOGOUT: &str = "/admin/logout";
const AUDIT: &str = "/admin/api/v1/audit";
const REFRESH: &str = "/admin/api/v1/providers/health/refresh";
const EFFECTIVE_HOST: &str = "127.0.0.1";

fn operator_router(state: AppState) -> Router {
    crate::operator_api::router(state, EFFECTIVE_HOST)
}

fn fixture(directory: &std::path::Path, mut config: ModelWardenConfig) -> AppState {
    config.audit.log_dir = directory.join("audit").display().to_string();
    config.logging.folder = directory.join("logs").display().to_string();
    config.kill_switch.sentinel_path = directory.join("sentinel").display().to_string();
    crate::server::config_write_state(Arc::new(RwLock::new(config)), directory.join("config.json"))
}

fn protected_fixture(directory: &std::path::Path) -> AppState {
    let path = directory.join("operator-bearer");
    write_sensitive_file_sync(&path, ADMIN_BEARER.as_bytes()).unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.api_key = CLIENT_KEY.into();
    config.dashboard.authentication = Some(DashboardAuthenticationConfig {
        version: 1,
        password_verifier: hash_password(PASSWORD).unwrap(),
        admin_bearer_ref: SecretReference::File { path },
        legacy_admin_bearer: false,
    });
    let state = fixture(directory, config);
    assert!(state.authentication.is_protected());
    state
}

fn install_dormant_provider_monitor(state: &AppState) {
    let monitor = crate::provider_health_runtime::ProviderHealthRuntime::for_tests(state, 0);
    assert!(state.provider_health_monitor.set(monitor).is_ok());
}

async fn call(
    app: &Router,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: impl Into<Body>,
) -> Response {
    let mut request = Request::builder().method(method).uri(path);
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("host"))
    {
        request = request.header(header::HOST, "localhost:3758");
    }
    for &(name, value) in headers {
        request = request.header(name, value);
    }
    app.clone()
        .oneshot(request.body(body.into()).unwrap())
        .await
        .unwrap()
}

async fn json_body(response: Response) -> Value {
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    assert!(response.headers().get(header::LOCATION).is_none());
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn session_cookie(response: &Response) -> String {
    let cookies = response.headers().get_all(header::SET_COOKIE);
    assert_eq!(cookies.iter().count(), 1);
    cookies.iter().next().unwrap().to_str().unwrap().into()
}

fn cookie_pair(set_cookie: &str) -> &str {
    set_cookie.split(';').next().unwrap()
}

async fn assert_expired(response: Response) {
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(response.headers()["x-mw-session-expired"], "1");
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert!(response.headers().get("hx-redirect").is_none());
    let body = json_body(response).await;
    assert_eq!(body["error"], SESSION_EXPIRED_CODE);
}

#[tokio::test]
async fn protected_login_json_and_form_keep_cookie_and_post_logout_revokes_session() {
    let directory = private_test_tempdir().unwrap();
    let state = protected_fixture(directory.path());
    let auth = state.authentication.clone();
    let app = operator_router(state);
    for (content_type, body) in [
        (
            "application/json",
            json!({"password": PASSWORD}).to_string(),
        ),
        // Existing programmatic form clients can still sign in. The old page
        // destination is ignored and cannot select a redirect.
        (
            "application/x-www-form-urlencoded",
            format!("password={PASSWORD}&next=%2F%2Fother.example.test"),
        ),
    ] {
        let response = call(
            &app,
            Method::POST,
            LOGIN,
            &[("content-type", content_type)],
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert!(response.headers()[header::SET_COOKIE].is_sensitive());
        let csrf = response.headers()[CSRF_HEADER].to_str().unwrap().to_owned();
        assert!(!csrf.is_empty());
        assert!(response.headers()[CSRF_HEADER].is_sensitive());
        let cookie = session_cookie(&response);
        assert!(cookie.starts_with("mw_session=v2."));
        assert!(cookie.contains("; HttpOnly"));
        assert!(cookie.contains("; SameSite=Strict"));
        assert!(cookie.contains("; Path=/admin"));
        assert!(!cookie.contains("; Secure"));
        assert_eq!(json_body(response).await, json!({"ok": true}));
        let signed_in = [("cookie", cookie_pair(&cookie))];
        assert_eq!(
            call(&app, Method::GET, AUDIT, &signed_in, Body::empty())
                .await
                .status(),
            StatusCode::OK
        );
        // GET /admin/logout is rejected (H228-03: logout CSRF eliminated).
        assert_eq!(
            call(&app, Method::GET, LOGOUT, &signed_in, Body::empty())
                .await
                .status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
        // POST /admin/logout without X-MW-CSRF is rejected.
        assert_eq!(
            call(&app, Method::POST, LOGOUT, &signed_in, Body::empty())
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        let generation = auth.generation();
        let logout = call(
            &app,
            Method::POST,
            LOGOUT,
            &[
                ("cookie", cookie_pair(&cookie)),
                (CSRF_HEADER, csrf.as_str()),
            ],
            Body::empty(),
        )
        .await;
        assert_eq!(logout.status(), StatusCode::OK);
        assert_eq!(logout.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            session_cookie(&logout),
            "mw_session=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/admin"
        );
        assert_eq!(json_body(logout).await, json!({"ok": true}));
        assert_eq!(auth.generation(), generation);
        // H228-03: reusing the revoked cookie immediately fails server-side!
        assert_expired(call(&app, Method::GET, AUDIT, &signed_in, Body::empty()).await).await;
        assert_expired(call(&app, Method::GET, AUDIT, &[], Body::empty()).await).await;
    }
    assert_expired(call(&app, Method::POST, LOGOUT, &[], Body::empty()).await).await;
    assert_eq!(
        call(&app, Method::GET, LOGIN, &[], Body::empty())
            .await
            .status(),
        StatusCode::METHOD_NOT_ALLOWED
    );
    let bearer = format!("Bearer {ADMIN_BEARER}");
    assert_eq!(
        call(
            &app,
            Method::POST,
            LOGOUT,
            &[("authorization", &bearer)],
            Body::empty()
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn failed_login_never_sets_cookie_or_returns_password_details() {
    let directory = private_test_tempdir().unwrap();
    let app = operator_router(protected_fixture(directory.path()));
    for (content_type, body, status, code) in [
        (
            "application/json",
            r#"{"password":"sensitive-wrong"}"#,
            StatusCode::UNAUTHORIZED,
            "invalid_password",
        ),
        (
            "application/json",
            "{",
            StatusCode::BAD_REQUEST,
            "invalid_login_request",
        ),
        (
            "application/json",
            r#"{"password":0}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_login_request",
        ),
        (
            "text/plain",
            "sensitive-wrong",
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "invalid_login_request",
        ),
    ] {
        let response = call(
            &app,
            Method::POST,
            LOGIN,
            &[("content-type", content_type)],
            body,
        )
        .await;
        assert_eq!(response.status(), status);
        assert!(response.headers().get(header::SET_COOKIE).is_none());
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(json_body(response).await, json!({"error": code}));
    }
}

#[tokio::test]
async fn protected_operator_bearer_and_cookie_modes_share_admission_without_client_bearer() {
    let directory = private_test_tempdir().unwrap();
    let state = protected_fixture(directory.path());
    let bearer = format!("Bearer {ADMIN_BEARER}");
    let client = format!("Bearer {CLIENT_KEY}");
    let (cookie, _csrf) = test_login_session(&state, PASSWORD).await.unwrap();
    let app = operator_router(state.clone());
    assert_eq!(
        call(
            &app,
            Method::GET,
            AUDIT,
            &[("authorization", &bearer)],
            Body::empty()
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_expired(
        call(
            &app,
            Method::GET,
            AUDIT,
            &[("authorization", &client)],
            Body::empty(),
        )
        .await,
    )
    .await;

    async fn inspect(
        State(state): State<AppState>,
        headers: HeaderMap,
        Extension(grant): Extension<OperatorAuthGrant>,
        session: Option<Extension<SessionId>>,
    ) -> Json<Value> {
        let correlation = authenticated_session_id(&headers, &state);
        assert_eq!(session.map(|Extension(session)| session.0), correlation);
        let via = match grant.via() {
            AuthVia::Bearer => "bearer",
            AuthVia::Session => "session",
            AuthVia::OperatorToken => "operator_token",
            AuthVia::Disabled => "disabled",
            AuthVia::Uninitialized => "uninitialized",
        };
        Json(json!({"via": via, "correlated": correlation.is_some()}))
    }
    let probe = Router::new()
        .route("/probe", get(inspect))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_session,
        ))
        .with_state(state);
    for (headers, via, correlated) in [
        (vec![("cookie", cookie_pair(&cookie))], "session", true),
        (
            vec![
                ("authorization", bearer.as_str()),
                ("cookie", cookie_pair(&cookie)),
            ],
            "bearer",
            false,
        ),
        (
            vec![
                ("authorization", bearer.as_str()),
                ("cookie", "mw_session=invalid"),
            ],
            "bearer",
            false,
        ),
    ] {
        let response = call(&probe, Method::GET, "/probe", &headers, Body::empty()).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            json_body(response).await,
            json!({"via":via, "correlated":correlated})
        );
    }
}

#[tokio::test]
async fn disabled_auth_and_legacy_client_key_digest_keep_their_modes() {
    let disabled_dir = private_test_tempdir().unwrap();
    let disabled = fixture(disabled_dir.path(), ModelWardenConfig::default_valid());
    let app = operator_router(disabled);
    let arbitrary_bearer = [("authorization", "Bearer not-an-operator-credential")];
    assert_eq!(
        call(&app, Method::GET, AUDIT, &arbitrary_bearer, Body::empty())
            .await
            .status(),
        StatusCode::OK
    );
    let response = call(
        &app,
        Method::POST,
        LOGIN,
        &[("content-type", "application/json")],
        json!({"password":"not-used"}).to_string(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(response.headers().get(header::SET_COOKIE).is_none());
    assert_eq!(
        json_body(response).await,
        json!({"error":"invalid_password"})
    );

    let legacy_dir = private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.api_key = CLIENT_KEY.into();
    let fallback = format!("Bearer {}", legacy_password_hash(&config).unwrap());
    let app = operator_router(fixture(legacy_dir.path(), config));
    assert_eq!(
        call(
            &app,
            Method::GET,
            AUDIT,
            &[("authorization", &fallback)],
            Body::empty()
        )
        .await
        .status(),
        StatusCode::OK
    );
    let response = call(
        &app,
        Method::POST,
        LOGIN,
        &[("content-type", "application/json")],
        json!({"password":CLIENT_KEY}).to_string(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = session_cookie(&response);
    assert!(!cookie.starts_with("mw_session=v2."));
    assert_eq!(
        call(
            &app,
            Method::GET,
            AUDIT,
            &[("cookie", cookie_pair(&cookie))],
            Body::empty()
        )
        .await
        .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn expired_cookie_has_the_stable_json_response_after_restart_and_rotation() {
    let directory = private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.dashboard.password = PASSWORD.into();
    let state = fixture(directory.path(), config.clone());
    let hmac_fresh = fixture(directory.path(), config);
    let (cookie, _csrf) = test_login_session(&state, PASSWORD).await.unwrap();
    let headers = [("cookie", cookie_pair(&cookie)), ("accept", "text/html")];
    let app = operator_router(state.clone());
    assert_eq!(
        call(&app, Method::GET, AUDIT, &headers, Body::empty())
            .await
            .status(),
        StatusCode::OK
    );
    let restarted = operator_router(hmac_fresh);
    assert_expired(call(&restarted, Method::GET, AUDIT, &headers, Body::empty()).await).await;

    let writer = state.config_write_lock.lock_owned().await;
    let other = format!("{:x}", Sha256::digest(b"fixture-rotated-password"));
    state
        .authentication
        .apply(OperatorAuthState::prepare_legacy(Some(other)));
    drop(writer);
    assert_expired(call(&app, Method::GET, AUDIT, &headers, Body::empty()).await).await;
}

#[tokio::test]
async fn queued_mutations_recheck_original_grant_after_writer_and_a_b_a_rotation() {
    for use_cookie in [false, true] {
        let directory = private_test_tempdir().unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.dashboard.password = PASSWORD.into();
        let digest = legacy_password_hash(&config).unwrap();
        let state = fixture(directory.path(), config);
        let (cookie, csrf) = test_login_session(&state, PASSWORD).await.unwrap();
        let mut headers = HeaderMap::new();
        let (method, route_path) = if use_cookie {
            headers.insert(header::COOKIE, cookie_pair(&cookie).parse().unwrap());
            headers.insert(CSRF_HEADER, csrf.parse().unwrap());
            (Method::PUT, "/write")
        } else {
            headers.insert(
                header::AUTHORIZATION,
                format!("Bearer {digest}").parse().unwrap(),
            );
            (Method::DELETE, "/admin/api/v1/learned-transports")
        };
        let guard = state.config_write_lock.lock_owned().await;
        let entered = Arc::new(Notify::new());
        let signal = entered.clone();
        let mutations = Arc::new(AtomicUsize::new(0));
        let observed = mutations.clone();
        let handler = move |State(state): State<AppState>, headers: HeaderMap| {
            let signal = signal.clone();
            let observed = observed.clone();
            async move {
                assert!(require_current_authentication(&headers, &state).is_ok());
                signal.notify_one();
                let _writer = state.config_write_lock.lock_owned().await;
                match require_current_authentication(&headers, &state) {
                    Ok(_) => {
                        observed.fetch_add(1, Ordering::SeqCst);
                        StatusCode::NO_CONTENT.into_response()
                    }
                    Err(error) => error.into_response(),
                }
            }
        };
        let app = Router::new()
            .route("/write", put(handler.clone()))
            .route(
                "/admin/api/v1/learned-transports",
                axum::routing::delete(handler),
            )
            .route_layer(middleware::from_fn_with_state(
                state.clone(),
                require_session,
            ))
            .with_state(state.clone());
        let mut request = Request::builder()
            .method(method)
            .uri(route_path)
            .body(Body::empty())
            .unwrap();
        *request.headers_mut() = headers.clone();
        let pending = tokio::spawn(async move { app.oneshot(request).await.unwrap() });
        tokio::time::timeout(Duration::from_secs(5), entered.notified())
            .await
            .unwrap();
        let other = format!("{:x}", Sha256::digest(b"fixture-rotated-password"));
        state
            .authentication
            .apply(OperatorAuthState::prepare_legacy(Some(other)));
        state
            .authentication
            .apply(OperatorAuthState::prepare_legacy(Some(digest)));
        // Direct trusted calls with no admitted scope use the current state.
        assert_eq!(
            require_current_authentication(&headers, &state).is_ok(),
            !use_cookie
        );
        drop(guard);
        let response = tokio::time::timeout(Duration::from_secs(5), pending)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            json_body(response).await["error"],
            AuthenticationRequired::CODE
        );
        assert_eq!(mutations.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn only_the_admitting_state_supplies_session_correlation() {
    let directory = private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.dashboard.password = PASSWORD.into();
    let state = fixture(directory.path(), config.clone());
    let separate = fixture(directory.path(), config);
    let (cookie, _csrf) = test_login_session(&state, PASSWORD).await.unwrap();
    let (separate_cookie, _separate_csrf) = test_login_session(&separate, PASSWORD).await.unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, cookie_pair(&cookie).parse().unwrap());
    let grant = require_current_authentication(&headers, &state)
        .unwrap_or_else(|_| panic!("expected admitted cookie"));
    let id = grant.session_id().unwrap().to_owned();
    ADMITTED_AUTH
        .scope(grant, async {
            let mut other_headers = HeaderMap::new();
            other_headers.insert(
                header::COOKIE,
                cookie_pair(&separate_cookie).parse().unwrap(),
            );
            assert!(
                separate
                    .authentication
                    .authenticate(&other_headers)
                    .is_some()
            );
            assert!(require_current_authentication(&other_headers, &separate).is_err());
            assert!(authenticated_session_id(&other_headers, &separate).is_none());

            let _writer = state.config_write_lock.lock_owned().await;
            state
                .authentication
                .apply(OperatorAuthState::prepare_legacy(None));
            assert!(require_current_authentication(&headers, &state).is_err());
            assert_eq!(
                authenticated_session_id(&headers, &state).as_deref(),
                Some(id.as_str())
            );
        })
        .await;
}

#[tokio::test]
async fn session_middleware_rejects_cross_port_forms_and_missing_csrf_before_mutation() {
    let directory = private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.dashboard.password = PASSWORD.into();
    let state = fixture(directory.path(), config);
    let (signed, csrf) = test_login_session(&state, PASSWORD).await.unwrap();
    let cookie = cookie_pair(&signed);
    let mutations = Arc::new(AtomicUsize::new(0));
    let observed = mutations.clone();
    let app = Router::new()
        .route(
            "/protected",
            get(|| async { StatusCode::OK }).post(move |Json(value): Json<Value>| {
                let observed = observed.clone();
                async move {
                    assert_eq!(value["value"], "enabled");
                    observed.fetch_add(1, Ordering::SeqCst);
                    StatusCode::NO_CONTENT
                }
            }),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_session,
        ));
    // Form-encoded body is refused 415 on headless JSON operator API.
    let form_resp = call(
        &app,
        Method::POST,
        "/protected",
        &[
            ("host", "localhost:3758"),
            ("origin", "http://localhost:3758"),
            ("sec-fetch-site", "same-origin"),
            ("cookie", cookie),
            (CSRF_HEADER, csrf.as_str()),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        "value=enabled",
    )
    .await;
    assert_eq!(form_resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(mutations.load(Ordering::SeqCst), 0);

    for (origin, fetch_site, send_csrf, expected, count) in [
        (
            "http://localhost:9999",
            Some("same-site"),
            true,
            StatusCode::FORBIDDEN,
            0,
        ),
        (
            "http://localhost:9999",
            None,
            true,
            StatusCode::FORBIDDEN,
            0,
        ),
        (
            "http://localhost:3758",
            Some("same-origin"),
            false,
            StatusCode::FORBIDDEN,
            0,
        ),
        (
            "http://localhost:3758",
            Some("same-origin"),
            true,
            StatusCode::NO_CONTENT,
            1,
        ),
    ] {
        let mut headers = vec![
            ("host", "localhost:3758"),
            ("origin", origin),
            ("cookie", cookie),
            ("content-type", "application/json"),
        ];
        if send_csrf {
            headers.push((CSRF_HEADER, csrf.as_str()));
        }
        if let Some(fetch_site) = fetch_site {
            headers.push(("sec-fetch-site", fetch_site));
        }
        let response = call(
            &app,
            Method::POST,
            "/protected",
            &headers,
            r#"{"value":"enabled"}"#,
        )
        .await;
        assert_eq!(response.status(), expected);
        if expected == StatusCode::FORBIDDEN {
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        }
        assert_eq!(mutations.load(Ordering::SeqCst), count);
    }
    assert_eq!(
        call(
            &app,
            Method::GET,
            "/protected",
            &[("cookie", cookie)],
            Body::empty()
        )
        .await
        .status(),
        StatusCode::OK
    );

    let app = operator_router(state.clone());
    let headers = [
        ("host", "localhost:3758"),
        ("origin", "http://localhost:9999"),
        ("sec-fetch-site", "same-site"),
        ("cookie", cookie),
        (CSRF_HEADER, csrf.as_str()),
        ("content-type", "application/json"),
    ];
    for (method, path, body) in [
        (Method::POST, KILL, r#"{"active":true}"#.to_owned()),
        (
            Method::POST,
            LOGIN,
            json!({"password": PASSWORD}).to_string(),
        ),
    ] {
        let response = call(&app, method, path, &headers, body).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert!(response.headers().get(header::SET_COOKIE).is_none());
        assert_eq!(json_body(response).await["error"], "csrf_rejected");
    }
    assert!(!state.kill_switch.is_active().await);
}

#[test]
fn browser_actions_require_matching_host_port_and_fetch_origin() {
    for (origin, host, fetch_site, allowed) in [
        (
            "http://127.0.0.1:3758",
            "127.0.0.1:3758",
            "same-origin",
            true,
        ),
        (
            "http://127.0.0.1:9999",
            "127.0.0.1:3758",
            "same-site",
            false,
        ),
        (
            "http://127.0.0.1:9999",
            "127.0.0.1:3758",
            "same-origin",
            false,
        ),
        (
            "https://dashboard.example.test",
            "dashboard.example.test",
            "same-origin",
            true,
        ),
        (
            "http://dashboard.example.test",
            "dashboard.example.test",
            "cross-site",
            false,
        ),
        ("http://[::1]:3758", "[::1]:3758", "same-origin", true),
        ("http://[::2]:3758", "[::1]:3758", "same-origin", false),
        (
            "http://localhost:3758/secret",
            "localhost:3758",
            "same-origin",
            false,
        ),
        ("null", "localhost:3758", "same-origin", false),
        (
            "http://user@localhost:3758",
            "localhost:3758",
            "same-origin",
            false,
        ),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(header::ORIGIN, origin.parse().unwrap());
        headers.insert(header::HOST, host.parse().unwrap());
        headers.insert("sec-fetch-site", fetch_site.parse().unwrap());
        assert_eq!(
            verify_loopback_origin(&headers).is_ok(),
            allowed,
            "{origin} -> {host}, {fetch_site}"
        );
    }
    assert!(verify_loopback_origin(&HeaderMap::new()).is_ok());
}

#[test]
fn forwarded_provenance_does_not_replace_the_request_host_or_fetch_metadata() {
    let mut headers = HeaderMap::new();
    headers.insert(header::HOST, "localhost:3758".parse().unwrap());
    headers.insert(header::ORIGIN, "https://localhost:9999".parse().unwrap());
    headers.insert("sec-fetch-site", "same-origin".parse().unwrap());
    headers.insert("x-forwarded-host", "localhost:9999".parse().unwrap());
    headers.insert("x-forwarded-proto", "https".parse().unwrap());
    headers.insert(
        "forwarded",
        "host=localhost:9999;proto=https".parse().unwrap(),
    );
    assert!(cross_origin(&headers));
    headers.insert(header::ORIGIN, "https://localhost:3758".parse().unwrap());
    assert!(!cross_origin(&headers));
    headers.insert("sec-fetch-site", "same-site".parse().unwrap());
    assert!(cross_origin(&headers));
    headers.remove(header::HOST);
    headers.insert("sec-fetch-site", "same-origin".parse().unwrap());
    assert!(cross_origin(&headers));
}

#[tokio::test]
async fn only_listener_tls_adds_secure_to_login_and_logout() {
    let directory = private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.dashboard.password = PASSWORD.into();
    let http = operator_router(fixture(directory.path(), config));
    let tls = http
        .clone()
        .layer(middleware::map_response(secure_session_cookie));
    for (app, host, proto, use_secure) in [
        (&http, "localhost:3758", "https", false),
        (&http, "127.0.0.1:3758", "https", false),
        (&tls, "localhost:3758", "http", true),
        (&tls, "127.0.0.1:3758", "http", true),
    ] {
        let forwarded = format!("proto={proto};host=another.example.test");
        let headers = [
            ("host", host),
            ("x-forwarded-proto", proto),
            ("forwarded", forwarded.as_str()),
            ("content-type", "application/json"),
        ];
        let response = call(
            app,
            Method::POST,
            LOGIN,
            &headers,
            json!({"password": PASSWORD}).to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

        let set_cookie = session_cookie(&response);
        let csrf = response.headers()[CSRF_HEADER].to_str().unwrap().to_owned();
        let expected_secure_attributes = if use_secure { 1 } else { 0 };
        assert_eq!(secure_count(&set_cookie), expected_secure_attributes);
        assert!(set_cookie.contains("; HttpOnly; SameSite=Strict; Path=/admin"));
        assert!(response.headers()[header::SET_COOKIE].is_sensitive());
        let response = call(
            app,
            Method::POST,
            LOGOUT,
            &[
                ("host", host),
                ("x-forwarded-proto", proto),
                ("forwarded", forwarded.as_str()),
                ("cookie", cookie_pair(&set_cookie)),
                (CSRF_HEADER, csrf.as_str()),
            ],
            Body::empty(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let expiry = session_cookie(&response);
        assert!(
            expiry.starts_with("mw_session=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/admin")
        );
        assert_eq!(secure_count(&expiry), expected_secure_attributes);
    }
}

fn secure_count(cookie: &str) -> usize {
    cookie
        .split(';')
        .skip(1)
        .filter(|part| part.trim().eq_ignore_ascii_case("Secure"))
        .count()
}

#[tokio::test]
async fn unrelated_set_cookie_headers_are_preserved() {
    let mut response = Response::builder()
        .status(StatusCode::ACCEPTED)
        .header("x-fixture", "unchanged")
        .body(Body::from("unchanged response body"))
        .unwrap();
    let unrelated = [
        HeaderValue::from_static("other=fixture; Path=/"),
        HeaderValue::from_static("mw_session_extra=fixture; Path=/admin"),
        HeaderValue::from_static("MW_SESSION=fixture; Path=/admin"),
        HeaderValue::from_static("other=mw_session=fixture; Path=/admin"),
        HeaderValue::from_bytes(b"other=\xff").unwrap(),
    ];
    for cookie in &unrelated {
        response
            .headers_mut()
            .append(header::SET_COOKIE, cookie.clone());
    }
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_static("mw_session=fixture; Path=/admin"),
    );
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_static("mw_session=; Max-Age=0; Path=/admin"),
    );
    let response = secure_session_cookie(response).await;
    let cookies: Vec<_> = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .collect();
    assert_eq!(cookies.len(), unrelated.len() + 2);
    for (actual, expected) in cookies.iter().zip(&unrelated) {
        assert_eq!(*actual, expected);
    }
    for cookie in &cookies[unrelated.len()..] {
        assert_eq!(secure_count(cookie.to_str().unwrap()), 1);
    }
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert_eq!(response.headers()["x-fixture"], "unchanged");
    assert_eq!(
        &to_bytes(response.into_body(), 1024).await.unwrap()[..],
        b"unchanged response body"
    );
}

#[tokio::test]
async fn secure_attribute_is_not_duplicated() {
    for cookie in [
        "mw_session=fixture; Secure; Path=/admin",
        "mw_session=fixture; secure; Path=/admin",
        "mw_session=fixture; SeCuRe ; Path=/admin",
    ] {
        let response = Response::builder()
            .header(header::SET_COOKIE, cookie)
            .body(Body::empty())
            .unwrap();
        let response = secure_session_cookie(secure_session_cookie(response).await).await;
        assert_eq!(response.headers()[header::SET_COOKIE], cookie);
        assert_eq!(
            secure_count(response.headers()[header::SET_COOKIE].to_str().unwrap()),
            1
        );
    }
    let response = Response::builder()
        .header(
            header::SET_COOKIE,
            "mw_session=fixture; Secure=1; Path=/admin",
        )
        .body(Body::empty())
        .unwrap();
    let response = secure_session_cookie(secure_session_cookie(response).await).await;
    assert_eq!(
        response.headers()[header::SET_COOKIE],
        "mw_session=fixture; Secure=1; Path=/admin; Secure"
    );
}

#[tokio::test]
async fn session_cookie_header_sensitivity_is_preserved() {
    for sensitive in [false, true] {
        for cookie in [
            "mw_session=fixture; Path=/admin",
            "mw_session=fixture; Secure; Path=/admin",
        ] {
            let mut value = HeaderValue::from_str(cookie).unwrap();
            value.set_sensitive(sensitive);
            let mut response = Response::new(Body::empty());
            response.headers_mut().append(header::SET_COOKIE, value);
            let response = secure_session_cookie(response).await;
            let value = &response.headers()[header::SET_COOKIE];
            assert_eq!(value.is_sensitive(), sensitive);
            assert_eq!(secure_count(value.to_str().unwrap()), 1);
        }
    }
}

// Registered paths in this operator packet. The separate config PUT check
// below must run against the actual combined router once that route lands.
const JSON: &str = "application/json";
const END_ONE: &str = "/admin/json_api/session-modes/end";
const END_ALL: &str = "/admin/json_api/session-modes/end-all";
const LIFT: &str = "/admin/json_api/sessions/fixture-unknown/lift";
const KILL: &str = "/admin/json_api/killswitch";

struct RouteCase {
    method: Method,
    path: &'static str,
    body: &'static str,
    status: StatusCode,
    content_type: &'static str,
}

fn mounted_routes() -> impl Iterator<Item = RouteCase> {
    [
        (
            Method::GET,
            "/admin/json_api/audit",
            "",
            StatusCode::OK,
            JSON,
        ),
        (Method::GET, AUDIT, "", StatusCode::OK, JSON),
        (
            Method::GET,
            "/admin/api/v1/audit/stream",
            "",
            StatusCode::OK,
            "text/event-stream",
        ),
        (
            Method::GET,
            "/admin/api/v1/audit/not-a-uuid",
            "",
            StatusCode::BAD_REQUEST,
            JSON,
        ),
        (
            Method::GET,
            "/admin/audit?event_id=not-a-uuid",
            "",
            StatusCode::BAD_REQUEST,
            JSON,
        ),
        (
            Method::GET,
            "/admin/json_api/session-modes",
            "",
            StatusCode::OK,
            JSON,
        ),
        (
            Method::POST,
            END_ONE,
            r#"{"harness":"claude-code","session_id":"fixture-unknown"}"#,
            StatusCode::OK,
            JSON,
        ),
        (Method::POST, END_ALL, "", StatusCode::OK, JSON),
        (
            Method::GET,
            "/admin/json_api/sessions/stopped",
            "",
            StatusCode::OK,
            JSON,
        ),
        (Method::POST, LIFT, "", StatusCode::OK, JSON),
        (
            Method::GET,
            "/admin/json_api/killswitch/status",
            "",
            StatusCode::OK,
            JSON,
        ),
        (
            Method::POST,
            KILL,
            r#"{"active":true}"#,
            StatusCode::OK,
            JSON,
        ),
        (Method::POST, LOGIN, "", StatusCode::OK, JSON),
        (Method::POST, LOGOUT, "", StatusCode::OK, JSON),
    ]
    .into_iter()
    .map(|(method, path, body, status, content_type)| RouteCase {
        method,
        path,
        body,
        status,
        content_type,
    })
}

fn assert_no_cors(response: &Response) {
    assert!(
        response
            .headers()
            .keys()
            .all(|name| { !name.as_str().starts_with("access-control-allow-") })
    );
}

#[tokio::test]
async fn mounted_operator_routes_use_json_or_json_sse_and_deny_the_client_key() {
    let directory = private_test_tempdir().unwrap();
    let state = protected_fixture(directory.path());
    let (cookie, csrf) = test_login_session(&state, PASSWORD).await.unwrap();
    let client_bearer = format!("Bearer {CLIENT_KEY}");
    let app = operator_router(state);
    let valid_login = json!({"password": PASSWORD}).to_string();
    let client_login = json!({"password": CLIENT_KEY}).to_string();

    for RouteCase {
        method,
        path,
        body,
        status,
        content_type,
    } in mounted_routes()
    {
        let credentials = [
            ("cookie", cookie_pair(&cookie)),
            (CSRF_HEADER, csrf.as_str()),
            ("content-type", JSON),
        ];
        let good = call(
            &app,
            method.clone(),
            path,
            &credentials,
            if path == LOGIN {
                Body::from(valid_login.clone())
            } else {
                Body::from(body)
            },
        )
        .await;
        assert_eq!(good.status(), status, "{method} {path}");
        assert_eq!(
            good.headers()[header::CONTENT_TYPE],
            content_type,
            "{method} {path}"
        );
        assert_no_cors(&good);
        drop(good);

        let refused = call(
            &app,
            method.clone(),
            path,
            &[("authorization", &client_bearer), ("content-type", JSON)],
            if path == LOGIN {
                Body::from(client_login.clone())
            } else {
                Body::from(body)
            },
        )
        .await;
        assert_eq!(
            refused.status(),
            StatusCode::UNAUTHORIZED,
            "{method} {path}"
        );
        assert_no_cors(&refused);
        let expected_error = if path == LOGIN {
            "invalid_password"
        } else {
            SESSION_EXPIRED_CODE
        };
        assert_eq!(json_body(refused).await["error"], expected_error);

        let cross = call(
            &app,
            method.clone(),
            path,
            &[
                ("cookie", cookie_pair(&cookie)),
                (CSRF_HEADER, csrf.as_str()),
                ("content-type", JSON),
                ("origin", "https://other.example.test"),
            ],
            if path == LOGIN {
                "malformed JSON"
            } else {
                body
            },
        )
        .await;
        assert_no_cors(&cross);
        if method == Method::POST {
            assert_eq!(cross.status(), StatusCode::FORBIDDEN, "{method} {path}");
            assert_eq!(json_body(cross).await["error"], "csrf_rejected");
        }
        let preflight = call(
            &app,
            Method::OPTIONS,
            path,
            &[
                ("origin", "https://other.example.test"),
                ("access-control-request-method", method.as_str()),
            ],
            Body::empty(),
        )
        .await;
        assert_no_cors(&preflight);
    }

    for path in [
        "/admin",
        "/admin/",
        "/admin/dashboard",
        "/admin/static/index.html",
    ] {
        let response = call(&app, Method::GET, path, &[], Body::empty()).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        assert_no_cors(&response);
        assert_eq!(json_body(response).await, json!({"error":"not_found"}));
    }
}

#[tokio::test]
async fn fallback_reads_keep_cookie_and_digest_but_all_current_operator_writes_are_denied() {
    let directory = private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.api_key = CLIENT_KEY.into();
    let authorization = format!("Bearer {}", legacy_password_hash(&config).unwrap());
    let state = fixture(directory.path(), config.clone());
    let (cookie, _csrf) = test_login_session(&state, CLIENT_KEY).await.unwrap();
    let app = operator_router(state.clone());

    for credentials in [
        [("cookie", cookie_pair(&cookie)), ("content-type", JSON)],
        [
            ("authorization", authorization.as_str()),
            ("content-type", JSON),
        ],
    ] {
        let reads = call(&app, Method::GET, AUDIT, &credentials, Body::empty()).await;
        assert_eq!(reads.status(), StatusCode::OK);
        for path in [END_ONE, END_ALL, LIFT, KILL] {
            let refused = call(&app, Method::POST, path, &credentials, "malformed JSON").await;
            assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{path}");
            assert_eq!(
                json_body(refused).await,
                json!({
                    "error": "operator_password_required",
                    "message": "Set an operator password before changing settings."
                })
            );
        }
    }
    assert!(!state.kill_switch.is_active().await);

    // Identical digest bytes must still rotate the grant and its cookie when
    // the configured password replaces the client key as the credential source.
    let headers = HeaderMap::from_iter([(header::COOKIE, cookie_pair(&cookie).parse().unwrap())]);
    let original = state.authentication.authenticate(&headers).unwrap();
    assert!(original.is_client_key_fallback());
    assert!(matches!(
        require_current_authentication(&headers, &state),
        Err(AuthenticationRequired::ClientKeyFallback)
    ));
    assert!(matches!(
        require_current_admitted_authentication(&state),
        Err(AuthenticationRequired::StaleOrMissing)
    ));
    config.dashboard.password = CLIENT_KEY.into();
    let prepared = state.authentication.prepare_config(&config).await.unwrap();
    let _writer = state.config_write_lock.lock_owned().await;
    state.authentication.apply(prepared);
    assert!(!state.authentication.is_current_grant(&original));
    assert!(state.authentication.authenticate(&headers).is_none());
}

/// Paid finding 3, ported: no dashboard password and no client key. Nothing
/// identifies the caller, so whatever it presents (nothing, a forged cookie, an
/// arbitrary bearer) it reads, and every tested write is refused. This covers
/// the session controls, kill switch and provider refresh. The in-handler check
/// also refuses the same grant without the middleware.
#[tokio::test]
async fn with_no_credential_reads_answer_and_every_write_is_refused_whatever_is_presented() {
    let directory = private_test_tempdir().unwrap();
    let state = fixture(directory.path(), ModelWardenConfig::default_valid());
    assert!(!state.authentication.is_enabled());
    install_dormant_provider_monitor(&state);
    let app = operator_router(state.clone());
    let forged = "mw_session=fixture.forged.cookie";
    let bearer = "Bearer fixture-arbitrary-bearer";
    for credentials in [
        vec![("content-type", JSON)],
        vec![("cookie", forged), ("content-type", JSON)],
        vec![("authorization", bearer), ("content-type", JSON)],
    ] {
        let reads = call(&app, Method::GET, AUDIT, &credentials, Body::empty()).await;
        assert_eq!(reads.status(), StatusCode::OK, "{credentials:?}");
        for (method, path) in [
            (Method::POST, END_ONE),
            (Method::POST, END_ALL),
            (Method::POST, LIFT),
            (Method::POST, KILL),
            (Method::POST, REFRESH),
        ] {
            let refused = call(&app, method.clone(), path, &credentials, "malformed JSON").await;
            assert_eq!(
                refused.status(),
                StatusCode::FORBIDDEN,
                "{method} {path} {credentials:?}"
            );
            assert_eq!(
                json_body(refused).await,
                json!({
                    "error": "operator_password_required",
                    "message": "Set an operator password before changing settings."
                })
            );
        }
    }
    assert!(!state.kill_switch.is_active().await);
    assert!(!state.authentication.is_protected());
    // The in-handler check, as a direct caller reaches it.
    for headers in [
        HeaderMap::new(),
        HeaderMap::from_iter([(header::COOKIE, forged.parse().unwrap())]),
        HeaderMap::from_iter([(header::AUTHORIZATION, bearer.parse().unwrap())]),
    ] {
        assert!(matches!(
            require_current_authentication(&headers, &state),
            Err(AuthenticationRequired::ClientKeyFallback)
        ));
    }
}

/// The control: the same blank configuration under an explicitly disabled
/// state still reaches the kill switch handler, so the refusal above comes
/// from the no-credential mode.
#[tokio::test]
async fn explicitly_disabled_authentication_still_reaches_the_kill_switch() {
    let directory = private_test_tempdir().unwrap();
    let state = fixture(directory.path(), ModelWardenConfig::default_valid());
    state
        .authentication
        .apply(OperatorAuthState::prepare_legacy(None));
    let app = operator_router(state.clone());
    let response = call(
        &app,
        Method::POST,
        KILL,
        &[("content-type", JSON)],
        "malformed JSON",
    )
    .await;
    assert_ne!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn real_provider_refresh_uses_the_fallback_and_protected_admission_layers() {
    let directory = private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.api_key = CLIENT_KEY.into();
    let bearer = format!("Bearer {}", legacy_password_hash(&config).unwrap());
    let state = fixture(directory.path(), config);
    install_dormant_provider_monitor(&state);
    let app = operator_router(state);
    let fallback = call(
        &app,
        Method::POST,
        REFRESH,
        &[("authorization", &bearer), ("content-type", JSON)],
        "{}",
    )
    .await;
    assert_eq!(fallback.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(fallback).await["error"],
        "operator_password_required"
    );

    let protected_dir = private_test_tempdir().unwrap();
    let protected = protected_fixture(protected_dir.path());
    install_dormant_provider_monitor(&protected);
    let (cookie, csrf) = test_login_session(&protected, PASSWORD).await.unwrap();
    let app = operator_router(protected);
    let bad = format!("Bearer {CLIENT_KEY}");
    assert_expired(
        call(
            &app,
            Method::POST,
            REFRESH,
            &[("authorization", &bad)],
            Body::empty(),
        )
        .await,
    )
    .await;
    let admin = format!("Bearer {ADMIN_BEARER}");
    let bearer_refused = call(
        &app,
        Method::POST,
        REFRESH,
        &[("authorization", &admin)],
        Body::empty(),
    )
    .await;
    assert_eq!(bearer_refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(bearer_refused).await["error"],
        OPERATOR_SESSION_REQUIRED_CODE
    );
    let accepted = call(
        &app,
        Method::POST,
        REFRESH,
        &[
            ("cookie", cookie_pair(&cookie)),
            (CSRF_HEADER, csrf.as_str()),
        ],
        Body::empty(),
    )
    .await;
    assert_eq!(accepted.status(), StatusCode::ACCEPTED);
    assert_eq!(
        json_body(accepted).await,
        json!({"generation": 1, "status": "checking"})
    );
}

#[tokio::test]
async fn direct_host_policy_covers_all_methods_and_auth_modes() {
    let protected_dir = private_test_tempdir().unwrap();
    let protected = protected_fixture(protected_dir.path());
    let legacy_dir = private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.dashboard.password = PASSWORD.into();
    let legacy = fixture(legacy_dir.path(), config);
    let fallback_dir = private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.api_key = CLIENT_KEY.into();
    let fallback = fixture(fallback_dir.path(), config);
    let disabled_dir = private_test_tempdir().unwrap();
    let disabled = fixture(disabled_dir.path(), ModelWardenConfig::default_valid());
    let locked_dir = private_test_tempdir().unwrap();
    let mut locked = fixture(locked_dir.path(), ModelWardenConfig::default_valid());
    locked.authentication = OperatorAuthState::locked([1; 32]);

    for state in [protected, legacy, fallback, disabled, locked] {
        // The primitive also accepts an explicitly configured host. The
        // startup layer supplies the actual host and separately checks bind policy.
        let app = crate::operator_api::router(state, "operator.example.test");
        for method in [
            Method::GET,
            Method::HEAD,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::PATCH,
            Method::OPTIONS,
        ] {
            for hosts in [
                &["attacker.example.test:3758"][..],
                &["localhost:garbage"][..],
                &["[::1"][..],
                &["name@127.0.0.1"][..],
                &["localhost:3758", "127.0.0.1:3758"][..],
                &[][..],
            ] {
                let mut request = Request::builder()
                    .method(method.clone())
                    .uri(AUDIT)
                    .header(header::ORIGIN, "http://attacker.example.test:3758")
                    .header("forwarded", "host=localhost:3758;proto=http")
                    .header("x-forwarded-host", "localhost:3758");
                for host in hosts {
                    request = request.header(header::HOST, *host);
                }
                let failure = app
                    .clone()
                    .oneshot(request.body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(
                    failure.status(),
                    StatusCode::FORBIDDEN,
                    "{method} {hosts:?}"
                );
                assert_no_cors(&failure);
                if method != Method::HEAD {
                    assert_eq!(json_body(failure).await["error"], "operator_host_rejected");
                }
            }
        }
        for host in [
            "localhost:3758",
            "127.149.6.2:3758",
            "[::1]:3758",
            "Operator.Example.Test:3758",
        ] {
            let response = call(&app, Method::GET, AUDIT, &[("host", host)], Body::empty()).await;
            assert!(
                matches!(response.status(), StatusCode::OK | StatusCode::UNAUTHORIZED),
                "{host}"
            );
            assert_no_cors(&response);
        }
        let rejected_login = call(
            &app,
            Method::POST,
            LOGIN,
            &[
                ("host", "attacker.example.test:3758"),
                ("origin", "http://attacker.example.test:3758"),
            ],
            Body::empty(),
        )
        .await;
        assert_eq!(rejected_login.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            json_body(rejected_login).await["error"],
            "operator_host_rejected"
        );
    }
}

#[tokio::test]
async fn c685_01_operator_host_policy_enforces_peer_loopback_unspecified_uri_authority_and_live_hosts()
 {
    // Unspecified bind addresses never join the allowlist (DE711-03).
    for bind in ["0.0.0.0", "::", "[::]"] {
        let policy = OperatorHostPolicy::new(bind);
        let uri: Uri = AUDIT.parse().unwrap();
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "0.0.0.0:3758".parse().unwrap());
        assert!(!policy.allows(Version::HTTP_11, &uri, &h));
        h.insert(header::HOST, "[::]:3758".parse().unwrap());
        assert!(!policy.allows(Version::HTTP_11, &uri, &h));
        h.insert(header::HOST, "localhost:3758".parse().unwrap());
        assert!(policy.allows(Version::HTTP_11, &uri, &h));
    }

    // URI authority must agree with Host; HTTP/2 :authority stands alone only on HTTP/2+.
    let policy = OperatorHostPolicy::new("127.0.0.1");
    let bad_uri: Uri = "http://attacker.example.test/admin/api/v1/audit"
        .parse()
        .unwrap();
    let ok_uri: Uri = "http://localhost:3758/admin/api/v1/audit".parse().unwrap();
    let mut loopback_host = HeaderMap::new();
    loopback_host.insert(header::HOST, "localhost:3758".parse().unwrap());
    assert!(!policy.allows(Version::HTTP_11, &bad_uri, &loopback_host));
    assert!(policy.allows(Version::HTTP_11, &ok_uri, &loopback_host));
    assert!(!policy.allows(Version::HTTP_11, &ok_uri, &HeaderMap::new()));
    assert!(policy.allows(Version::HTTP_2, &ok_uri, &HeaderMap::new()));
    assert!(!policy.allows(Version::HTTP_2, &bad_uri, &HeaderMap::new()));

    // Non-loopback TCP peer cannot spoof Host: 127.0.0.1/localhost/[::1] (C685-01 / H685-01).
    let directory = private_test_tempdir().unwrap();
    let state = protected_fixture(directory.path());
    state.config.write().await.dashboard.allowed_hosts = vec!["nas.example.test".into()];
    let app = crate::operator_api::router(state, "0.0.0.0");
    let bearer = format!("Bearer {ADMIN_BEARER}");
    for spoofed in ["127.0.0.1:3758", "localhost:3758", "[::1]:3758"] {
        let mut req = Request::builder()
            .method(Method::GET)
            .uri(AUDIT)
            .header(header::HOST, spoofed)
            .header(header::AUTHORIZATION, &bearer)
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(PeerConnectAddr(
            "192.0.2.42:54321".parse().unwrap(),
        )));
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{spoofed}");
        assert_eq!(json_body(resp).await["error"], "operator_host_rejected");
    }

    // Live dashboard.allowed_hosts permits explicit non-loopback hostname for non-loopback peer.
    let mut allowed_req = Request::builder()
        .method(Method::GET)
        .uri(AUDIT)
        .header(header::HOST, "nas.example.test:3758")
        .header(header::AUTHORIZATION, &bearer)
        .body(Body::empty())
        .unwrap();
    allowed_req
        .extensions_mut()
        .insert(ConnectInfo(PeerConnectAddr(
            "192.0.2.42:54321".parse().unwrap(),
        )));
    assert_eq!(
        app.clone().oneshot(allowed_req).await.unwrap().status(),
        StatusCode::OK
    );

    // True loopback peer still reaches localhost.
    let mut loopback_req = Request::builder()
        .method(Method::GET)
        .uri(AUDIT)
        .header(header::HOST, "127.0.0.1:3758")
        .header(header::AUTHORIZATION, &bearer)
        .body(Body::empty())
        .unwrap();
    loopback_req
        .extensions_mut()
        .insert(ConnectInfo(PeerConnectAddr(
            "127.0.0.1:54321".parse().unwrap(),
        )));
    assert_eq!(
        app.oneshot(loopback_req).await.unwrap().status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn h165_01_login_rate_limiting_per_ip_and_global_with_retry_after() {
    let directory = private_test_tempdir().unwrap();
    let state = protected_fixture(directory.path());
    state.config.write().await.dashboard.allowed_hosts = vec!["operator.example.test".into()];
    let app = operator_router(state);
    let peer_a: SocketAddr = "198.51.100.10:40001".parse().unwrap();
    let peer_b: SocketAddr = "198.51.100.20:40002".parse().unwrap();

    for _ in 0..crate::operator_api::sessions::LOGIN_BACKOFF_THRESHOLD {
        let mut req = Request::builder()
            .method(Method::POST)
            .uri(LOGIN)
            .header(header::HOST, "operator.example.test:3758")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"password":"wrong"}"#))
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(PeerConnectAddr(peer_a)));
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // Next attempt from peer A is rate-limited with 429 + Retry-After + no-store.
    let mut limited_req = Request::builder()
        .method(Method::POST)
        .uri(LOGIN)
        .header(header::HOST, "operator.example.test:3758")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({"password": PASSWORD}).to_string()))
        .unwrap();
    limited_req
        .extensions_mut()
        .insert(ConnectInfo(PeerConnectAddr(peer_a)));
    let limited = app.clone().oneshot(limited_req).await.unwrap();
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.headers()[header::CACHE_CONTROL], "no-store");
    assert!(
        limited.headers()[header::RETRY_AFTER]
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            >= 1
    );
    assert_eq!(json_body(limited).await["error"], "rate_limited");

    // Independent peer B is not blocked by peer A's bucket.
    let mut peer_b_req = Request::builder()
        .method(Method::POST)
        .uri(LOGIN)
        .header(header::HOST, "operator.example.test:3758")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({"password": PASSWORD}).to_string()))
        .unwrap();
    peer_b_req
        .extensions_mut()
        .insert(ConnectInfo(PeerConnectAddr(peer_b)));
    let ok = app.oneshot(peer_b_req).await.unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
}

#[tokio::test]
async fn h228_03_session_ttl_future_skew_and_max_sessions_eviction_fail_closed() {
    let directory = private_test_tempdir().unwrap();
    let state = protected_fixture(directory.path());
    let app = operator_router(state.clone());

    // Expired session cookie (> 30d) is rejected immediately.
    let expired_cookie = state.authentication.login(PASSWORD.into()).await.unwrap();
    let past = SystemTime::now() - Duration::from_secs(60);
    state
        .operator_sessions
        .register_with_timestamps_for_tests(
            &expired_cookie,
            state.authentication.generation(),
            past - Duration::from_secs(120),
            past,
        )
        .unwrap();
    assert_expired(
        call(
            &app,
            Method::GET,
            AUDIT,
            &[("cookie", cookie_pair(&expired_cookie))],
            Body::empty(),
        )
        .await,
    )
    .await;

    // Future-skewed issued_at (> +60s) is rejected immediately.
    let future_cookie = state.authentication.login(PASSWORD.into()).await.unwrap();
    let future = SystemTime::now() + Duration::from_secs(3600);
    state
        .operator_sessions
        .register_with_timestamps_for_tests(
            &future_cookie,
            state.authentication.generation(),
            future,
            future + crate::operator_api::sessions::SESSION_TTL,
        )
        .unwrap();
    assert_expired(
        call(
            &app,
            Method::GET,
            AUDIT,
            &[("cookie", cookie_pair(&future_cookie))],
            Body::empty(),
        )
        .await,
    )
    .await;

    // Filling MAX_SESSIONS + 1 evicts and revokes the oldest session.
    let (oldest_cookie, _) = test_login_session(&state, PASSWORD).await.unwrap();
    for _ in 0..crate::operator_api::sessions::MAX_SESSIONS {
        let _ = test_login_session(&state, PASSWORD).await.unwrap();
    }
    assert_eq!(
        state.operator_sessions.active_len(),
        crate::operator_api::sessions::MAX_SESSIONS
    );
    assert_expired(
        call(
            &app,
            Method::GET,
            AUDIT,
            &[("cookie", cookie_pair(&oldest_cookie))],
            Body::empty(),
        )
        .await,
    )
    .await;
}

#[tokio::test]
async fn h256_05_and_de711_03_security_headers_https_origin_and_duplicate_headers() {
    let directory = private_test_tempdir().unwrap();
    let state = protected_fixture(directory.path());
    let app = operator_router(state.clone());

    let response = call(&app, Method::GET, "/admin/nonexistent", &[], Body::empty()).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        response.headers()[header::X_CONTENT_TYPE_OPTIONS],
        "nosniff"
    );
    assert_eq!(response.headers()[header::X_FRAME_OPTIONS], "DENY");
    assert_eq!(response.headers()[header::REFERRER_POLICY], "no-referrer");
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        response.headers()["content-security-policy"],
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    );

    // Duplicate Origin, Sec-Fetch-Site, Host, and @ in Host are rejected.
    let mut dup_origin = HeaderMap::new();
    dup_origin.insert(header::HOST, "localhost:3758".parse().unwrap());
    dup_origin.append(header::ORIGIN, "http://localhost:3758".parse().unwrap());
    dup_origin.append(header::ORIGIN, "http://localhost:3758".parse().unwrap());
    assert!(verify_loopback_origin(&dup_origin).is_err());

    let mut dup_fetch = HeaderMap::new();
    dup_fetch.append("sec-fetch-site", "same-origin".parse().unwrap());
    dup_fetch.append("sec-fetch-site", "same-origin".parse().unwrap());
    assert!(verify_loopback_origin(&dup_fetch).is_err());

    let mut at_host = HeaderMap::new();
    at_host.insert(header::HOST, "user@localhost:3758".parse().unwrap());
    at_host.insert(header::ORIGIN, "http://localhost:3758".parse().unwrap());
    assert!(verify_loopback_origin(&at_host).is_err());

    // HTTPS Origin enforcement when InboundTlsTransport(true) or secure_cookies is active.
    let mut http_origin = HeaderMap::new();
    http_origin.insert(header::HOST, "localhost:3758".parse().unwrap());
    http_origin.insert(header::ORIGIN, "http://localhost:3758".parse().unwrap());
    assert!(verify_loopback_origin_with_https(&http_origin, false).is_ok());
    assert!(verify_loopback_origin_with_https(&http_origin, true).is_err());
    http_origin.insert(header::ORIGIN, "https://localhost:3758".parse().unwrap());
    assert!(verify_loopback_origin_with_https(&http_origin, true).is_ok());
}
