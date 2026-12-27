use axum::{
    Router,
    body::{Body, to_bytes},
    extract::Request,
    http::{HeaderMap, Method, StatusCode, header},
    middleware,
    response::Response,
    routing::{get, post},
};
use mw_core::{
    client_identity::{ClientIdentity, CwdSource, IdentitySource},
    config::ModelWardenConfig,
    credentials::{DashboardAuthenticationConfig, SecretReference, hash_password},
    sensitive_file::{private_test_tempdir, write_sensitive_file_sync},
    session_modes::{Mode, SessionModes},
    types::AuditEvent,
};
use serde_json::{Value, json};
use std::{
    future::{Future, poll_fn},
    path::Path,
    sync::Arc,
    task::Poll,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::RwLock;
use tower::ServiceExt;

use super::{ProxySessionModes, SessionModesControl};
use crate::{
    operator_api::{auth, router, session_stops},
    operator_auth::{AuthVia, OperatorAuthState},
    server::{AppState, config_write_state},
};

const PASSWORD: &str = "fixture-session-control-password";
const ADMIN_BEARER: &str = "fixture-session-control-admin";
const SESSION: &str = "fixture-session-primary";
const MODES: &str = "/admin/json_api/session-modes";
const END: &str = "/admin/json_api/session-modes/end";
const END_ALL: &str = "/admin/json_api/session-modes/end-all";
const STOPPED: &str = "/admin/json_api/sessions/stopped";
const LIFT: &str = "/admin/json_api/sessions/fixture-session-primary/lift";
const LIFT_PATTERN: &str = "/admin/json_api/sessions/{session_id}/lift";
const WAIT: Duration = Duration::from_secs(5);

fn fixture(directory: &Path, mut config: ModelWardenConfig) -> AppState {
    config.audit.enabled = true;
    config.audit.log_dir = directory.join("audit").display().to_string();
    config.logging.folder = directory.join("logs").display().to_string();
    config.kill_switch.sentinel_path = directory.join("sentinel").display().to_string();
    let config_path = directory.join("config.json");
    write_sensitive_file_sync(&config_path, &serde_json::to_vec(&config).unwrap()).unwrap();
    config_write_state(Arc::new(RwLock::new(config)), config_path)
}

fn protected_fixture(directory: &Path) -> AppState {
    let path = directory.join("operator-bearer");
    write_sensitive_file_sync(&path, ADMIN_BEARER.as_bytes()).unwrap();
    let mut config = ModelWardenConfig::default_valid();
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

async fn session_creds(state: &AppState) -> (String, String) {
    let (cookie, csrf) = auth::test_login_session(state, PASSWORD).await.unwrap();
    (cookie.split(';').next().unwrap().to_owned(), csrf)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn request(method: Method, uri: &str, headers: &[(&str, &str)], body: &str) -> Request {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("host"))
    {
        request = request.header(header::HOST, "localhost:3758");
    }
    for &(name, value) in headers {
        request = request.header(name, value);
    }
    request.body(Body::from(body.to_owned())).unwrap()
}

async fn json_response(response: Response) -> (StatusCode, Value) {
    let status = response.status();
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    assert!(response.headers().get(header::LOCATION).is_none());
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (StatusCode, Value) {
    json_response(
        app.clone()
            .oneshot(request(method, uri, headers, body))
            .await
            .unwrap(),
    )
    .await
}

fn end_body() -> String {
    json!({"harness": "claude-code", "session_id": SESSION}).to_string()
}

fn seed_stop(state: &AppState) -> u64 {
    for distinct_turn in ["turn-one", "turn-two", "turn-three"] {
        state
            .session_denial_tracker
            .record_denial(SESSION, Some(distinct_turn), 3, true);
    }
    let sessions = state.session_denial_tracker.stopped_sessions();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].scope_key, SESSION);
    assert_eq!(sessions[0].consecutive_denials, 3);
    sessions[0].stopped_at
}

fn audit_count(state: &AppState, session: &str, action: &str) -> usize {
    state
        .audit_store
        .events()
        .iter()
        .filter(|event| event.session_id == session && event.final_action == action)
        .count()
}

#[tokio::test]
async fn modes_feed_end_and_repeated_end_use_the_shared_ledger() {
    let directory = private_test_tempdir().unwrap();
    let mut state = protected_fixture(directory.path());
    let now = now_unix();
    state.session_modes = Arc::new(SessionModes::open(directory.path(), true, now));
    let entry = state
        .session_modes
        .set(
            "claude-code",
            SESSION,
            Mode::Audit,
            7200,
            "user_prompt_expansion",
            now,
        )
        .unwrap();
    let files = ProxySessionModes::new(state.clone()).protected_files();
    let (cookie, csrf) = session_creds(&state).await;
    let owner = [
        ("cookie", cookie.as_str()),
        (auth::CSRF_HEADER, csrf.as_str()),
    ];
    let bearer = format!("Bearer {ADMIN_BEARER}");
    let app = router(state.clone(), "127.0.0.1");

    let (status, body) = send(&app, Method::GET, MODES, &[("authorization", &bearer)], "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["signed"], true);
    assert_eq!(body["protected_files"], json!(files));
    let listed = body["modes"].as_array().unwrap();
    assert_eq!(listed.len(), 1);
    let mode = &listed[0];
    assert_eq!(mode.as_object().unwrap().len(), 6);
    assert_eq!(mode["harness"], "claude-code");
    assert_eq!(mode["session_id"], SESSION);
    assert_eq!(mode["mode"], "audit");
    assert_eq!(mode["origin"], "user_prompt_expansion");
    for (name, value) in [
        ("started_at", entry.started_at),
        ("expires_at", entry.expires_at),
    ] {
        let time = chrono::DateTime::parse_from_rfc3339(mode[name].as_str().unwrap()).unwrap();
        assert_eq!(time.timestamp(), i64::try_from(value).unwrap());
    }

    let body = end_body();
    for (headers, expected_status, expected_code) in [
        (
            vec![("authorization", bearer.as_str())],
            StatusCode::FORBIDDEN,
            auth::OPERATOR_SESSION_REQUIRED_CODE,
        ),
        (
            vec![
                ("authorization", bearer.as_str()),
                ("cookie", cookie.as_str()),
                (auth::CSRF_HEADER, csrf.as_str()),
            ],
            StatusCode::FORBIDDEN,
            auth::OPERATOR_SESSION_REQUIRED_CODE,
        ),
        (
            vec![
                ("authorization", "Bearer fixture-unrecognized"),
                ("cookie", cookie.as_str()),
                (auth::CSRF_HEADER, csrf.as_str()),
            ],
            StatusCode::UNAUTHORIZED,
            "bearer_refused",
        ),
    ] {
        let (status, response) = send(&app, Method::POST, END, &headers, &body).await;
        assert_eq!(status, expected_status);
        assert_eq!(response["status"], expected_code);
        assert_eq!(
            state.session_modes.active("claude-code", SESSION, now),
            Some(Mode::Audit)
        );
    }
    let (status, response) = send(&app, Method::POST, END, &[], &body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(response["error"], auth::SESSION_EXPIRED_CODE);
    let cross_port = [
        owner[0],
        owner[1],
        ("host", "localhost:3758"),
        ("origin", "http://localhost:9999"),
    ];
    let (status, response) = send(&app, Method::POST, END, &cross_port, &body).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(response["error"], "csrf_rejected");
    let (status, response) = send(
        &app,
        Method::POST,
        END,
        &owner,
        r#"{"harness":"claude-code"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(response["status"], "invalid_request");
    assert_eq!(
        state.session_modes.active("claude-code", SESSION, now),
        Some(Mode::Audit)
    );
    assert_eq!(audit_count(&state, SESSION, "session_mode_ended"), 0);

    assert_eq!(
        send(&app, Method::POST, END, &owner, &body).await,
        (StatusCode::OK, json!({"ended": true}))
    );
    assert_eq!(
        send(&app, Method::POST, END, &owner, &body).await,
        (StatusCode::OK, json!({"ended": false}))
    );
    assert!(state.session_modes.list(now).is_empty());
    assert_eq!(audit_count(&state, SESSION, "session_mode_ended"), 1);
}

#[tokio::test]
async fn end_all_keeps_the_authorization_header_refusal_and_audits_each_ended_mode() {
    let directory = private_test_tempdir().unwrap();
    let mut state = protected_fixture(directory.path());
    let now = now_unix();
    state.session_modes = Arc::new(SessionModes::open(directory.path(), true, now));
    let entries = [
        ("claude-code", SESSION, Mode::Audit),
        ("codex", "fixture-codex-mode", Mode::Offline),
        ("opencode", "fixture-heuristics-mode", Mode::HeuristicsOnly),
    ];
    for (harness, session, mode) in entries {
        state
            .session_modes
            .set(harness, session, mode, 7200, "fixture", now)
            .unwrap();
    }
    let (cookie, csrf) = session_creds(&state).await;
    let bearer = format!("Bearer {ADMIN_BEARER}");
    let app = router(state.clone(), "127.0.0.1");
    for (headers, expected_status, expected_code) in [
        (
            vec![("authorization", bearer.as_str())],
            StatusCode::FORBIDDEN,
            auth::OPERATOR_SESSION_REQUIRED_CODE,
        ),
        (
            vec![
                ("authorization", "Bearer fixture-unrecognized"),
                ("cookie", cookie.as_str()),
                (auth::CSRF_HEADER, csrf.as_str()),
            ],
            StatusCode::UNAUTHORIZED,
            "bearer_refused",
        ),
    ] {
        let (status, body) = send(&app, Method::POST, END_ALL, &headers, "").await;
        assert_eq!(status, expected_status);
        assert_eq!(body["status"], expected_code);
        assert_eq!(state.session_modes.list(now).len(), entries.len());
    }
    let owner = [
        ("cookie", cookie.as_str()),
        (auth::CSRF_HEADER, csrf.as_str()),
    ];
    assert_eq!(
        send(&app, Method::POST, END_ALL, &owner, "").await,
        (StatusCode::OK, json!({"ended": 3}))
    );
    assert_eq!(
        send(&app, Method::POST, END_ALL, &owner, "").await,
        (StatusCode::OK, json!({"ended": 0}))
    );
    assert!(state.session_modes.list(now).is_empty());
    for (_, session, _) in entries {
        assert_eq!(audit_count(&state, session, "session_mode_ended"), 1);
    }
}

#[tokio::test]
async fn stopped_feed_redacts_identity_and_reasons_and_lift_keeps_the_mixed_session_rule() {
    let directory = private_test_tempdir().unwrap();
    let state = protected_fixture(directory.path());
    let stopped_at = seed_stop(&state);
    let mut identity = ClientIdentity::new("claude-code", IdentitySource::Hook);
    identity.set_cwd(
        "/work/fixture password=fixtureIdentitySecret",
        CwdSource::Reported,
    );
    identity.set_host("fixture-host");
    let reason = "fixture denial password=fixtureReasonSecret public-tail";
    state.audit_store.record_event(AuditEvent {
        timestamp: chrono::Utc::now().to_rfc3339(),
        event_id: uuid::Uuid::new_v4(),
        session_id: SESSION.into(),
        provider: "claude-code".into(),
        tool_name: "Bash".into(),
        heuristic_result: reason.into(),
        judge_reasoning: Some(reason.into()),
        final_action: format!("Deny ({reason})"),
        client_identity: Some(Box::new(identity)),
        ..Default::default()
    });

    let (cookie, csrf) = session_creds(&state).await;
    let authorization = format!("Bearer {ADMIN_BEARER}");
    let owner = [
        ("cookie", cookie.as_str()),
        (auth::CSRF_HEADER, csrf.as_str()),
    ];
    let bearer = [("authorization", authorization.as_str())];
    let mixed = [owner[0], owner[1], bearer[0]];
    let app = router(state.clone(), "127.0.0.1");
    let (status, listed) = send(&app, Method::GET, STOPPED, &bearer, "").await;
    assert_eq!(status, StatusCode::OK);
    let sessions = listed["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 1);
    let session = &sessions[0];
    assert_eq!(session.as_object().unwrap().len(), 7);
    assert_eq!(session["session_id"], SESSION);
    assert_eq!(session["consecutive_denials"], 3);
    assert_eq!(session["stopped_at"], stopped_at);
    assert_eq!(session["client"], "claude-code");
    assert_eq!(session["host"], "fixture-host");
    let cwd = session["cwd"].as_str().unwrap();
    assert!(cwd.starts_with("/work/fixture"));
    assert!(cwd.contains("<redacted>"));
    assert!(!cwd.contains("fixtureIdentitySecret"));
    let reasons = session["last_reasons"].as_array().unwrap();
    assert!(reasons.iter().any(|reason| {
        reason
            .as_str()
            .is_some_and(|text| text.contains("<redacted>"))
    }));
    assert!(!listed.to_string().contains("fixtureReasonSecret"));

    let (status, body) = send(&app, Method::POST, LIFT, &bearer, "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["status"], "operator_session_required");
    // Unrecognized Authorization header beside session cookie is refused by post_lift (DE688-05).
    let (status, body) = send(
        &app,
        Method::POST,
        LIFT,
        &[
            owner[0],
            owner[1],
            ("authorization", "Bearer fixture-unrecognized"),
        ],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["status"], "bearer_refused");
    let cross_port = [
        owner[0],
        owner[1],
        ("host", "localhost:3758"),
        ("origin", "http://localhost:9999"),
    ];
    let (status, body) = send(&app, Method::POST, LIFT, &cross_port, "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "csrf_rejected");
    assert!(state.session_denial_tracker.is_dropped(SESSION, true));
    assert_eq!(audit_count(&state, SESSION, "session_stop_lifted"), 0);

    let (status, body) = send(&app, Method::POST, LIFT, &mixed, "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["status"], "operator_session_required");
    assert!(state.session_denial_tracker.is_dropped(SESSION, true));
    assert_eq!(audit_count(&state, SESSION, "session_stop_lifted"), 0);

    assert_eq!(
        send(&app, Method::POST, LIFT, &owner, "").await,
        (StatusCode::OK, json!({"lifted": true}))
    );
    assert_eq!(
        send(&app, Method::GET, STOPPED, &owner, "").await,
        (StatusCode::OK, json!({"sessions": []}))
    );
    assert_eq!(
        send(&app, Method::POST, LIFT, &owner, "").await,
        (StatusCode::OK, json!({"lifted": false}))
    );
    assert_eq!(state.session_denial_tracker.consecutive_denials(SESSION), 0);
    assert_eq!(audit_count(&state, SESSION, "session_stop_lifted"), 1);
    seed_stop(&state);
    assert_eq!(
        send(&app, Method::POST, LIFT, &owner, "").await,
        (StatusCode::OK, json!({"lifted": true}))
    );
    assert_eq!(audit_count(&state, SESSION, "session_stop_lifted"), 2);
}

#[tokio::test]
async fn disabled_auth_and_legacy_cookies_do_not_authorize_end_or_lift() {
    for legacy in [false, true] {
        let directory = private_test_tempdir().unwrap();
        let mut config = ModelWardenConfig::default_valid();
        if legacy {
            config.dashboard.password = PASSWORD.into();
        }
        let state = fixture(directory.path(), config);
        let now = now_unix();
        state
            .session_modes
            .set("claude-code", SESSION, Mode::Audit, 7200, "fixture", now)
            .unwrap();
        seed_stop(&state);
        let creds = if legacy {
            Some(session_creds(&state).await)
        } else {
            None
        };
        let headers = creds.as_ref().map(|(cookie, csrf)| {
            [
                ("cookie", cookie.as_str()),
                (auth::CSRF_HEADER, csrf.as_str()),
            ]
        });
        let headers = headers
            .as_ref()
            .map_or(&[][..], |headers| headers.as_slice());
        let app = router(state.clone(), "127.0.0.1");
        for (uri, body) in [
            (END, end_body()),
            (END_ALL, String::new()),
            (LIFT, String::new()),
        ] {
            let (status, response) = send(&app, Method::POST, uri, headers, &body).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            if legacy {
                assert_eq!(response["status"], "operator_session_required");
            } else {
                assert!(response["error"].is_string());
            }
        }
        assert_eq!(
            state.session_modes.active("claude-code", SESSION, now),
            Some(Mode::Audit)
        );
        assert!(state.session_denial_tracker.is_dropped(SESSION, true));
        assert_eq!(audit_count(&state, SESSION, "session_mode_ended"), 0);
        assert_eq!(audit_count(&state, SESSION, "session_stop_lifted"), 0);
    }
}

#[tokio::test]
async fn queued_lift_rejects_the_original_grant_after_rotation_away_and_back() {
    let directory = private_test_tempdir().unwrap();
    let state = protected_fixture(directory.path());
    seed_stop(&state);
    let (cookie, csrf) = session_creds(&state).await;
    let authorization = format!("Bearer {ADMIN_BEARER}");
    let owner_headers = [
        ("cookie", cookie.as_str()),
        (auth::CSRF_HEADER, csrf.as_str()),
    ];
    let mixed_headers = [
        ("cookie", cookie.as_str()),
        (auth::CSRF_HEADER, csrf.as_str()),
        ("authorization", authorization.as_str()),
    ];
    let mixed_req = request(Method::POST, LIFT, &mixed_headers, "");
    let mixed_grant = state
        .authentication
        .authenticate(mixed_req.headers())
        .unwrap();
    assert_eq!(mixed_grant.via(), AuthVia::Bearer);
    assert!(mixed_grant.session_id().is_none());
    let mixed_req_headers: HeaderMap = mixed_req.headers().clone();

    let request = request(Method::POST, LIFT, &owner_headers, "");
    let original = state
        .authentication
        .authenticate(request.headers())
        .unwrap();
    assert_eq!(original.via(), AuthVia::Session);
    assert!(original.session_id().is_some());
    let config = state.config.read().await.clone();
    let restored = state.authentication.prepare_config(&config).await.unwrap();
    let app = router(state.clone(), "127.0.0.1");
    let writer = state.config_write_lock.lock_owned().await;
    let mut pending = std::pin::pin!(app.clone().oneshot(request));
    // The in-memory request and admission layer have no pending body work.
    // The real writer guard is held, so this route must wait.
    poll_fn(|cx| {
        assert!(
            Future::poll(pending.as_mut(), cx).is_pending(),
            "lift completed while the shared writer was held"
        );
        Poll::Ready(())
    })
    .await;
    assert!(state.session_denial_tracker.is_dropped(SESSION, true));
    state
        .authentication
        .apply(OperatorAuthState::prepare_legacy(None));
    state.authentication.apply(restored);
    assert!(!state.authentication.is_current_grant(&original));
    let readmitted = state
        .authentication
        .authenticate(&mixed_req_headers)
        .unwrap();
    assert_eq!(readmitted.via(), AuthVia::Bearer);
    assert!(readmitted.session_id().is_none());
    drop(writer);

    let response = tokio::time::timeout(WAIT, pending).await.unwrap().unwrap();
    let (status, body) = json_response(response).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body, json!({"error": "session required"}));
    assert!(state.session_denial_tracker.is_dropped(SESSION, true));
    assert_eq!(audit_count(&state, SESSION, "session_stop_lifted"), 0);
    let (fresh, fresh_csrf) = session_creds(&state).await;
    assert_eq!(
        send(
            &app,
            Method::POST,
            LIFT,
            &[("cookie", &fresh), (auth::CSRF_HEADER, &fresh_csrf)],
            ""
        )
        .await,
        (StatusCode::OK, json!({"lifted": true})),
    );
}

#[tokio::test]
async fn session_modes_end_waits_for_config_write_lock_and_rechecks_grant() {
    let directory = private_test_tempdir().unwrap();
    let mut state = protected_fixture(directory.path());
    let now = now_unix();
    state.session_modes = Arc::new(SessionModes::open(directory.path(), true, now));
    state
        .session_modes
        .set("claude-code", SESSION, Mode::Audit, 7200, "fixture", now)
        .unwrap();
    let (cookie, csrf) = session_creds(&state).await;
    let headers = [
        ("cookie", cookie.as_str()),
        (auth::CSRF_HEADER, csrf.as_str()),
    ];
    let config = state.config.read().await.clone();
    let restored = state.authentication.prepare_config(&config).await.unwrap();
    let app = router(state.clone(), "127.0.0.1");
    let writer = state.config_write_lock.lock_owned().await;
    let mut pending =
        std::pin::pin!(
            app.clone()
                .oneshot(request(Method::POST, END, &headers, &end_body()))
        );
    poll_fn(|cx| {
        assert!(
            Future::poll(pending.as_mut(), cx).is_pending(),
            "session-modes/end must wait for config_write_lock"
        );
        Poll::Ready(())
    })
    .await;
    state
        .authentication
        .apply(OperatorAuthState::prepare_legacy(None));
    state.authentication.apply(restored);
    drop(writer);
    let (status, body) =
        json_response(tokio::time::timeout(WAIT, pending).await.unwrap().unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["status"], "session_required");
    assert_eq!(
        state.session_modes.active("claude-code", SESSION, now),
        Some(Mode::Audit)
    );
}

#[tokio::test]
async fn absent_session_callbacks_keep_the_dormant_route_responses() {
    let directory = private_test_tempdir().unwrap();
    let state = protected_fixture(directory.path());
    let (cookie, csrf) = session_creds(&state).await;
    let headers = [
        ("cookie", cookie.as_str()),
        (auth::CSRF_HEADER, csrf.as_str()),
    ];
    let app = Router::new()
        .route(MODES, get(super::get_modes_json))
        .route(END, post(super::post_end))
        .route(END_ALL, post(super::post_end_all))
        .route(STOPPED, get(session_stops::get_stopped_json))
        .route(LIFT_PATTERN, post(session_stops::post_lift))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_session,
        ))
        .with_state(state);
    assert_eq!(
        send(&app, Method::GET, MODES, &headers, "").await,
        (
            StatusCode::OK,
            json!({"modes": [], "signed": true, "protected_files": []})
        )
    );
    assert_eq!(
        send(&app, Method::GET, STOPPED, &headers, "").await,
        (StatusCode::OK, json!({"sessions": []}))
    );
    assert_eq!(
        send(&app, Method::POST, END, &headers, &end_body()).await,
        (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"status": "unavailable", "error": "session modes are unavailable"})
        )
    );
    assert_eq!(
        send(&app, Method::POST, END_ALL, &headers, "").await,
        (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"status": "unavailable", "error": "session modes are unavailable"})
        )
    );
    assert_eq!(
        send(&app, Method::POST, LIFT, &headers, "").await,
        (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "session control unavailable"})
        )
    );
}
