use axum::{
    Router,
    body::{Body, to_bytes},
    extract::Request,
    http::{HeaderMap, Method, StatusCode, header},
    response::Response,
};
use mw_core::{
    config::ModelWardenConfig,
    credentials::{DashboardAuthenticationConfig, SecretReference, hash_password},
    kill_switch::KillSwitchSource,
    sensitive_file::{
        MAX_TRACKED_CONFIG_BYTES, private_test_tempdir, read_sensitive_file_snapshot_sync,
        write_sensitive_file_sync,
    },
};
use serde_json::{Map, Value, json};
use std::{
    future::{Future, poll_fn},
    path::Path,
    pin::Pin,
    sync::Arc,
    task::Poll,
    time::{Duration, Instant},
};
use tokio::sync::RwLock;
use tower::ServiceExt;

use crate::{
    operator_api::{
        auth::{
            CSRF_HEADER, OPERATOR_SESSION_REQUIRED_CODE, SESSION_EXPIRED_CODE, test_login_session,
        },
        router,
    },
    operator_auth::{AuthVia, OperatorAuthState, legacy_password_hash},
    server::{AppState, config_write_state},
    step_up::{STEP_UP_HEADER, StepUpAction},
};

const PASSWORD: &str = "fixture-switch-owner-password";
const ADMIN_BEARER: &str = "fixture-kill-switch-administrator";
const STATUS: &str = "/admin/json_api/killswitch/status";
const TOGGLE: &str = "/admin/json_api/killswitch";
const WAIT: Duration = Duration::from_secs(5);

fn fixture(directory: &Path, mut config: ModelWardenConfig) -> AppState {
    config.audit.log_dir = directory.join("audit").display().to_string();
    config.logging.folder = directory.join("logs").display().to_string();
    config.kill_switch.sentinel_path = directory.join("sentinel").display().to_string();
    let path = directory.join("config.json");
    write_sensitive_file_sync(&path, &serde_json::to_vec(&config).unwrap()).unwrap();
    config_write_state(Arc::new(RwLock::new(config)), path)
}

fn protected_fixture(directory: &Path, picked: &[StepUpAction]) -> AppState {
    let bearer_path = directory.join("operator-bearer");
    write_sensitive_file_sync(&bearer_path, ADMIN_BEARER.as_bytes()).unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.dashboard.authentication = Some(DashboardAuthenticationConfig {
        version: 1,
        password_verifier: hash_password(PASSWORD).unwrap(),
        admin_bearer_ref: SecretReference::File { path: bearer_path },
        legacy_admin_bearer: false,
    });
    config.dashboard.step_up_actions = picked.iter().map(|action| action.id().to_owned()).collect();
    let state = fixture(directory, config);
    assert!(state.authentication.is_protected());
    state
}

async fn session_creds(state: &AppState) -> (String, String) {
    let (set_cookie, csrf) = test_login_session(state, PASSWORD).await.unwrap();
    (set_cookie.split(';').next().unwrap().to_owned(), csrf)
}

fn get_status(headers: &[(&str, &str)]) -> Request {
    let mut builder = Request::builder().method(Method::GET).uri(STATUS);
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("host"))
    {
        builder = builder.header(header::HOST, "localhost:3758");
    }
    for &(name, value) in headers {
        builder = builder.header(name, value);
    }
    builder.body(Body::empty()).unwrap()
}

fn toggle(headers: &[(&str, &str)], active: bool) -> Request {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(TOGGLE)
        .header(header::CONTENT_TYPE, "application/json");
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("host"))
    {
        builder = builder.header(header::HOST, "localhost:3758");
    }
    for &(name, value) in headers {
        builder = builder.header(name, value);
    }
    builder
        .body(Body::from(json!({"active": active}).to_string()))
        .unwrap()
}

async fn json_response(response: Response) -> (StatusCode, Value) {
    let status = response.status();
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    assert!(response.headers().get(header::LOCATION).is_none());
    let bytes = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn send(app: &Router, request: Request) -> (StatusCode, Value) {
    json_response(app.clone().oneshot(request).await.unwrap()).await
}

fn expected_status(active: &[&str]) -> Value {
    let names = [
        "config",
        "sentinel",
        "dashboard",
        #[cfg(unix)]
        "signal",
    ];
    let sources = names
        .into_iter()
        .map(|name| (name.to_owned(), Value::Bool(active.contains(&name))))
        .collect::<Map<_, _>>();
    json!({"active": !active.is_empty(), "sources": sources})
}

/// The in-memory body and admission layer are ready on this first poll.
/// The real configured writer is held by the test, so the handler must wait.
async fn poll_pending<F: Future>(mut request: Pin<&mut F>) {
    poll_fn(|cx| {
        assert!(
            request.as_mut().poll(cx).is_pending(),
            "toggle completed while the writer was held"
        );
        Poll::Ready(())
    })
    .await;
}

#[tokio::test]
async fn protected_status_and_toggle_keep_session_and_bearer_boundaries() {
    let directory = private_test_tempdir().unwrap();
    let state = protected_fixture(directory.path(), &[]);
    let (cookie, csrf) = session_creds(&state).await;
    let app = router(state.clone(), "127.0.0.1");
    for request in [get_status(&[]), toggle(&[], true)] {
        let (status, body) = send(&app, request).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], SESSION_EXPIRED_CODE);
        assert!(body.get("active").is_none());
        assert!(body.get("sources").is_none());
    }

    let authorization = format!("Bearer {ADMIN_BEARER}");
    assert_eq!(
        send(&app, get_status(&[("authorization", &authorization)])).await,
        (StatusCode::OK, expected_status(&[])),
    );
    for headers in [
        vec![("authorization", authorization.as_str())],
        vec![
            ("authorization", authorization.as_str()),
            ("cookie", cookie.as_str()),
            (CSRF_HEADER, csrf.as_str()),
        ],
    ] {
        let (status, body) = send(&app, toggle(&headers, true)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["code"], OPERATOR_SESSION_REQUIRED_CODE);
        assert!(!state.kill_switch.is_active().await);
    }

    assert_eq!(
        send(
            &app,
            toggle(&[("cookie", &cookie), (CSRF_HEADER, &csrf)], true)
        )
        .await,
        (StatusCode::OK, expected_status(&["dashboard"])),
    );
    assert_eq!(
        send(&app, get_status(&[("authorization", &authorization)])).await,
        (StatusCode::OK, expected_status(&["dashboard"])),
    );
}

#[tokio::test]
async fn disabled_toggle_changes_only_dashboard_without_a_config_write() {
    let directory = private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.dashboard.step_up_actions = vec!["kill_switch".to_owned()];
    let state = fixture(directory.path(), config);
    // Explicitly disabled authentication (fixtures only): since finding 3 a
    // blank configuration alone reads only, see
    // `with_no_credential_the_toggle_is_refused_whatever_is_presented`.
    state
        .authentication
        .apply(OperatorAuthState::prepare_legacy(None));
    assert!(!state.authentication.is_enabled());
    let app = router(state.clone(), "127.0.0.1");
    let path = directory.path().join("config.json");
    let disk_before = read_sensitive_file_snapshot_sync(&path, MAX_TRACKED_CONFIG_BYTES).unwrap();
    let runtime_before = serde_json::to_value(&*state.config.read().await).unwrap();

    let writer = state.config_write_lock.lock_owned().await;
    let status = tokio::time::timeout(WAIT, send(&app, get_status(&[])))
        .await
        .unwrap();
    assert_eq!(status, (StatusCode::OK, expected_status(&[])));
    drop(writer);

    for (source, name) in [
        (KillSwitchSource::Config, "config"),
        (KillSwitchSource::Sentinel, "sentinel"),
        #[cfg(unix)]
        (KillSwitchSource::Signal, "signal"),
    ] {
        state.kill_switch.set_source(source, true).await;
        let before = state.kill_switch.source_status().await;
        for active in [true, false] {
            let mut expected = before.clone();
            expected.insert(KillSwitchSource::Dashboard, active);
            let active_sources = if active {
                vec![name, "dashboard"]
            } else {
                vec![name]
            };
            assert_eq!(
                send(&app, toggle(&[], active)).await,
                (StatusCode::OK, expected_status(&active_sources)),
            );
            assert_eq!(state.kill_switch.source_status().await, expected);
            assert!(state.kill_switch.is_active().await);
        }
        state.kill_switch.set_source(source, false).await;
        assert_eq!(
            send(&app, get_status(&[])).await,
            (StatusCode::OK, expected_status(&[]))
        );
    }

    let disk_after = read_sensitive_file_snapshot_sync(&path, MAX_TRACKED_CONFIG_BYTES).unwrap();
    assert_eq!(disk_after.bytes.as_slice(), disk_before.bytes.as_slice());
    assert_eq!(disk_after.fingerprint, disk_before.fingerprint);
    assert_eq!(
        serde_json::to_value(&*state.config.read().await).unwrap(),
        runtime_before
    );
}

#[tokio::test]
async fn legacy_session_keeps_its_existing_step_up_treatment() {
    let directory = private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.dashboard.password = PASSWORD.into();
    config.dashboard.step_up_actions = vec!["kill_switch".to_owned()];
    let state = fixture(directory.path(), config);
    assert!(state.authentication.is_enabled());
    assert!(!state.authentication.is_protected());
    let (cookie, csrf) = session_creds(&state).await;
    assert_eq!(
        send(
            &router(state, "127.0.0.1"),
            toggle(&[("cookie", &cookie), (CSRF_HEADER, &csrf)], true)
        )
        .await,
        (StatusCode::OK, expected_status(&["dashboard"])),
    );
}

#[tokio::test]
async fn origin_rejection_keeps_every_source_unchanged() {
    let directory = private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.dashboard.password = PASSWORD.into();
    let state = fixture(directory.path(), config);
    let (cookie, csrf) = session_creds(&state).await;
    let app = router(state.clone(), "127.0.0.1");
    let before = state.kill_switch.source_status().await;
    let writer = state.config_write_lock.lock_owned().await;
    for fetch_site in [Some("same-site"), None] {
        let mut headers = vec![
            ("cookie", cookie.as_str()),
            (CSRF_HEADER, csrf.as_str()),
            ("host", "localhost:3758"),
            ("origin", "http://localhost:9999"),
        ];
        if let Some(value) = fetch_site {
            headers.push(("sec-fetch-site", value));
        }
        let (status, body) = tokio::time::timeout(WAIT, send(&app, toggle(&headers, true)))
            .await
            .unwrap();
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "csrf_rejected");
        assert_eq!(state.kill_switch.source_status().await, before);
    }
    drop(writer);
    let headers = [
        ("cookie", cookie.as_str()),
        (CSRF_HEADER, csrf.as_str()),
        ("host", "localhost:3758"),
        ("origin", "http://localhost:3758"),
        ("sec-fetch-site", "same-origin"),
    ];
    assert_eq!(
        send(&app, toggle(&headers, true)).await,
        (StatusCode::OK, expected_status(&["dashboard"])),
    );
}

#[tokio::test]
async fn queued_toggle_rechecks_the_original_grant_after_rotation_away_and_back() {
    let directory = private_test_tempdir().unwrap();
    let state = fixture(directory.path(), ModelWardenConfig::default_valid());
    // Explicitly disabled (fixtures only; a blank configuration reads only
    // since finding 3), so the queued toggle is admitted before the rotation.
    state
        .authentication
        .apply(OperatorAuthState::prepare_legacy(None));
    let auth = &state.authentication;
    let headers = HeaderMap::new();
    let original = auth.authenticate(&headers).unwrap();
    assert_eq!(original.via(), AuthVia::Disabled);
    let app = router(state.clone(), "127.0.0.1");
    let writer = state.config_write_lock.lock_owned().await;
    let mut pending = std::pin::pin!(app.clone().oneshot(toggle(&[], true)));
    poll_pending(pending.as_mut()).await;
    assert!(!state.kill_switch.is_active().await);

    let mut changed = ModelWardenConfig::default_valid();
    changed.dashboard.password = PASSWORD.into();
    auth.apply(OperatorAuthState::prepare_legacy(legacy_password_hash(
        &changed,
    )));
    assert!(auth.authenticate(&headers).is_none());
    auth.apply(OperatorAuthState::prepare_legacy(None));
    assert_eq!(
        auth.authenticate(&headers).unwrap().via(),
        AuthVia::Disabled
    );
    assert!(!auth.is_current_grant(&original));
    drop(writer);

    let response = tokio::time::timeout(WAIT, pending).await.unwrap().unwrap();
    let (status, body) = json_response(response).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "authentication_required");
    assert!(!state.kill_switch.is_active().await);
    assert_eq!(
        send(&app, toggle(&[], true)).await,
        (StatusCode::OK, expected_status(&["dashboard"])),
    );
}

#[tokio::test]
async fn queued_toggle_reads_current_step_up_policy_and_spends_one_matching_proof() {
    let directory = private_test_tempdir().unwrap();
    let state = protected_fixture(directory.path(), &[StepUpAction::OwnerOnlySettings]);
    let auth = &state.authentication;
    let (cookie, csrf) = session_creds(&state).await;
    let mut cookie_headers = HeaderMap::new();
    cookie_headers.insert(header::COOKIE, cookie.parse().unwrap());
    let grant = auth.authenticate(&cookie_headers).unwrap();
    let session_id = grant.session_id().unwrap();
    let generation = auth.generation();
    let store = auth.step_up_store();
    let old = store.issue_at(
        session_id,
        StepUpAction::OwnerOnlySettings,
        generation,
        Instant::now(),
    );
    let app = router(state.clone(), "127.0.0.1");

    let writer = state.config_write_lock.lock_owned().await;
    let mut pending = std::pin::pin!(app.clone().oneshot(toggle(
        &[
            ("cookie", &cookie),
            (CSRF_HEADER, &csrf),
            (STEP_UP_HEADER, &old),
        ],
        true,
    )));
    poll_pending(pending.as_mut()).await;
    assert_eq!(
        store.outstanding(),
        1,
        "waiting toggle spent its proof early"
    );
    state.config.write().await.dashboard.step_up_actions = vec!["kill_switch".to_owned()];
    assert!(auth.is_current_grant(&grant));
    drop(writer);

    let response = tokio::time::timeout(WAIT, pending).await.unwrap().unwrap();
    let (status, body) = json_response(response).await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    assert_eq!(body["status"], "step_up_required");
    assert_eq!(body["action"], "kill_switch");
    assert_eq!(body["settings"], json!(["kill_switch"]));
    assert_eq!(body["labels"], json!(["Kill switch"]));
    assert_eq!(
        body["error"],
        "Enter the dashboard password again to confirm: Turn the kill switch on or off."
    );
    assert_eq!(
        store.outstanding(),
        0,
        "wrong-action proof must be consumed"
    );
    assert!(!state.kill_switch.is_active().await);

    for headers in [
        vec![("cookie", cookie.as_str()), (CSRF_HEADER, csrf.as_str())],
        vec![
            ("cookie", cookie.as_str()),
            (CSRF_HEADER, csrf.as_str()),
            (STEP_UP_HEADER, "invalid-proof"),
        ],
    ] {
        let (status, body) = send(&app, toggle(&headers, true)).await;
        assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
        assert_eq!(body["status"], "step_up_required");
        assert_eq!(body["action"], "kill_switch");
    }

    let (other_cookie, other_csrf) = session_creds(&state).await;
    let wrong_session = store.issue_at(
        session_id,
        StepUpAction::KillSwitch,
        generation,
        Instant::now(),
    );
    let (status, body) = send(
        &app,
        toggle(
            &[
                ("cookie", other_cookie.as_str()),
                (CSRF_HEADER, other_csrf.as_str()),
                (STEP_UP_HEADER, wrong_session.as_str()),
            ],
            true,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    assert_eq!(body["status"], "step_up_required");
    assert_eq!(store.outstanding(), 0);
    assert!(!state.kill_switch.is_active().await);

    let fresh = store.issue_at(
        session_id,
        StepUpAction::KillSwitch,
        generation,
        Instant::now(),
    );
    let (status, body) = send(
        &app,
        toggle(
            &[
                ("cookie", &cookie),
                (CSRF_HEADER, &csrf),
                ("authorization", "Bearer fixture-unrecognized"),
                (STEP_UP_HEADER, &fresh),
            ],
            true,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["status"], "bearer_refused");
    assert_eq!(body["action"], "kill_switch");
    assert_eq!(store.outstanding(), 1);
    assert!(!state.kill_switch.is_active().await);

    let headers = [
        ("cookie", cookie.as_str()),
        (CSRF_HEADER, csrf.as_str()),
        (STEP_UP_HEADER, fresh.as_str()),
    ];
    assert_eq!(
        send(&app, toggle(&headers, true)).await,
        (StatusCode::OK, expected_status(&["dashboard"])),
    );
    assert_eq!(store.outstanding(), 0);
    let (status, body) = send(&app, toggle(&headers, false)).await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    assert_eq!(body["status"], "step_up_required");
    assert_eq!(body["action"], "kill_switch");
    assert_eq!(
        send(&app, get_status(&[("cookie", &cookie)])).await,
        (StatusCode::OK, expected_status(&["dashboard"])),
    );
}

/// Paid finding 3, ported: with no dashboard password and no client key the
/// status reads for anyone, and the toggle is refused whatever is presented, so
/// nobody on the listener flips the switch.
#[tokio::test]
async fn with_no_credential_the_toggle_is_refused_whatever_is_presented() {
    let directory = private_test_tempdir().unwrap();
    let state = fixture(directory.path(), ModelWardenConfig::default_valid());
    assert!(!state.authentication.is_enabled());
    let app = router(state.clone(), "127.0.0.1");
    for headers in [
        vec![],
        vec![("cookie", "mw_session=fixture.forged.cookie")],
        vec![("authorization", "Bearer fixture-arbitrary-bearer")],
    ] {
        assert_eq!(
            send(&app, get_status(&headers)).await,
            (StatusCode::OK, expected_status(&[])),
        );
        for active in [true, false] {
            let (status, body) = send(&app, toggle(&headers, active)).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{headers:?}");
            assert_eq!(body["error"], "operator_password_required");
        }
    }
    assert!(!state.kill_switch.is_active().await);
}

#[tokio::test]
async fn fallback_toggle_becomes_available_only_through_protected_owner_and_step_up() {
    const CLIENT_KEY: &str = "fixture-proxy-client-key";
    let directory = private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.api_key = CLIENT_KEY.into();
    let state = fixture(directory.path(), config.clone());
    let auth = &state.authentication;
    let app = router(state.clone(), "127.0.0.1");
    let (fallback_cookie, _fallback_csrf) = test_login_session(&state, CLIENT_KEY).await.unwrap();
    let fallback_cookie = fallback_cookie.split(';').next().unwrap();
    assert_eq!(
        send(&app, get_status(&[("cookie", fallback_cookie)])).await,
        (StatusCode::OK, expected_status(&[])),
    );
    let (status, body) = send(&app, toggle(&[("cookie", fallback_cookie)], true)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "operator_password_required");
    assert!(!state.kill_switch.is_active().await);

    let bearer_path = directory.path().join("operator-bearer");
    write_sensitive_file_sync(&bearer_path, ADMIN_BEARER.as_bytes()).unwrap();
    config.dashboard.authentication = Some(DashboardAuthenticationConfig {
        version: 1,
        password_verifier: hash_password(PASSWORD).unwrap(),
        admin_bearer_ref: SecretReference::File { path: bearer_path },
        legacy_admin_bearer: false,
    });
    config.dashboard.step_up_actions = vec![StepUpAction::KillSwitch.id().to_owned()];
    let prepared = auth.prepare_config(&config).await.unwrap();
    {
        let _writer = state.config_write_lock.lock_owned().await;
        *state.config.write().await = config;
        auth.apply(prepared);
    }
    for credentials in [
        ("cookie", fallback_cookie),
        ("authorization", "Bearer fixture-proxy-client-key"),
    ] {
        let (status, body) = send(&app, toggle(&[credentials], true)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], SESSION_EXPIRED_CODE);
    }
    let (status, body) = send(
        &app,
        toggle(
            &[("authorization", "Bearer fixture-kill-switch-administrator")],
            true,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], OPERATOR_SESSION_REQUIRED_CODE);

    let (cookie, csrf) = session_creds(&state).await;
    let (status, body) = send(
        &app,
        toggle(&[("cookie", &cookie), (CSRF_HEADER, &csrf)], true),
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    assert_eq!(body["status"], "step_up_required");
    assert!(!state.kill_switch.is_active().await);
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, cookie.parse().unwrap());
    let grant = auth.authenticate(&headers).unwrap();
    let proof = auth.step_up_store().issue_at(
        grant.session_id().unwrap(),
        StepUpAction::KillSwitch,
        auth.generation(),
        Instant::now(),
    );
    assert_eq!(
        send(
            &app,
            toggle(
                &[
                    ("cookie", &cookie),
                    (CSRF_HEADER, &csrf),
                    (STEP_UP_HEADER, &proof),
                ],
                true
            )
        )
        .await,
        (StatusCode::OK, expected_status(&["dashboard"])),
    );
    assert_eq!(auth.step_up_store().outstanding(), 0);
}
