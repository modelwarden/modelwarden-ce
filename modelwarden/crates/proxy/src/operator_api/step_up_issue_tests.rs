use std::{
    ffi::OsString,
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    sync::Arc,
    time::Instant,
};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::Request,
    http::{HeaderMap, Method, StatusCode, header},
};
use mw_core::{
    audit::AuditLogger,
    audit_chain::{ChainVerifier, ChainedAuditEntry},
    config::ModelWardenConfig,
    credentials::{DashboardAuthenticationConfig, SecretReference, hash_password},
    sensitive_file::{private_test_tempdir, write_sensitive_file_sync},
};
use serde_json::{Value, json};
use tokio::sync::RwLock;
use tower::ServiceExt;

use crate::{
    operator_api::{
        auth::{CSRF_HEADER, OPERATOR_SESSION_REQUIRED_CODE, test_login_session},
        router,
    },
    server::{AppState, config_write_state},
    step_up::{FAILURE_LIMIT, StepUpAction, StepUpProof},
};

use super::{MAX_INTERACTION_FILE_BYTES, MAX_REQUEST_BYTES, append_interaction};

const PASSWORD: &str = "fixture-step-up-password";
const BEARER: &str = "fixture-step-up-administrator";
const PATH: &str = "/admin/json_api/step-up";

fn protected_state(directory: &Path, interaction_log: Option<&Path>, chained: bool) -> AppState {
    let bearer_path = directory.join("operator-bearer");
    write_sensitive_file_sync(&bearer_path, BEARER.as_bytes()).unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.logging.folder = directory.join("logs").display().to_string();
    config.audit.log_dir = directory.join("audit").display().to_string();
    config.audit.enabled = chained;
    config.audit.log_denied = true;
    config.audit_chain.checkpoint_every = 1;
    config.dashboard.authentication = Some(DashboardAuthenticationConfig {
        version: 1,
        password_verifier: hash_password(PASSWORD).unwrap(),
        admin_bearer_ref: SecretReference::File { path: bearer_path },
        legacy_admin_bearer: false,
    });
    config.dashboard.interaction_log = interaction_log.map(|path| path.display().to_string());
    let path = directory.join("config.json");
    write_sensitive_file_sync(&path, &serde_json::to_vec(&config).unwrap()).unwrap();
    let state = config_write_state(Arc::new(RwLock::new(config)), path);
    assert!(state.authentication.is_protected());
    state
}

async fn session_creds(state: &AppState) -> (String, String) {
    let (issued, csrf) = test_login_session(state, PASSWORD).await.unwrap();
    (issued.split(';').next().unwrap().to_owned(), csrf)
}

fn request(session: Option<(&str, &str)>, body: String) -> Request {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(PATH)
        .header(header::HOST, "localhost:3758")
        .header(header::ORIGIN, "http://localhost:3758")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some((cookie, csrf)) = session {
        builder = builder
            .header(header::COOKIE, cookie)
            .header(CSRF_HEADER, csrf);
    }
    builder.body(Body::from(body)).unwrap()
}

fn payload(password: &str) -> String {
    json!({"action": "kill_switch", "password": password}).to_string()
}

async fn send(app: &Router, request: Request) -> (StatusCode, HeaderMap, Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    let (parts, body) = response.into_parts();
    assert_eq!(parts.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(parts.headers[header::CONTENT_TYPE], "application/json");
    let body = to_bytes(body, 16 * 1024).await.unwrap();
    (
        parts.status,
        parts.headers,
        serde_json::from_slice(&body).unwrap(),
    )
}

fn names(directory: &Path) -> Vec<OsString> {
    let mut names: Vec<_> = fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn protected_cookie_issues_one_generation_bound_proof_without_default_file_writes() {
    let root = private_test_tempdir().unwrap();
    let state = protected_state(root.path(), None, false);
    let (cookie, csrf) = session_creds(&state).await;
    let session = (cookie.as_str(), csrf.as_str());
    let app = router(state.clone(), "127.0.0.1");
    let before = names(root.path());
    let audit_before = names(&root.path().join("audit"));

    let (status, _, body) = send(&app, request(Some(session), payload(PASSWORD))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ok");
    assert_eq!(body["action"], "kill_switch");
    assert_eq!(body["expires_in_secs"], 60);
    assert_eq!(body.as_object().unwrap().len(), 4);
    let proof = StepUpProof::from_token(body["token"].as_str().unwrap()).unwrap();

    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, cookie.parse().unwrap());
    let grant = state.authentication.authenticate(&headers).unwrap();
    let sid = grant.session_id().unwrap();
    let generation = grant.generation();
    let store = state.authentication.step_up_store();
    assert!(store.consume_at(
        &proof,
        sid,
        StepUpAction::KillSwitch,
        generation,
        Instant::now()
    ));
    assert!(!store.consume_at(
        &proof,
        sid,
        StepUpAction::KillSwitch,
        generation,
        Instant::now()
    ));

    let (status, _, body) = send(&app, request(Some(session), payload(PASSWORD))).await;
    assert_eq!(status, StatusCode::OK);
    let proof = StepUpProof::from_token(body["token"].as_str().unwrap()).unwrap();
    assert!(!store.consume_at(
        &proof,
        sid,
        StepUpAction::KillSwitch,
        generation + 1,
        Instant::now()
    ));
    assert!(!store.consume_at(
        &proof,
        sid,
        StepUpAction::KillSwitch,
        generation,
        Instant::now()
    ));
    assert_eq!(store.outstanding(), 0);
    assert_eq!(names(root.path()), before);
    assert_eq!(names(&root.path().join("audit")), audit_before);
    assert_eq!(state.audit_store.events().len(), 2);
}

#[tokio::test]
async fn route_rejects_bearer_origin_and_invalid_json_before_issuing_any_proof() {
    let root = private_test_tempdir().unwrap();
    let state = protected_state(root.path(), None, false);
    let (cookie, csrf) = session_creds(&state).await;
    let session = (cookie.as_str(), csrf.as_str());
    let app = router(state.clone(), "127.0.0.1");

    let mut with_bearer = request(None, String::from("invalid json"));
    with_bearer.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {BEARER}").parse().unwrap(),
    );
    let (status, _, body) = send(&app, with_bearer).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["status"], OPERATOR_SESSION_REQUIRED_CODE);

    let mut malformed_bearer = request(Some(session), payload(PASSWORD));
    malformed_bearer
        .headers_mut()
        .insert(header::AUTHORIZATION, "invalid".parse().unwrap());
    let (status, _, body) = send(&app, malformed_bearer).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["status"], "bearer_refused");

    let mut cross_origin = request(Some(session), payload(PASSWORD));
    cross_origin.headers_mut().insert(
        header::ORIGIN,
        "https://elsewhere.example.test".parse().unwrap(),
    );
    let response = app.clone().oneshot(cross_origin).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(body["error"], "csrf_rejected");

    for body in [
        r#"{"action":"kill_switch","password":"fixture malformed","extra":true}"#,
        r#"{"action":"kill_switch","password":false}"#,
        r#"{"action":"kill_switch","action":"credentials","password":"fixture duplicate"}"#,
    ] {
        let (status, _, body) = send(&app, request(Some(session), body.to_owned())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body,
            json!({
                "status": "invalid_request",
                "error": "Send the action and the dashboard password."
            })
        );
    }

    let unknown = json!({"action": "local_unknown_fixture", "password": PASSWORD}).to_string();
    let (status, _, body) = send(&app, request(Some(session), unknown)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["status"], "unknown_action");
    let oversized = " ".repeat(MAX_REQUEST_BYTES + 1);
    let (status, _, body) = send(&app, request(Some(session), oversized)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body["status"], "invalid_request");
    assert!(state.audit_store.events().is_empty());
    assert_eq!(state.authentication.step_up_store().outstanding(), 0);
}

#[tokio::test]
async fn interaction_log_keeps_redacted_wire_rows_and_chain_only_records_checks() {
    let root = private_test_tempdir().unwrap();
    let log_folder = root.path().join("interactions").join("private");
    let state = protected_state(root.path(), Some(&log_folder.join("operator.log")), true);
    let (cookie, csrf) = session_creds(&state).await;
    let session = (cookie.as_str(), csrf.as_str());
    let app = router(state.clone(), "127.0.0.1");

    let (status, _, body) = send(&app, request(Some(session), payload(PASSWORD))).await;
    assert_eq!(status, StatusCode::OK);
    let token = body["token"].as_str().unwrap();
    for attempt in 0..FAILURE_LIMIT {
        let wrong = if attempt == 0 {
            "fixture-wrong-password"
        } else {
            ""
        };
        let (status, _, body) = send(&app, request(Some(session), payload(wrong))).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["status"], "wrong_password");
    }
    let (status, headers, body) = send(&app, request(Some(session), payload(PASSWORD))).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["status"], "rate_limited");
    assert!(
        headers[header::RETRY_AFTER]
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            > 0
    );
    assert_eq!(state.authentication.step_up_store().outstanding(), 1);

    assert_eq!(
        fs::metadata(&log_folder).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let mut text = String::new();
    for filename in names(&log_folder) {
        let path = log_folder.join(filename);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        text.push_str(&fs::read_to_string(path).unwrap());
    }
    assert!(!text.contains(PASSWORD));
    assert!(!text.contains("fixture-wrong-password"));
    assert!(!text.contains(token));
    let rows: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(rows.len(), FAILURE_LIMIT + 2);
    let session_id = rows[0]["session_id"].as_str().unwrap();
    for row in &rows {
        assert_eq!(row.as_object().unwrap().len(), 7);
        assert_eq!(row["component"], "dashboard.step_up");
        assert_eq!(row["action"], "step_up.verify");
        assert_eq!(row["session_id"], session_id);
        assert_eq!(row["payload"]["step_up_action"], "kill_switch");
        assert_eq!(row["payload"]["via"], "session");
        assert!(chrono::DateTime::parse_from_rfc3339(row["ts"].as_str().unwrap()).is_ok());
    }
    assert_eq!(rows[0]["level"], "info");
    assert_eq!(rows[0]["result"], "success");
    assert_eq!(
        rows[0]["payload"],
        json!({"step_up_action":"kill_switch","via":"session"})
    );
    for row in &rows[1..=FAILURE_LIMIT] {
        assert_eq!(row["level"], "warn");
        assert_eq!(row["result"], "failure");
        assert_eq!(row["payload"]["reason"], "wrong_password");
    }
    assert_eq!(rows.last().unwrap()["payload"]["reason"], "rate_limited");

    let events = state.audit_store.events();
    assert_eq!(events.len(), FAILURE_LIMIT + 1);
    let verified = events
        .iter()
        .filter(|event| event.final_action == "verified")
        .count();
    assert_eq!(verified, 1);
    for event in &events {
        assert_eq!(event.session_id, session_id);
        assert_eq!(event.tool_name, "dashboard_step_up");
        assert_eq!(event.decision_source, "dashboard:session");
        assert_eq!(event.risk_level, "low");
        assert_eq!(event.wire_format, "dashboard");
        let detail = match event.final_action.as_str() {
            "verified" => json!({"step_up_action":"kill_switch"}),
            "refused" => json!({"step_up_action":"kill_switch","reason":"wrong_password"}),
            other => panic!("unexpected final action: {other}"),
        };
        assert_eq!(event.tool_args_redacted, detail);
    }

    let config = state.config.read().await;
    let key = AuditLogger::baseline_verification_key(&config.audit, &config.audit_chain).unwrap();
    let path = root.path().join("audit").join("audit_chain_evidence.jsonl");
    let report = ChainVerifier::verify(&path, &key);
    assert!(report.valid, "{report:?}");
    assert_eq!(report.records_checked, (FAILURE_LIMIT + 1) as u64);
    let contents = fs::read_to_string(path).unwrap();
    for line in contents.lines() {
        let entry: ChainedAuditEntry = serde_json::from_str(line).unwrap();
        assert!(entry.event.is_null());
        assert!(
            events
                .iter()
                .any(|event| Some(event.event_id) == entry.event_id)
        );
    }
}

#[test]
fn protected_writer_rejects_symlinks_and_skips_an_occupied_rotation_slot() {
    let root = private_test_tempdir().unwrap();
    let base = root.path().join("events.log");
    let date = "2026-01-02";
    let primary = root.path().join("events-2026-01-02.log");
    let outside = root.path().join("fixture-target");
    write_sensitive_file_sync(&outside, b"retained fixture bytes").unwrap();
    symlink(&outside, &primary).unwrap();
    assert!(append_interaction(&base, date, b"{}\n").is_err());
    assert_eq!(fs::read(&outside).unwrap(), b"retained fixture bytes");
    fs::remove_file(&primary).unwrap();

    let threshold_bytes = vec![b' '; MAX_INTERACTION_FILE_BYTES as usize];
    write_sensitive_file_sync(&primary, &threshold_bytes).unwrap();
    let first_rotated = root.path().join("events-2026-01-02_1.log");
    let second_rotated = root.path().join("events-2026-01-02_2.log");
    symlink(&outside, &first_rotated).unwrap();
    append_interaction(&base, date, b"{}\n").unwrap();
    assert_eq!(
        fs::metadata(&primary).unwrap().len(),
        MAX_INTERACTION_FILE_BYTES + 3
    );
    assert!(!second_rotated.exists());

    append_interaction(&base, date, b"{}\n").unwrap();
    assert_eq!(fs::read(&outside).unwrap(), b"retained fixture bytes");
    assert_eq!(fs::read(second_rotated).unwrap(), b"{}\n");
    assert_eq!(
        fs::metadata(&primary).unwrap().len(),
        MAX_INTERACTION_FILE_BYTES + 3
    );
}
