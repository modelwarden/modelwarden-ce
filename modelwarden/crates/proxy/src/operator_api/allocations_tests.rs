use super::*;

use std::{future::Future, sync::Arc, task::Poll};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::Request,
    http::{Method, header},
};
use chrono::{Duration, Utc};
use mw_core::{
    allocations::{AllocationDraft, AllocationKind, AllocationStore, AllocationVerdict},
    config::{AllocationsConfig, ModelWardenConfig},
    credentials::{DashboardAuthenticationConfig, SecretReference, hash_password},
    sensitive_file::{private_test_tempdir, write_sensitive_file_sync},
};
use tempfile::TempDir;
use tokio::sync::RwLock;
use tower::ServiceExt;

use crate::operator_auth::{OperatorAuthState, legacy_password_hash};

const BASE: &str = "/admin/api/v1/allocations";
const PASSWORD: &str = "fixture-operator-password";
const ADMIN_BEARER: &str = "fixture-operator-token";
const ADMIN: [(&str, &str); 1] = [("authorization", "Bearer fixture-operator-token")];
const CLIENT_KEY: &str = "fixture-proxy-client-key";

struct Fixture {
    _directory: TempDir,
    state: AppState,
    app: Router,
}

impl Fixture {
    async fn with_config(
        directory: TempDir,
        mut config: ModelWardenConfig,
        initialize: bool,
    ) -> Self {
        let path = directory.path();
        config.audit.log_dir = path.join("audit").display().to_string();
        config.logging.folder = path.join("logs").display().to_string();
        config.kill_switch.sentinel_path = path.join("sentinel").display().to_string();
        let allocations = config.allocations.clone();
        let state = crate::server::config_write_state(
            Arc::new(RwLock::new(config)),
            path.join("config.json"),
        );
        if initialize {
            let prepared = state
                .allocations_runtime
                .prepare_config(allocations, Utc::now())
                .await
                .unwrap();
            state.allocations_runtime.commit_config(prepared).unwrap();
        }
        let app = crate::operator_api::router(state.clone(), "127.0.0.1");
        Self {
            _directory: directory,
            state,
            app,
        }
    }

    async fn protected(enabled: bool) -> Self {
        let directory = private_test_tempdir().unwrap();
        let path = directory.path().join("operator-bearer");
        write_sensitive_file_sync(&path, ADMIN_BEARER.as_bytes()).unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.allocations.enabled = enabled;
        config.api_key = CLIENT_KEY.into();
        config.dashboard.authentication = Some(DashboardAuthenticationConfig {
            version: 1,
            password_verifier: hash_password(PASSWORD).unwrap(),
            admin_bearer_ref: SecretReference::File { path },
            legacy_admin_bearer: false,
        });
        let fixture = Self::with_config(directory, config, true).await;
        assert!(fixture.state.authentication.is_protected());
        fixture
    }

    async fn session_creds(&self) -> [(String, String); 2] {
        let (cookie, csrf) = auth::test_login_session(&self.state, PASSWORD)
            .await
            .expect("fixture session login");
        let pair = cookie.split(';').next().unwrap().to_owned();
        [("cookie".into(), pair), (auth::CSRF_HEADER.into(), csrf)]
    }

    async fn call(
        &self,
        method: Method,
        suffix: &str,
        credentials: &[(&str, &str)],
        rev: Option<&str>,
        body: impl Into<Body>,
    ) -> Response {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("{BASE}{suffix}"))
            .header(header::HOST, "127.0.0.1:3758")
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(rev) = rev {
            request = request.header(header::IF_MATCH, rev);
        }
        for &(name, value) in credentials {
            request = request.header(name, value);
        }
        self.app
            .clone()
            .oneshot(request.body(body.into()).unwrap())
            .await
            .unwrap()
    }
}

fn draft(pattern: &str, verdict: AllocationVerdict) -> AllocationDraft {
    AllocationDraft {
        tool_name: "shell".into(),
        kind: AllocationKind::Exact,
        pattern: pattern.into(),
        verdict,
        confidence: 90,
        risk_tier: 2,
        pinned: false,
        route_scope: None,
    }
}

fn etag(response: &Response) -> String {
    response.headers()[header::ETAG]
        .to_str()
        .unwrap()
        .to_owned()
}

async fn json_response(response: Response, status: StatusCode) -> Value {
    assert_eq!(response.status(), status);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    read_json(response).await
}

async fn read_json(response: Response) -> Value {
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    let bytes = to_bytes(response.into_body(), MAX_ALLOCATION_DOCUMENT_BYTES)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

async fn list(fixture: &Fixture, credentials: &[(&str, &str)]) -> (String, Value) {
    let result = fixture
        .call(Method::GET, "", credentials, None, Body::empty())
        .await;
    let rev = etag(&result);
    let body = json_response(result, StatusCode::OK).await;
    assert_eq!(rev, format!("\"{}\"", body["version"]));
    (rev, body)
}

fn as_header_refs(owned: &[(String, String)]) -> Vec<(&str, &str)> {
    owned
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect()
}

async fn add(
    fixture: &Fixture,
    credentials: &[(&str, &str)],
    rev: &str,
    draft: &AllocationDraft,
) -> Response {
    fixture
        .call(
            Method::POST,
            "",
            credentials,
            Some(rev),
            serde_json::to_string(draft).unwrap(),
        )
        .await
}

fn mutation_routes() -> [(Method, &'static str); 6] {
    [
        (Method::POST, ""),
        (Method::PUT, "/unavailable-id"),
        (Method::DELETE, "/unavailable-id"),
        (Method::POST, "/unavailable-id/pin"),
        (Method::POST, "/import"),
        (Method::POST, "/approve"),
    ]
}

#[tokio::test]
async fn protected_routes_keep_auth_revision_csrf_and_body_limit_ordering() {
    let fixture = Fixture::protected(true).await;
    let session_owned = fixture.session_creds().await;
    let session = as_header_refs(&session_owned);
    for (method, path) in mutation_routes().into_iter().chain(
        ["", "/export", "/stats"]
            .into_iter()
            .map(|path| (Method::GET, path)),
    ) {
        let response = fixture.call(method, path, &[], None, "invalid").await;
        let body = json_response(response, StatusCode::UNAUTHORIZED).await;
        assert_eq!(body["error"], "session_expired");
    }
    // H165-02: agent-readable Bearer can read GETs but is refused 403 on every allocation mutation.
    let (rev, before) = list(&fixture, &ADMIN).await;
    let data =
        serde_json::to_string(&draft("echo allocation-fixture", AllocationVerdict::Ask)).unwrap();
    for (method, path) in mutation_routes() {
        let response = fixture
            .call(method.clone(), path, &ADMIN, Some(&rev), data.clone())
            .await;
        let body = json_response(response, StatusCode::FORBIDDEN).await;
        assert_eq!(
            body["error"],
            auth::OPERATOR_SESSION_REQUIRED_CODE,
            "{method} {path}"
        );
    }

    let cross_origin = [
        session[0],
        session[1],
        ("origin", "http://untrusted.example.test:3758"),
    ];
    let response = fixture
        .call(Method::POST, "", &cross_origin, None, "not JSON")
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(read_json(response).await["error"], "csrf_rejected");

    let missing_csrf = [session[0]];
    let response = fixture
        .call(Method::POST, "", &missing_csrf, Some(&rev), data.clone())
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(read_json(response).await["error"], "csrf_rejected");

    let response = fixture
        .call(Method::POST, "", &session, None, "not JSON")
        .await;
    let body = json_response(response, StatusCode::BAD_REQUEST).await;
    assert_eq!(body["error"]["error"]["code"], "invalid_document");
    let response = fixture
        .call(Method::POST, "", &session, None, data.clone())
        .await;
    let body = json_response(response, StatusCode::PRECONDITION_REQUIRED).await;
    assert_eq!(body["code"], "allocation_revision_required");
    for invalid in ["1", "*", "W/\"1\"", "\"1\", \"2\"", "\"\""] {
        let response = fixture
            .call(Method::POST, "", &session, Some(invalid), data.clone())
            .await;
        let body = json_response(response, StatusCode::BAD_REQUEST).await;
        assert_eq!(body, json!({"code":"invalid_allocation_revision"}));
    }

    let response = fixture
        .call(
            Method::POST,
            "/import",
            &session,
            Some(&rev),
            vec![b' '; MAX_ALLOCATION_DOCUMENT_BYTES + 1],
        )
        .await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(list(&fixture, &ADMIN).await, (rev, before));
}

#[tokio::test]
async fn saved_mutations_keep_exact_etags_conflicts_and_honest_durability() {
    let fixture = Fixture::protected(true).await;
    let session_owned = fixture.session_creds().await;
    let session = as_header_refs(&session_owned);
    let (rev, _) = list(&fixture, &ADMIN).await;
    let original = draft("echo allocation-fixture", AllocationVerdict::Ask);
    let response = add(&fixture, &session, &rev, &original).await;
    let changed_rev = etag(&response);
    let created = json_response(response, StatusCode::OK).await;
    assert_eq!(changed_rev, format!("\"{}\"", created["result"]["version"]));
    assert_ne!(changed_rev, rev);
    assert_eq!(created["result"]["changed"], true);
    assert_eq!(created["durable"], false);
    assert_eq!(created["pending_persistence"], true);
    assert_eq!(created["persisted_version"], Value::Null);

    let response = add(&fixture, &session, &rev, &original).await;
    assert_eq!(etag(&response), changed_rev);
    let conflict = json_response(response, StatusCode::CONFLICT).await;
    assert_eq!(conflict["error"]["error"]["code"], "conflict");
    assert_eq!(conflict["error"]["error"]["actual"], created["version"]);

    let id = created["result"]["ids"][0].as_str().unwrap();
    let path = format!("/{id}");
    let mut edited = original;
    edited.route_scope = Some("fixture-route".into());
    let response = fixture
        .call(
            Method::PUT,
            &path,
            &session,
            Some(&changed_rev),
            serde_json::to_string(&edited).unwrap(),
        )
        .await;
    assert!(response.headers().get(header::ETAG).is_none());
    let body = json_response(response, StatusCode::CONFLICT).await;
    assert_eq!(body["error"]["error"]["code"], "scope_change");

    edited.route_scope = None;
    edited.verdict = AllocationVerdict::Deny;
    let response = fixture
        .call(
            Method::PUT,
            &path,
            &session,
            Some(&changed_rev),
            serde_json::to_string(&edited).unwrap(),
        )
        .await;
    let edit_rev = etag(&response);
    let body = json_response(response, StatusCode::OK).await;
    assert_eq!(body["result"]["ids"], json!([id]));
    assert_eq!(
        list(&fixture, &ADMIN).await.1["entries"][0]["entry"]["verdict"],
        "deny"
    );

    let response = fixture
        .call(
            Method::POST,
            &format!("{path}/pin"),
            &session,
            Some(&edit_rev),
            r#"{"pinned":true}"#,
        )
        .await;
    let pin_rev = etag(&response);
    assert_eq!(
        json_response(response, StatusCode::OK).await["result"]["changed"],
        true
    );
    let (_, current) = list(&fixture, &ADMIN).await;
    assert_eq!(current["entries"][0]["entry"]["pinned"], true);

    let response = fixture
        .call(
            Method::DELETE,
            &path,
            &session,
            Some(&pin_rev),
            Body::empty(),
        )
        .await;
    let deleted_rev = etag(&response);
    let deleted = json_response(response, StatusCode::OK).await;
    assert_eq!(deleted["result"]["ids"], json!([id]));
    let response = fixture
        .call(
            Method::DELETE,
            &path,
            &session,
            Some(&deleted_rev),
            Body::empty(),
        )
        .await;
    let missing = json_response(response, StatusCode::NOT_FOUND).await;
    assert_eq!(missing["error"]["error"]["code"], "not_found");
    assert_eq!(list(&fixture, &ADMIN).await.1["total"], 0);

    fixture
        .state
        .allocations_runtime
        .stop_and_flush()
        .await
        .unwrap();
    let (_, final_state) = list(&fixture, &ADMIN).await;
    assert_eq!(final_state["persisted_version"], final_state["version"]);
    assert_eq!(final_state["pending_persistence"], false);
}

#[tokio::test]
async fn disabled_and_floor_rejections_leave_the_saved_decisions_unchanged() {
    for (enabled, pattern, status, code) in [
        (
            false,
            "echo allocation-fixture",
            StatusCode::CONFLICT,
            "disabled",
        ),
        (
            true,
            "python3 -c 'print(1)'",
            StatusCode::UNPROCESSABLE_ENTITY,
            "hard_safety_floor",
        ),
    ] {
        let fixture = Fixture::protected(enabled).await;
        let session_owned = fixture.session_creds().await;
        let session = as_header_refs(&session_owned);
        let (rev, before) = list(&fixture, &ADMIN).await;
        let response = add(
            &fixture,
            &session,
            &rev,
            &draft(pattern, AllocationVerdict::Allow),
        )
        .await;
        assert!(response.headers().get(header::ETAG).is_none());
        let body = json_response(response, status).await;
        assert_eq!(body["error"]["error"]["code"], code);
        assert_eq!(list(&fixture, &ADMIN).await, (rev, before));
    }
}

#[tokio::test]
async fn reads_wait_for_committed_redaction_and_exports_never_return_masked_grants() {
    let fixture = Fixture::protected(true).await;
    let session_owned = fixture.session_creds().await;
    let session = as_header_refs(&session_owned);
    let (rev, _) = list(&fixture, &ADMIN).await;
    let first = add(
        &fixture,
        &session,
        &rev,
        &draft("echo allocation-first", AllocationVerdict::Ask),
    )
    .await;
    let rev = etag(&first);
    assert_eq!(first.status(), StatusCode::OK);
    let second = add(
        &fixture,
        &session,
        &rev,
        &draft("echo allocation-second", AllocationVerdict::Deny),
    )
    .await;
    let rev = etag(&second);
    assert_eq!(second.status(), StatusCode::OK);

    let pages = [
        ("?limit=1", 0, json!(1)),
        ("?limit=1&offset=1", 1, Value::Null),
    ];
    let mut ids = Vec::new();
    for (query, offset, next) in pages {
        let response = fixture
            .call(Method::GET, query, &ADMIN, None, Body::empty())
            .await;
        assert_eq!(etag(&response), rev);
        let body = json_response(response, StatusCode::OK).await;
        assert_eq!(body["total"], 2);
        assert_eq!(body["offset"], offset);
        assert_eq!(body["limit"], 1);
        assert_eq!(body["next_offset"], next);
        assert_eq!(body["entries"].as_array().unwrap().len(), 1);
        let row = &body["entries"][0];
        assert_eq!(row["redacted"], false);
        assert_eq!(
            row["counts_text"],
            json!({"seen":"0","allowed":"0","asked":"0","denied":"0"})
        );
        ids.push(row["entry"]["id"].clone());
    }
    assert_ne!(ids[0], ids[1]);

    let response = fixture
        .call(Method::GET, "/export", &ADMIN, None, Body::empty())
        .await;
    assert_eq!(etag(&response), rev);
    let before = json_response(response, StatusCode::OK).await;
    assert_eq!(before["omitted_sensitive_entries"], 0);
    assert_eq!(before["omitted_quarantined_entries"], 0);
    assert_eq!(before["document"]["entries"].as_array().unwrap().len(), 2);

    let writer = fixture.state.config_write_lock.lock_owned().await;
    let mut reading = Box::pin(fixture.call(Method::GET, "", &ADMIN, None, Body::empty()));
    std::future::poll_fn(|context| {
        assert!(reading.as_mut().poll(context).is_pending());
        Poll::Ready(())
    })
    .await;
    fixture.state.config.write().await.redact_keys = vec!["pattern".into()];
    drop(writer);
    let response = reading.await;
    assert_eq!(etag(&response), rev);
    let body = json_response(response, StatusCode::OK).await;
    for row in body["entries"].as_array().unwrap() {
        assert_eq!(row["redacted"], true);
        let pattern = row["entry"]["pattern"].as_str().unwrap();
        assert!(!pattern.contains("allocation-first"));
        assert!(!pattern.contains("allocation-second"));
    }

    let response = fixture
        .call(Method::GET, "/export", &ADMIN, None, Body::empty())
        .await;
    assert_eq!(etag(&response), rev);
    let exported = json_response(response, StatusCode::OK).await;
    assert_eq!(exported["omitted_sensitive_entries"], 2);
    assert_eq!(exported["omitted_quarantined_entries"], 0);
    assert_eq!(exported["document"]["entries"], json!([]));
    assert_eq!(exported["document"]["quarantine"], json!([]));
    assert_eq!(
        fixture
            .state
            .allocations_runtime
            .snapshot()
            .await
            .snapshot
            .document
            .entries
            .len(),
        2
    );
}

#[tokio::test]
async fn stats_distinguish_expired_disabled_and_uninitialized_allocations() {
    let fixture = Fixture::protected(true).await;
    let before = fixture.state.allocations_runtime.snapshot().await;
    fixture
        .state
        .allocations_runtime
        .mutate(
            before.snapshot.version,
            AllocationMutation::AddManual(draft("echo expired-fixture", AllocationVerdict::Ask)),
            Utc::now() - Duration::days(31),
        )
        .await
        .unwrap();

    let before = fixture.state.allocations_runtime.snapshot().await;
    let response = fixture
        .call(Method::GET, "/stats", &ADMIN, None, Body::empty())
        .await;
    assert_eq!(etag(&response), format!("\"{}\"", before.snapshot.version));
    let active = json_response(response, StatusCode::OK).await;
    assert_eq!(
        active["counts"],
        json!({"total":1,"pending":0,"pinned":0,"expired":1,"quarantined":0})
    );
    assert_eq!(
        active["activity"],
        json!({"hits":"0","misses":"0","judge_calls_saved":"0","since":"runtime_start"})
    );
    assert_eq!(fixture.state.allocations_runtime.snapshot().await, before);

    assert_eq!(
        active["enforcement_active"],
        fixture.state.config.read().await.enabled
    );
    fixture.state.config.write().await.enabled = false;
    let response = fixture
        .call(Method::GET, "/stats", &ADMIN, None, Body::empty())
        .await;
    let inactive = json_response(response, StatusCode::OK).await;
    assert_eq!(inactive["ready"], true);
    assert_eq!(inactive["enabled"], true);
    assert_eq!(inactive["enforcement_active"], false);
    assert_eq!(inactive["counts"], active["counts"]);

    for (initialized, enabled, expected_ready, export_status, code) in [
        (true, false, true, StatusCode::CONFLICT, "disabled"),
        (
            false,
            true,
            false,
            StatusCode::SERVICE_UNAVAILABLE,
            "not_ready",
        ),
    ] {
        let mut config = ModelWardenConfig::default_valid();
        config.allocations.enabled = enabled;
        let fixture =
            Fixture::with_config(private_test_tempdir().unwrap(), config, initialized).await;
        let response = fixture
            .call(Method::GET, "/stats", &[], None, Body::empty())
            .await;
        let status = json_response(response, StatusCode::OK).await;
        assert_eq!(status["ready"], expected_ready);
        assert_eq!(status["enabled"], false);
        assert_eq!(status["persistence_configured"], true);
        assert_eq!(status["enforcement_active"], false);
        assert_eq!(status["counts"]["total"], 0);
        assert_eq!(status["activity"], active["activity"]);

        let response = fixture
            .call(Method::GET, "/export", &[], None, Body::empty())
            .await;
        let exported = json_response(response, export_status).await;
        let error = &exported["error"];
        assert_eq!(
            if initialized {
                &error["error"]["code"]
            } else {
                &error["code"]
            },
            code
        );
    }
}

fn starter_seed() -> Value {
    let store = AllocationStore::new(AllocationsConfig {
        enabled: true,
        ..AllocationsConfig::default()
    })
    .unwrap();
    let now = Utc::now();
    let mut rows = Vec::new();
    for (pattern, verdict) in [
        ("git status --short", AllocationVerdict::Allow),
        ("git status --porcelain", AllocationVerdict::Ask),
        ("git status --porcelain=v1", AllocationVerdict::Deny),
    ] {
        let result = store
            .apply(
                store.snapshot().version,
                AllocationMutation::AddManual(draft(pattern, verdict)),
                now,
            )
            .unwrap();
        rows.push(json!({
            "id": result.ids[0],
            "tool_name": "shell",
            "kind": "exact",
            "pattern": pattern,
            "verdict": verdict,
            "confidence": 90,
            "risk_tier": 2,
            "source": "harvest",
            "provenance": "harvest-consensus",
            "execution_engine": false,
            "hard_safety_floor": false,
        }));
    }
    json!({
        "seed_schema_version": mw_core::allocations::seed::ALLOCATION_SEED_SCHEMA_VERSION,
        "normalizer_version": mw_core::allocations::ALLOCATION_NORMALIZER_VERSION,
        "generated_at": now,
        "entries": rows,
    })
}

#[tokio::test]
async fn imports_require_review_and_preserve_seed_verdicts_through_export() {
    let fixture = Fixture::protected(true).await;
    let session_owned = fixture.session_creds().await;
    let session = as_header_refs(&session_owned);
    let (rev, _) = list(&fixture, &ADMIN).await;
    let seed = starter_seed();
    let response = fixture
        .call(Method::POST, "/import", &[], Some(&rev), seed.to_string())
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let response = fixture
        .call(Method::POST, "/import", &session, None, seed.to_string())
        .await;
    assert_eq!(response.status(), StatusCode::PRECONDITION_REQUIRED);

    let response = fixture
        .call(
            Method::POST,
            "/import",
            &session,
            Some(&rev),
            seed.to_string(),
        )
        .await;
    let imported_rev = etag(&response);
    let imported = json_response(response, StatusCode::OK).await;
    assert_eq!(imported["result"]["import"]["admitted"], 3);
    assert_eq!(imported["result"]["import"]["rejected"], 0);
    let (_, pending) = list(&fixture, &ADMIN).await;
    let mut verdicts = Vec::new();
    for row in pending["entries"].as_array().unwrap() {
        assert_eq!(row["entry"]["status"], "pending");
        assert_eq!(row["entry"]["pinned"], false);
        assert_eq!(row["entry"]["source"], "harvest");
        assert_eq!(row["entry"]["provenance"], "harvest-consensus");
        verdicts.push(row["entry"]["verdict"].as_str().unwrap());
    }
    verdicts.sort_unstable();
    assert_eq!(verdicts, ["allow", "ask", "deny"]);
    let ask = pending["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["entry"]["verdict"] == "ask")
        .unwrap();
    let ask_id = ask["entry"]["id"].as_str().unwrap();
    let response = fixture
        .call(
            Method::POST,
            &format!("/{ask_id}/pin"),
            &session,
            Some(&imported_rev),
            r#"{"pinned":true}"#,
        )
        .await;
    let refused = json_response(response, StatusCode::UNPROCESSABLE_ENTITY).await;
    assert_eq!(refused["error"]["error"]["code"], "invalid_entry");

    let response = fixture
        .call(
            Method::POST,
            "/approve",
            &session,
            Some(&imported_rev),
            json!({"ids": imported["result"]["ids"], "pin":true}).to_string(),
        )
        .await;
    let approved_rev = etag(&response);
    assert_eq!(
        json_response(response, StatusCode::OK).await["result"]["changed"],
        true
    );
    let response = fixture
        .call(Method::GET, "/export", &ADMIN, None, Body::empty())
        .await;
    assert_eq!(etag(&response), approved_rev);
    let exported = json_response(response, StatusCode::OK).await;
    assert_eq!(exported["omitted_sensitive_entries"], 0);
    assert_eq!(exported["omitted_quarantined_entries"], 0);
    let rows = exported["document"]["entries"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    for row in rows {
        assert_eq!(row["status"], "approved");
        assert_eq!(row["pinned"], true);
    }
    assert_eq!(
        rows.iter().find(|row| row["id"] == ask_id).unwrap()["verdict"],
        "ask"
    );

    let fresh = Fixture::protected(true).await;
    let fresh_session_owned = fresh.session_creds().await;
    let fresh_session = as_header_refs(&fresh_session_owned);
    let (fresh_rev, _) = list(&fresh, &ADMIN).await;
    let response = fresh
        .call(
            Method::POST,
            "/import",
            &fresh_session,
            Some(&fresh_rev),
            exported.to_string(),
        )
        .await;
    assert_eq!(
        json_response(response, StatusCode::OK).await["result"]["import"]["admitted"],
        3
    );
    let (_, restored) = list(&fresh, &ADMIN).await;
    for row in restored["entries"].as_array().unwrap() {
        assert_eq!(row["entry"]["status"], "pending");
        assert_eq!(row["entry"]["pinned"], false);
    }
    assert!(
        restored["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["entry"]["verdict"] == "ask")
    );
}

#[tokio::test]
async fn imports_refuse_forged_authority_unknown_envelopes_and_disabled_store() {
    let fixture = Fixture::protected(true).await;
    let session_owned = fixture.session_creds().await;
    let session = as_header_refs(&session_owned);
    let (rev, initial) = list(&fixture, &ADMIN).await;
    let seed = starter_seed();
    let mut forged = seed.clone();
    let rows = forged["entries"].as_array_mut().unwrap();
    rows[0]["source"] = json!("judge");
    rows[0]["provenance"] = json!("live-judge");
    rows[1]["hard_safety_floor"] = json!(true);
    rows[2]["id"] = json!("forged");
    let response = fixture
        .call(
            Method::POST,
            "/import",
            &session,
            Some(&rev),
            forged.to_string(),
        )
        .await;
    assert_eq!(etag(&response), rev);
    let result = json_response(response, StatusCode::OK).await;
    assert_eq!(result["result"]["changed"], false);
    assert_eq!(result["result"]["import"]["admitted"], 0);
    assert_eq!(result["result"]["import"]["rejected"], 3);
    for row in result["result"]["import"]["rows"].as_array().unwrap() {
        assert_eq!(row["error"]["code"], "invalid_entry");
        assert_eq!(row["id"], Value::Null);
    }

    let mut unknown = seed.clone();
    unknown["unrecognized"] = json!(true);
    let response = fixture
        .call(
            Method::POST,
            "/import",
            &session,
            Some(&rev),
            unknown.to_string(),
        )
        .await;
    let body = json_response(response, StatusCode::BAD_REQUEST).await;
    assert_eq!(body["error"]["error"]["code"], "invalid_document");
    assert_eq!(list(&fixture, &ADMIN).await, (rev, initial));

    let disabled = Fixture::protected(false).await;
    let disabled_session_owned = disabled.session_creds().await;
    let disabled_session = as_header_refs(&disabled_session_owned);
    let (rev, initial) = list(&disabled, &ADMIN).await;
    let response = disabled
        .call(
            Method::POST,
            "/import",
            &disabled_session,
            Some(&rev),
            seed.to_string(),
        )
        .await;
    let body = json_response(response, StatusCode::CONFLICT).await;
    assert_eq!(body["error"]["error"]["code"], "disabled");
    assert_eq!(list(&disabled, &ADMIN).await, (rev, initial));
}

#[tokio::test]
async fn client_key_fallback_keeps_read_scope_without_unlocking_mutations() {
    let mut config = ModelWardenConfig::default_valid();
    config.api_key = CLIENT_KEY.into();
    config.allocations.enabled = true;
    let bearer = format!("Bearer {}", legacy_password_hash(&config).unwrap());
    let fixture = Fixture::with_config(private_test_tempdir().unwrap(), config, true).await;
    let (cookie, _csrf) = auth::test_login_session(&fixture.state, CLIENT_KEY)
        .await
        .unwrap();
    let cookie = cookie.split(';').next().unwrap();
    let baseline = fixture.state.allocations_runtime.snapshot().await;

    for credentials in [[("authorization", bearer.as_str())], [("cookie", cookie)]] {
        for path in ["", "/export", "/stats"] {
            let response = fixture
                .call(Method::GET, path, &credentials, None, Body::empty())
                .await;
            assert_eq!(response.status(), StatusCode::OK, "{path}");
        }
        for (method, path) in mutation_routes() {
            let response = fixture
                .call(method, path, &credentials, None, "not JSON")
                .await;
            let refused = json_response(response, StatusCode::FORBIDDEN).await;
            assert_eq!(refused["error"], "operator_password_required", "{path}");
        }
    }
    assert_eq!(fixture.state.allocations_runtime.snapshot().await, baseline);
}

#[tokio::test]
async fn a_revoked_grant_cannot_write_after_waiting_for_the_config_writer() {
    let mut config = ModelWardenConfig::default_valid();
    config.dashboard.password = PASSWORD.into();
    config.allocations.enabled = true;
    let digest = legacy_password_hash(&config).unwrap();
    let fixture = Fixture::with_config(private_test_tempdir().unwrap(), config, true).await;
    let (cookie, csrf) = auth::test_login_session(&fixture.state, PASSWORD)
        .await
        .unwrap();
    let cookie_pair = cookie.split(';').next().unwrap();
    let credentials = [("cookie", cookie_pair), (auth::CSRF_HEADER, csrf.as_str())];
    let (rev, initial) = list(&fixture, &credentials).await;
    let data =
        serde_json::to_string(&draft("echo legacy-fixture", AllocationVerdict::Ask)).unwrap();
    let writer = fixture.state.config_write_lock.lock_owned().await;
    let mut request =
        Box::pin(fixture.call(Method::POST, "", &credentials, Some(&rev), data.clone()));
    std::future::poll_fn(|context| {
        assert!(request.as_mut().poll(context).is_pending());
        Poll::Ready(())
    })
    .await;
    fixture
        .state
        .authentication
        .apply(OperatorAuthState::prepare_legacy(None));
    fixture
        .state
        .authentication
        .apply(OperatorAuthState::prepare_legacy(Some(digest)));
    drop(writer);

    let body = json_response(request.await, StatusCode::UNAUTHORIZED).await;
    assert_eq!(body["error"], "authentication_required");
    let (fresh_cookie, fresh_csrf) = auth::test_login_session(&fixture.state, PASSWORD)
        .await
        .unwrap();
    let fresh_pair = fresh_cookie.split(';').next().unwrap();
    let fresh_creds = [
        ("cookie", fresh_pair),
        (auth::CSRF_HEADER, fresh_csrf.as_str()),
    ];
    assert_eq!(list(&fixture, &fresh_creds).await, (rev.clone(), initial));
    let response = fixture
        .call(Method::POST, "", &fresh_creds, Some(&rev), data)
        .await;
    assert_eq!(
        json_response(response, StatusCode::OK).await["result"]["changed"],
        true
    );
}
