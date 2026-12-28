use std::{path::Path, sync::Arc};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
    response::Response,
};
use mw_core::{
    config::ModelWardenConfig,
    credentials::{DashboardAuthenticationConfig, SecretReference, hash_password},
    observability::error_monitoring::{ErrorCategory, ErrorReport, ErrorSeverity, ErrorStore},
    sensitive_file::{private_test_tempdir, write_sensitive_file_sync},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use tower::ServiceExt;

const ERRORS: &str = "/admin/api/v1/errors";
const HOST: &str = "localhost:3758";
const CLIENT_KEY: &str = "fixture-client-key";
const ADMIN_BEARER: &str = "fixture-operator-bearer";

struct Fixture {
    app: Router,
    _directory: tempfile::TempDir,
}

fn fixture(store: ErrorStore) -> Fixture {
    fixture_with_config(store, |_, _| {})
}

fn fixture_with_config(
    store: ErrorStore,
    configure: impl FnOnce(&mut ModelWardenConfig, &Path),
) -> Fixture {
    let directory = private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.audit.log_dir = directory.path().join("audit").display().to_string();
    config.logging.folder = directory.path().join("logs").display().to_string();
    config.kill_switch.sentinel_path = directory.path().join("sentinel").display().to_string();
    config.proxy.models_dev_refresh_hours = 0;
    configure(&mut config, directory.path());
    let built = mw_proxy::server::build_router_with_config_path_and_listener(
        Arc::new(RwLock::new(config)),
        directory.path().join("config.json"),
        "127.0.0.1",
    );
    assert!(built.operator_auth_ready && built.client_key_ready);
    *built.error_store.lock().unwrap() = store;
    Fixture {
        app: built.router,
        _directory: directory,
    }
}

impl Fixture {
    async fn send(&self, method: Method, path: &str, host: &str, bearer: Option<&str>) -> Response {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, host);
        if let Some(bearer) = bearer {
            request = request.header(header::AUTHORIZATION, format!("Bearer {bearer}"));
        }
        self.app
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    async fn get_json(&self, path: &str, status: StatusCode) -> Value {
        let response = self.send(Method::GET, path, HOST, None).await;
        assert_eq!(response.status(), status);
        json_body(response).await
    }
}

async fn json_body(response: Response) -> Value {
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let bytes = to_bytes(response.into_body(), 512 * 1024).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn error_listing_returns_groups() {
    let mut store = ErrorStore::new();
    store.push(ErrorReport::new(
        ErrorCategory::Panic,
        ErrorSeverity::Fatal,
        "test panic".into(),
        "backtrace line 1\nbacktrace line 2".into(),
    ));
    store.push(ErrorReport::new(
        ErrorCategory::ConfigError,
        ErrorSeverity::Error,
        "invalid config".into(),
        "config stack".into(),
    ));

    let fixture = fixture(store);
    let body = fixture.get_json(ERRORS, StatusCode::OK).await;
    assert_eq!(body["total"], 2, "should have 2 error groups");
    let groups = body["groups"].as_array().unwrap();
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0]["category"], "ConfigError");
    assert_eq!(groups[1]["category"], "Panic");
}

#[tokio::test]
async fn error_listing_empty_store_returns_empty() {
    let fixture = fixture(ErrorStore::new());
    let body = fixture.get_json(ERRORS, StatusCode::OK).await;
    assert_eq!(
        body,
        json!({
            "groups": [], "total": 0, "offset": 0, "start": 0,
            "limit": 50, "severity": "errors", "scope": "current_process_memory"
        })
    );
}

#[tokio::test]
async fn error_detail_returns_group() {
    let mut store = ErrorStore::new();
    let report = ErrorReport::new(
        ErrorCategory::JudgeFailure,
        ErrorSeverity::Error,
        "judge timeout".into(),
        "judge stack".into(),
    );
    let group_id = report.id;
    store.push(report);

    let fixture = fixture(store);
    let body = fixture
        .get_json(&format!("{ERRORS}/{group_id}"), StatusCode::OK)
        .await;
    assert_eq!(body["group"]["category"], "JudgeFailure");
    assert_eq!(body["group"]["message"], "judge timeout");
    assert_eq!(body["total_occurrences"], 1);
    assert_eq!(body["occurrences"][0]["id"], group_id.to_string());
    assert_eq!(body["occurrences"][0]["stack"], "judge stack");
}

#[tokio::test]
async fn error_detail_not_found_returns_404() {
    let fixture = fixture(ErrorStore::new());
    let body = fixture
        .get_json(
            &format!("{ERRORS}/00000000-0000-0000-0000-000000000000"),
            StatusCode::NOT_FOUND,
        )
        .await;
    assert_eq!(body, json!({"error": "group_not_found"}));
}

#[tokio::test]
async fn error_detail_invalid_uuid_returns_400() {
    let fixture = fixture(ErrorStore::new());
    let body = fixture
        .get_json(&format!("{ERRORS}/not-a-uuid"), StatusCode::BAD_REQUEST)
        .await;
    assert_eq!(body, json!({"error": "invalid_group_id"}));
}

#[tokio::test]
async fn operational_default_and_warning_filter_keep_distinct_messages() {
    let mut store = ErrorStore::new();
    store.push(ErrorReport::new(
        ErrorCategory::UpstreamError,
        ErrorSeverity::Error,
        "terminal upstream failure".into(),
        "terminal backtrace".into(),
    ));
    store.push(ErrorReport::new(
        ErrorCategory::UpstreamError,
        ErrorSeverity::Warning,
        "upstream timeout".into(),
        "upstream backtrace".into(),
    ));

    let fixture = fixture(store);
    let operational = fixture.get_json(ERRORS, StatusCode::OK).await;
    assert_eq!(operational["total"], 1);
    assert_eq!(
        operational["groups"][0]["message"],
        "terminal upstream failure"
    );
    assert!(!operational.to_string().contains("upstream timeout"));
    let warning = fixture
        .get_json(&format!("{ERRORS}?severity=warn"), StatusCode::OK)
        .await;
    assert_eq!(warning["total"], 1);
    assert_eq!(warning["severity"], "warning");
    assert_eq!(warning["groups"][0]["message"], "upstream timeout");
    assert!(!warning.to_string().contains("terminal upstream failure"));
}

#[tokio::test]
async fn grouping_merges_same_category_message_stack() {
    let mut store = ErrorStore::new();
    for _ in 0..2 {
        store.push(ErrorReport::new(
            ErrorCategory::Panic,
            ErrorSeverity::Fatal,
            "duplicate panic".into(),
            "same stack".into(),
        ));
    }

    let fixture = fixture(store);
    let body = fixture.get_json(ERRORS, StatusCode::OK).await;
    assert_eq!(body["total"], 1, "duplicates should merge into 1 group");
    let groups = body["groups"].as_array().unwrap();
    assert_eq!(groups[0]["count"], 2, "merged group should have count 2");
}

#[tokio::test]
async fn error_reads_preserve_pagination_and_redact_every_occurrence() {
    let mut store = ErrorStore::new();
    let report = |index: usize, severity| {
        ErrorReport::new(
            ErrorCategory::InternalError,
            severity,
            format!("diagnostic-{index} customer_secret=private-message"),
            "stack customer_secret=private-stack".into(),
        )
        .with_fingerprint(format!("fixture:{severity:?}:{index}"))
        .with_metadata(json!({"nested": {"customer_secret": "private-metadata"}}))
    };
    let first = report(0, ErrorSeverity::Error);
    let group_id = first.id;
    store.push(first);
    for index in 1..55 {
        store.push(report(index, ErrorSeverity::Error));
    }
    store.push(report(100, ErrorSeverity::Warning));
    store.push(report(101, ErrorSeverity::Info));

    let fixture = fixture_with_config(store, |config, _| {
        config.redact_keys.push("customer_secret".into());
    });
    let default = fixture
        .get_json(
            &format!("{ERRORS}?start=1&offset=50&limit=25"),
            StatusCode::OK,
        )
        .await;
    assert_eq!(default["total"], 55);
    assert_eq!(default["offset"], 50);
    assert_eq!(default["start"], 50);
    assert_eq!(default["limit"], 25);
    assert_eq!(default["groups"].as_array().unwrap().len(), 5);
    assert_eq!(default["severity"], "errors");
    let all = fixture
        .get_json(&format!("{ERRORS}?severity=all&limit=1000"), StatusCode::OK)
        .await;
    assert_eq!(all["total"], 57);
    assert_eq!(all["groups"].as_array().unwrap().len(), 57);
    assert_eq!(all["limit"], 200);
    assert_eq!(all["scope"], "current_process_memory");
    let detail = fixture
        .get_json(&format!("{ERRORS}/{group_id}"), StatusCode::OK)
        .await;
    assert_eq!(detail["total_occurrences"], 1);
    assert!(
        detail["group"]["message"]
            .as_str()
            .unwrap()
            .contains("diagnostic-0")
    );
    assert!(
        detail["occurrences"][0]["stack"]
            .as_str()
            .unwrap()
            .contains("stack")
    );
    for response in [default, all, detail] {
        let rendered = response.to_string();
        for secret in ["private-message", "private-stack", "private-metadata"] {
            assert!(
                !rendered.contains(secret),
                "{secret} appeared in the response"
            );
        }
    }
}

#[tokio::test]
async fn errors_require_the_operator_host_and_admitted_read_authority() {
    let protected = fixture_with_config(ErrorStore::new(), |config, directory| {
        let path = directory.join("operator-bearer");
        write_sensitive_file_sync(&path, ADMIN_BEARER.as_bytes()).unwrap();
        config.api_key = CLIENT_KEY.into();
        config.dashboard.authentication = Some(DashboardAuthenticationConfig {
            version: 1,
            password_verifier: hash_password("fixture-operator-password").unwrap(),
            admin_bearer_ref: SecretReference::File { path },
            legacy_admin_bearer: false,
        });
    });
    let invalid_group = format!("{ERRORS}/invalid");
    for path in [ERRORS, invalid_group.as_str()] {
        for bearer in [None, Some(CLIENT_KEY)] {
            let response = protected.send(Method::GET, path, HOST, bearer).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
        let wrong_host = protected
            .send(Method::GET, path, "other.example.test", Some(ADMIN_BEARER))
            .await;
        assert_eq!(wrong_host.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            json_body(wrong_host).await["error"],
            "operator_host_rejected"
        );
    }
    let ok = protected
        .send(Method::GET, ERRORS, HOST, Some(ADMIN_BEARER))
        .await;
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(json_body(ok).await["total"], 0);
    let malformed = protected
        .send(Method::GET, &invalid_group, HOST, Some(ADMIN_BEARER))
        .await;
    assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(malformed).await["error"], "invalid_group_id");

    let legacy = fixture_with_config(ErrorStore::new(), |config, _| {
        config.api_key = CLIENT_KEY.into();
    });
    let digest = format!("{:x}", Sha256::digest(CLIENT_KEY.as_bytes()));
    let fallback = legacy.send(Method::GET, ERRORS, HOST, Some(&digest)).await;
    assert_eq!(fallback.status(), StatusCode::OK);
}

#[tokio::test]
async fn removed_pages_and_unregistered_methods_do_not_serve_error_data() {
    let fixture = fixture_with_config(ErrorStore::new(), |config, directory| {
        let path = directory.join("operator-bearer");
        write_sensitive_file_sync(&path, ADMIN_BEARER.as_bytes()).unwrap();
        config.api_key = CLIENT_KEY.into();
        config.dashboard.authentication = Some(DashboardAuthenticationConfig {
            version: 1,
            password_verifier: hash_password("fixture-operator-password").unwrap(),
            admin_bearer_ref: SecretReference::File { path },
            legacy_admin_bearer: false,
        });
    });
    for page in ["/admin/errors", "/admin/errors/not-a-uuid"] {
        let response = fixture
            .send(Method::GET, page, HOST, Some(ADMIN_BEARER))
            .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(json_body(response).await, json!({"error": "not_found"}));
    }
    let response = fixture
        .send(Method::DELETE, ERRORS, HOST, Some(ADMIN_BEARER))
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(response).await["code"],
        "operator_session_required"
    );

    let login = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/login")
                .header(header::HOST, HOST)
                .header(header::ORIGIN, format!("http://{HOST}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"password": "fixture-operator-password"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::OK);
    let cookie = login.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let csrf = login.headers()["x-mw-csrf"].to_str().unwrap().to_string();
    let session_delete = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(ERRORS)
                .header(header::HOST, HOST)
                .header(header::ORIGIN, format!("http://{HOST}"))
                .header(header::COOKIE, cookie)
                .header("x-mw-csrf", csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(session_delete.status(), StatusCode::METHOD_NOT_ALLOWED);
}

// Process panic capture is exercised through the production hook in
// error_capture::tests::panic_hook_never_waits_for_store_or_full_queue.
// It runs in an isolated subprocess so other API tests retain their own hook.
