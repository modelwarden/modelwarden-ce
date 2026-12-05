use super::*;

use std::{path::Path, sync::Arc, time::Duration};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::Request,
    http::Method,
};
use mw_core::sensitive_file::{private_test_tempdir, write_sensitive_file_sync};
use tokio::sync::RwLock;
use tower::ServiceExt;

use crate::{config_persistence::config_revision, operator_auth::legacy_password_hash};

const SETTINGS: &str = "/admin/api/v1/allocations/settings";

fn fixture(directory: &Path, mut config: ModelWardenConfig) -> AppState {
    config.audit.log_dir = directory.join("audit").display().to_string();
    config.logging.folder = directory.join("logs").display().to_string();
    config.kill_switch.sentinel_path = directory.join("sentinel").display().to_string();
    crate::server::config_write_state(Arc::new(RwLock::new(config)), directory.join("config.json"))
}

fn operator(state: AppState) -> Router {
    crate::operator_api::router(state, "127.0.0.1")
}

async fn get(app: &Router, credentials: Option<&str>) -> Response {
    let mut request = Request::builder()
        .method(Method::GET)
        .uri(SETTINGS)
        .header(header::HOST, "127.0.0.1:3758");
    if let Some(credentials) = credentials {
        request = request.header(header::AUTHORIZATION, credentials);
    }
    app.clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn json_response(response: Response, status: StatusCode) -> Value {
    assert_eq!(response.status(), status);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    assert!(response.headers().get(header::ETAG).is_none());
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn saved_get_pairs_the_raw_revision_with_only_the_three_saved_rows() {
    let directory = private_test_tempdir().unwrap();
    let state = fixture(directory.path(), ModelWardenConfig::default_valid());
    let path = state.config_file_path.as_deref().unwrap();
    let mut saved = serde_json::to_value(state.config.read().await.clone()).unwrap();
    saved["api_key"] = json!("synthetic-settings-private-value");
    saved["allocations"] = json!({"enabled": true, "ttl_days": 91, "max_entries": 4321});
    let bytes = serde_json::to_vec_pretty(&saved).unwrap();
    write_sensitive_file_sync(path, &bytes).unwrap();
    let typed: ModelWardenConfig = serde_json::from_slice(&bytes).unwrap();
    let revision = config_document_revision(&saved);
    assert_ne!(revision, config_revision(&typed));

    let app = operator(state.clone());
    let _writer = state.config_write_lock.lock_owned().await;
    let response = tokio::time::timeout(Duration::from_secs(1), get(&app, None))
        .await
        .expect("saved reads do not queue behind the configuration writer");
    let body = json_response(response, StatusCode::OK).await;
    assert_eq!(body["revision"], revision);
    assert!(
        !body
            .to_string()
            .contains("synthetic-settings-private-value")
    );
    let rows = body["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    for (row, (id, label, kind, current, default)) in rows.iter().zip([
        (
            "allocations.enabled",
            "Saved decision matching and storage",
            "boolean",
            json!(true),
            json!(false),
        ),
        (
            "allocations.ttl_days",
            "Allocation expiry in days",
            "integer",
            json!(91),
            json!(30),
        ),
        (
            "allocations.max_entries",
            "Maximum saved decisions",
            "integer",
            json!(4321),
            json!(10_000),
        ),
    ]) {
        assert_eq!(row["spec"]["id"], id);
        assert_eq!(row["spec"]["label"], label);
        assert_eq!(row["spec"]["category"], "safety");
        assert_eq!(row["spec"]["value_kind"], json!({"kind": kind}));
        assert_eq!(row["spec"]["mutability"], json!({"kind": "editable"}));
        assert_eq!(row["spec"]["apply_mode"], "runtime");
        assert_eq!(row["spec"]["danger"], "caution");
        assert_eq!(row["current"], json!({"kind":"value","value":current}));
        assert_eq!(row["default"], json!({"kind":"value","value":default}));
        assert_eq!(row["expected_json"], row["current"].to_string());
        assert_eq!(row["current_json"], current.to_string());
        assert_eq!(row["default_json"], default.to_string());
        assert_eq!(row["changed"], true);
        assert_eq!(row["allowed"], true);
        assert_eq!(row["automatic_retry_safe"], true);
        assert_eq!(row["locked_choices"], json!([]));
    }
    assert_eq!(std::fs::read(path).unwrap(), bytes);
    assert!(!state.config.read().await.allocations.enabled);
}

#[tokio::test]
async fn absent_saved_file_uses_one_running_snapshot_and_requires_a_read_grant() {
    let directory = private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.api_key = "fixture-client-key".into();
    config.allocations.ttl_days = 45;
    let credential = format!("Bearer {}", legacy_password_hash(&config).unwrap());
    let state = fixture(directory.path(), config);
    let app = operator(state.clone());
    let refused = json_response(get(&app, None).await, StatusCode::UNAUTHORIZED).await;
    assert_eq!(refused["error"], "session_expired");

    let expected = config_revision(&state.config.read().await.clone());
    let response = json_response(get(&app, Some(&credential)).await, StatusCode::OK).await;
    assert_eq!(response["revision"], expected);
    assert_eq!(
        response["rows"][1]["current"],
        json!({"kind":"value","value":45})
    );
    assert!(!state.config_file_path.as_deref().unwrap().exists());

    let mut no_config_path = state;
    no_config_path.config_file_path = None;
    let response_without_path = json_response(
        get(&operator(no_config_path), Some(&credential)).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(response_without_path, response);
}

#[tokio::test]
async fn corrupt_saved_document_conflicts_without_disclosing_its_values() {
    let directory = private_test_tempdir().unwrap();
    let state = fixture(directory.path(), ModelWardenConfig::default_valid());
    let path = state.config_file_path.as_deref().unwrap();
    let app = operator(state.clone());
    let initial_errors = state.error_store.lock().unwrap().len();
    let running = config_revision(&state.config.read().await.clone());

    for (bytes, kind) in [
        (
            r#"{"outer":{"private-test-key":1,"private-test-key":"private-test-value"}}"#,
            "duplicate object key",
        ),
        (
            r#"{"outer":[{"private-test-key":1,"private-test-key":"private-test-value"}]}"#,
            "duplicate object key",
        ),
        (
            r#"{"version":"0.1.0","allocations":{"ttl_days":"private-test-value"}}"#,
            "invalid type",
        ),
        (
            r#"{"version":"0.1.0","allocations":[] } true"#,
            "trailing characters",
        ),
    ] {
        write_sensitive_file_sync(path, bytes.as_bytes()).unwrap();
        let body = json_response(get(&app, None).await, StatusCode::CONFLICT).await;
        let message = body["error"].as_str().unwrap();
        assert_eq!(body["code"], "config_file_invalid");
        assert!(message.contains("line ") && message.contains("column "));
        assert!(message.contains(&format!("({kind})")));
        assert!(message.contains("running settings are unchanged"));
        assert!(!message.contains("private-test"));
        assert!(!message.contains(path.to_str().unwrap()));
        assert_eq!(std::fs::read(path).unwrap(), bytes.as_bytes());
    }
    assert_eq!(state.error_store.lock().unwrap().len(), initial_errors);
    assert_eq!(config_revision(&state.config.read().await.clone()), running);
}

#[tokio::test]
async fn protected_read_failure_stays_an_operational_error() {
    let directory = private_test_tempdir().unwrap();
    let state = fixture(directory.path(), ModelWardenConfig::default_valid());
    let path = state.config_file_path.as_deref().unwrap();
    std::fs::create_dir(path).unwrap();
    let initial_errors = state.error_store.lock().unwrap().len();
    let app = operator(state.clone());
    let body = json_response(get(&app, None).await, StatusCode::INTERNAL_SERVER_ERROR).await;
    assert_eq!(
        body,
        json!({
            "code": "settings_unavailable",
            "error": "Saved settings are unavailable. Reload before trying again."
        })
    );
    assert_eq!(state.error_store.lock().unwrap().len(), initial_errors + 1);
    assert!(path.is_dir());
}

#[test]
fn strict_json_preserves_large_unsigned_integers_and_fixed_error_kinds() {
    let UniqueValue(value) = serde_json::from_str(r#"{"number":18446744073709551615}"#).unwrap();
    assert_eq!(value["number"].as_u64(), Some(u64::MAX));
    assert_eq!(
        parser_error_kind("missing field \x60x\x60"),
        "missing field"
    );
    assert_eq!(
        parser_error_kind("invalid type: string \"x\""),
        "invalid type"
    );
    assert_eq!(
        parser_error_kind("expected value at line 1"),
        "expected value"
    );
    assert_eq!(
        parser_error_kind("something else"),
        "the file does not match the configuration schema"
    );
}
