//! A transient OAuth refresh failure stays recoverable in process diagnostics.
//! The isolated child keeps the OAuth store override and tracing subscriber local.

use std::{process::Command, sync::Arc};

use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::post};
use futures::FutureExt;
use mw_core::observability::ErrorStore;
use mw_proxy::{
    error_capture,
    provider_auth::{
        OpenAiOAuthCredential, OpenAiOAuthRefreshErrorKind,
        refresh_openai_oauth_credential_if_needed_detailed, save_openai_oauth_credential_to_path,
    },
};
use serde_json::json;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::prelude::*;

const CHILD_ENV: &str = "MODELWARDEN_OAUTH_RECOVERY_SEVERITY_CHILD";

async fn spawn(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback fixture");
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    format!("http://{address}")
}

async fn child_case() {
    async fn refresh_unavailable() -> impl IntoResponse {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":"temporarily_unavailable"})),
        )
    }

    let refresh = spawn(Router::new().route("/token", post(refresh_unavailable))).await;
    let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
    // SAFETY: this is a purpose-launched child process with no sibling tests.
    let oauth_dir = temp.path().join("oauth");
    mw_core::sensitive_file::create_private_directory(&oauth_dir).unwrap();
    let openai_dir = oauth_dir.join("openai");
    mw_core::sensitive_file::create_private_directory(&openai_dir).unwrap();
    unsafe { std::env::set_var("MODELWARDEN_OAUTH_STORE_DIR", &oauth_dir) };
    let credential_ref = "transient-refresh";
    let credential_path = temp
        .path()
        .join("oauth")
        .join("openai")
        .join(format!("{credential_ref}.json"));
    save_openai_oauth_credential_to_path(
        &credential_path,
        &OpenAiOAuthCredential {
            access_token: "expired-access".into(),
            refresh_token: "refresh-token".into(),
            token_url: format!("{refresh}/token"),
            client_id: "fixture-client".into(),
            client_secret: String::new(),
            expires_at: Some(0),
            refreshed_at: None,
            token_type: "Bearer".into(),
            scopes: vec!["openid".into()],
            account_label: String::new(),
            workspace_id: String::new(),
            plan_type: String::new(),
            account_email: String::new(),
            account_is_fedramp: false,
        },
    )
    .await
    .unwrap();

    // Scope the production process-ERROR bridge around the refresh itself.
    // This directly proves the transient 503 emits no ERROR event without a
    // process-global subscriber or cross-test contamination.
    let (capture, mut capture_handle) = error_capture::layer();
    let capture_store = Arc::new(std::sync::Mutex::new(ErrorStore::new()));
    let refresh_error = refresh_openai_oauth_credential_if_needed_detailed(
        &reqwest::Client::new(),
        credential_ref,
        false,
        60,
    )
    .with_subscriber(tracing_subscriber::registry().with(capture))
    .await
    .unwrap_err();
    assert_eq!(refresh_error.kind, OpenAiOAuthRefreshErrorKind::Transient);
    capture_handle.attach(&capture_store).unwrap();
    capture_handle.flush().unwrap();
    {
        let captured = capture_store.lock().unwrap();
        assert!(
            captured.is_empty(),
            "scoped process ERROR capture must remain empty: {:?}",
            captured.all(0, usize::MAX)
        );
    }
    drop(capture_handle);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oauth_refresh_503_is_transient_without_process_errors() {
    if std::env::var_os(CHILD_ENV).is_some() {
        let result = std::panic::AssertUnwindSafe(child_case())
            .catch_unwind()
            .await;
        // The scoped capture worker can remain referenced by Hyper connection
        // tasks until runtime teardown. This purpose-launched child reports
        // the completed assertions directly and never runs sibling tests.
        std::process::exit(if result.is_ok() { 0 } else { 1 });
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("oauth_refresh_503_is_transient_without_process_errors")
        .arg("--nocapture")
        .env(CHILD_ENV, "1")
        .output()
        .expect("spawn isolated OAuth recovery test child");
    assert!(
        output.status.success(),
        "isolated child failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
