//! Cross-operation lifecycle regressions for the OpenAI OAuth credential store.
//!
//! These tests are a child of `provider_auth`, so they can verify coordinator
//! identity without adding production test hooks. Every HTTP peer is an owned
//! loopback receiver and every credential path belongs to a temporary directory.

use super::*;

use std::{
    collections::HashMap,
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::Poll,
    time::Duration,
};

use axum::{
    Form, Json, Router, extract::State, http::StatusCode, response::IntoResponse, routing::post,
};
use mw_core::observability::{ErrorCategory, ErrorSeverity, ErrorStore};
use serde_json::json;
use tokio::{net::TcpListener, sync::Notify};
use tracing::instrument::WithSubscriber;
use tracing_subscriber::prelude::*;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

struct RunningServer {
    endpoint: String,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

#[derive(Default)]
struct TokenGate {
    calls: AtomicUsize,
    first_started: Notify,
    release_first: Notify,
}

async fn gated_token(
    State(gate): State<Arc<TokenGate>>,
    Form(form): Form<HashMap<String, String>>,
) -> impl IntoResponse {
    assert_eq!(
        form.get("refresh_token").map(String::as_str),
        Some("refresh-a")
    );
    let call = gate.calls.fetch_add(1, Ordering::SeqCst);
    if call == 0 {
        gate.first_started.notify_one();
        gate.release_first.notified().await;
    }
    Json(json!({
        "access_token": "refreshed-a",
        "refresh_token": "refresh-a-next",
        "expires_in": 3600,
        "token_type": "Bearer"
    }))
}

#[derive(Default)]
struct FailureReceiver {
    calls: AtomicUsize,
}

async fn failing_token(State(receiver): State<Arc<FailureReceiver>>) -> impl IntoResponse {
    receiver.calls.fetch_add(1, Ordering::SeqCst);
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({"error": "temporarily_unavailable"})),
    )
}

#[derive(Default)]
struct LoginReceiver {
    calls: AtomicUsize,
}

async fn login_token(State(receiver): State<Arc<LoginReceiver>>) -> impl IntoResponse {
    receiver.calls.fetch_add(1, Ordering::SeqCst);
    Json(json!({
        "access_token": "stale-login-access",
        "refresh_token": "stale-login-refresh",
        "expires_in": 3600,
        "token_type": "Bearer"
    }))
}

async fn spawn_server(app: Router) -> RunningServer {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    RunningServer {
        endpoint: format!("http://{address}"),
        handle,
    }
}

fn expired_credential(token_url: &str) -> OpenAiOAuthCredential {
    OpenAiOAuthCredential {
        access_token: "access-a".into(),
        refresh_token: "refresh-a".into(),
        token_url: token_url.into(),
        client_id: "client-a".into(),
        client_secret: String::new(),
        expires_at: Some(0),
        refreshed_at: None,
        token_type: "Bearer".into(),
        scopes: vec!["openid".into()],
        account_label: "Account A".into(),
        workspace_id: "workspace-a".into(),
        plan_type: "pro".into(),
        account_email: "account-a@example.test".into(),
        account_is_fedramp: false,
    }
}

fn durable_credential(access_token: &str) -> OpenAiOAuthCredential {
    OpenAiOAuthCredential {
        access_token: access_token.into(),
        refresh_token: format!("{access_token}-refresh"),
        token_url: "http://127.0.0.1/unused-token-endpoint".into(),
        client_id: "client-b".into(),
        client_secret: String::new(),
        expires_at: Some(4_102_444_800),
        refreshed_at: None,
        token_type: "Bearer".into(),
        scopes: vec!["openid".into()],
        account_label: "Account B".into(),
        workspace_id: "workspace-b".into(),
        plan_type: "pro".into(),
        account_email: "account-b@example.test".into(),
        account_is_fedramp: false,
    }
}

#[tokio::test]
async fn oauth_publication_guard_serializes_replacement_and_coalesces_shared_owner() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = dir.path().join("credential.json");
    save_openai_oauth_credential_to_path(&path, &durable_credential("old"))
        .await
        .unwrap();
    let observed =
        observe_openai_oauth_credential_at_path(&reqwest::Client::new(), &path, "owner", false, 60)
            .await
            .unwrap();
    assert_eq!(observed.credential.unwrap().access_token, "old");
    let held = lock_oauth_generations(&[observed.generation.clone(), observed.generation.clone()])
        .unwrap();
    let replacement = durable_credential("replacement");
    let mut saving = Box::pin(save_openai_oauth_credential_to_path(&path, &replacement));
    assert!(std::future::poll_fn(|cx| Poll::Ready(saving.as_mut().poll(cx).is_pending())).await);
    assert_eq!(
        load_openai_oauth_credential_from_path(&path)
            .await
            .unwrap()
            .access_token,
        "old"
    );
    drop(held);
    tokio::time::timeout(TEST_TIMEOUT, saving)
        .await
        .unwrap()
        .unwrap();
    assert!(observed.generation.is_superseded());
    assert!(lock_oauth_generations(&[observed.generation]).is_none());
    assert_eq!(
        load_openai_oauth_credential_from_path(&path)
            .await
            .unwrap()
            .access_token,
        "replacement"
    );
}

#[tokio::test]
async fn rejected_oauth_publication_releases_partial_guards_without_invalidating_other_owners() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let first = dir.path().join("first.json");
    let second = dir.path().join("second.json");
    save_openai_oauth_credential_to_path(&first, &durable_credential("first"))
        .await
        .unwrap();
    save_openai_oauth_credential_to_path(&second, &durable_credential("second"))
        .await
        .unwrap();
    let a = observe_openai_oauth_credential_at_path(
        &reqwest::Client::new(),
        &first,
        "first",
        false,
        60,
    )
    .await
    .unwrap()
    .generation;
    let b = observe_openai_oauth_credential_at_path(
        &reqwest::Client::new(),
        &second,
        "second",
        false,
        60,
    )
    .await
    .unwrap()
    .generation;
    delete_openai_oauth_credential_at_path(&second)
        .await
        .unwrap();
    assert!(!a.is_superseded());
    assert!(lock_oauth_generations(&[a.clone(), b]).is_none());
    // Failure on the second owner must release the first owner's guard.
    tokio::time::timeout(
        TEST_TIMEOUT,
        save_openai_oauth_credential_to_path(&first, &durable_credential("updated")),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(a.is_superseded());
}

#[tokio::test]
async fn oauth_publication_does_not_wait_for_a_remote_refresh() {
    let gate = Arc::new(TokenGate::default());
    let server = spawn_server(
        Router::new()
            .route("/token", post(gated_token))
            .with_state(gate.clone()),
    )
    .await;
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = dir.path().join("credential.json");
    let mut credential = expired_credential(&format!("{}/token", server.endpoint));
    credential.expires_at = Some(4_102_444_800);
    save_openai_oauth_credential_to_path(&path, &credential)
        .await
        .unwrap();
    let admitted =
        observe_openai_oauth_credential_at_path(&reqwest::Client::new(), &path, "owner", false, 60)
            .await
            .unwrap()
            .generation;
    let refreshing = tokio::spawn({
        let path = path.clone();
        async move {
            refresh_openai_oauth_credential_at_path_detailed(
                &reqwest::Client::new(),
                &path,
                "owner",
                true,
                0,
            )
            .await
        }
    });
    tokio::time::timeout(TEST_TIMEOUT, gate.first_started.notified())
        .await
        .unwrap();
    // Synchronous try-lock: no config reader can be held waiting for the peer.
    assert!(lock_oauth_generations(std::slice::from_ref(&admitted)).is_none());
    gate.release_first.notify_one();
    assert_eq!(
        tokio::time::timeout(TEST_TIMEOUT, refreshing)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .access_token,
        "refreshed-a"
    );
    assert!(admitted.is_superseded());
}

#[tokio::test]
async fn public_save_waits_for_held_refresh_and_wins_in_call_order() {
    let gate = Arc::new(TokenGate::default());
    let server = spawn_server(
        Router::new()
            .route("/token", post(gated_token))
            .with_state(gate.clone()),
    )
    .await;
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = dir.path().join("credential.json");
    save_openai_oauth_credential_to_path(
        &path,
        &expired_credential(&format!("{}/token", server.endpoint)),
    )
    .await
    .unwrap();

    let first_started = gate.first_started.notified();
    let refreshing = tokio::spawn({
        let path = path.clone();
        async move {
            refresh_openai_oauth_credential_at_path_detailed(
                &reqwest::Client::new(),
                &path,
                "ordered",
                false,
                60,
            )
            .await
        }
    });
    tokio::time::timeout(TEST_TIMEOUT, first_started)
        .await
        .expect("refresh did not reach the token receiver");

    let slot = refresh_slot(&path);
    let owner_count = Arc::strong_count(&slot);
    let replacement = durable_credential("access-b");
    let mut saving = Box::pin(save_openai_oauth_credential_to_path(&path, &replacement));
    let was_pending = std::future::poll_fn(|context| {
        Poll::Ready(matches!(saving.as_mut().poll(context), Poll::Pending))
    })
    .await;
    assert!(
        was_pending,
        "public save did not wait on the held coordinator"
    );
    assert!(
        Arc::strong_count(&slot) > owner_count,
        "public save did not join the existing credential slot"
    );

    gate.release_first.notify_one();
    tokio::time::timeout(TEST_TIMEOUT, refreshing)
        .await
        .expect("refresh task timed out")
        .unwrap()
        .unwrap();
    tokio::time::timeout(TEST_TIMEOUT, saving)
        .await
        .expect("save task timed out")
        .unwrap();

    let stored = load_openai_oauth_credential_from_path(&path).await.unwrap();
    assert_eq!(stored.access_token, "access-b");
    assert_eq!(gate.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn pending_login_cannot_replace_a_deleted_and_recreated_credential() {
    let receiver = Arc::new(LoginReceiver::default());
    let server = spawn_server(
        Router::new()
            .route("/token", post(login_token))
            .with_state(receiver.clone()),
    )
    .await;
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    mw_core::sensitive_file::create_private_directory(&dir.path().join("openai")).unwrap();
    let path = openai_oauth_credential_path_in_dir(dir.path(), "pending-login").unwrap();
    save_openai_oauth_credential_to_path(&path, &durable_credential("original"))
        .await
        .unwrap();

    let session = prepare_openai_oauth_login(OpenAiOAuthLoginConfig {
        credential_ref: "pending-login".into(),
        client_id: "client-id".into(),
        client_secret: None,
        authorize_url: format!("{}/authorize", server.endpoint),
        token_url: format!("{}/token", server.endpoint),
        scopes: vec!["openid".into()],
        callback_port: Some(0),
        timeout_secs: 5,
        store_dir: Some(dir.path().to_owned()),
        use_chatgpt_defaults: false,
        force_overwrite: true,
    })
    .await
    .unwrap();
    let callback = format!(
        "{}?code=stale-code&state={}",
        session.redirect_uri(),
        session.state
    );

    assert!(delete_openai_oauth_credential_at_path(&path).await.unwrap());
    save_openai_oauth_credential_to_path(&path, &durable_credential("replacement"))
        .await
        .unwrap();

    let completing = tokio::spawn(session.complete(reqwest::Client::new()));
    let callback_response =
        tokio::time::timeout(TEST_TIMEOUT, reqwest::Client::new().get(callback).send())
            .await
            .expect("OAuth callback request timed out")
            .unwrap();
    assert!(callback_response.status().is_success());
    let callback_body = callback_response.text().await.unwrap();
    assert!(callback_body.contains("received the authorization code"));
    assert!(
        !callback_body
            .to_ascii_lowercase()
            .contains("login complete")
    );
    let error = tokio::time::timeout(TEST_TIMEOUT, completing)
        .await
        .expect("login completion timed out")
        .unwrap()
        .unwrap_err();
    assert_eq!(
        error,
        "OpenAI OAuth credential changed while login was pending; start login again"
    );
    assert_eq!(receiver.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        load_openai_oauth_credential_from_path(&path)
            .await
            .unwrap()
            .access_token,
        "replacement"
    );
}

#[tokio::test]
async fn chatgpt_prepare_requires_explicit_overwrite_for_existing_credential() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    mw_core::sensitive_file::create_private_directory(&dir.path().join("openai")).unwrap();
    let path = openai_oauth_credential_path_in_dir(dir.path(), "chatgpt-existing").unwrap();
    save_openai_oauth_credential_to_path(&path, &durable_credential("existing"))
        .await
        .unwrap();

    let config = OpenAiOAuthLoginConfig {
        credential_ref: "chatgpt-existing".into(),
        client_id: CHATGPT_CLIENT_ID.into(),
        client_secret: None,
        authorize_url: CHATGPT_AUTHORIZE_URL.into(),
        token_url: CHATGPT_TOKEN_URL.into(),
        scopes: CHATGPT_SCOPES
            .split_whitespace()
            .map(str::to_string)
            .collect(),
        callback_port: Some(0),
        timeout_secs: 5,
        store_dir: Some(dir.path().to_owned()),
        use_chatgpt_defaults: true,
        force_overwrite: false,
    };
    let result = prepare_openai_oauth_login(config.clone()).await;
    let error = match result {
        Ok(_) => panic!("existing ChatGPT credential was accepted without overwrite"),
        Err(error) => error,
    };

    assert_eq!(
        error,
        "OpenAI OAuth credential already exists; explicit overwrite is required"
    );
    assert_eq!(
        load_openai_oauth_credential_from_path(&path)
            .await
            .unwrap()
            .access_token,
        "existing"
    );

    let mut overwrite = config;
    overwrite.force_overwrite = true;
    let session = prepare_openai_oauth_login(overwrite)
        .await
        .expect("explicit overwrite should permit a new ChatGPT login session");
    drop(session);
}

#[tokio::test]
async fn delete_does_not_split_slot_identity_while_old_owners_are_alive() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = dir.path().join("credential.json");
    save_openai_oauth_credential_to_path(&path, &durable_credential("original"))
        .await
        .unwrap();
    let old_slot = refresh_slot(&path);
    let old_guard = old_slot.state.clone().lock_owned().await;

    let mut deleting = Box::pin(delete_openai_oauth_credential_at_path(&path));
    let was_pending = std::future::poll_fn(|context| {
        Poll::Ready(matches!(deleting.as_mut().poll(context), Poll::Pending))
    })
    .await;
    assert!(
        was_pending,
        "delete did not wait on the held credential slot"
    );
    let while_queued = refresh_slot(&path);
    assert!(Arc::ptr_eq(&old_slot, &while_queued));

    drop(old_guard);
    assert!(deleting.await.unwrap());
    let after_delete = refresh_slot(&path);
    assert!(
        Arc::ptr_eq(&old_slot, &after_delete),
        "delete replaced the registry slot while live owners still existed"
    );
}

#[tokio::test]
async fn public_save_clears_cached_failure_from_the_previous_credential() {
    let receiver = Arc::new(FailureReceiver::default());
    let server = spawn_server(
        Router::new()
            .route("/token", post(failing_token))
            .with_state(receiver.clone()),
    )
    .await;
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = dir.path().join("credential.json");
    save_openai_oauth_credential_to_path(
        &path,
        &expired_credential(&format!("{}/token", server.endpoint)),
    )
    .await
    .unwrap();

    let failure = refresh_openai_oauth_credential_at_path_detailed(
        &reqwest::Client::new(),
        &path,
        "failure-cache",
        false,
        60,
    )
    .await
    .unwrap_err();
    assert_eq!(failure.kind, OpenAiOAuthRefreshErrorKind::Transient);
    assert_eq!(receiver.calls.load(Ordering::SeqCst), 1);

    let cached_failure = refresh_openai_oauth_credential_at_path_detailed(
        &reqwest::Client::new(),
        &path,
        "failure-cache",
        false,
        60,
    )
    .await
    .unwrap_err();
    assert_eq!(cached_failure.kind, OpenAiOAuthRefreshErrorKind::Transient);
    assert_eq!(
        receiver.calls.load(Ordering::SeqCst),
        1,
        "the transient failure backoff did not suppress a second token request"
    );

    save_openai_oauth_credential_to_path(&path, &durable_credential("replacement"))
        .await
        .unwrap();
    let resolved = refresh_openai_oauth_credential_at_path_detailed(
        &reqwest::Client::new(),
        &path,
        "failure-cache",
        false,
        60,
    )
    .await
    .unwrap();
    assert_eq!(resolved.access_token, "replacement");
    assert_eq!(receiver.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn cancelled_refresh_waiter_does_not_cancel_token_rotation_or_file_commit() {
    let gate = Arc::new(TokenGate::default());
    let server = spawn_server(
        Router::new()
            .route("/token", post(gated_token))
            .with_state(gate.clone()),
    )
    .await;
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = dir.path().join("credential.json");
    save_openai_oauth_credential_to_path(
        &path,
        &expired_credential(&format!("{}/token", server.endpoint)),
    )
    .await
    .unwrap();

    let first_started = gate.first_started.notified();
    let waiter = tokio::spawn({
        let path = path.clone();
        async move {
            refresh_openai_oauth_credential_at_path_detailed(
                &reqwest::Client::new(),
                &path,
                "cancelled-waiter",
                false,
                60,
            )
            .await
        }
    });
    tokio::time::timeout(TEST_TIMEOUT, first_started)
        .await
        .expect("refresh did not reach the token receiver");
    waiter.abort();
    assert!(waiter.await.unwrap_err().is_cancelled());
    gate.release_first.notify_one();

    // A second resolver waits for the detached transaction, then observes its
    // durable result without issuing another refresh request.
    let resolved = tokio::time::timeout(
        TEST_TIMEOUT,
        refresh_openai_oauth_credential_at_path_detailed(
            &reqwest::Client::new(),
            &path,
            "cancelled-waiter",
            false,
            60,
        ),
    )
    .await
    .expect("detached refresh did not finish")
    .unwrap();
    assert_eq!(resolved.access_token, "refreshed-a");
    assert_eq!(resolved.refresh_token, "refresh-a-next");
    assert_eq!(gate.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        load_openai_oauth_credential_from_path(&path).await.unwrap(),
        resolved
    );
}

#[tokio::test]
async fn cancelled_save_reports_one_persistence_failure_but_validation_is_not_operational() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let parent_canary = dir.path().join("PARENT_PATH_CANARY");
    std::fs::write(&parent_canary, b"regular file, not a directory").unwrap();
    let path = parent_canary.join("TOKEN_PATH_CANARY.json");
    let slot = refresh_slot(&path);
    let credential = durable_credential("TOKEN_VALUE_CANARY");

    let (capture, mut capture_handle) = crate::error_capture::layer();
    let subscriber = tracing::Dispatch::new(tracing_subscriber::registry().with(capture));
    let mut saving = Box::pin(
        save_openai_oauth_credential_to_path(&path, &credential)
            .with_subscriber(subscriber.clone()),
    );
    let was_pending = std::future::poll_fn(|context| {
        Poll::Ready(matches!(saving.as_mut().poll(context), Poll::Pending))
    })
    .await;
    assert!(
        was_pending,
        "save transaction completed before its detached task could be observed"
    );
    drop(saving);

    // The public caller is gone. Acquiring this same coordinator is a precise
    // completion barrier for the already-owned persistence transaction.
    let completion_guard = tokio::time::timeout(TEST_TIMEOUT, slot.state.lock())
        .await
        .expect("detached save did not release the credential coordinator");
    drop(completion_guard);

    let mut invalid = durable_credential("VALIDATION_TOKEN_CANARY");
    invalid.access_token = "  ".into();
    let validation_error = save_openai_oauth_credential_to_path(&path, &invalid)
        .with_subscriber(subscriber)
        .await
        .unwrap_err();
    assert_eq!(
        validation_error,
        "OpenAI OAuth access_token must not be empty"
    );

    let capture_store = Arc::new(std::sync::Mutex::new(ErrorStore::new()));
    capture_handle.attach(&capture_store).unwrap();
    capture_handle.flush().unwrap();
    let captured = capture_store.lock().unwrap();
    assert_eq!(captured.len(), 1);
    let report = captured.all(0, usize::MAX)[0];
    assert_eq!(report.category, ErrorCategory::InternalError);
    assert_eq!(report.severity, ErrorSeverity::Error);
    assert_eq!(
        report.message,
        "OpenAI OAuth credential directory creation failed"
    );
    assert!(
        report
            .fingerprint
            .as_deref()
            .is_some_and(|value| value.starts_with("tracing:mw_proxy::provider_auth:"))
    );
    let diagnostic = format!("{report:?}");
    for canary in [
        "PARENT_PATH_CANARY",
        "TOKEN_PATH_CANARY",
        "TOKEN_VALUE_CANARY",
        "VALIDATION_TOKEN_CANARY",
    ] {
        assert!(
            !diagnostic.contains(canary),
            "diagnostic disclosed {canary}"
        );
    }
}

#[tokio::test]
async fn publication_guard_validates_exact_held_slot_and_generation_without_relocking() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let slot = refresh_slot(&directory.path().join("one.json"));
    let other_slot = refresh_slot(&directory.path().join("other.json"));
    let old = {
        let state = slot.state.clone().lock_owned().await;
        OAuthCredentialGeneration {
            slot: slot.clone(),
            generation: state.generation.clone(),
            actual_path: directory.path().join("one.json"),
        }
    };
    let foreign = {
        let state = other_slot.state.clone().lock_owned().await;
        OAuthCredentialGeneration {
            slot: other_slot.clone(),
            generation: state.generation.clone(),
            actual_path: directory.path().join("other.json"),
        }
    };
    let empty = lock_oauth_generations(&[]).unwrap();
    assert!(!empty.validates(&old));
    {
        let guard = lock_oauth_generations(std::slice::from_ref(&old)).unwrap();
        assert!(guard.validates(&old));
        assert!(!guard.validates(&foreign));
    }
    let current = {
        let mut state = slot.state.clone().lock_owned().await;
        state.committed();
        OAuthCredentialGeneration {
            slot: slot.clone(),
            generation: state.generation.clone(),
            actual_path: directory.path().join("one.json"),
        }
    };
    assert!(lock_oauth_generations(std::slice::from_ref(&old)).is_none());
    let guard = lock_oauth_generations(std::slice::from_ref(&current)).unwrap();
    assert!(guard.validates(&current));
    assert!(!guard.validates(&old));
    assert!(!guard.validates(&foreign));
}

#[tokio::test]
async fn owned_delete_notifies_exactly_for_each_authority_changing_backend_outcome() {
    use deletion_testing::{Outcome, PauseAt};
    for (outcome, present, changes) in [
        (Outcome::Real, true, true),
        (Outcome::Real, false, true),
        (Outcome::Removed, true, true),
        (Outcome::Unknown, true, true),
        (Outcome::NotRemoved, true, false),
    ] {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("credential.json");
        if present {
            save_openai_oauth_credential_to_path(
                &path,
                &durable_credential("PRIVATE_DELETE_FIXTURE"),
            )
            .await
            .unwrap();
        }
        let slot = refresh_slot(&path);
        let before = slot.state.lock().await.generation.clone();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = calls.clone();
        let _hook = deletion_testing::arm(&path, outcome, PauseAt::None);
        let result = delete_openai_oauth_credential_at_path_with_invalidation(
            &path,
            Box::new(move || {
                observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }),
        )
        .await;
        match outcome {
            Outcome::Real => assert_eq!(result.unwrap(), present),
            _ => assert_eq!(
                result.unwrap_err(),
                "failed to delete OpenAI OAuth credential"
            ),
        }
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            usize::from(changes)
        );
        assert_eq!(
            !Arc::ptr_eq(&before, &slot.state.lock().await.generation),
            changes
        );
        assert_eq!(path.exists(), outcome == Outcome::NotRemoved);
    }
}

#[tokio::test]
async fn cancelling_delete_waiter_before_or_after_notification_does_not_own_transaction() {
    use deletion_testing::{Outcome, PauseAt};
    for pause_at in [PauseAt::BeforeRemove, PauseAt::AfterDecision] {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("credential.json");
        save_openai_oauth_credential_to_path(&path, &durable_credential("PRIVATE_CANCEL_DELETE"))
            .await
            .unwrap();
        let slot = refresh_slot(&path);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = calls.clone();
        let hook = deletion_testing::arm(&path, Outcome::Real, pause_at);
        let owned_path = path.clone();
        let waiter = tokio::spawn(async move {
            delete_openai_oauth_credential_at_path_with_invalidation(
                &owned_path,
                Box::new(move || {
                    observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }),
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(3), hook.reached())
            .await
            .unwrap();
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            usize::from(pause_at == PauseAt::AfterDecision)
        );
        waiter.abort();
        let _ = waiter.await;
        hook.release();
        let _done = tokio::time::timeout(Duration::from_secs(3), slot.state.lock())
            .await
            .unwrap();
        assert!(!path.exists());
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn observed_generation_keeps_the_exact_private_coordinator_path() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = directory.path().join("PRIVATE_COORDINATOR_PATH.json");
    save_openai_oauth_credential_to_path(&path, &durable_credential("PRIVATE_PATH_TOKEN"))
        .await
        .unwrap();
    let observed = observe_openai_oauth_credential_at_path(
        &reqwest::Client::new(),
        &path,
        "fixture-owner",
        false,
        0,
    )
    .await
    .unwrap();
    assert!(observed.credential.is_ok());
    assert!(observed.generation.belongs_to_path(&path));
    assert!(
        !observed
            .generation
            .belongs_to_path(&directory.path().join("other.json"))
    );
    let authority = lock_oauth_generations(std::slice::from_ref(&observed.generation)).unwrap();
    assert!(authority.validates(&observed.generation));
    let visible = format!("{:?}", observed.generation);
    let private_directory = directory.path().display().to_string();
    for private in [
        "PRIVATE_COORDINATOR_PATH",
        "PRIVATE_PATH_TOKEN",
        "fixture-owner",
        private_directory.as_str(),
    ] {
        assert!(!visible.contains(private));
    }
}
