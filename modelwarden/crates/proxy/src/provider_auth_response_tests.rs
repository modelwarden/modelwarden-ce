//! Byte-level OAuth receiver regressions. All peers and credentials are owned
//! loopback/temporary fixtures; no real provider or credential is consulted.

use super::*;
use mw_core::observability::ErrorStore;
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{future::Future, task::Poll};
use tracing_subscriber::prelude::*;

const WAIT: Duration = Duration::from_secs(5);
const CANARY: &str = "OAUTH_PRIVATE_RESPONSE_CANARY";

struct Peer {
    url: String,
    calls: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn peer(reply: Vec<u8>, keep_open: bool) -> Peer {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let url = format!("http://{}/token/{CANARY}", listener.local_addr().unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut chunk = [0; 4096];
        loop {
            let read = stream.read(&mut chunk).await.unwrap();
            assert_ne!(read, 0);
            request.extend_from_slice(&chunk[..read]);
            assert!(request.len() < 64 * 1024);
            if let Some(end) = request.windows(4).position(|part| part == b"\r\n\r\n") {
                let headers = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
                let length: usize = headers
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("content-length:")
                            .map(|value| value.trim().parse().unwrap())
                    })
                    .unwrap_or(0);
                if request.len() >= end + 4 + length {
                    break;
                }
            }
        }
        seen.fetch_add(1, Ordering::SeqCst);
        // An oversized response may be rejected before the receiver finishes
        // writing. Closing early is the expected production behavior.
        let _ = stream.write_all(&reply).await;
        if keep_open {
            std::future::pending::<()>().await;
        } else {
            let _ = stream.shutdown().await;
        }
    });
    Peer { url, calls, task }
}

fn response(status: u16, body: &[u8], chunked: bool) -> Vec<u8> {
    let mut bytes = if chunked {
        format!(
            "HTTP/1.1 {status} Fixture\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        )
        .into_bytes()
    } else {
        format!(
            "HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes()
    };
    if chunked {
        for chunk in body.chunks(8191) {
            bytes.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            bytes.extend_from_slice(chunk);
            bytes.extend_from_slice(b"\r\n");
        }
        bytes.extend_from_slice(b"0\r\n\r\n");
    } else {
        bytes.extend_from_slice(body);
    }
    bytes
}

fn credential(url: &str) -> OpenAiOAuthCredential {
    serde_json::from_value(json!({
        "access_token": "existing-access", "refresh_token": "existing-refresh",
        "token_url": url, "client_id": "fixture-client", "expires_at": 0
    }))
    .unwrap()
}

fn exchange(url: &str) -> OAuthCodeExchangeRequest<'_> {
    OAuthCodeExchangeRequest {
        token_url: url,
        client_id: "fixture-client",
        client_secret: Some(CANARY),
        redirect_uri: "http://127.0.0.1/oauth/openai/callback",
        code_verifier: CANARY,
        code: CANARY,
        scopes: &[],
    }
}

async fn login_session(directory: &Path, token_url: &str) -> OpenAiOAuthLoginSession {
    mw_core::sensitive_file::create_private_directory(&directory.join("openai")).unwrap();
    prepare_openai_oauth_login(OpenAiOAuthLoginConfig {
        credential_ref: "permit-fixture".into(),
        client_id: "fixture".into(),
        client_secret: None,
        authorize_url: "http://127.0.0.1/authorize".into(),
        token_url: token_url.into(),
        scopes: vec![],
        callback_port: Some(0),
        timeout_secs: 5,
        store_dir: Some(directory.to_owned()),
        use_chatgpt_defaults: false,
        force_overwrite: false,
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn token_body_accepts_exact_limit_and_rejects_extra_bytes_with_or_without_length() {
    for chunked in [false, true] {
        let mut body = format!("{{\"access_token\":\"{CANARY}\"}}").into_bytes();
        body.resize(MAX_OAUTH_CREDENTIAL_BYTES, b' ');
        let receiver = peer(response(200, &body, chunked), false).await;
        let reply = oauth_token_http_response(reqwest::Client::new().post(&receiver.url), WAIT)
            .await
            .unwrap();
        assert_eq!(reply.body.len(), MAX_OAUTH_CREDENTIAL_BYTES);
        assert_eq!(reply.body.as_slice(), body);
        assert!(!format!("{reply:?}").contains(CANARY));
        assert_eq!(receiver.calls.load(Ordering::SeqCst), 1);

        body.push(b' ');
        let receiver = peer(response(200, &body, chunked), false).await;
        let error = oauth_token_http_response(reqwest::Client::new().post(&receiver.url), WAIT)
            .await
            .unwrap_err();
        assert_eq!(error.status, Some(reqwest::StatusCode::OK));
        assert_eq!(error.message, "response exceeds the size limit");
        assert!(!format!("{error:?}").contains(CANARY));
    }
}

#[tokio::test]
async fn oversized_length_is_rejected_before_waiting_for_a_body() {
    let receiver = peer(
        format!(
            "HTTP/1.1 401 Fixture\r\nContent-Length: {}\r\n\r\n",
            MAX_OAUTH_CREDENTIAL_BYTES + 1
        )
        .into_bytes(),
        true,
    )
    .await;
    let error = oauth_token_http_response(reqwest::Client::new().post(&receiver.url), WAIT)
        .await
        .unwrap_err();
    assert_eq!(error.status, Some(reqwest::StatusCode::UNAUTHORIZED));
    assert_eq!(error.message, "response exceeds the size limit");
}

#[tokio::test]
async fn response_deadline_covers_headers_and_body_and_preserves_shorter_client_timeout() {
    for (reply, expected_status) in [
        (Vec::new(), None),
        (
            b"HTTP/1.1 403 Fixture\r\nContent-Length: 100\r\n\r\nx".to_vec(),
            Some(reqwest::StatusCode::FORBIDDEN),
        ),
    ] {
        let receiver = peer(reply, true).await;
        let error = oauth_token_http_response(
            reqwest::Client::new().post(&receiver.url),
            Duration::from_millis(500),
        )
        .await
        .unwrap_err();
        assert_eq!(error.message, "request timed out");
        assert_eq!(error.status, expected_status);
        assert_eq!(receiver.calls.load(Ordering::SeqCst), 1);
    }
    let receiver = peer(Vec::new(), true).await;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(500))
        .build()
        .unwrap();
    let error = oauth_token_http_response(client.post(&receiver.url), WAIT)
        .await
        .unwrap_err();
    // The supplied client's shorter timeout wins over our outer deadline.
    assert_eq!(error.message, "request failed");
    assert_eq!(error.status, None);
    assert!(!format!("{error:?}").contains(CANARY));
}

#[tokio::test]
async fn truncated_body_retains_status_without_reflecting_body_or_endpoint() {
    let receiver = peer(
        format!("HTTP/1.1 503 Fixture\r\nContent-Length: 4096\r\n\r\n{CANARY}").into_bytes(),
        false,
    )
    .await;
    let error = oauth_token_http_response(reqwest::Client::new().post(&receiver.url), WAIT)
        .await
        .unwrap_err();
    assert_eq!(error.status, Some(reqwest::StatusCode::SERVICE_UNAVAILABLE));
    assert_eq!(error.message, "response read failed");
    assert!(!format!("{error:?}").contains(CANARY));
}

#[tokio::test]
async fn invalid_exchange_documents_do_not_disclose_tokens_in_returned_or_captured_errors() {
    // Production installs one process-global subscriber. Exercise that setup
    // in an owned child rather than racing unrelated library-test dispatchers.
    const CHILD: &str = "MODELWARDEN_TEST_OAUTH_RESPONSE_CAPTURE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "provider_auth::response_tests::invalid_exchange_documents_do_not_disclose_tokens_in_returned_or_captured_errors",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "isolated OAuth capture failed: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let (capture, mut handle) = crate::error_capture::layer();
    tracing::subscriber::set_global_default(tracing_subscriber::registry().with(capture)).unwrap();
    let store = Arc::new(StdMutex::new(ErrorStore::new()));
    handle.attach(&store).unwrap();
    let malformed = format!("{{\"access_token\":\"{CANARY}\",\"expires_in\":\"{CANARY}\"}}");
    let cases = [
        response(200, malformed.as_bytes(), false),
        response(503, CANARY.as_bytes(), true),
    ];
    for (index, bytes) in cases.into_iter().enumerate() {
        let receiver = peer(bytes, false).await;
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let session = login_session(dir.path(), &receiver.url).await;
        let callback = format!(
            "{}?code=fixture&state={}",
            session.redirect_uri(),
            session.state
        );
        let (completion, reply) = tokio::time::timeout(WAIT, async {
            tokio::join!(
                session.complete(reqwest::Client::new()),
                reqwest::Client::new().get(callback).send()
            )
        })
        .await
        .unwrap();
        assert!(reply.unwrap().status().is_success());
        let error = completion.unwrap_err();
        assert!(!error.contains(CANARY));
        assert!(!dir.path().join("openai/permit-fixture.json").exists());
        handle.flush().unwrap();
        let records = store.lock().unwrap();
        assert_eq!(records.len(), index + 1);
        assert!(!format!("{:?}", records.all(0, usize::MAX)).contains(CANARY));
    }
    // Non-HTTP(S) schemes are refused before reqwest ever runs, without echoing the URI.
    let refused = exchange_openai_oauth_code(
        &OAuthTokenClient::default_no_redirect(),
        exchange(&format!("file:///{CANARY}")),
    )
    .await
    .unwrap_err();
    assert!(
        refused.starts_with("OpenAI OAuth token URL refused:"),
        "{refused}"
    );
    assert!(!refused.contains(CANARY));

    // A closed loopback port tests reqwest's URL-bearing failure without DNS or
    // contacting any remote host. Its diagnostic must not escape the static mapping.
    let closed_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);
    let error = exchange_openai_oauth_code(
        &OAuthTokenClient::default_no_redirect(),
        exchange(&format!("http://{closed_addr}/token/{CANARY}")),
    )
    .await
    .unwrap_err();
    assert_eq!(error, "OpenAI OAuth token exchange failed: request failed");
    assert!(!error.contains(CANARY));
}

#[derive(Clone, Default)]
struct DiagnosticWriter(Arc<StdMutex<Vec<u8>>>);

#[test]
fn stored_account_projection_removes_known_secret_reflections_without_changing_tokens() {
    let mut stored = credential("http://127.0.0.1/token");
    stored.client_secret = "client-secret-canary".into();
    stored.account_label = format!("prefix {} suffix", stored.client_secret);
    stored.workspace_id = stored.access_token.clone();
    stored.plan_type = stored.refresh_token.clone();
    stored.account_email = "operator@example.test".into();
    let info = stored.account_info();
    assert!(info.account_label.is_empty());
    assert!(info.workspace_id.is_empty());
    assert!(info.plan_type.is_empty());
    assert_eq!(info.account_email, "operator@example.test");
    assert_eq!(stored.access_token, "existing-access");
    assert_eq!(stored.refresh_token, "existing-refresh");
}

impl std::io::Write for DiagnosticWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn successful_refresh_metadata_cannot_reflect_secrets_into_logs_or_debug() {
    let payload = json!({
        "email": CANARY,
        "https://api.openai.com/auth": {
            "chatgpt_plan_type": CANARY, "chatgpt_account_id": CANARY, "chatgpt_user_id": CANARY
        }
    });
    let token = format!(
        "e30.{}.e30",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.to_string())
    );
    let body = json!({"access_token": token, "token_type": CANARY, "scope": CANARY});
    let receiver = peer(response(200, body.to_string().as_bytes(), false), false).await;
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = dir.path().join("metadata.json");
    save_openai_oauth_credential_to_path(&path, &credential(&receiver.url))
        .await
        .unwrap();
    let writer = DiagnosticWriter::default();
    let output = writer.0.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let saved = refresh_openai_oauth_credential_at_path_detailed(
        &reqwest::Client::new(),
        &path,
        "metadata-fixture",
        false,
        0,
    )
    .with_subscriber(subscriber)
    .await
    .unwrap();
    assert_eq!(
        saved.plan_type, CANARY,
        "metadata remains available for its intended account view"
    );
    assert_eq!(saved.account_label, CANARY);
    let diagnostic = String::from_utf8(output.lock().unwrap().clone()).unwrap();
    assert!(diagnostic.contains("OpenAI OAuth credential refreshed successfully"));
    assert!(!diagnostic.contains(CANARY));
    assert!(!format!("{saved:?}").contains(CANARY));
    assert_eq!(
        format!("{:?}", extract_chatgpt_account_info(&saved.access_token)),
        "ChatGptAccountInfo([REDACTED])"
    );
}

#[tokio::test]
async fn rejected_refresh_preserves_stored_bytes_and_auth_vs_transient_classification() {
    let cases = [
        (
            400,
            json!({"error": "invalid_grant"}),
            OpenAiOAuthRefreshErrorKind::ReauthRequired,
            "invalid_grant",
        ),
        (
            503,
            json!({"error": "temporarily_unavailable"}),
            OpenAiOAuthRefreshErrorKind::Transient,
            "temporarily_unavailable",
        ),
        (
            503,
            json!({"error": CANARY, "error_description": CANARY}),
            OpenAiOAuthRefreshErrorKind::Transient,
            "oauth_error",
        ),
        (
            200,
            json!({"access_token": CANARY, "expires_in": CANARY}),
            OpenAiOAuthRefreshErrorKind::Transient,
            "invalid document",
        ),
    ];
    for (status, body, kind, message) in cases {
        let receiver = peer(response(status, body.to_string().as_bytes(), true), false).await;
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("credential.json");
        save_openai_oauth_credential_to_path(&path, &credential(&receiver.url))
            .await
            .unwrap();
        let original = tokio::fs::read(&path).await.unwrap();
        let error = refresh_openai_oauth_credential_at_path_detailed(
            &reqwest::Client::new(),
            &path,
            "response-fixture",
            false,
            0,
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind, kind);
        assert!(error.message.contains(message));
        assert!(!format!("{error:?}").contains(CANARY));
        assert_eq!(tokio::fs::read(&path).await.unwrap(), original);
        assert_eq!(receiver.calls.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn oversized_refresh_never_replaces_existing_credentials() {
    for status in [200, 401, 503] {
        let receiver = peer(
            response(status, &vec![b'x'; MAX_OAUTH_CREDENTIAL_BYTES + 1], true),
            false,
        )
        .await;
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("credential.json");
        save_openai_oauth_credential_to_path(&path, &credential(&receiver.url))
            .await
            .unwrap();
        let original = tokio::fs::read(&path).await.unwrap();
        let error = refresh_openai_oauth_credential_at_path_detailed(
            &reqwest::Client::new(),
            &path,
            "oversized-fixture",
            false,
            0,
        )
        .await
        .unwrap_err();
        assert_eq!(
            error.kind,
            if status == 401 {
                OpenAiOAuthRefreshErrorKind::ReauthRequired
            } else {
                OpenAiOAuthRefreshErrorKind::Transient
            }
        );
        assert_eq!(
            error.message,
            format!(
                "OpenAI OAuth token refresh failed: response exceeds the size limit (HTTP {status})"
            )
        );
        assert_eq!(tokio::fs::read(&path).await.unwrap(), original);
    }
}

#[tokio::test]
async fn callback_checks_state_before_error_and_never_reflects_arbitrary_error_text() {
    for (valid_state, supplied_error, expected, rejected) in [
        (false, CANARY, "OpenAI OAuth callback state mismatch", true),
        (
            true,
            CANARY,
            "OpenAI OAuth authorization failed: oauth_error",
            false,
        ),
        (
            true,
            "access_denied",
            "OpenAI OAuth authorization failed: access_denied",
            true,
        ),
    ] {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let session = prepare_openai_oauth_login(OpenAiOAuthLoginConfig {
            credential_ref: "callback-fixture".into(),
            client_id: "fixture".into(),
            client_secret: None,
            authorize_url: "http://127.0.0.1/authorize".into(),
            token_url: "http://127.0.0.1/token".into(),
            scopes: vec![],
            callback_port: Some(0),
            timeout_secs: 5,
            store_dir: Some(dir.path().to_owned()),
            use_chatgpt_defaults: false,
            force_overwrite: false,
        })
        .await
        .unwrap();
        let state = if valid_state {
            session.state.as_str()
        } else {
            "wrong-state"
        };
        let callback = format!(
            "{}?error={supplied_error}&state={state}",
            session.redirect_uri()
        );
        let authorize_calls = Arc::new(AtomicUsize::new(0));
        let seen = authorize_calls.clone();
        let failure_calls = Arc::new(AtomicUsize::new(0));
        let reported = failure_calls.clone();
        let completing = session.complete_with_callbacks(
            reqwest::Client::new(),
            move || async move {
                seen.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
            move |_| {
                reported.fetch_add(1, Ordering::SeqCst);
            },
        );
        let (error, reply) = tokio::time::timeout(WAIT, async {
            tokio::join!(completing, reqwest::Client::new().get(callback).send())
        })
        .await
        .unwrap();
        let error = error.unwrap_err();
        assert_eq!(error.to_string(), expected);
        assert_eq!(
            matches!(error, OpenAiOAuthLoginError::AuthorizationRejected(_)),
            rejected
        );
        assert_eq!(failure_calls.load(Ordering::SeqCst), usize::from(!rejected));
        assert_eq!(reply.unwrap().status(), reqwest::StatusCode::BAD_REQUEST);
        assert_eq!(authorize_calls.load(Ordering::SeqCst), 0);
        assert!(!dir.path().join("openai/callback-fixture.json").exists());
    }
    let parsed = parse_callback_request(&format!(
        "GET {DEFAULT_CALLBACK_PATH}?code={CANARY}&state={CANARY}&error={CANARY} HTTP/1.1\r\n\r\n"
    ))
    .unwrap();
    assert_eq!(format!("{parsed:?}"), "CallbackRequest([REDACTED])");
}

#[tokio::test]
async fn incomplete_or_abandoned_callbacks_do_not_admit_token_work_or_report_faults() {
    for case in [
        "missing-state",
        "missing-code",
        "empty-code",
        "wrong-method",
        "consent-timeout",
        "read-timeout",
    ] {
        let receiver = peer(
            response(200, b"{\"access_token\":\"unexpected\"}", false),
            false,
        )
        .await;
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let mut session = login_session(dir.path(), &receiver.url).await;
        let credential_path = session.credential_path.clone();
        if matches!(case, "consent-timeout" | "read-timeout") {
            // The production config clamps this to at least five seconds;
            // private sessions let the test expire the same timer immediately.
            session.timeout_secs = 0;
        }
        let mut callback = if case == "consent-timeout" {
            None
        } else {
            Some(
                tokio::net::TcpStream::connect(session.listener.local_addr().unwrap())
                    .await
                    .unwrap(),
            )
        };
        if let Some(stream) = callback.as_mut()
            && case != "read-timeout"
        {
            let target = match case {
                "missing-state" => format!("{DEFAULT_CALLBACK_PATH}?code={CANARY}"),
                "missing-code" => format!("{DEFAULT_CALLBACK_PATH}?state={}", session.state),
                "empty-code" => format!("{DEFAULT_CALLBACK_PATH}?state={}&code=%20", session.state),
                _ => format!(
                    "{DEFAULT_CALLBACK_PATH}?state={}&code={CANARY}",
                    session.state
                ),
            };
            let method = if case == "wrong-method" {
                "POST"
            } else {
                "GET"
            };
            stream
                .write_all(
                    format!("{method} {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes(),
                )
                .await
                .unwrap();
        }
        let authorization_calls = Arc::new(AtomicUsize::new(0));
        let authorized = authorization_calls.clone();
        let failure_calls = Arc::new(AtomicUsize::new(0));
        let reported = failure_calls.clone();
        let result = tokio::time::timeout(
            WAIT,
            session.complete_with_callbacks(
                reqwest::Client::new(),
                move || async move {
                    authorized.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
                move |_| {
                    reported.fetch_add(1, Ordering::SeqCst);
                },
            ),
        )
        .await
        .unwrap();
        assert!(
            matches!(result, Err(OpenAiOAuthLoginError::AuthorizationRejected(_))),
            "{case}: {result:?}"
        );
        assert_eq!(failure_calls.load(Ordering::SeqCst), 0, "{case}");
        assert_eq!(authorization_calls.load(Ordering::SeqCst), 0, "{case}");
        assert_eq!(receiver.calls.load(Ordering::SeqCst), 0, "{case}");
        assert!(!credential_path.exists(), "{case}");
        drop(callback);
    }
}

#[tokio::test]
async fn login_authorization_acquires_writer_before_slot_and_holds_neither_during_consent() {
    let receiver = peer(
        response(200, b"{\"access_token\":\"unexpected-token\"}", false),
        false,
    )
    .await;
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let session = login_session(dir.path(), &receiver.url).await;
    let path = session.credential_path.clone();
    let callback = format!(
        "{}?code=fixture&state={}",
        session.redirect_uri(),
        session.state
    );
    let slot = session.credential_slot.clone();
    let mut slot_guard = slot.state.clone().lock_owned().await;
    let writer = Arc::new(Mutex::new(()));
    let authorization_started = Arc::new(tokio::sync::Notify::new());
    let notified = authorization_started.clone();
    let login_writer = writer.clone();
    let mut completing = Box::pin(session.complete_with_commit_authorization(
        reqwest::Client::new(),
        move || async move {
            let permit = login_writer.lock_owned().await;
            notified.notify_one();
            Ok(permit)
        },
    ));
    assert!(
        std::future::poll_fn(|cx| Poll::Ready(completing.as_mut().poll(cx).is_pending())).await
    );
    assert!(
        writer.try_lock().is_ok(),
        "human consent must not block config writers"
    );

    let callback_client = reqwest::Client::new();
    let completing = tokio::spawn(completing);
    let callback_response = callback_client.get(callback).send().await.unwrap();
    assert!(callback_response.status().is_success());
    tokio::time::timeout(WAIT, authorization_started.notified())
        .await
        .unwrap();
    assert!(
        writer.try_lock().is_err(),
        "authorization must own the writer before waiting for the slot"
    );

    // Mirrors dashboard deletion: writer then slot. It must queue behind this
    // login without forming a writer/slot cycle with a completing refresh.
    let delete_writer = writer.clone();
    let delete_path = path.clone();
    let mut deleting = Box::pin(async move {
        let _writer = delete_writer.lock_owned().await;
        delete_openai_oauth_credential_at_path(&delete_path).await
    });
    assert!(std::future::poll_fn(|cx| Poll::Ready(deleting.as_mut().poll(cx).is_pending())).await);
    slot_guard.committed();
    drop(slot_guard);

    let error = tokio::time::timeout(WAIT, completing)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(matches!(
        error,
        OpenAiOAuthLoginError::AuthorizationRejected(_)
    ));
    assert_eq!(
        error.to_string(),
        "OpenAI OAuth credential changed while login was pending; start login again"
    );
    assert!(!tokio::time::timeout(WAIT, deleting).await.unwrap().unwrap());
    assert!(writer.try_lock().is_ok());
    assert_eq!(receiver.calls.load(Ordering::SeqCst), 0);
    assert!(!path.exists());
}

#[tokio::test]
async fn login_commit_holds_authorization_permit_through_token_exchange_and_save() {
    for status in [200, 503] {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let url = format!("http://{}/token", listener.local_addr().unwrap());
        let received = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let receiver_seen = received.clone();
        let receiver_release = release.clone();
        let receiver_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buffer = [0; 4096];
            assert_ne!(stream.read(&mut buffer).await.unwrap(), 0);
            receiver_seen.notify_one();
            receiver_release.notified().await;
            stream
                .write_all(&response(
                    status,
                    b"{\"access_token\":\"new-access\",\"refresh_token\":\"new-refresh\"}",
                    false,
                ))
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
        });
        let receiver = Peer {
            url,
            calls: Arc::new(AtomicUsize::new(0)),
            task: receiver_task,
        };
        let session = login_session(dir.path(), &receiver.url).await;
        let path = session.credential_path.clone();
        let callback = format!(
            "{}?code=fixture&state={}",
            session.redirect_uri(),
            session.state
        );
        let writer = Arc::new(Mutex::new(()));
        let login_writer = writer.clone();
        let reports = Arc::new(StdMutex::new(Vec::<String>::new()));
        let reported = reports.clone();
        let mut completing = Box::pin(session.complete_with_callbacks(
            reqwest::Client::new(),
            move || async move { Ok(login_writer.lock_owned().await) },
            move |message| {
                reported.lock().unwrap().push(message.to_string());
            },
        ));
        let callback_client = reqwest::Client::new();
        let callback_request = callback_client.get(callback).send();
        tokio::pin!(callback_request);
        tokio::time::timeout(WAIT, async {
            tokio::select! {
                result = &mut completing => panic!("login ended before token receiver: {result:?}"),
                reply = &mut callback_request => assert!(reply.unwrap().status().is_success()),
            }
            tokio::select! {
                result = &mut completing => panic!("login ended before token receiver: {result:?}"),
                _ = received.notified() => {}
            }
        })
        .await
        .unwrap();
        assert!(
            writer.try_lock().is_err(),
            "token exchange must retain commit authority"
        );
        assert!(!path.exists());
        // The admitted transaction owns the permit even when its waiter goes away.
        drop(completing);
        assert!(writer.try_lock().is_err());
        release.notify_one();
        let permit = tokio::time::timeout(WAIT, writer.lock()).await.unwrap();
        if status == 200 {
            let stored = load_openai_oauth_credential_from_path(&path).await.unwrap();
            assert_eq!(stored.access_token, "new-access");
            assert_eq!(stored.refresh_token, "new-refresh");
            assert!(reports.lock().unwrap().is_empty());
        } else {
            assert!(!path.exists());
            let reports = reports.lock().unwrap();
            assert_eq!(
                reports.len(),
                1,
                "detached terminal failure must reach the owned reporter exactly once"
            );
            assert!(reports[0].contains("503"));
        }
        drop(permit);
    }
}
