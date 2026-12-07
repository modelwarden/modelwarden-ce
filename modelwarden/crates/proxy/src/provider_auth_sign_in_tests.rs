//! Item 11: a refresh that only a new sign-in can fix stops sending token
//! requests for the same stored credential, forced or not, until the
//! credential changes or a save commits a new one.
use super::*;

use std::sync::atomic::{AtomicUsize, Ordering};

use axum::{Router, http::StatusCode, response::IntoResponse, routing::post};
use tracing::instrument::WithSubscriber;
use tracing_subscriber::layer::SubscriberExt;

/// Deterministic SplitMix64; a failure prints the seed, the case and the
/// steps that led to it. `MW_PROP_SEED` replays a seed, `MW_PROP_CASES`
/// scales the sweep.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

fn env_number(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| {
            let value = value.trim();
            value.strip_prefix("0x").map_or_else(
                || value.parse().ok(),
                |hex| u64::from_str_radix(hex, 16).ok(),
            )
        })
        .unwrap_or(default)
}

#[derive(Debug, Clone, Copy)]
enum Outcome {
    Refreshed,
    Transient,
    /// HTTP 400/403 without a grant code: re-authentication, retried later.
    Rejected,
    /// HTTP 401 or a grant/client code: only a new sign-in helps.
    SignInRequired,
}

#[derive(Debug, Clone, Copy)]
enum Op {
    Call {
        force: bool,
        expiring: bool,
        outcome: Outcome,
    },
    Wait(u64),
    /// Another writer (a CLI login, an edit) replaced the stored bytes.
    ExternalChange,
    /// A save committed through this slot (dashboard sign-in).
    Commit,
}

fn random_op(rng: &mut SplitMix64) -> Op {
    match rng.below(10) {
        0..=5 => Op::Call {
            force: rng.below(2) == 0,
            expiring: rng.below(4) != 0,
            outcome: match rng.below(4) {
                0 => Outcome::Refreshed,
                1 => Outcome::Transient,
                2 => Outcome::Rejected,
                _ => Outcome::SignInRequired,
            },
        },
        6 | 7 => Op::Wait(rng.below(45)),
        8 => Op::ExternalChange,
        _ => Op::Commit,
    }
}

/// What the stop must do, written from the rule rather than from the code.
#[derive(Default)]
struct Model {
    /// Seconds of the last failure, credential version it failed on, and label.
    last_failure: Option<(u64, u64, &'static str)>,
    /// The credential version that a sign-in-required failure refused.
    dead_version: Option<u64>,
}

#[derive(Debug, PartialEq, Eq)]
enum Expected {
    UseStored,
    Refused(&'static str),
    Request,
}

fn error_for(outcome: Outcome) -> (OpenAiOAuthRefreshError, &'static str) {
    match outcome {
        Outcome::Refreshed => unreachable!("not an error"),
        Outcome::Transient => (OpenAiOAuthRefreshError::transient("transient"), "transient"),
        Outcome::Rejected => (OpenAiOAuthRefreshError::reauth("rejected"), "rejected"),
        Outcome::SignInRequired => (
            OpenAiOAuthRefreshError::sign_in_required("sign-in"),
            "sign-in",
        ),
    }
}

#[test]
fn seeded_sign_in_stop_follows_the_model() {
    let seed = env_number("MW_PROP_SEED", 0x4954_454D_3131_4F41);
    let cases = env_number("MW_PROP_CASES", 600);
    let mut rng = SplitMix64(seed);
    let start = Instant::now();
    for case in 0..cases {
        let mut state = RefreshSlotState::default();
        let mut model = Model::default();
        let mut now_secs = 0_u64;
        let mut version = 0_u64;
        let mut trace = Vec::new();
        for _ in 0..(8 + rng.below(40)) {
            let op = random_op(&mut rng);
            trace.push(op);
            let context = || format!("seed={seed:#x} case={case}\nsteps: {trace:?}");
            match op {
                Op::Wait(seconds) => now_secs += seconds,
                Op::ExternalChange => version += 1,
                Op::Commit => {
                    state.committed();
                    model = Model::default();
                    version += 1;
                }
                Op::Call {
                    force,
                    expiring,
                    outcome,
                } => {
                    let now = start + Duration::from_secs(now_secs);
                    let digest: [u8; 32] = Sha256::digest(version.to_le_bytes()).into();
                    let mode = RefreshMode::from(force);
                    if model
                        .last_failure
                        .is_some_and(|(_, failed_version, _)| failed_version != version)
                    {
                        model.last_failure = None;
                    }
                    if model.dead_version.is_some_and(|dead| dead != version) {
                        model.dead_version = None;
                    }
                    let expected = if !force && !expiring {
                        Expected::UseStored
                    } else if matches!(mode, RefreshMode::IfExpired)
                        && model.last_failure.is_some_and(|(at, failed_version, _)| {
                            failed_version == version && now_secs - at < 30
                        })
                    {
                        Expected::Refused(model.last_failure.unwrap().2)
                    } else if model.dead_version == Some(version) {
                        Expected::Refused("sign-in")
                    } else {
                        Expected::Request
                    };
                    let actual = refresh_step(&mut state, &digest, now, mode, expiring, expiring);
                    let actual = match actual {
                        RefreshStep::UseStored => Expected::UseStored,
                        RefreshStep::Request => Expected::Request,
                        RefreshStep::Refused(error) => {
                            Expected::Refused(match error.message.as_str() {
                                "transient" => "transient",
                                "rejected" => "rejected",
                                "sign-in" => "sign-in",
                                other => panic!("{}: unexpected refusal {other:?}", context()),
                            })
                        }
                    };
                    assert_eq!(actual, expected, "{}", context());
                    match expected {
                        Expected::UseStored => model.last_failure = None,
                        Expected::Refused(_) => {}
                        Expected::Request => {
                            if model.dead_version.is_some_and(|dead| dead != version) {
                                model.dead_version = None;
                            }
                            match outcome {
                                Outcome::Refreshed => {
                                    state.committed();
                                    model = Model::default();
                                    version += 1;
                                }
                                failed => {
                                    let (error, label) = error_for(failed);
                                    record_refresh_failure(&mut state, now, digest, &error);
                                    model.last_failure = Some((now_secs, version, label));
                                    if matches!(failed, Outcome::SignInRequired) {
                                        model.dead_version = Some(version);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn expired_credential(token_url: &str, refresh_token: &str) -> OpenAiOAuthCredential {
    OpenAiOAuthCredential {
        access_token: "old-access-token".into(),
        refresh_token: refresh_token.into(),
        token_url: token_url.into(),
        client_id: "client-id".into(),
        client_secret: String::new(),
        expires_at: Some(current_unix_time() - 1),
        refreshed_at: None,
        token_type: "Bearer".into(),
        scopes: Vec::new(),
        account_label: String::new(),
        workspace_id: String::new(),
        plan_type: String::new(),
        account_email: String::new(),
        account_is_fedramp: false,
    }
}

/// A token endpoint that always answers `status` with `body` and counts
/// the requests it receives.
async fn token_endpoint(status: StatusCode, body: &'static str) -> (String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let app = Router::new().route(
        "/token",
        post(move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                (status, body).into_response()
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{address}/token"), hits)
}

struct CountErrors(Arc<AtomicUsize>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for CountErrors {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _context: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if *event.metadata().level() == tracing::Level::ERROR {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
}

async fn refresh(
    path: &Path,
    force: bool,
) -> Result<OpenAiOAuthCredential, OpenAiOAuthRefreshError> {
    refresh_openai_oauth_credential_at_path_detailed(
        &reqwest::Client::new(),
        path,
        "item11-credential",
        force,
        60,
    )
    .await
}

/// The live shape (review #25865): HTTP 401 with a body that is no OAuth
/// error document, reported as `oauth_error`, once a minute since Monday.
#[tokio::test]
async fn a_refresh_401_sends_no_more_token_requests_until_the_credential_changes() {
    let (token_url, hits) = token_endpoint(StatusCode::UNAUTHORIZED, "Unauthorized").await;
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = dir.path().join("credential.json");
    save_openai_oauth_credential_to_path(&path, &expired_credential(&token_url, "refresh-1"))
        .await
        .unwrap();
    let errors = Arc::new(AtomicUsize::new(0));
    let subscriber = tracing_subscriber::registry().with(CountErrors(errors.clone()));
    async {
        let first = refresh(&path, false).await.unwrap_err();
        assert_eq!(first.kind, OpenAiOAuthRefreshErrorKind::ReauthRequired);
        assert!(first.message.contains("oauth_error"), "{}", first.message);
        assert!(first.message.contains("401"), "{}", first.message);
        // Forced calls skip the 30 s backoff, so before the stop each of
        // these sent a token request (what an upstream 401 triggers).
        for _ in 0..5 {
            let again = refresh(&path, true).await.unwrap_err();
            assert_eq!(again, first);
            let again = refresh(&path, false).await.unwrap_err();
            assert_eq!(again, first);
        }
    }
    .with_subscriber(subscriber)
    .await;
    assert_eq!(hits.load(Ordering::SeqCst), 1, "one token request in all");
    assert_eq!(errors.load(Ordering::SeqCst), 1, "one ERROR event in all");

    // Another writer replaced the bytes (a CLI login): one new attempt.
    let replaced = serde_json::to_vec(&expired_credential(&token_url, "refresh-2")).unwrap();
    mw_core::sensitive_file::write_sensitive_file_async(&path, &replaced)
        .await
        .unwrap();
    refresh(&path, true).await.unwrap_err();
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    refresh(&path, true).await.unwrap_err();
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // A save through the slot (dashboard sign-in) clears the stop even
    // when the bytes it writes are the same as the refused ones.
    save_openai_oauth_credential_to_path(&path, &expired_credential(&token_url, "refresh-2"))
        .await
        .unwrap();
    refresh(&path, true).await.unwrap_err();
    assert_eq!(hits.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn a_rejected_grant_code_stops_token_requests() {
    let (token_url, hits) = token_endpoint(
        StatusCode::BAD_REQUEST,
        r#"{"error":"invalid_grant","error_description":"secret detail"}"#,
    )
    .await;
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = dir.path().join("credential.json");
    save_openai_oauth_credential_to_path(&path, &expired_credential(&token_url, "refresh-1"))
        .await
        .unwrap();
    for _ in 0..3 {
        let error = refresh(&path, true).await.unwrap_err();
        assert_eq!(error.kind, OpenAiOAuthRefreshErrorKind::ReauthRequired);
        assert!(error.message.contains("invalid_grant"));
        assert!(!error.message.contains("secret detail"));
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

/// A 403 from a gateway or firewall can hit a login that still works, so it
/// keeps the old behaviour: re-authentication reported, retried later.
#[tokio::test]
async fn a_403_without_a_grant_code_is_still_retried() {
    let (token_url, hits) = token_endpoint(StatusCode::FORBIDDEN, "<html>blocked</html>").await;
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = dir.path().join("credential.json");
    save_openai_oauth_credential_to_path(&path, &expired_credential(&token_url, "refresh-1"))
        .await
        .unwrap();
    for _ in 0..3 {
        let error = refresh(&path, true).await.unwrap_err();
        assert_eq!(error.kind, OpenAiOAuthRefreshErrorKind::ReauthRequired);
    }
    assert_eq!(hits.load(Ordering::SeqCst), 3);
}

/// A credential missing what a refresh needs never sends a request and
/// stops after the first refusal: only an ERROR line per stored version.
#[tokio::test]
async fn a_credential_without_a_refresh_token_reports_once() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = dir.path().join("credential.json");
    save_openai_oauth_credential_to_path(
        &path,
        &expired_credential("http://127.0.0.1:9/token", ""),
    )
    .await
    .unwrap();
    let errors = Arc::new(AtomicUsize::new(0));
    let subscriber = tracing_subscriber::registry().with(CountErrors(errors.clone()));
    async {
        for _ in 0..4 {
            let error = refresh(&path, true).await.unwrap_err();
            assert_eq!(error.kind, OpenAiOAuthRefreshErrorKind::ReauthRequired);
            assert!(error.message.contains("missing refresh_token"));
        }
    }
    .with_subscriber(subscriber)
    .await;
    assert_eq!(errors.load(Ordering::SeqCst), 1);
}

/// The stop refuses token requests, not the stored access token: an
/// unexpired one is still served to unforced callers.
#[tokio::test]
async fn an_unexpired_access_token_is_still_served_after_a_refused_refresh() {
    let (token_url, hits) = token_endpoint(StatusCode::UNAUTHORIZED, "Unauthorized").await;
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = dir.path().join("credential.json");
    let mut credential = expired_credential(&token_url, "refresh-1");
    credential.expires_at = Some(current_unix_time() + 3_600);
    save_openai_oauth_credential_to_path(&path, &credential)
        .await
        .unwrap();
    refresh(&path, true).await.unwrap_err();
    refresh(&path, true).await.unwrap_err();
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    // Past the 30 s backoff an unforced caller gets the stored token. The
    // backoff itself is covered by the seeded model above.
    let slot = refresh_slot(&path);
    slot.state.lock().await.last_failure = None;
    let served = refresh(&path, false).await.unwrap();
    assert_eq!(served.access_token, "old-access-token");
    refresh(&path, true).await.unwrap_err();
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}
