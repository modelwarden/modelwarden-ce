//! Real catalog receipts and publication evidence for native credential sources.
use super::*;
use crate::model_discovery::{
    DiscoveryScheduler, discover_model_limits_scheduled_with_credentials, discovery_http_client,
};
use axum::{
    Json, Router,
    extract::{OriginalUri, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use mw_core::{
    credentials::SecretReference, provider_credentials::PreparedProviderCredentials,
    sensitive_file::write_sensitive_file_async, types::DiscoveryObservationStatus,
};
use serde_json::{Value, json};
use std::{
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU16, Ordering},
    },
    time::Duration,
};
use tokio::sync::Notify;

const KEY_A: &str = "NATIVE_DISCOVERY_KEY_A";
const KEY_B: &str = "NATIVE_DISCOVERY_KEY_B";
const WAIT: Duration = Duration::from_secs(10);

#[path = "oauth_discovery_tests.rs"]
mod oauth_generation_tests;

#[path = "discovery_outcome_tests.rs"]
mod outcome_tests;

#[derive(Clone, Default)]
struct Receipts {
    requests: Arc<Mutex<Vec<(String, String)>>>,
    status: Arc<AtomicU16>,
    challenge: Arc<AtomicBool>,
    hold_next: Arc<AtomicBool>,
    entered: Arc<Notify>,
    release: Arc<Notify>,
}

async fn catalog(
    State(peer): State<Receipts>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let auth = headers
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("")
        .to_owned();
    peer.requests
        .lock()
        .unwrap()
        .push((uri.path().into(), auth.clone()));
    if peer.hold_next.swap(false, Ordering::SeqCst) {
        peer.entered.notify_one();
        peer.release.notified().await;
    }
    let context = if uri.path().contains("Upper") || auth.ends_with(KEY_B) {
        128000
    } else {
        64000
    };
    (
        StatusCode::from_u16(peer.status.load(Ordering::SeqCst)).unwrap(),
        Json(
            json!({"data":[{"id":"fixture-model","context_length":context,"max_completion_tokens":8192}]}),
        ),
    )
}

async fn ollama_catalog(
    state: State<Receipts>,
    uri: OriginalUri,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    assert_eq!(body["model"], "fixture-model");
    let (status, Json(catalog)) = catalog(state, uri, headers).await;
    (
        status,
        Json(json!({"model_info": {
            "llama.context_length": catalog["data"][0]["context_length"]
        }})),
    )
}

struct Peer {
    endpoint: String,
    receipts: Receipts,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Peer {
    async fn new() -> Self {
        let receipts = Receipts::default();
        receipts.status.store(200, Ordering::SeqCst);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new()
            .route("/Upper/v1/models", get(catalog))
            .route("/upper/v1/models", get(catalog))
            .route("/v1/models", get(catalog))
            .route("/api/show", post(ollama_catalog))
            .route("/Upper/api/show", post(ollama_catalog))
            .route("/upper/api/show", post(ollama_catalog))
            .with_state(receipts.clone());
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self {
            endpoint,
            receipts,
            task,
        }
    }
}

fn config(directory: &Path, endpoint: &str, source: &Path) -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.route.clear();
    config.provider_accounts.clear();
    config.provider_models.clear();
    config.judge.provider_chain.clear();
    config.audit.enabled = false;
    config.audit.log_dir = directory.join("audit").display().to_string();
    config.logging.folder = directory.join("logs").display().to_string();
    config.route = serde_json::from_value(json!({"native":[{"name":"same","model":"fixture-model","endpoint":endpoint,"api_key_ref":{"kind":"file","path":source}}]})).unwrap();
    config
}

fn declare_context(config: &mut ModelWardenConfig, route: &str, index: usize) {
    // Context declarations are saved on provider_models. Inline bindings'
    // context_window field is serde-skipped resolution output, not input.
    let provider = config.route[route][index].clone();
    config.provider_accounts.insert(
        "declared-account".into(),
        serde_json::from_value(json!({
            "api_key_ref": provider.api_key_ref,
            "transports": {"catalog": {"endpoint": provider.endpoint, "format": provider.format}}
        }))
        .unwrap(),
    );
    config.provider_models.insert(
        "declared-model".into(),
        serde_json::from_value(json!({
            "account_ref": "declared-account", "transport_ref": "catalog",
            "model": provider.model, "context_window": 32000
        }))
        .unwrap(),
    );
    config.route.get_mut(route).unwrap()[index] = serde_json::from_value(json!({
        "name": provider.name, "provider_ref": "declared-model", "priority": provider.priority
    }))
    .unwrap();
}

async fn source(directory: &Path) -> std::path::PathBuf {
    let source = directory.join("native-source");
    write_sensitive_file_async(&source, KEY_A.as_bytes())
        .await
        .unwrap();
    source
}

fn safe(run: &crate::model_discovery::CredentialedDiscoveryRun, source: &Path) {
    let text = format!("{:?}", run);
    for secret in [KEY_A, KEY_B, source.to_str().unwrap()] {
        assert!(
            !text.contains(secret),
            "discovery diagnostics exposed a source"
        );
    }
}

#[tokio::test]
async fn native_case_sensitive_endpoint_paths_keep_independent_receiver_metadata() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let source = source(directory.path()).await;
    let peer = Peer::new().await;
    let mut config = config(
        directory.path(),
        &format!("{}/Upper/v1", peer.endpoint),
        &source,
    );
    let mut second = config.route["native"][0].clone();
    second.endpoint = format!("{}/upper/v1", peer.endpoint);
    config.route.insert("second".into(), vec![second]);
    let credentials = Arc::new(PreparedProviderCredentials::prepare(&config).await.unwrap());
    std::fs::remove_file(&source).unwrap();
    let run = discover_model_limits_scheduled_with_credentials(
        &config,
        credentials,
        &discovery_http_client(),
        &mut DiscoveryScheduler::new(),
    )
    .await;
    assert_eq!(
        peer.receipts.requests.lock().unwrap().len(),
        2,
        "case-sensitive paths collapsed into one source"
    );
    assert_eq!(run.run.limits["native"].context, 128000);
    assert_eq!(run.run.limits["second"].context, 64000);
    assert_eq!(
        run.run.snapshots["native"][0].observation_status,
        DiscoveryObservationStatus::Known
    );
    assert_eq!(
        run.run.snapshots["second"][0].numeric_limits["context"],
        64000
    );
    safe(&run, &source);
}

#[tokio::test]
async fn failed_http_catalog_body_never_advertises_limits_and_enters_backoff() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let source = source(directory.path()).await;
    let peer = Peer::new().await;
    let config = config(directory.path(), &format!("{}/v1", peer.endpoint), &source);
    let credentials = Arc::new(PreparedProviderCredentials::prepare(&config).await.unwrap());
    for status in [401, 403, 429, 503] {
        peer.receipts.status.store(status, Ordering::SeqCst);
        peer.receipts.requests.lock().unwrap().clear();
        let mut scheduler = DiscoveryScheduler::new();
        for _ in 0..2 {
            let run = discover_model_limits_scheduled_with_credentials(
                &config,
                credentials.clone(),
                &discovery_http_client(),
                &mut scheduler,
            )
            .await;
            assert!(
                run.run.limits.is_empty(),
                "HTTP {status} body became an advertised capability"
            );
            assert_eq!(
                run.run.snapshots["native"][0].observation_status,
                if matches!(status, 401 | 403) {
                    DiscoveryObservationStatus::AuthFailed
                } else {
                    DiscoveryObservationStatus::Failed
                }
            );
            safe(&run, &source);
        }
        assert_eq!(
            peer.receipts.requests.lock().unwrap().len(),
            1,
            "failed catalog should back off"
        );
    }
}

#[tokio::test]
async fn rejected_warm_catalog_removes_published_limits_through_backoff_and_recovers() {
    use mw_core::{provider_credentials::ProviderCredentialState, types::ProviderFormat};
    for format in [ProviderFormat::OpenAI, ProviderFormat::Ollama] {
        for status in [401, 403] {
            for declared in [false, true] {
                let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
                let source = source(directory.path()).await;
                let peer = Peer::new().await;
                let mut config = config(directory.path(), &peer.endpoint, &source);
                let provider = &mut config.route.get_mut("native").unwrap()[0];
                provider.format = format.clone();
                if declared {
                    declare_context(&mut config, "native", 0);
                }
                let credentials = ProviderCredentialState::new(
                    PreparedProviderCredentials::prepare(&config).await.unwrap(),
                );
                let shared = Arc::new(tokio::sync::RwLock::new(config.clone()));
                let discovery = crate::discovery_state::DiscoveryState::default();
                let limits = discovery.limits.clone();
                let snapshots = discovery.snapshots.clone();
                let clock = Arc::new(Mutex::new(std::time::Instant::now()));
                let mut scheduler = DiscoveryScheduler::with_clock({
                    let clock = clock.clone();
                    Arc::new(move || *clock.lock().unwrap())
                });
                for pass in 0..4 {
                    if pass == 1 {
                        peer.receipts.status.store(status, Ordering::SeqCst);
                    } else if pass == 3 {
                        *clock.lock().unwrap() += Duration::from_secs(60);
                        peer.receipts.status.store(200, Ordering::SeqCst);
                    }
                    let run = discover_model_limits_scheduled_with_credentials(
                        &config,
                        credentials.snapshot(),
                        &discovery_http_client(),
                        &mut scheduler,
                    )
                    .await;
                    safe(&run, &source);
                    publish_discovery_run_if_current(&shared, &credentials, &discovery, run, None)
                        .await;
                    let published = limits.read().unwrap();
                    if pass == 1 || pass == 2 {
                        if declared {
                            assert_eq!(published["native"].context, 32000);
                            assert_eq!(
                                published["native"].output, 0,
                                "rejected catalog's output survived"
                            );
                        } else {
                            assert!(
                                !published.contains_key("native"),
                                "{format:?} HTTP {status} retained stale published metadata on pass {pass}"
                            );
                        }
                        assert_eq!(
                            snapshots.read().unwrap()["native"][0].observation_status,
                            DiscoveryObservationStatus::AuthFailed
                        );
                    } else {
                        assert_eq!(
                            published["native"].context,
                            if declared { 32000 } else { 64000 }
                        );
                        assert_eq!(
                            snapshots.read().unwrap()["native"][0].observation_status,
                            DiscoveryObservationStatus::Known
                        );
                    }
                }
                let requests = peer.receipts.requests.lock().unwrap();
                assert_eq!(
                    requests.len(),
                    3,
                    "rejected catalog must back off and then recover"
                );
                assert!(
                    requests
                        .iter()
                        .all(|(_, auth)| auth == &format!("Bearer {KEY_A}"))
                );
            }
        }
    }
}

#[tokio::test]
async fn rejected_binding_preserves_healthy_same_name_peer_on_exact_and_wildcard_routes() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let source = source(directory.path()).await;
    let rejected = Peer::new().await;
    let healthy = Peer::new().await;
    for route in ["native", "fixture-*"] {
        let mut config = config(directory.path(), &rejected.endpoint, &source);
        let mut providers = config.route.remove("native").unwrap();
        let mut second = providers[0].clone();
        second.endpoint = format!("{}/Upper", healthy.endpoint);
        second.priority = 2;
        providers.push(second);
        config.route.insert(route.into(), providers);
        declare_context(&mut config, route, 0);
        let credentials = Arc::new(PreparedProviderCredentials::prepare(&config).await.unwrap());
        let mut scheduler = DiscoveryScheduler::new();
        rejected.receipts.status.store(200, Ordering::SeqCst);
        let warm = discover_model_limits_scheduled_with_credentials(
            &config,
            credentials.clone(),
            &discovery_http_client(),
            &mut scheduler,
        )
        .await;
        assert_eq!(
            warm.run.snapshots[route][0].observation_status,
            DiscoveryObservationStatus::Known
        );
        rejected.receipts.status.store(403, Ordering::SeqCst);
        for _ in 0..2 {
            let run = discover_model_limits_scheduled_with_credentials(
                &config,
                credentials.clone(),
                &discovery_http_client(),
                &mut scheduler,
            )
            .await;
            assert_eq!(
                run.run.limits[route].context, 128000,
                "rejected declaration constrained healthy peer"
            );
            assert_eq!(
                run.run.snapshots[route][0].observation_status,
                DiscoveryObservationStatus::AuthFailed
            );
            assert_eq!(
                run.run.snapshots[route][1].observation_status,
                DiscoveryObservationStatus::Known
            );
            assert_eq!(
                run.run.snapshots[route][1].numeric_limits["context"],
                128000
            );
            safe(&run, &source);
        }
    }
}

#[tokio::test]
async fn ollama_gateway_catalog_preserves_prefix_case_and_supported_endpoint_forms() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let source = source(directory.path()).await;
    let peer = Peer::new().await;
    for prefix in ["", "/Upper", "/upper"] {
        for suffix in [
            "",
            "/",
            "/v1",
            "/v1/",
            "/api",
            "/api/chat",
            "/api/generate",
            "/api/show",
            "/v1/chat/completions",
        ] {
            let mut config = config(
                directory.path(),
                &format!("{}{prefix}{suffix}", peer.endpoint),
                &source,
            );
            config.route.get_mut("native").unwrap()[0].format =
                mw_core::types::ProviderFormat::Ollama;
            let credentials =
                Arc::new(PreparedProviderCredentials::prepare(&config).await.unwrap());
            peer.receipts.requests.lock().unwrap().clear();
            let run = discover_model_limits_scheduled_with_credentials(
                &config,
                credentials,
                &discovery_http_client(),
                &mut DiscoveryScheduler::new(),
            )
            .await;
            assert_eq!(
                peer.receipts.requests.lock().unwrap().as_slice(),
                &[(format!("{prefix}/api/show"), format!("Bearer {KEY_A}"))],
                "configured endpoint {prefix}{suffix} lost its gateway path"
            );
            assert_eq!(
                run.run.limits["native"].context,
                if prefix == "/Upper" { 128000 } else { 64000 }
            );
            safe(&run, &source);
        }
    }
}

#[tokio::test]
async fn missing_native_oauth_never_uses_leftover_static_key() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    // The missing credential is looked up in an empty disposable store, never
    // the developer's real OAuth store.
    let store = directory.path().join("oauth");
    mw_core::sensitive_file::create_private_directory(&store).unwrap();
    let _store = crate::provider_auth::OAuthStoreOverride::set(&store).await;
    let source = source(directory.path()).await;
    let peer = Peer::new().await;
    let mut config = config(directory.path(), &format!("{}/v1", peer.endpoint), &source);
    let provider = &mut config.route.get_mut("native").unwrap()[0];
    provider.api_key_ref = None;
    provider.api_key = KEY_A.into();
    provider.auth = Some(mw_core::types::ProviderAuthConfig::OpenAiOAuth {
        credential_ref: format!("missing-native-discovery-{}", uuid::Uuid::new_v4()),
    });
    let credentials = Arc::new(PreparedProviderCredentials::prepare(&config).await.unwrap());
    let run = discover_model_limits_scheduled_with_credentials(
        &config,
        credentials,
        &discovery_http_client(),
        &mut DiscoveryScheduler::new(),
    )
    .await;
    assert!(
        peer.receipts.requests.lock().unwrap().is_empty(),
        "OAuth failure sent a static fallback credential"
    );
    assert!(run.run.limits.is_empty());
    assert_eq!(
        run.run.snapshots["native"][0].observation_status,
        DiscoveryObservationStatus::AuthFailed
    );
}

#[tokio::test]
async fn native_discovery_preserves_key_bytes_missing_sources_and_keyless_authority() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let source = source(directory.path()).await;
    let invalid = directory.path().join("invalid");
    let missing = directory.path().join("missing");
    write_sensitive_file_async(&source, format!("  {KEY_A}").as_bytes())
        .await
        .unwrap();
    write_sensitive_file_async(&invalid, b"invalid\nheader")
        .await
        .unwrap();
    let peer = Peer::new().await;
    let mut config = config(directory.path(), &format!("{}/v1", peer.endpoint), &source);
    let base = config.route["native"][0].clone();
    for (name, reference, disabled) in [
        ("invalid", &invalid, false),
        ("missing", &missing, false),
        ("keyless", &missing, true),
    ] {
        let mut binding = base.clone();
        binding.api_key_ref = Some(SecretReference::File {
            path: reference.clone(),
        });
        if disabled {
            binding.auth_style = Some(mw_core::config::ProviderAuthStyle::None);
        }
        config.route.insert(name.into(), vec![binding]);
    }
    // Reference + OAuth is structurally invalid, even with auth disabled.
    // Exercise the valid OAuth-leftover form as a separate keyless binding.
    let mut keyless_oauth = base.clone();
    keyless_oauth.api_key_ref = None;
    keyless_oauth.api_key = KEY_B.into();
    keyless_oauth.auth_style = Some(mw_core::config::ProviderAuthStyle::None);
    keyless_oauth.auth = Some(mw_core::types::ProviderAuthConfig::OpenAiOAuth {
        credential_ref: "ignored-keyless".into(),
    });
    config
        .route
        .insert("keyless-oauth".into(), vec![keyless_oauth]);
    let credentials = Arc::new(PreparedProviderCredentials::prepare(&config).await.unwrap());
    std::fs::remove_file(&source).unwrap();
    std::fs::remove_file(&invalid).unwrap();
    let run = discover_model_limits_scheduled_with_credentials(
        &config,
        credentials,
        &discovery_http_client(),
        &mut DiscoveryScheduler::new(),
    )
    .await;
    assert_eq!(run.run.limits["native"].context, 64000);
    assert_eq!(run.run.limits["keyless"].context, 64000);
    assert_eq!(run.run.limits["keyless-oauth"].context, 64000);
    for name in ["invalid", "missing"] {
        assert!(!run.run.limits.contains_key(name));
        assert_eq!(
            run.run.snapshots[name][0].observation_status,
            DiscoveryObservationStatus::Failed
        );
    }
    let mut receipts = peer.receipts.requests.lock().unwrap().clone();
    receipts.sort();
    assert_eq!(
        receipts,
        vec![
            ("/v1/models".into(), String::new()),
            ("/v1/models".into(), format!("Bearer   {KEY_A}"))
        ]
    );
    safe(&run, &source);
    safe(&run, &invalid);
    safe(&run, &missing);
}

#[tokio::test]
async fn native_reload_clears_failed_backoff_and_keeps_admitted_source_until_publication() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let source = source(directory.path()).await;
    let peer = Peer::new().await;
    let config = config(directory.path(), &format!("{}/v1", peer.endpoint), &source);
    let first = Arc::new(PreparedProviderCredentials::prepare(&config).await.unwrap());
    let mut scheduler = DiscoveryScheduler::new();
    let client = discovery_http_client();
    let admitted = discover_model_limits_scheduled_with_credentials(
        &config,
        first.clone(),
        &client,
        &mut scheduler,
    )
    .await;
    assert_eq!(admitted.run.limits["native"].context, 64000);
    write_sensitive_file_async(&source, KEY_B.as_bytes())
        .await
        .unwrap();
    peer.receipts.status.store(503, Ordering::SeqCst);
    let failed = discover_model_limits_scheduled_with_credentials(
        &config,
        first.clone(),
        &client,
        &mut scheduler,
    )
    .await;
    assert_eq!(
        failed.run.snapshots["native"][0].observation_status,
        DiscoveryObservationStatus::Failed
    );
    // Backoff may serve the admitted last-good observation, but sends no request.
    let cached =
        discover_model_limits_scheduled_with_credentials(&config, first, &client, &mut scheduler)
            .await;
    assert_eq!(cached.run.limits["native"].context, 64000);
    assert_eq!(peer.receipts.requests.lock().unwrap().len(), 2);
    let replacement = Arc::new(PreparedProviderCredentials::prepare(&config).await.unwrap());
    std::fs::remove_file(&source).unwrap();
    peer.receipts.status.store(200, Ordering::SeqCst);
    let fresh = discover_model_limits_scheduled_with_credentials(
        &config,
        replacement,
        &client,
        &mut scheduler,
    )
    .await;
    assert_eq!(
        fresh.run.fingerprint, admitted.run.fingerprint,
        "same saved reference"
    );
    assert_eq!(fresh.run.limits["native"].context, 128000);
    let auth: Vec<_> = peer
        .receipts
        .requests
        .lock()
        .unwrap()
        .iter()
        .map(|(_, key)| key.clone())
        .collect();
    assert_eq!(
        auth,
        vec![
            format!("Bearer {KEY_A}"),
            format!("Bearer {KEY_A}"),
            format!("Bearer {KEY_B}")
        ]
    );
    safe(&fresh, &source);
}

#[tokio::test]
async fn held_native_discovery_cannot_restore_old_credentials_endpoints_or_binding_order() {
    use mw_core::provider_credentials::ProviderCredentialState;
    for change in ["secret", "endpoint", "reorder"] {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let source = source(directory.path()).await;
        let secondary = directory.path().join("secondary");
        write_sensitive_file_async(&secondary, KEY_B.as_bytes())
            .await
            .unwrap();
        let peer = Peer::new().await;
        let mut initial = config(directory.path(), &format!("{}/v1", peer.endpoint), &source);
        let mut second = initial.route["native"][0].clone();
        second.endpoint = format!("{}/Upper/v1", peer.endpoint);
        second.api_key_ref = Some(SecretReference::File {
            path: secondary.clone(),
        });
        initial.route.get_mut("native").unwrap().push(second);
        let credentials = ProviderCredentialState::new(
            PreparedProviderCredentials::prepare(&initial)
                .await
                .unwrap(),
        );
        let shared = Arc::new(tokio::sync::RwLock::new(initial.clone()));
        let discovery = crate::discovery_state::DiscoveryState::default();
        let limits = discovery.limits.clone();
        let snapshots = discovery.snapshots.clone();
        peer.receipts.hold_next.store(true, Ordering::SeqCst);
        let held = tokio::spawn({
            let old = initial.clone();
            let generation = credentials.snapshot();
            async move {
                discover_model_limits_scheduled_with_credentials(
                    &old,
                    generation,
                    &discovery_http_client(),
                    &mut DiscoveryScheduler::new(),
                )
                .await
            }
        });
        tokio::time::timeout(WAIT, peer.receipts.entered.notified())
            .await
            .unwrap();
        {
            let mut guard = shared.write().await;
            if change == "secret" {
                write_sensitive_file_async(&source, KEY_B.as_bytes())
                    .await
                    .unwrap();
                credentials.apply(PreparedProviderCredentials::prepare(&guard).await.unwrap());
            } else if change == "endpoint" {
                guard.route.get_mut("native").unwrap()[0].endpoint =
                    format!("{}/Upper/v1", peer.endpoint);
            } else {
                guard.route.get_mut("native").unwrap().swap(0, 1);
            }
        }
        let current = shared.read().await.clone();
        let fresh = discover_model_limits_scheduled_with_credentials(
            &current,
            credentials.snapshot(),
            &discovery_http_client(),
            &mut DiscoveryScheduler::new(),
        )
        .await;
        let expected = if change == "reorder" { 64000 } else { 128000 };
        assert_eq!(fresh.run.limits["native"].context, expected);
        publish_discovery_run_if_current(&shared, &credentials, &discovery, fresh, None).await;
        let accepted_limits = limits.read().unwrap().clone();
        let accepted_snapshots = snapshots.read().unwrap().clone();
        peer.receipts.release.notify_one();
        let old = tokio::time::timeout(WAIT, held).await.unwrap().unwrap();
        assert_eq!(old.run.limits["native"].context, 64000);
        assert_eq!(
            old.run.snapshots["native"][0].numeric_limits["context"],
            64000
        );
        safe(&old, &source);
        safe(&old, &secondary);
        publish_discovery_run_if_current(&shared, &credentials, &discovery, old, None).await;
        assert_eq!(
            *limits.read().unwrap(),
            accepted_limits,
            "old {change} result overwrote current limits"
        );
        assert_eq!(
            *snapshots.read().unwrap(),
            accepted_snapshots,
            "old {change} result overwrote binding metadata"
        );
        if change == "reorder" {
            assert_eq!(
                accepted_snapshots["native"][0].numeric_limits["context"],
                128000
            );
        }
    }
}

#[tokio::test]
async fn catalog_redirects_never_forward_credentials_to_another_path_or_origin() {
    use axum::response::Redirect;
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let source = source(directory.path()).await;
    let sink = Peer::new().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let receipts = Receipts::default();
    receipts.status.store(200, Ordering::SeqCst);
    let target = format!("{}/v1/models", sink.endpoint);
    let app = Router::new()
        .route(
            "/local/v1/models",
            get(|| async { Redirect::temporary("/v1/models") }),
        )
        .route(
            "/remote/v1/models",
            get(move || {
                let target = target.clone();
                async move { Redirect::temporary(&target) }
            }),
        )
        .route("/v1/models", get(catalog))
        .with_state(receipts.clone());
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let peer = Peer {
        endpoint,
        receipts,
        task,
    };
    for path in ["local", "remote"] {
        for style in ["bearer", "x_api_key"] {
            let mut config = config(
                directory.path(),
                &format!("{}/{path}/v1", peer.endpoint),
                &source,
            );
            config.route.get_mut("native").unwrap()[0].auth_style =
                Some(serde_json::from_value(json!(style)).unwrap());
            let credentials =
                Arc::new(PreparedProviderCredentials::prepare(&config).await.unwrap());
            let run = discover_model_limits_scheduled_with_credentials(
                &config,
                credentials,
                &discovery_http_client(),
                &mut DiscoveryScheduler::new(),
            )
            .await;
            assert_eq!(
                run.run.snapshots["native"][0].observation_status,
                DiscoveryObservationStatus::Failed
            );
            assert!(run.run.limits.is_empty());
        }
    }
    assert!(peer.receipts.requests.lock().unwrap().is_empty());
    assert!(sink.receipts.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn native_ollama_auth_styles_do_not_share_a_discovery_result() {
    use axum::routing::post;
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let source = source(directory.path()).await;
    let captured = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new().route(
        "/api/show",
        post({
            let captured = captured.clone();
            move |headers: HeaderMap, Json(body): Json<Value>| {
                let captured = captured.clone();
                async move {
                    assert_eq!(body["model"], "fixture-model");
                    let read = |name| {
                        headers
                            .get(name)
                            .and_then(|h| h.to_str().ok())
                            .unwrap_or("")
                            .to_owned()
                    };
                    let auth = read("authorization");
                    let api = read("x-api-key");
                    let context = if !auth.is_empty() {
                        64000
                    } else if !api.is_empty() {
                        128000
                    } else {
                        32000
                    };
                    captured.lock().unwrap().push((auth, api));
                    Json(json!({"model_info":{"llama.context_length":context}}))
                }
            }
        }),
    );
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let peer = Peer {
        endpoint,
        receipts: Receipts::default(),
        task,
    };
    let mut config = config(directory.path(), &peer.endpoint, &source);
    let base = config.route.remove("native").unwrap()[0].clone();
    for style in ["bearer", "x_api_key", "none"] {
        let mut provider = base.clone();
        provider.format = mw_core::types::ProviderFormat::Ollama;
        provider.auth_style = Some(serde_json::from_value(json!(style)).unwrap());
        config.route.insert(style.into(), vec![provider]);
    }
    let credentials = Arc::new(PreparedProviderCredentials::prepare(&config).await.unwrap());
    let run = discover_model_limits_scheduled_with_credentials(
        &config,
        credentials,
        &discovery_http_client(),
        &mut DiscoveryScheduler::new(),
    )
    .await;
    assert_eq!(captured.lock().unwrap().len(), 3);
    for (style, context) in [("bearer", 64000), ("x_api_key", 128000), ("none", 32000)] {
        assert_eq!(run.run.limits[style].context, context);
    }
}

#[tokio::test]
async fn native_oauth_discovery_uses_exact_store_owner_and_enforces_subscription_trust() {
    const CHILD: &str = "MW_NATIVE_DISCOVERY_OAUTH_CHILD";
    if std::env::var_os(CHILD).is_none() {
        // Isolate the real OAuth store resolver without changing this test
        // process's environment or reading/writing the user's credential store.
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let mut command = tokio::process::Command::new(std::env::current_exe().unwrap());
        command.arg("--exact").arg("server::native_discovery_tests::native_oauth_discovery_uses_exact_store_owner_and_enforces_subscription_trust")
            .arg("--nocapture").env(CHILD,"1").env("MODELWARDEN_OAUTH_STORE_DIR",directory.path()).kill_on_drop(true);
        let output = tokio::time::timeout(WAIT * 4, command.output())
            .await
            .unwrap()
            .unwrap();
        assert!(
            output.status.success(),
            "child failed: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    use crate::provider_auth::{
        CHATGPT_CLIENT_ID, CHATGPT_TOKEN_URL, OpenAiOAuthCredential, openai_oauth_credential_path,
        save_openai_oauth_credential_to_path,
    };
    let store_dir = std::env::var_os("MODELWARDEN_OAUTH_STORE_DIR")
        .map(std::path::PathBuf::from)
        .expect("child must receive an isolated OAuth store");
    mw_core::sensitive_file::create_private_directory(&store_dir.join("openai")).unwrap();
    for (reference, key, subscription) in [
        ("owner-a", KEY_A, false),
        ("owner-b", KEY_B, false),
        ("subscription", KEY_A, true),
    ] {
        let credential:OpenAiOAuthCredential=serde_json::from_value(json!({"access_token":key,"expires_at":4102444800i64,"client_id":if subscription{CHATGPT_CLIENT_ID}else{"fixture"},"token_url":if subscription{CHATGPT_TOKEN_URL}else{"http://127.0.0.1:1/token"}})).unwrap();
        save_openai_oauth_credential_to_path(
            &openai_oauth_credential_path(reference).unwrap(),
            &credential,
        )
        .await
        .unwrap();
    }
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let source = source(directory.path()).await;
    let peer = Peer::new().await;
    let mut config = config(directory.path(), &format!("{}/v1", peer.endpoint), &source);
    let base = config.route.remove("native").unwrap()[0].clone();
    for (route, reference, format) in [
        ("first", "owner-a", mw_core::types::ProviderFormat::OpenAI),
        ("second", "owner-b", mw_core::types::ProviderFormat::OpenAI),
        (
            "responses",
            "owner-b",
            mw_core::types::ProviderFormat::OpenAIResponses,
        ),
        (
            "untrusted",
            "subscription",
            mw_core::types::ProviderFormat::OpenAIResponses,
        ),
        (
            "unsupported",
            "owner-a",
            mw_core::types::ProviderFormat::Anthropic,
        ),
    ] {
        let mut provider = base.clone();
        provider.api_key_ref = None;
        provider.api_key = "LEFTOVER_STATIC_CANARY".into();
        provider.format = format;
        provider.auth = Some(mw_core::types::ProviderAuthConfig::OpenAiOAuth {
            credential_ref: reference.into(),
        });
        // OAuth must still use Bearer when a stale static-header preference exists.
        provider.auth_style = Some(mw_core::config::ProviderAuthStyle::XApiKey);
        config.route.insert(route.into(), vec![provider]);
    }
    let credentials = Arc::new(PreparedProviderCredentials::prepare(&config).await.unwrap());
    let mut scheduler = DiscoveryScheduler::new();
    let run = discover_model_limits_scheduled_with_credentials(
        &config,
        credentials.clone(),
        &discovery_http_client(),
        &mut scheduler,
    )
    .await;
    assert_eq!(run.run.limits["first"].context, 64000);
    assert_eq!(run.run.limits["second"].context, 128000);
    assert_eq!(run.run.limits["responses"].context, 128000);
    // Both are refused before any lookup: the ChatGPT subscription by its trust
    // rule, and an OAuth account on Anthropic format by the Judge's credential
    // refusal, which now runs before every branch (review #3865). Neither sends a
    // request: the receipts below hold only the three trusted routes.
    for route in ["untrusted", "unsupported"] {
        assert!(!run.run.limits.contains_key(route));
        assert_eq!(
            run.run.snapshots[route][0].observation_status,
            DiscoveryObservationStatus::Blocked,
            "{route}"
        );
    }
    let mut auth: Vec<_> = peer
        .receipts
        .requests
        .lock()
        .unwrap()
        .iter()
        .map(|(_, key)| key.clone())
        .collect();
    auth.sort();
    assert_eq!(
        auth,
        vec![
            format!("Bearer {KEY_A}"),
            format!("Bearer {KEY_B}"),
            format!("Bearer {KEY_B}")
        ]
    );
    safe(&run, &source);
    let mut published = HashMap::new();
    let mut snapshots = HashMap::new();
    assert!(apply_discovery_run_if_current(
        &config,
        &mut published,
        &mut snapshots,
        run.run
    ));
    assert!(
        crate::provider_auth::delete_openai_oauth_credential("owner-a")
            .await
            .unwrap()
    );
    peer.receipts.requests.lock().unwrap().clear();
    // This deletion happens before a due probe. Deletion during an existing
    // backoff window or a held publication needs separate generation guards.
    for _ in 0..2 {
        let run = discover_model_limits_scheduled_with_credentials(
            &config,
            credentials.clone(),
            &discovery_http_client(),
            &mut scheduler,
        )
        .await;
        safe(&run, &source);
        assert!(apply_discovery_run_if_current(
            &config,
            &mut published,
            &mut snapshots,
            run.run
        ));
        assert!(
            !published.contains_key("first"),
            "deleted OAuth owner's cached catalog survived"
        );
        assert_eq!(
            snapshots["first"][0].observation_status,
            DiscoveryObservationStatus::AuthFailed
        );
        assert_eq!(published["second"].context, 128000);
        assert_eq!(published["responses"].context, 128000);
    }
    let requests = peer.receipts.requests.lock().unwrap();
    assert_eq!(requests.len(), 4);
    assert!(
        requests
            .iter()
            .all(|(_, auth)| auth == &format!("Bearer {KEY_B}"))
    );
}
