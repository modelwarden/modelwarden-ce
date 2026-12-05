//! OAuth catalog authority changes, using only disposable stores and peers.
use super::*;
use crate::provider_auth::{
    CHATGPT_CLIENT_ID, CHATGPT_TOKEN_URL, OpenAiOAuthCredential, delete_openai_oauth_credential,
    openai_oauth_credential_path, save_openai_oauth_credential_to_path,
};
use mw_core::provider_credentials::ProviderCredentialState;

#[path = "published_discovery_tests.rs"]
mod published_tests;

#[path = "dashboard_catalog_tests.rs"]
mod dashboard_tests;

#[path = "owner_fact_provenance_tests.rs"]
mod owner_fact_provenance_tests;

type TlsRequests = Arc<Mutex<Vec<(String, String, String)>>>;

struct TlsPeer {
    client: reqwest::Client,
    requests: TlsRequests,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TlsPeer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn tls_certificate(
    host: &str,
) -> (
    tokio_rustls::rustls::pki_types::CertificateDer<'static>,
    tokio_rustls::rustls::pki_types::PrivateKeyDer<'static>,
) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = rcgen::CertificateParams::new(vec![host.to_owned()]).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, host);
    params.is_ca = rcgen::IsCa::ExplicitNoCa;
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    // Native TLS (including macOS Security.framework) must validate serverAuth.
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let now = std::time::SystemTime::now();
    params.not_before = (now - Duration::from_secs(60)).into();
    params.not_after = (now + Duration::from_secs(2 * 24 * 60 * 60)).into();
    let certificate = params.self_signed(&key).unwrap();
    (
        certificate.der().clone(),
        tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    )
}

#[test]
fn oauth_tls_certificate_is_fresh_host_bound_and_server_only() {
    use tokio_rustls::rustls::{
        self, CertificateError, Error,
        client::danger::ServerCertVerifier,
        pki_types::{ServerName, UnixTime},
    };

    for host in ["auth.openai.com", "ollama.com"] {
        let (certificate, key) = tls_certificate(host);
        let (other_certificate, other_key) = tls_certificate(host);
        assert_ne!(certificate, other_certificate);
        assert!(key.secret_der() != other_key.secret_der());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate.clone()).unwrap();
        let roots = Arc::new(roots);
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            roots.clone(),
            provider.clone(),
        )
        .build()
        .unwrap();
        let now = UnixTime::now();
        let name = ServerName::try_from(host).unwrap();
        verifier
            .verify_server_cert(&certificate, &[], &name, &[], now)
            .unwrap();
        for wrong_host in ["wrong.invalid", "127.0.0.1"] {
            let wrong_name = ServerName::try_from(wrong_host).unwrap();
            assert!(matches!(
                verifier.verify_server_cert(&certificate, &[], &wrong_name, &[], now),
                Err(Error::InvalidCertificate(
                    CertificateError::NotValidForName
                        | CertificateError::NotValidForNameContext { .. }
                ))
            ));
        }
        let client_verifier =
            rustls::server::WebPkiClientVerifier::builder_with_provider(roots, provider)
                .build()
                .unwrap();
        assert!(matches!(
            client_verifier.verify_client_cert(&certificate, &[], now),
            Err(Error::InvalidCertificate(
                CertificateError::InvalidPurpose | CertificateError::InvalidPurposeContext { .. }
            ))
        ));
        let expired =
            UnixTime::since_unix_epoch(Duration::from_secs(now.as_secs() + 3 * 24 * 60 * 60));
        assert!(matches!(
            verifier.verify_server_cert(&certificate, &[], &name, &[], expired),
            Err(Error::InvalidCertificate(
                CertificateError::Expired | CertificateError::ExpiredContext { .. }
            ))
        ));
    }
}

async fn tls_peer(host: &str, body: Value) -> TlsPeer {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::{TlsAcceptor, rustls};
    let (certificate, key) = tls_certificate(host);
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![certificate.clone()], key)
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let client = reqwest::Client::builder()
        .no_proxy()
        .http1_only()
        .redirect(reqwest::redirect::Policy::none())
        .resolve(host, address)
        .add_root_certificate(reqwest::Certificate::from_der(certificate.as_ref()).unwrap())
        .timeout(WAIT)
        .build()
        .unwrap();
    let requests: TlsRequests = Arc::new(Mutex::new(Vec::new()));
    let recorded = requests.clone();
    let task = tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::time::timeout(WAIT, async {
                let mut reader = tokio::io::BufReader::new(acceptor.accept(stream).await.unwrap());
                let mut request_line = String::new();
                reader.read_line(&mut request_line).await.unwrap();
                let mut length = 0;
                let mut auth = String::new();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).await.unwrap();
                    if line == "\r\n" || line.is_empty() { break; }
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") { length = value.trim().parse::<usize>().unwrap(); }
                        if name.eq_ignore_ascii_case("authorization") { auth = value.trim().into(); }
                    }
                }
                assert!(length < 16384);
                let mut payload = vec![0; length];
                reader.read_exact(&mut payload).await.unwrap();
                let response = if let Some(contexts) = body.get("fixture_context_by_model") {
                    let request: Value = serde_json::from_slice(&payload).unwrap();
                    json!({"model_info":{"llama.context_length":contexts[request["model"].as_str().unwrap()]}})
                } else { body.clone() };
                recorded.lock().unwrap().push((request_line.trim().into(), auth, String::from_utf8(payload).unwrap()));
                let bytes = serde_json::to_vec(&response).unwrap();
                reader.get_mut().write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", bytes.len()).as_bytes()).await.unwrap();
                reader.get_mut().write_all(&bytes).await.unwrap();
                reader.get_mut().shutdown().await.unwrap();
            }).await.unwrap();
        }
    });
    TlsPeer {
        client,
        requests,
        task,
    }
}

async fn isolated_child(name: &str) -> bool {
    const CHILD: &str = "MW_DISCOVERY_GENERATION_CHILD";
    if std::env::var(CHILD).as_deref() == Ok(name) {
        return false;
    }
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    mw_core::sensitive_file::create_private_directory(&directory.path().join("openai")).unwrap();
    let mut command = tokio::process::Command::new(std::env::current_exe().unwrap());
    command
        .arg("--exact")
        .arg(format!(
            "server::native_discovery_tests::oauth_generation_tests::{name}"
        ))
        .arg("--nocapture")
        .env(CHILD, name)
        .env("MODELWARDEN_OAUTH_STORE_DIR", directory.path())
        .kill_on_drop(true);
    let output = tokio::time::timeout(WAIT * 6, command.output())
        .await
        .unwrap()
        .unwrap();
    assert!(
        output.status.success(),
        "isolated child failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

async fn save_owner(reference: &str, key: &str, subscription: bool) {
    let credential: OpenAiOAuthCredential = serde_json::from_value(json!({
        "access_token": key, "expires_at": 4102444800i64,
        "client_id": if subscription { CHATGPT_CLIENT_ID } else { "fixture" },
        "token_url": if subscription { CHATGPT_TOKEN_URL } else { "http://127.0.0.1:1/token" }
    }))
    .unwrap();
    save_openai_oauth_credential_to_path(
        &openai_oauth_credential_path(reference).unwrap(),
        &credential,
    )
    .await
    .unwrap();
}

fn oauth_config(directory: &Path, peer: &Peer, reference: &str) -> ModelWardenConfig {
    let mut config = config(directory, &peer.endpoint, &directory.join("unused-source"));
    let provider = &mut config.route.get_mut("native").unwrap()[0];
    provider.api_key_ref = None;
    provider.api_key = "LEFTOVER_OAUTH_GENERATION_CANARY".into();
    provider.auth = Some(mw_core::types::ProviderAuthConfig::OpenAiOAuth {
        credential_ref: reference.into(),
    });
    provider.auth_style = Some(mw_core::config::ProviderAuthStyle::XApiKey);
    config
}

async fn mutate_owner(reference: &str, change: &str) {
    match change {
        "delete" => {
            assert!(delete_openai_oauth_credential(reference).await.unwrap());
        }
        "replace" => save_owner(reference, KEY_B, false).await,
        "recreate" => {
            assert!(delete_openai_oauth_credential(reference).await.unwrap());
            save_owner(reference, KEY_A, false).await;
        }
        "trust" => save_owner(reference, KEY_B, true).await,
        _ => panic!("unknown fixture mutation"),
    }
}

async fn oauth_probe_for_test(
    config: &ModelWardenConfig,
    generation: Arc<PreparedProviderCredentials>,
    client: &reqwest::Client,
    scheduler: &mut DiscoveryScheduler,
    catalogs: &crate::dashboard_catalog::CatalogStore,
) -> crate::model_discovery::CredentialedDiscoveryRun {
    crate::model_discovery::discover_model_limits_admitted(
        config, generation, client, scheduler, catalogs,
    )
    .await
}
fn oauth_observed_context(
    run: &crate::model_discovery::CredentialedDiscoveryRun,
    config: &ModelWardenConfig,
    generation: &Arc<PreparedProviderCredentials>,
    catalogs: &crate::dashboard_catalog::CatalogStore,
    route: &str,
) -> Option<u64> {
    assert!(
        Arc::ptr_eq(&run.generation, generation),
        "wrong prepared generation in test read"
    );
    assert_eq!(
        run.run.fingerprint,
        crate::model_discovery::discovery_identity_fingerprint(config)
    );
    let _oauth = run
        .lock_oauth_generations()
        .expect("actual observed OAuth generation is current");
    let provider = config
        .resolve_provider_metadata(config.route.get(route)?.first()?)
        .unwrap();
    let public = HashMap::new();
    let view = catalogs.binding_metadata(&config.provider_security, &provider, &public);
    run.run
        .limits
        .get(route)?
        .advertisement(&view, config.proxy.thinking_vocabulary)
        .map(|limit| limit.context)
}
fn oauth_published_context(
    discovery: &crate::discovery_state::DiscoveryState,
    config: &ModelWardenConfig,
    credentials: &ProviderCredentialState,
    catalogs: &crate::dashboard_catalog::CatalogStore,
    route: &str,
) -> Option<u64> {
    let current = discovery.current(config, credentials);
    assert_eq!(
        current.fingerprint,
        crate::model_discovery::discovery_identity_fingerprint(config)
    );
    let provider = config
        .resolve_provider_metadata(config.route.get(route)?.first()?)
        .unwrap();
    let public = HashMap::new();
    let view = catalogs.binding_metadata(&config.provider_security, &provider, &public);
    current
        .limits
        .get(route)?
        .advertisement(&view, config.proxy.thinking_vocabulary)
        .map(|limit| limit.context)
}
fn oauth_published_status(
    discovery: &crate::discovery_state::DiscoveryState,
    config: &ModelWardenConfig,
    credentials: &ProviderCredentialState,
    catalogs: &crate::dashboard_catalog::CatalogStore,
    route: &str,
) -> Option<DiscoveryObservationStatus> {
    let current = discovery.current(config, credentials);
    assert_eq!(
        current.fingerprint,
        crate::model_discovery::discovery_identity_fingerprint(config)
    );
    let provider = config
        .resolve_provider_metadata(config.route.get(route)?.first()?)
        .unwrap();
    let public = HashMap::new();
    let view = catalogs.binding_metadata(&config.provider_security, &provider, &public);
    Some(
        current
            .snapshots
            .get(route)?
            .authorized(&view)
            .row()
            .observation_status
            .clone(),
    )
}

#[tokio::test]
async fn oauth_store_changes_invalidate_backoff_before_cached_publication() {
    if isolated_child("oauth_store_changes_invalidate_backoff_before_cached_publication").await {
        return;
    }
    for change in ["replace", "delete", "trust"] {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let peer = Peer::new().await;
        save_owner("owner", KEY_A, false).await;
        let mut config = oauth_config(directory.path(), &peer, "owner");
        save_owner("stable", KEY_B, false).await;
        let mut stable = config.route["native"][0].clone();
        stable.auth = Some(mw_core::types::ProviderAuthConfig::OpenAiOAuth {
            credential_ref: "stable".into(),
        });
        config.route.insert("stable".into(), vec![stable]);
        let credentials = ProviderCredentialState::new(
            PreparedProviderCredentials::prepare(&config).await.unwrap(),
        );
        let shared = Arc::new(tokio::sync::RwLock::new(config.clone()));
        let discovery = crate::discovery_state::DiscoveryState::default();
        let catalogs = Arc::new(crate::dashboard_catalog::CatalogStore::default());
        let limits = discovery.limits.clone();
        let snapshots = discovery.snapshots.clone();
        let now = std::time::Instant::now();
        let mut scheduler = DiscoveryScheduler::with_clock(Arc::new(move || now));
        for status in [200, 503] {
            peer.receipts.status.store(status, Ordering::SeqCst);
            let run = oauth_probe_for_test(
                &config,
                credentials.snapshot(),
                &discovery_http_client(),
                &mut scheduler,
                &catalogs,
            )
            .await;
            publish_discovery_run_if_current(
                &shared,
                &credentials,
                &discovery,
                &catalogs,
                run,
                None,
            )
            .await;
        }
        assert_eq!(
            oauth_published_context(&discovery, &config, &credentials, &catalogs, "native"),
            Some(64000)
        );
        mutate_owner("owner", change).await;
        peer.receipts.status.store(200, Ordering::SeqCst);
        peer.receipts.requests.lock().unwrap().clear();
        let run = oauth_probe_for_test(
            &config,
            credentials.snapshot(),
            &discovery_http_client(),
            &mut scheduler,
            &catalogs,
        )
        .await;
        publish_discovery_run_if_current(&shared, &credentials, &discovery, &catalogs, run, None)
            .await;
        assert_eq!(
            oauth_published_context(&discovery, &config, &credentials, &catalogs, "stable"),
            Some(128000)
        );
        if change == "replace" {
            assert_eq!(
                oauth_published_context(&discovery, &config, &credentials, &catalogs, "native"),
                Some(128000),
                "replacement reused old OAuth cache"
            );
            assert_eq!(
                peer.receipts.requests.lock().unwrap().as_slice(),
                &[("/v1/models".into(), format!("Bearer {KEY_B}"))]
            );
        } else {
            assert!(
                !limits.read().unwrap().contains_key("native"),
                "{change} retained cached OAuth metadata"
            );
            assert!(peer.receipts.requests.lock().unwrap().is_empty());
            let expected = if change == "trust" {
                DiscoveryObservationStatus::Blocked
            } else {
                DiscoveryObservationStatus::AuthFailed
            };
            let provider = config
                .resolve_provider_metadata(&config.route["native"][0])
                .unwrap();
            let public = HashMap::new();
            let view = catalogs.binding_metadata(&config.provider_security, &provider, &public);
            assert_eq!(
                snapshots.read().unwrap()["native"]
                    .authorized(&view)
                    .row()
                    .observation_status,
                expected,
                "physical rejection diagnostic must be replaced, not just hidden by a read filter"
            );
            assert_eq!(
                oauth_published_status(&discovery, &config, &credentials, &catalogs, "native"),
                Some(expected)
            );
        }
    }
}

#[tokio::test]
async fn held_oauth_catalog_cannot_publish_after_delete_replace_or_recreate() {
    if isolated_child("held_oauth_catalog_cannot_publish_after_delete_replace_or_recreate").await {
        return;
    }
    for change in ["delete", "replace", "recreate"] {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let peer = Peer::new().await;
        save_owner("owner", KEY_A, false).await;
        let config = oauth_config(directory.path(), &peer, "owner");
        let credentials = ProviderCredentialState::new(
            PreparedProviderCredentials::prepare(&config).await.unwrap(),
        );
        let shared = Arc::new(tokio::sync::RwLock::new(config.clone()));
        let discovery = crate::discovery_state::DiscoveryState::default();
        let catalogs = Arc::new(crate::dashboard_catalog::CatalogStore::default());
        let limits = discovery.limits.clone();
        let snapshots = discovery.snapshots.clone();
        peer.receipts.hold_next.store(true, Ordering::SeqCst);
        let held = tokio::spawn({
            let config = config.clone();
            let credentials = credentials.snapshot();
            let catalogs = catalogs.clone();
            async move {
                oauth_probe_for_test(
                    &config,
                    credentials,
                    &discovery_http_client(),
                    &mut DiscoveryScheduler::new(),
                    &catalogs,
                )
                .await
            }
        });
        tokio::time::timeout(WAIT, peer.receipts.entered.notified())
            .await
            .unwrap();
        mutate_owner("owner", change).await;
        peer.receipts.release.notify_one();
        let old = tokio::time::timeout(WAIT, held).await.unwrap().unwrap();
        publish_discovery_run_if_current(&shared, &credentials, &discovery, &catalogs, old, None)
            .await;
        assert!(
            limits.read().unwrap().is_empty(),
            "{change} allowed superseded OAuth publication"
        );
        assert!(snapshots.read().unwrap().is_empty());
        let current = oauth_probe_for_test(
            &config,
            credentials.snapshot(),
            &discovery_http_client(),
            &mut DiscoveryScheduler::new(),
            &catalogs,
        )
        .await;
        publish_discovery_run_if_current(
            &shared,
            &credentials,
            &discovery,
            &catalogs,
            current,
            None,
        )
        .await;
        if change == "delete" {
            assert!(limits.read().unwrap().is_empty());
        } else {
            assert_eq!(
                oauth_published_context(&discovery, &config, &credentials, &catalogs, "native"),
                Some(if change == "replace" { 128000 } else { 64000 })
            );
        }
    }
}

#[tokio::test]
async fn cached_oauth_result_retains_generation_until_publication() {
    if isolated_child("cached_oauth_result_retains_generation_until_publication").await {
        return;
    }
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let peer = Peer::new().await;
    save_owner("owner", KEY_A, false).await;
    let config = oauth_config(directory.path(), &peer, "owner");
    let credentials =
        ProviderCredentialState::new(PreparedProviderCredentials::prepare(&config).await.unwrap());
    let catalogs = Arc::new(crate::dashboard_catalog::CatalogStore::default());
    let now = std::time::Instant::now();
    let mut scheduler = DiscoveryScheduler::with_clock(Arc::new(move || now));
    for status in [200, 503] {
        peer.receipts.status.store(status, Ordering::SeqCst);
        oauth_probe_for_test(
            &config,
            credentials.snapshot(),
            &discovery_http_client(),
            &mut scheduler,
            &catalogs,
        )
        .await;
    }
    let cached = oauth_probe_for_test(
        &config,
        credentials.snapshot(),
        &discovery_http_client(),
        &mut scheduler,
        &catalogs,
    )
    .await;
    assert_eq!(
        oauth_observed_context(
            &cached,
            &config,
            &credentials.snapshot(),
            &catalogs,
            "native"
        ),
        Some(64000)
    );
    assert_eq!(peer.receipts.requests.lock().unwrap().len(), 2);
    delete_openai_oauth_credential("owner").await.unwrap();
    let discovery = crate::discovery_state::DiscoveryState::default();
    let limits = discovery.limits.clone();
    publish_discovery_run_if_current(
        &Arc::new(tokio::sync::RwLock::new(config)),
        &credentials,
        &discovery,
        &catalogs,
        cached,
        None,
    )
    .await;
    assert!(
        limits.read().unwrap().is_empty(),
        "cached result lost its OAuth generation at publication"
    );
}

#[tokio::test]
async fn successful_refresh_publishes_the_admitted_new_generation_on_first_pass() {
    if isolated_child("successful_refresh_publishes_the_admitted_new_generation_on_first_pass")
        .await
    {
        return;
    }
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let receipts = Receipts::default();
    receipts.status.store(200, Ordering::SeqCst);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route("/v1/models", get(catalog))
        .route(
            "/token",
            post(
                |axum::Form(form): axum::Form<HashMap<String, String>>| async move {
                    assert_eq!(form["grant_type"], "refresh_token");
                    assert_eq!(form["refresh_token"], "DISCOVERY_REFRESH_CANARY");
                    Json(
                        json!({"access_token": KEY_B, "refresh_token": "DISCOVERY_REFRESH_NEXT",
                "expires_in": 3600, "token_type": "Bearer"}),
                    )
                },
            ),
        )
        .with_state(receipts.clone());
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let peer = Peer {
        endpoint,
        receipts,
        task,
    };
    let credential = serde_json::from_value(json!({"access_token": KEY_A,
        "refresh_token": "DISCOVERY_REFRESH_CANARY", "expires_at": 1,
        "token_url": format!("{}/token", peer.endpoint), "client_id": "fixture"}))
    .unwrap();
    save_openai_oauth_credential_to_path(
        &openai_oauth_credential_path("owner").unwrap(),
        &credential,
    )
    .await
    .unwrap();
    let mut config = oauth_config(directory.path(), &peer, "owner");
    // Two independent source formats share one owner; publication must check
    // its coordinator once, accepting identical admitted generations.
    let mut second = config.route["native"][0].clone();
    second.format = mw_core::types::ProviderFormat::OpenAIResponses;
    config.route.insert("responses".into(), vec![second]);
    let credentials =
        ProviderCredentialState::new(PreparedProviderCredentials::prepare(&config).await.unwrap());
    let catalogs = Arc::new(crate::dashboard_catalog::CatalogStore::default());
    let run = oauth_probe_for_test(
        &config,
        credentials.snapshot(),
        &discovery_http_client(),
        &mut DiscoveryScheduler::new(),
        &catalogs,
    )
    .await;
    let diagnostic = format!("{run:?}");
    for secret in [
        KEY_A,
        KEY_B,
        "DISCOVERY_REFRESH_CANARY",
        "DISCOVERY_REFRESH_NEXT",
        directory.path().to_str().unwrap(),
    ] {
        assert!(!diagnostic.contains(secret));
    }
    let discovery = crate::discovery_state::DiscoveryState::default();
    publish_discovery_run_if_current(
        &Arc::new(tokio::sync::RwLock::new(config.clone())),
        &credentials,
        &discovery,
        &catalogs,
        run,
        None,
    )
    .await;
    assert_eq!(
        oauth_published_context(&discovery, &config, &credentials, &catalogs, "native"),
        Some(128000)
    );
    assert_eq!(
        oauth_published_context(&discovery, &config, &credentials, &catalogs, "responses"),
        Some(128000)
    );
    assert_eq!(
        peer.receipts.requests.lock().unwrap().as_slice(),
        &[
            ("/v1/models".into(), format!("Bearer {KEY_B}")),
            ("/v1/models".into(), format!("Bearer {KEY_B}")),
        ]
    );
}

#[tokio::test]
async fn chatgpt_forced_refresh_publishes_the_generation_that_fetched_the_catalog() {
    if isolated_child("chatgpt_forced_refresh_publishes_the_generation_that_fetched_the_catalog")
        .await
    {
        return;
    }
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let token = tls_peer("auth.openai.com", json!({
        "access_token": KEY_B, "refresh_token": "SUBSCRIPTION_REFRESH_NEXT", "expires_in": 3600, "token_type": "Bearer"
    })).await;
    let receipts = Receipts::default();
    let app = Router::new().route("/backend-api/codex/models", get(|State(receipts): State<Receipts>, headers: HeaderMap| async move {
        let auth = headers.get("authorization").unwrap().to_str().unwrap().to_owned();
        receipts.requests.lock().unwrap().push(("catalog".into(), auth.clone()));
        if auth == format!("Bearer {KEY_A}") {
            (StatusCode::UNAUTHORIZED, Json(json!({"error": "expired"})))
        } else {
            assert_eq!(auth, format!("Bearer {KEY_B}"));
            (StatusCode::OK, Json(json!({"models":[{"slug":"fixture-model","context_window":128000,"visibility":"list"}]})))
        }
    })).with_state(receipts.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let peer = Peer {
        endpoint,
        receipts,
        task,
    };
    let credential = serde_json::from_value(json!({"access_token": KEY_A, "refresh_token": "SUBSCRIPTION_REFRESH",
        "expires_at": 4102444800i64, "client_id": CHATGPT_CLIENT_ID, "token_url": CHATGPT_TOKEN_URL})).unwrap();
    save_openai_oauth_credential_to_path(
        &openai_oauth_credential_path("owner").unwrap(),
        &credential,
    )
    .await
    .unwrap();
    let mut config = oauth_config(directory.path(), &peer, "owner");
    config.route.get_mut("native").unwrap()[0].endpoint = format!("{}/backend-api", peer.endpoint);
    config.route.get_mut("native").unwrap()[0].format =
        mw_core::types::ProviderFormat::OpenAIResponses;
    config.provider_security.chatgpt_trusted_proxy_origins = vec![peer.endpoint.clone()];
    let credentials =
        ProviderCredentialState::new(PreparedProviderCredentials::prepare(&config).await.unwrap());
    let catalogs = Arc::new(crate::dashboard_catalog::CatalogStore::default());
    let run = oauth_probe_for_test(
        &config,
        credentials.snapshot(),
        &token.client,
        &mut DiscoveryScheduler::new(),
        &catalogs,
    )
    .await;
    assert_eq!(run.evidence_state_for_test("native"), Some((true, false)));
    assert_eq!(
        run.provenance_for_test("native"),
        Some(("current_probe", "private_subscription_picker"))
    );
    assert_eq!(
        oauth_observed_context(&run, &config, &credentials.snapshot(), &catalogs, "native"),
        None,
        "private probe cannot serve before actual accepted publication stamps it"
    );
    let discovery = crate::discovery_state::DiscoveryState::default();
    publish_discovery_run_if_current(
        &Arc::new(tokio::sync::RwLock::new(config.clone())),
        &credentials,
        &discovery,
        &catalogs,
        run,
        None,
    )
    .await;
    assert_eq!(
        oauth_published_context(&discovery, &config, &credentials, &catalogs, "native"),
        Some(128000),
        "own forced refresh was mistaken for supersession"
    );
    assert_eq!(peer.receipts.requests.lock().unwrap().len(), 2);
    let requests = token.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].0, "POST /oauth/token HTTP/1.1");
    assert!(requests[0].2.contains("refresh_token=SUBSCRIPTION_REFRESH"));
}

#[tokio::test]
async fn ollama_compatible_oauth_discovery_keeps_selected_owner_on_special_probe() {
    if isolated_child("ollama_compatible_oauth_discovery_keeps_selected_owner_on_special_probe")
        .await
    {
        return;
    }
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let peer = tls_peer(
        "ollama.com",
        json!({"fixture_context_by_model":{"fixture-model":128000,"other-model":64000}}),
    )
    .await;
    save_owner("owner", KEY_B, false).await;
    let mut config = config(
        directory.path(),
        "https://ollama.com/v1",
        &directory.path().join("unused"),
    );
    let provider = &mut config.route.get_mut("native").unwrap()[0];
    provider.api_key_ref = None;
    provider.api_key = "LEFTOVER_OAUTH_GENERATION_CANARY".into();
    provider.auth = Some(mw_core::types::ProviderAuthConfig::OpenAiOAuth {
        credential_ref: "owner".into(),
    });
    provider.auth_style = Some(mw_core::config::ProviderAuthStyle::XApiKey);
    let mut second = provider.clone();
    second.model = "other-model".into();
    config.route.insert("second".into(), vec![second]);
    let generation = Arc::new(PreparedProviderCredentials::prepare(&config).await.unwrap());
    let catalogs = Arc::new(crate::dashboard_catalog::CatalogStore::default());
    let run = oauth_probe_for_test(
        &config,
        generation.clone(),
        &peer.client,
        &mut DiscoveryScheduler::new(),
        &catalogs,
    )
    .await;
    assert_eq!(
        oauth_observed_context(&run, &config, &generation, &catalogs, "native"),
        Some(128000)
    );
    assert_eq!(
        oauth_observed_context(&run, &config, &generation, &catalogs, "second"),
        Some(64000)
    );
    let requests = peer.requests.lock().unwrap();
    assert_eq!(
        requests.len(),
        2,
        "per-model OAuth catalogs were incorrectly deduplicated"
    );
    let mut models = Vec::new();
    for (request, auth, payload) in requests.iter() {
        assert_eq!(request, "POST /api/show HTTP/1.1");
        assert_eq!(
            auth,
            &format!("Bearer {KEY_B}"),
            "special Ollama probe lost OAuth authority"
        );
        models.push(
            serde_json::from_str::<Value>(payload).unwrap()["model"]
                .as_str()
                .unwrap()
                .to_owned(),
        );
    }
    models.sort();
    assert_eq!(models, ["fixture-model", "other-model"]);
}

async fn evidence_catalog(
    State(receipts): State<Receipts>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let auth = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert_eq!(auth, format!("Bearer {KEY_A}"));
    receipts
        .requests
        .lock()
        .unwrap()
        .push(("evidence-catalog".into(), auth));
    (
        StatusCode::from_u16(receipts.status.load(Ordering::SeqCst)).unwrap(),
        Json(
            json!({"models":[{"slug":"fixture-model","visibility":"list","context_window":64000}]}),
        ),
    )
}
async fn evidence_peer() -> Peer {
    let receipts = Receipts::default();
    receipts.status.store(200, Ordering::SeqCst);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route("/backend-api/codex/models", get(evidence_catalog))
        .with_state(receipts.clone());
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Peer {
        endpoint,
        receipts,
        task,
    }
}
async fn check_probe_evidence_publication_and_backoff(accepted: bool) {
    use crate::model_discovery::{DiscoveryScheduler, discover_model_limits_admitted};
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let peer = evidence_peer().await;
    save_owner("owner", KEY_A, true).await;
    let mut config = oauth_config(directory.path(), &peer, "owner");
    config.proxy.persist_discovered_facts = true;
    config.provider_security.chatgpt_trusted_proxy_origins = vec![peer.endpoint.clone()];
    let provider = config.route.get_mut("native").unwrap().first_mut().unwrap();
    provider.endpoint = format!("{}/backend-api", peer.endpoint);
    provider.format = mw_core::types::ProviderFormat::OpenAIResponses;
    provider.auth_style = None;
    let credential_state = ProviderCredentialState::new(
        mw_core::provider_credentials::PreparedProviderCredentials::prepare_sync(&config).unwrap(),
    );
    let generation = credential_state.snapshot();
    let catalogs = crate::dashboard_catalog::CatalogStore::default();
    let discovery = crate::discovery_state::DiscoveryState::default();
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let mut scheduler = DiscoveryScheduler::new();
    let run = discover_model_limits_admitted(
        &config,
        generation.clone(),
        &client,
        &mut scheduler,
        &catalogs,
    )
    .await;
    assert_eq!(run.evidence_state_for_test("native"), Some((true, false)));
    assert_eq!(
        run.provenance_for_test("native"),
        Some(("current_probe", "private_subscription_picker"))
    );
    let fact_path = directory.path().join("private-facts.json");
    let fact_store = mw_core::model_facts::ModelFactsStore::default();
    fact_store.set_path(&fact_path);
    let facts = run.known_model_facts(&config);
    assert!(facts.is_empty());
    assert_eq!(
        crate::discovery_state::record_live_facts(&config, &facts, &fact_store),
        0
    );
    assert!(!fact_path.exists());
    let actual_probe = run.clone();
    {
        let oauth = run
            .lock_oauth_generations()
            .expect("real observed credential generation");
        let mut published_config = config.clone();
        if !accepted {
            published_config.route.get_mut("native").unwrap()[0].model =
                "changed-before-publication".into();
        }
        // The rejected case exercises the real fingerprint acceptance barrier,
        // rather than merely dropping a result before calling publication.
        discovery.publish(&published_config, run, &catalogs, &oauth);
    }
    assert_eq!(
        actual_probe.evidence_state_for_test("native"),
        Some((true, accepted))
    );
    let facts = actual_probe.known_model_facts(&config);
    assert!(
        facts.is_empty(),
        "private publication cannot create ordinary disk facts"
    );
    assert_eq!(
        crate::discovery_state::record_live_facts(&config, &facts, &fact_store),
        0
    );
    assert!(!fact_path.exists());
    assert_eq!(discovery.limits.read().unwrap().is_empty(), !accepted);
    {
        let public = HashMap::new();
        let provider = config
            .resolve_provider_metadata(&config.route["native"][0])
            .unwrap();
        let view = catalogs.binding_metadata(&config.provider_security, &provider, &public);
        let committed = discovery.current(&config, &credential_state);
        assert_eq!(
            committed
                .limits
                .get("native")
                .and_then(|limit| limit.advertisement(&view, config.proxy.thinking_vocabulary))
                .map(|limit| limit.context),
            accepted.then_some(64000)
        );
    }
    peer.receipts.status.store(503, Ordering::SeqCst);
    let failed = discover_model_limits_admitted(
        &config,
        generation.clone(),
        &client,
        &mut scheduler,
        &catalogs,
    )
    .await;
    assert_eq!(
        failed.evidence_state_for_test("native"),
        Some((true, false))
    );
    assert_eq!(
        failed.provenance_for_test("native"),
        Some(("current_probe", "private_subscription_picker"))
    );
    assert!(failed.known_model_facts(&config).is_empty());
    assert!(
        !actual_probe.shares_evidence_cell_for_test(&failed, "native"),
        "a new probe must own a new payload/evidence cell"
    );
    {
        let oauth = failed.lock_oauth_generations().unwrap();
        discovery.publish(&config, failed, &catalogs, &oauth);
    }
    let before = peer.receipts.requests.lock().unwrap().len();
    assert_eq!(before, 2);
    let reused =
        discover_model_limits_admitted(&config, generation, &client, &mut scheduler, &catalogs)
            .await;
    assert_eq!(
        peer.receipts.requests.lock().unwrap().len(),
        before,
        "backoff sends no request"
    );
    assert_eq!(
        reused.evidence_state_for_test("native"),
        Some((false, accepted))
    );
    assert_eq!(
        reused.provenance_for_test("native"),
        Some(("backoff_reuse", "private_subscription_picker"))
    );
    assert!(
        actual_probe.shares_evidence_cell_for_test(&reused, "native"),
        "reuse preserves the exact immutable actual-probe evidence cell"
    );
    assert!(
        reused.known_model_facts(&config).is_empty(),
        "backoff may not mint a newly timestamped fact"
    );
    assert_eq!(
        crate::discovery_state::record_live_facts(
            &config,
            &reused.known_model_facts(&config),
            &fact_store
        ),
        0
    );
    assert!(!fact_path.exists());
    {
        let public = HashMap::new();
        let provider = config
            .resolve_provider_metadata(&config.route["native"][0])
            .unwrap();
        let view = catalogs.binding_metadata(&config.provider_security, &provider, &public);
        assert_eq!(
            reused.run.limits["native"]
                .advertisement(&view, config.proxy.thinking_vocabulary)
                .map(|limit| limit.context),
            accepted.then_some(64000)
        );
    }
}
#[tokio::test]
async fn rejected_probe_publication_keeps_backoff_evidence_empty() {
    if isolated_child("rejected_probe_publication_keeps_backoff_evidence_empty").await {
        return;
    }
    check_probe_evidence_publication_and_backoff(false).await;
}
#[tokio::test]
async fn accepted_probe_publication_reuses_exact_evidence_without_new_facts() {
    if isolated_child("accepted_probe_publication_reuses_exact_evidence_without_new_facts").await {
        return;
    }
    check_probe_evidence_publication_and_backoff(true).await;
}

#[tokio::test]
async fn subscription_openai_refuses_picker_before_io_but_ordinary_oauth_still_probes() {
    if isolated_child(
        "subscription_openai_refuses_picker_before_io_but_ordinary_oauth_still_probes",
    )
    .await
    {
        return;
    }
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let private_peer = evidence_peer().await;
    let ordinary_peer = Peer::new().await;
    save_owner("private-owner", KEY_A, true).await;
    save_owner("ordinary-owner", KEY_A, false).await;
    let mut config = oauth_config(directory.path(), &private_peer, "private-owner");
    config.proxy.persist_discovered_facts = true;
    config.provider_security.chatgpt_trusted_proxy_origins = vec![private_peer.endpoint.clone()];
    let private = &mut config.route.get_mut("native").unwrap()[0];
    private.endpoint = format!("{}/backend-api", private_peer.endpoint);
    private.format = mw_core::types::ProviderFormat::OpenAI;
    private.auth_style = None;
    let mut ordinary = private.clone();
    ordinary.name = "ordinary".into();
    ordinary.endpoint = ordinary_peer.endpoint.clone();
    ordinary.auth = Some(mw_core::types::ProviderAuthConfig::OpenAiOAuth {
        credential_ref: "ordinary-owner".into(),
    });
    config.route.insert("ordinary".into(), vec![ordinary]);
    let generation = Arc::new(PreparedProviderCredentials::prepare(&config).await.unwrap());
    let catalogs = crate::dashboard_catalog::CatalogStore::default();
    let now = std::time::Instant::now();
    let mut scheduler = DiscoveryScheduler::with_clock(Arc::new(move || now));
    for (pass, private_lifecycle) in [(1, "current_probe"), (2, "retained_rejection")] {
        let run = crate::model_discovery::discover_model_limits_admitted(
            &config,
            generation.clone(),
            &discovery_http_client(),
            &mut scheduler,
            &catalogs,
        )
        .await;
        assert_eq!(
            run.provenance_for_test("native"),
            Some((private_lifecycle, "private_subscription_picker"))
        );
        assert_eq!(
            run.provenance_for_test("ordinary"),
            Some(("current_probe", "ordinary_provider_report"))
        );
        assert!(
            private_peer.receipts.requests.lock().unwrap().is_empty(),
            "unsupported subscription transport reached the private picker"
        );
        let ordinary_requests = ordinary_peer.receipts.requests.lock().unwrap();
        assert_eq!(ordinary_requests.len(), pass);
        for (path, auth) in ordinary_requests.iter() {
            assert_eq!(path, "/v1/models");
            assert_eq!(auth, &format!("Bearer {KEY_A}"));
        }
        drop(ordinary_requests);
        let facts = run.known_model_facts(&config);
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].identity.provider_ref, "ordinary");
        assert_eq!(facts[0].fact.source, "ordinary_provider_api_v1");
        assert_eq!(facts[0].fact.context, Some(64000));
        assert_eq!(facts[0].fact.output, Some(8192));
        safe(&run, &directory.path().join("unused-source"));
    }
}
