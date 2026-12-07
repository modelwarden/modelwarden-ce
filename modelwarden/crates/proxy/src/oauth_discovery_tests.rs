//! OAuth catalog authority changes, using only disposable stores and peers.
use super::*;
use crate::model_discovery::discover_model_limits_scheduled_with_oauth_client;
use crate::provider_auth::{
    CHATGPT_CLIENT_ID, CHATGPT_TOKEN_URL, OpenAiOAuthCredential, delete_openai_oauth_credential,
    openai_oauth_credential_path, save_openai_oauth_credential_to_path,
};
use mw_core::provider_credentials::ProviderCredentialState;

#[path = "published_discovery_tests.rs"]
mod published_tests;

#[path = "dashboard_catalog_tests.rs"]
mod dashboard_tests;

type TlsRequests = Arc<Mutex<Vec<(String, String, String)>>>;

struct TlsPeer {
    client: reqwest::Client,
    oauth_client: crate::provider_auth::OAuthTokenClient,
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
    let oauth_client = crate::provider_auth::OAuthTokenClient::from_builder(
        reqwest::Client::builder()
            .no_proxy()
            .http1_only()
            .resolve(host, address)
            .add_root_certificate(reqwest::Certificate::from_der(certificate.as_ref()).unwrap())
            .timeout(WAIT),
    )
    .unwrap();
    let client = oauth_client.inner().clone();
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
        oauth_client,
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
        let limits = discovery.limits.clone();
        let snapshots = discovery.snapshots.clone();
        let now = std::time::Instant::now();
        let mut scheduler = DiscoveryScheduler::with_clock(Arc::new(move || now));
        for status in [200, 503] {
            peer.receipts.status.store(status, Ordering::SeqCst);
            let run = discover_model_limits_scheduled_with_credentials(
                &config,
                credentials.snapshot(),
                &discovery_http_client(),
                &mut scheduler,
            )
            .await;
            publish_discovery_run_if_current(&shared, &credentials, &discovery, run, None).await;
        }
        assert_eq!(limits.read().unwrap()["native"].context, 64000);
        mutate_owner("owner", change).await;
        peer.receipts.status.store(200, Ordering::SeqCst);
        peer.receipts.requests.lock().unwrap().clear();
        let run = discover_model_limits_scheduled_with_credentials(
            &config,
            credentials.snapshot(),
            &discovery_http_client(),
            &mut scheduler,
        )
        .await;
        publish_discovery_run_if_current(&shared, &credentials, &discovery, run, None).await;
        assert_eq!(limits.read().unwrap()["stable"].context, 128000);
        if change == "replace" {
            assert_eq!(
                limits.read().unwrap()["native"].context,
                128000,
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
            assert_eq!(
                snapshots.read().unwrap()["native"][0].observation_status,
                if change == "trust" {
                    DiscoveryObservationStatus::Blocked
                } else {
                    DiscoveryObservationStatus::AuthFailed
                }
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
        let limits = discovery.limits.clone();
        let snapshots = discovery.snapshots.clone();
        peer.receipts.hold_next.store(true, Ordering::SeqCst);
        let held = tokio::spawn({
            let config = config.clone();
            let credentials = credentials.snapshot();
            async move {
                discover_model_limits_scheduled_with_credentials(
                    &config,
                    credentials,
                    &discovery_http_client(),
                    &mut DiscoveryScheduler::new(),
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
        publish_discovery_run_if_current(&shared, &credentials, &discovery, old, None).await;
        assert!(
            limits.read().unwrap().is_empty(),
            "{change} allowed superseded OAuth publication"
        );
        assert!(snapshots.read().unwrap().is_empty());
        let current = discover_model_limits_scheduled_with_credentials(
            &config,
            credentials.snapshot(),
            &discovery_http_client(),
            &mut DiscoveryScheduler::new(),
        )
        .await;
        publish_discovery_run_if_current(&shared, &credentials, &discovery, current, None).await;
        let published = limits.read().unwrap();
        if change == "delete" {
            assert!(published.is_empty());
        } else {
            assert_eq!(
                published["native"].context,
                if change == "replace" { 128000 } else { 64000 }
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
    let now = std::time::Instant::now();
    let mut scheduler = DiscoveryScheduler::with_clock(Arc::new(move || now));
    for status in [200, 503] {
        peer.receipts.status.store(status, Ordering::SeqCst);
        discover_model_limits_scheduled_with_credentials(
            &config,
            credentials.snapshot(),
            &discovery_http_client(),
            &mut scheduler,
        )
        .await;
    }
    let cached = discover_model_limits_scheduled_with_credentials(
        &config,
        credentials.snapshot(),
        &discovery_http_client(),
        &mut scheduler,
    )
    .await;
    assert_eq!(cached.run.limits["native"].context, 64000);
    assert_eq!(peer.receipts.requests.lock().unwrap().len(), 2);
    delete_openai_oauth_credential("owner").await.unwrap();
    let discovery = crate::discovery_state::DiscoveryState::default();
    let limits = discovery.limits.clone();
    publish_discovery_run_if_current(
        &Arc::new(tokio::sync::RwLock::new(config)),
        &credentials,
        &discovery,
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
    let run = discover_model_limits_scheduled_with_credentials(
        &config,
        credentials.snapshot(),
        &discovery_http_client(),
        &mut DiscoveryScheduler::new(),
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
    let limits = discovery.limits.clone();
    publish_discovery_run_if_current(
        &Arc::new(tokio::sync::RwLock::new(config)),
        &credentials,
        &discovery,
        run,
        None,
    )
    .await;
    assert_eq!(limits.read().unwrap()["native"].context, 128000);
    assert_eq!(limits.read().unwrap()["responses"].context, 128000);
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
    config.provider_security.chatgpt_trusted_proxy_origins = vec![peer.endpoint.clone()];
    let credentials =
        ProviderCredentialState::new(PreparedProviderCredentials::prepare(&config).await.unwrap());
    let run = discover_model_limits_scheduled_with_oauth_client(
        &config,
        credentials.snapshot(),
        &token.client,
        &token.oauth_client,
        &mut DiscoveryScheduler::new(),
    )
    .await;
    assert_eq!(run.run.limits["native"].context, 128000);
    let discovery = crate::discovery_state::DiscoveryState::default();
    let limits = discovery.limits.clone();
    publish_discovery_run_if_current(
        &Arc::new(tokio::sync::RwLock::new(config)),
        &credentials,
        &discovery,
        run,
        None,
    )
    .await;
    assert_eq!(
        limits.read().unwrap().get("native").map(|l| l.context),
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
    let run = discover_model_limits_scheduled_with_credentials(
        &config,
        Arc::new(PreparedProviderCredentials::prepare(&config).await.unwrap()),
        &peer.client,
        &mut DiscoveryScheduler::new(),
    )
    .await;
    assert_eq!(run.run.limits["native"].context, 128000);
    assert_eq!(run.run.limits["second"].context, 64000);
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
