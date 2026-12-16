//! End-to-end integration tests for Multi-Proxy Peer Cluster Coordination &
//! Configurable Config Sync (`crates/proxy/src/peer_cluster.rs`).
//!
//! Spins up real loopback `mw-proxy` instances over both plain HTTP and real
//! pure-`rustls` + hybrid PQC (`X25519MLKEM768`) HTTPS with ECDSA P-256 certs.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use mw_core::approvals::{HoldClass, OperatorDecision, RegisterRequest, call_digest};
use mw_core::config::{
    ModelWardenConfig, PEER_CLUSTER_SECRET_FILE, PeerConflictResolution, PeerNodeConfig,
    PeerSyncScopes, PeerSyncTopology, ProviderAccountConfig, ProviderAuthStyle, ProviderConfig,
    ProviderTransportConfig, bundle_digest, extract_portable_bundle, portable_digest,
};
use mw_core::file_leases::{FileLeaseMode, now_epoch_ms};
use mw_core::sensitive_file::{private_test_tempdir, write_sensitive_file_sync};
use mw_core::session_modes::Mode;
use mw_core::types::{AuditEvent, ProviderFormat};
use mw_proxy::client_discovery::{CLIENT_DISCOVERY_FILE_NAME, ClientDiscoveryGuard};
use mw_proxy::peer_cluster::{
    HEADER_PAIR_NONCE, HEADER_PAIR_SIGNATURE, HEADER_PAIR_TIMESTAMP, HEADER_PEER_NODE,
    HEADER_PEER_NONCE, HEADER_PEER_SIGNATURE, HEADER_PEER_TIMESTAMP, InboundTlsTransport,
    PATH_PEER_CONFIG_BUNDLE, PATH_PEER_CONFIG_FORWARD, PATH_PEER_CONFIG_SYNC, PATH_PEER_PAIR,
    PATH_PEER_STATUS, PairWithCodeRequest, PeerConfigBundleResponse, PeerConfigForwardRequest,
    PeerConfigSyncRequest, PeerStatusResponse, create_pairing_token, live_status_snapshot,
    on_local_config_committed, pair_with_code, pull_from_peer, push_to_peers,
    reconcile_peer_cluster_tick, resolve_conflict, sign_peer_request,
};
use mw_proxy::server::{AppState, build_router_with_config_path_and_kill_switch};
use mw_proxy::tls_listener::{
    DynamicTlsAcceptor, MAX_CONCURRENT_TLS_HANDSHAKES, TLS_HANDSHAKE_TIMEOUT, TlsListener,
    build_tls_acceptor_from_pem,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{RwLock, oneshot};
use tokio::task::JoinHandle;

const CLUSTER_SECRET: &str = "mw-integration-test-peer-cluster-secret-0123456789abcdef";

fn now_secs_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn encode_pem(label: &str, der: &[u8]) -> Vec<u8> {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).expect("base64 ascii"));
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem.into_bytes()
}

fn generate_ecdsa_p256_localhost_pem() -> (Vec<u8>, Vec<u8>) {
    let key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("ECDSA P-256 keypair");
    let mut params =
        rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("certificate params");
    params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let cert = params.self_signed(&key).expect("self-signed ECDSA cert");
    (
        encode_pem("CERTIFICATE", cert.der().as_ref()),
        encode_pem("PRIVATE KEY", &key.serialize_der()),
    )
}

fn generate_ecdsa_p256_docker_mismatched_san_pem() -> (Vec<u8>, Vec<u8>) {
    let key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("ECDSA P-256 keypair");
    let mut params = rcgen::CertificateParams::new(vec!["unraid-selfsigned.internal".to_string()])
        .expect("certificate params");
    params.is_ca = rcgen::IsCa::ExplicitNoCa;
    let cert = params.self_signed(&key).expect("self-signed ECDSA cert");
    (
        encode_pem("CERTIFICATE", cert.der().as_ref()),
        encode_pem("PRIVATE KEY", &key.serialize_der()),
    )
}

struct RunningProxyPeer {
    _dir: TempDir,
    config_path: PathBuf,
    state: AppState,
    base_url: String,
    _discovery: ClientDiscoveryGuard,
    stop_tx: Option<oneshot::Sender<()>>,
    handle: Option<JoinHandle<()>>,
}

impl RunningProxyPeer {
    fn dir(&self) -> &Path {
        self._dir.path()
    }

    async fn update_config_and_save(
        &self,
        mutate: impl FnOnce(&mut ModelWardenConfig),
    ) -> ModelWardenConfig {
        let mut cfg = {
            let bytes = std::fs::read(&self.config_path).expect("read config.json");
            serde_json::from_slice::<ModelWardenConfig>(&bytes).expect("parse config.json")
        };
        mutate(&mut cfg);
        let content = serde_json::to_vec_pretty(&cfg).expect("serialize config");
        write_sensitive_file_sync(&self.config_path, &content).expect("write config.json");
        let effective = mw_proxy::free_config::effective_config(&cfg);
        *self.state.config.write().await = effective;
        self.state.client_discovery.refresh(&cfg);
        cfg
    }

    async fn saved_config(&self) -> ModelWardenConfig {
        let bytes = std::fs::read(&self.config_path).expect("read config.json");
        serde_json::from_slice(&bytes).expect("parse saved config.json")
    }

    async fn stop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.handle.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        }
    }
}

impl Drop for RunningProxyPeer {
    fn drop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

async fn spawn_peer_proxy(
    mut config: ModelWardenConfig,
    secret: Option<&str>,
    tls_pem: Option<(Vec<u8>, Vec<u8>)>,
) -> RunningProxyPeer {
    mw_core::tls::install_default_pqc_provider();
    let dir = private_test_tempdir().expect("private test tempdir");
    let config_path = dir.path().join("config.json");
    if let Some(secret_str) = secret {
        let secret_path = dir.path().join(PEER_CLUSTER_SECRET_FILE);
        write_sensitive_file_sync(&secret_path, secret_str.as_bytes()).expect("write peer secret");
    }

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let addr: SocketAddr = listener.local_addr().expect("listener local_addr");
    config.proxy.host = "127.0.0.1".into();
    config.proxy.port = addr.port();
    config.audit.enabled = false;
    config.audit.persist_enabled = false;
    config.config_watch.enabled = false;
    config.logging.folder = dir.path().join("logs").display().to_string();
    config.audit.log_dir = dir.path().join("audit").display().to_string();

    if let Some((ref cert_pem, ref key_pem)) = tls_pem
        && config.proxy.tls.cert_path.trim().is_empty()
    {
        let tls_dir = dir.path().join("tls");
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&tls_dir)
                .expect("create private test tls dir");
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir_all(&tls_dir).expect("create test tls dir");
        }
        let cert_path = tls_dir.join("cert.pem");
        let key_path = tls_dir.join("key.pem");
        write_sensitive_file_sync(&cert_path, cert_pem).expect("write test cert.pem");
        write_sensitive_file_sync(&key_path, key_pem).expect("write test key.pem");
        config.proxy.tls.enabled = true;
        config.proxy.tls.cert_path = cert_path.display().to_string();
        config.proxy.tls.key_path = key_path.display().to_string();
    }

    let bytes = serde_json::to_vec_pretty(&config).expect("serialize initial config");
    write_sensitive_file_sync(&config_path, &bytes).expect("write initial config");

    let built = build_router_with_config_path_and_kill_switch(
        Arc::new(RwLock::new(config)),
        config_path.clone(),
    );
    built
        .start_bound_listener(addr, tls_pem.is_some())
        .await
        .expect("start bound listener");
    let state = built.state.clone();
    let discovery = built.client_discovery;
    let router = built.router;

    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let (base_url, handle) = if let Some((cert_pem, key_pem)) = tls_pem {
        let acceptor = build_tls_acceptor_from_pem(&cert_pem, &key_pem, true)
            .expect("build test TLS acceptor");
        let dynamic_acceptor = DynamicTlsAcceptor::new(acceptor);
        state.attach_tls_acceptor(dynamic_acceptor.clone());
        let tls_router = router.layer(axum::Extension(InboundTlsTransport(true)));
        let tls_listener = TlsListener::new(
            listener,
            dynamic_acceptor,
            TLS_HANDSHAKE_TIMEOUT,
            MAX_CONCURRENT_TLS_HANDSHAKES,
        )
        .expect("create TlsListener");
        let handle = tokio::spawn(async move {
            use axum::serve::ListenerExt as _;
            let _ = axum::serve(
                tls_listener.tap_io(|_| {}),
                tls_router
                    .into_make_service_with_connect_info::<mw_proxy::response::PeerConnectAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = stop_rx.await;
            })
            .await;
        });
        (format!("https://127.0.0.1:{}", addr.port()), handle)
    } else {
        let handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<mw_proxy::response::PeerConnectAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = stop_rx.await;
            })
            .await;
        });
        (format!("http://127.0.0.1:{}", addr.port()), handle)
    };

    // Wait briefly until the listener accepts TCP connections.
    tokio::time::sleep(Duration::from_millis(25)).await;

    RunningProxyPeer {
        _dir: dir,
        config_path,
        state,
        base_url,
        _discovery: discovery,
        stop_tx: Some(stop_tx),
        handle: Some(handle),
    }
}

async fn wait_until(timeout: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if condition() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn plain_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("reqwest client")
}

#[allow(clippy::too_many_arguments)]
fn signed_request(
    client: &reqwest::Client,
    method: reqwest::Method,
    base_url: &str,
    path: &str,
    node_id: &str,
    secret: &str,
    timestamp: i64,
    nonce: &str,
    body: &[u8],
) -> reqwest::RequestBuilder {
    let sig = sign_peer_request(secret, method.as_str(), path, timestamp, nonce, body);
    let mut req = client
        .request(method, format!("{base_url}{path}"))
        .header(HEADER_PEER_NODE, node_id)
        .header(HEADER_PEER_TIMESTAMP, timestamp.to_string())
        .header(HEADER_PEER_NONCE, nonce)
        .header(HEADER_PEER_SIGNATURE, sig);
    if !body.is_empty() {
        req = req
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.to_vec());
    }
    req
}

#[tokio::test]
async fn test_1_status_hmac_auth_replay_skew_and_client_json_auto_publish() {
    let mut cfg_a = ModelWardenConfig::default_valid();
    cfg_a.proxy.peer_cluster.enabled = true;
    cfg_a.proxy.peer_cluster.node_id = Some("node-alpha".into());
    cfg_a.proxy.peer_cluster.sync_topology = PeerSyncTopology::Primary;
    cfg_a.proxy.peer_cluster.auto_publish_client_discovery = true;

    let mut cfg_b = ModelWardenConfig::default_valid();
    cfg_b.proxy.peer_cluster.enabled = true;
    cfg_b.proxy.peer_cluster.node_id = Some("node-beta".into());
    cfg_b.proxy.peer_cluster.sync_topology = PeerSyncTopology::Replica;

    let peer_a = spawn_peer_proxy(cfg_a, Some(CLUSTER_SECRET), None).await;
    let peer_b = spawn_peer_proxy(cfg_b, Some(CLUSTER_SECRET), None).await;

    // Pair A -> B so A publishes B in its client.json and probes B cleanly.
    peer_a
        .update_config_and_save(|cfg| {
            cfg.proxy.peer_cluster.peers = vec![PeerNodeConfig {
                id: "node-beta".into(),
                base_url: peer_b.base_url.clone(),
                priority: 1,
                enabled: true,
                ca_cert_path: None,
                client_api_key_file: None,
                pinned_cert_sha256: None,
            }];
        })
        .await;

    // Verify client.json auto-published the paired peer alongside primary.
    let discovery_path = peer_a.dir().join(CLIENT_DISCOVERY_FILE_NAME);
    let discovery_doc: Value =
        serde_json::from_slice(&std::fs::read(&discovery_path).expect("read client.json"))
            .expect("parse client.json");
    let endpoints = discovery_doc["endpoints"]
        .as_array()
        .expect("endpoints array");
    assert_eq!(endpoints.len(), 2, "primary + paired peer: {endpoints:?}");
    assert_eq!(endpoints[1]["base_url"], peer_b.base_url);
    assert_eq!(endpoints[1]["priority"], 1);

    // On-demand peer health probe succeeds via signed GET /v1/peers/status.
    let probed = peer_a
        .state
        .peer_cluster
        .probe_all_peers(&peer_a.state)
        .await;
    assert_eq!(probed.len(), 1);
    assert!(probed[0].healthy, "probe should succeed: {:?}", probed[0]);
    assert_eq!(probed[0].remote_node_id.as_deref(), Some("node-beta"));
    assert_eq!(probed[0].remote_topology, Some(PeerSyncTopology::Replica));

    // Direct signed GET /v1/peers/status succeeds once.
    let client = plain_http_client();
    let now = now_secs_i64();
    let nonce = "test-nonce-status-0001";
    let ok_resp = signed_request(
        &client,
        reqwest::Method::GET,
        &peer_b.base_url,
        PATH_PEER_STATUS,
        "node-alpha",
        CLUSTER_SECRET,
        now,
        nonce,
        b"",
    )
    .send()
    .await
    .expect("signed status request");
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let status_body: PeerStatusResponse = ok_resp.json().await.expect("status json");
    assert_eq!(status_body.node_id, "node-beta");
    assert!(status_body.healthy);

    // Replayed nonce -> 401
    let replay_resp = signed_request(
        &client,
        reqwest::Method::GET,
        &peer_b.base_url,
        PATH_PEER_STATUS,
        "node-alpha",
        CLUSTER_SECRET,
        now,
        nonce,
        b"",
    )
    .send()
    .await
    .expect("replayed status request");
    assert_eq!(replay_resp.status(), StatusCode::UNAUTHORIZED);

    // Bad signature -> 401
    let bad_sig_resp = signed_request(
        &client,
        reqwest::Method::GET,
        &peer_b.base_url,
        PATH_PEER_STATUS,
        "node-alpha",
        "wrong-secret-minimum-32-characters-long-000000",
        now,
        "test-nonce-status-0002",
        b"",
    )
    .send()
    .await
    .expect("bad sig request");
    assert_eq!(bad_sig_resp.status(), StatusCode::UNAUTHORIZED);

    // Stale timestamp (> 60s skew) -> 401
    let stale_resp = signed_request(
        &client,
        reqwest::Method::GET,
        &peer_b.base_url,
        PATH_PEER_STATUS,
        "node-alpha",
        CLUSTER_SECRET,
        now - 120,
        "test-nonce-status-0003",
        b"",
    )
    .send()
    .await
    .expect("stale timestamp request");
    assert_eq!(stale_resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_2_primary_to_replica_sync_preserves_machine_local_fields() {
    let mut cfg_primary = ModelWardenConfig::default_valid();
    cfg_primary.proxy.peer_cluster.enabled = true;
    cfg_primary.proxy.peer_cluster.node_id = Some("primary-node".into());
    cfg_primary.proxy.peer_cluster.sync_topology = PeerSyncTopology::Primary;

    let mut cfg_replica = ModelWardenConfig::default_valid();
    cfg_replica.proxy.peer_cluster.enabled = true;
    cfg_replica.proxy.peer_cluster.node_id = Some("replica-node".into());
    cfg_replica.proxy.peer_cluster.sync_topology = PeerSyncTopology::Replica;
    // Distinct machine-local fields on Replica that MUST survive sync untouched:
    cfg_replica.audit_only = true;
    cfg_replica.wrapper_runtime.workspace_root = "/srv/replica-local-workspace".into();
    cfg_replica.api_key = "replica-local-client-key".into();

    let primary = spawn_peer_proxy(cfg_primary, Some(CLUSTER_SECRET), None).await;
    let replica = spawn_peer_proxy(cfg_replica, Some(CLUSTER_SECRET), None).await;
    let replica_port = replica.saved_config().await.proxy.port;

    // Pair Primary -> Replica and edit portable route & safety policy on Primary.
    let updated_primary = primary
        .update_config_and_save(|cfg| {
            cfg.proxy.peer_cluster.peers = vec![PeerNodeConfig {
                id: "replica-node".into(),
                base_url: replica.base_url.clone(),
                priority: 2,
                enabled: true,
                ca_cert_path: None,
                client_api_key_file: None,
                pinned_cert_sha256: None,
            }];
            cfg.route.insert(
                "fast-cluster-route".into(),
                vec![ProviderConfig {
                    name: "shared-fast".into(),
                    endpoint: "https://provider.example.test/v1".into(),
                    model: "gpt-cluster-fast".into(),
                    priority: 1,
                    ..ProviderConfig::default()
                }],
            );
            cfg.safe_bash_commands = vec!["git status".into(), "cargo check".into()];
            cfg.policy_profile = "strict".into();
            // Distinct machine-local fields on Primary that must NOT overwrite Replica:
            cfg.audit_only = false;
            cfg.wrapper_runtime.workspace_root = "/srv/primary-workspace".into();
            cfg.api_key = "primary-local-client-key".into();
        })
        .await;

    // Trigger automatic post-commit sync from Primary.
    on_local_config_committed(&primary.state, &updated_primary).await;

    // Verify Replica updated portable routes & policy while preserving all machine-local fields.
    let replica_saved = replica.saved_config().await;
    assert!(
        replica_saved.route.contains_key("fast-cluster-route"),
        "replica must receive Primary's new route"
    );
    assert_eq!(
        replica_saved.route["fast-cluster-route"][0].model,
        "gpt-cluster-fast"
    );
    assert_eq!(
        replica_saved.safe_bash_commands,
        vec!["git status".to_string(), "cargo check".to_string()]
    );
    assert_eq!(replica_saved.policy_profile, "strict");

    // Machine-local fields preserved strictly intact on Replica:
    assert_eq!(replica_saved.proxy.port, replica_port);
    assert!(replica_saved.audit_only);
    assert_eq!(
        replica_saved.wrapper_runtime.workspace_root,
        "/srv/replica-local-workspace"
    );
    assert_eq!(replica_saved.api_key, "replica-local-client-key");
    assert_eq!(
        replica_saved.proxy.peer_cluster.sync_topology,
        PeerSyncTopology::Replica
    );

    let (_, sync_state, _) = live_status_snapshot(&replica.state).await;
    assert_eq!(sync_state.sync_revision, 1);
    assert!(!sync_state.conflict_paused);
}

#[tokio::test]
async fn test_3_replica_edit_forwarding_commits_on_primary_and_fans_out() {
    let mut cfg_primary = ModelWardenConfig::default_valid();
    cfg_primary.proxy.peer_cluster.enabled = true;
    cfg_primary.proxy.peer_cluster.node_id = Some("primary-node".into());
    cfg_primary.proxy.peer_cluster.sync_topology = PeerSyncTopology::Primary;

    let mut cfg_replica_a = ModelWardenConfig::default_valid();
    cfg_replica_a.proxy.peer_cluster.enabled = true;
    cfg_replica_a.proxy.peer_cluster.node_id = Some("replica-a".into());
    cfg_replica_a.proxy.peer_cluster.sync_topology = PeerSyncTopology::Replica;
    cfg_replica_a.proxy.peer_cluster.forward_edits_to_primary = true;

    let mut cfg_replica_b = ModelWardenConfig::default_valid();
    cfg_replica_b.proxy.peer_cluster.enabled = true;
    cfg_replica_b.proxy.peer_cluster.node_id = Some("replica-b".into());
    cfg_replica_b.proxy.peer_cluster.sync_topology = PeerSyncTopology::Replica;

    let primary = spawn_peer_proxy(cfg_primary, Some(CLUSTER_SECRET), None).await;
    let replica_a = spawn_peer_proxy(cfg_replica_a, Some(CLUSTER_SECRET), None).await;
    let replica_b = spawn_peer_proxy(cfg_replica_b, Some(CLUSTER_SECRET), None).await;

    primary
        .update_config_and_save(|cfg| {
            cfg.proxy.peer_cluster.peers = vec![
                PeerNodeConfig {
                    id: "replica-a".into(),
                    base_url: replica_a.base_url.clone(),
                    priority: 2,
                    enabled: true,
                    ca_cert_path: None,
                    client_api_key_file: None,
                    pinned_cert_sha256: None,
                },
                PeerNodeConfig {
                    id: "replica-b".into(),
                    base_url: replica_b.base_url.clone(),
                    priority: 2,
                    enabled: true,
                    ca_cert_path: None,
                    client_api_key_file: None,
                    pinned_cert_sha256: None,
                },
            ];
        })
        .await;

    let edited_replica_a = replica_a
        .update_config_and_save(|cfg| {
            cfg.proxy.peer_cluster.peers = vec![PeerNodeConfig {
                id: "primary-node".into(),
                base_url: primary.base_url.clone(),
                priority: 1,
                enabled: true,
                ca_cert_path: None,
                client_api_key_file: None,
                pinned_cert_sha256: None,
            }];
            cfg.route.insert(
                "claude-sonnet-4".into(),
                vec![ProviderConfig {
                    name: "shared-claude".into(),
                    endpoint: "https://provider.example.test/v1".into(),
                    model: "claude-sonnet-4-20250514".into(),
                    priority: 1,
                    ..ProviderConfig::default()
                }],
            );
            cfg.file_leases.ttl_secs = 240;
            cfg.safe_bash_commands = vec!["ls -la".into()];
        })
        .await;

    // Replica A commits locally -> forwards to Primary -> Primary commits & fans out to Replica B!
    on_local_config_committed(&replica_a.state, &edited_replica_a).await;

    let primary_saved = primary.saved_config().await;
    assert_eq!(
        primary_saved.route["claude-sonnet-4"][0].model,
        "claude-sonnet-4-20250514"
    );
    assert_eq!(primary_saved.file_leases.ttl_secs, 240);
    assert_eq!(primary_saved.safe_bash_commands, vec!["ls -la".to_string()]);
    assert!(primary.state.peer_cluster.sync_state().sync_revision >= 1);

    let replica_b_saved = replica_b.saved_config().await;
    assert_eq!(
        replica_b_saved.route["claude-sonnet-4"][0].model,
        "claude-sonnet-4-20250514"
    );
    assert_eq!(replica_b_saved.file_leases.ttl_secs, 240);
    assert_eq!(
        replica_b_saved.safe_bash_commands,
        vec!["ls -la".to_string()]
    );

    // Direct POST /v1/peers/config-forward to a non-Primary (Replica B) must be rejected with 409.
    let bundle = extract_portable_bundle(&edited_replica_a, &PeerSyncScopes::default());
    let forward_body = serde_json::to_vec(&PeerConfigForwardRequest {
        source_node_id: "replica-a".into(),
        bundle_digest: bundle_digest(&bundle),
        bundle,
    })
    .unwrap();
    let reject = signed_request(
        &plain_http_client(),
        reqwest::Method::POST,
        &replica_b.base_url,
        PATH_PEER_CONFIG_FORWARD,
        "replica-a",
        CLUSTER_SECRET,
        now_secs_i64(),
        "forward-reject-nonce-01",
        &forward_body,
    )
    .send()
    .await
    .expect("forward to replica");
    assert_eq!(reject.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn test_4_bidirectional_sync_divergence_conflict_and_resolution() {
    let mut cfg_a = ModelWardenConfig::default_valid();
    cfg_a.proxy.peer_cluster.enabled = true;
    cfg_a.proxy.peer_cluster.node_id = Some("bi-a".into());
    cfg_a.proxy.peer_cluster.sync_topology = PeerSyncTopology::Bidirectional;

    let mut cfg_b = ModelWardenConfig::default_valid();
    cfg_b.proxy.peer_cluster.enabled = true;
    cfg_b.proxy.peer_cluster.node_id = Some("bi-b".into());
    cfg_b.proxy.peer_cluster.sync_topology = PeerSyncTopology::Bidirectional;

    let peer_a = spawn_peer_proxy(cfg_a, Some(CLUSTER_SECRET), None).await;
    let mut peer_b = spawn_peer_proxy(cfg_b, Some(CLUSTER_SECRET), None).await;

    peer_a
        .update_config_and_save(|cfg| {
            cfg.proxy.peer_cluster.peers = vec![PeerNodeConfig {
                id: "bi-b".into(),
                base_url: peer_b.base_url.clone(),
                priority: 1,
                enabled: true,
                ca_cert_path: None,
                client_api_key_file: None,
                pinned_cert_sha256: None,
            }];
        })
        .await;
    peer_b
        .update_config_and_save(|cfg| {
            cfg.proxy.peer_cluster.peers = vec![PeerNodeConfig {
                id: "bi-a".into(),
                base_url: peer_a.base_url.clone(),
                priority: 1,
                enabled: true,
                ca_cert_path: None,
                client_api_key_file: None,
                pinned_cert_sha256: None,
            }];
        })
        .await;

    // Establish initial synced baseline via probe (both start identical).
    let probed_a = peer_a
        .state
        .peer_cluster
        .probe_all_peers(&peer_a.state)
        .await;
    let probed_b = peer_b
        .state
        .peer_cluster
        .probe_all_peers(&peer_b.state)
        .await;
    assert_eq!(probed_a[0].in_sync, Some(true));
    assert_eq!(probed_b[0].in_sync, Some(true));

    // Step 1: Online two-way sync A -> B, then B -> A.
    let edit_a1 = peer_a
        .update_config_and_save(|cfg| {
            cfg.safe_bash_commands = vec!["echo from-a-1".into()];
        })
        .await;
    on_local_config_committed(&peer_a.state, &edit_a1).await;
    assert_eq!(
        peer_b.saved_config().await.safe_bash_commands,
        vec!["echo from-a-1".to_string()]
    );

    let edit_b1 = peer_b
        .update_config_and_save(|cfg| {
            cfg.safe_bash_commands = vec!["echo from-b-1".into()];
        })
        .await;
    on_local_config_committed(&peer_b.state, &edit_b1).await;
    assert_eq!(
        peer_a.saved_config().await.safe_bash_commands,
        vec!["echo from-b-1".to_string()]
    );

    // Step 2: Simulate offline divergence: both edit locally from the shared
    // baseline without pushing first!
    let _div_a = peer_a
        .update_config_and_save(|cfg| {
            cfg.safe_bash_commands = vec!["echo divergent-a".into()];
        })
        .await;
    let _div_b = peer_b
        .update_config_and_save(|cfg| {
            cfg.safe_bash_commands = vec!["echo divergent-b".into()];
        })
        .await;

    // Now A attempts to push to B -> B detects divergence -> 409 peer_sync_conflict!
    let push_err = push_to_peers(&peer_a.state, None, false)
        .await
        .expect_err("divergent bidirectional push must fail with conflict");
    assert!(
        push_err.contains("peer_sync_conflict"),
        "expected peer_sync_conflict, got: {push_err}"
    );
    assert!(
        peer_b.state.peer_cluster.sync_state().conflict_paused,
        "peer B must enter conflict_paused"
    );
    assert!(
        peer_a.state.peer_cluster.sync_state().conflict_paused,
        "peer A must also enter conflict_paused on 409 peer_sync_conflict"
    );

    // Step 3: Resolve on Peer B with KeepLocal -> both converge to divergent-b!
    let resolved_keep = resolve_conflict(&peer_b.state, PeerConflictResolution::KeepLocal)
        .await
        .expect("KeepLocal resolution must succeed");
    assert!(resolved_keep.contains("keep_local"));
    assert!(!peer_b.state.peer_cluster.sync_state().conflict_paused);
    assert!(!peer_a.state.peer_cluster.sync_state().conflict_paused);
    assert_eq!(
        peer_a.saved_config().await.safe_bash_commands,
        vec!["echo divergent-b".to_string()]
    );
    assert_eq!(
        peer_b.saved_config().await.safe_bash_commands,
        vec!["echo divergent-b".to_string()]
    );

    // Step 4: Trigger a second divergence and resolve on Peer B with AcceptRemote!
    let _div_a2 = peer_a
        .update_config_and_save(|cfg| {
            cfg.safe_bash_commands = vec!["echo winner-from-a".into()];
        })
        .await;
    let _div_b2 = peer_b
        .update_config_and_save(|cfg| {
            cfg.safe_bash_commands = vec!["echo loser-on-b".into()];
        })
        .await;

    let push_err_2 = push_to_peers(&peer_a.state, None, false)
        .await
        .expect_err("second divergence must conflict");
    assert!(push_err_2.contains("peer_sync_conflict"));
    assert!(peer_b.state.peer_cluster.sync_state().conflict_paused);

    let resolved_accept = resolve_conflict(&peer_b.state, PeerConflictResolution::AcceptRemote)
        .await
        .expect("AcceptRemote resolution must succeed");
    assert!(resolved_accept.contains("accept_remote"));
    assert!(!peer_b.state.peer_cluster.sync_state().conflict_paused);
    assert!(!peer_a.state.peer_cluster.sync_state().conflict_paused);
    assert_eq!(
        peer_b.saved_config().await.safe_bash_commands,
        vec!["echo winner-from-a".to_string()]
    );
    assert_eq!(
        peer_a.saved_config().await.safe_bash_commands,
        vec!["echo winner-from-a".to_string()]
    );

    // Verify digests match identically on both peers.
    let scopes = PeerSyncScopes::default();
    assert_eq!(
        portable_digest(&peer_a.saved_config().await, &scopes),
        portable_digest(&peer_b.saved_config().await, &scopes)
    );
    peer_b.stop().await;
}

#[tokio::test]
async fn test_5_provider_credentials_stripped_over_http_and_synced_over_verified_https() {
    let mut primary_account = ProviderAccountConfig {
        display_name: "Cluster OpenAI".into(),
        api_key: "sk-primary-secret-token-xyz987".into(),
        ..ProviderAccountConfig::default()
    };
    primary_account.transports.insert(
        "default".into(),
        ProviderTransportConfig {
            endpoint: "https://api.openai.example.test/v1".into(),
            format: ProviderFormat::OpenAI,
            auth_style: ProviderAuthStyle::Bearer,
            post_quantum_key_exchange: Some(true),
        },
    );

    let mut replica_account = primary_account.clone();
    replica_account.api_key = "sk-replica-local-preserved-key".into();

    // --- Part A: Plain HTTP strips credentials even if a rogue sender tries to push them ---
    let mut cfg_http_replica = ModelWardenConfig::default_valid();
    cfg_http_replica.proxy.peer_cluster.enabled = true;
    cfg_http_replica.proxy.peer_cluster.node_id = Some("http-replica".into());
    cfg_http_replica.proxy.peer_cluster.sync_topology = PeerSyncTopology::Replica;
    cfg_http_replica
        .proxy
        .peer_cluster
        .scopes
        .provider_credentials = true;
    cfg_http_replica
        .provider_accounts
        .insert("openai_shared".into(), replica_account.clone());

    let http_replica = spawn_peer_proxy(cfg_http_replica, Some(CLUSTER_SECRET), None).await;

    let mut rogue_primary_cfg = ModelWardenConfig::default_valid();
    rogue_primary_cfg
        .provider_accounts
        .insert("openai_shared".into(), primary_account.clone());
    rogue_primary_cfg.safe_bash_commands = vec!["echo over-http".into()];
    let cred_scopes = PeerSyncScopes {
        provider_credentials: true,
        ..PeerSyncScopes::default()
    };
    let cred_bundle = extract_portable_bundle(&rogue_primary_cfg, &cred_scopes);
    assert!(cred_bundle.credentials_included);

    let sync_req = PeerConfigSyncRequest {
        source_node_id: "rogue-primary".into(),
        sync_revision: 1,
        bundle_digest: bundle_digest(&cred_bundle),
        bundle: cred_bundle,
        expected_base_digest: None,
        force_resolve: false,
    };
    let sync_resp = signed_request(
        &plain_http_client(),
        reqwest::Method::POST,
        &http_replica.base_url,
        PATH_PEER_CONFIG_SYNC,
        "rogue-primary",
        CLUSTER_SECRET,
        now_secs_i64(),
        "http-cred-strip-nonce-01",
        &serde_json::to_vec(&sync_req).unwrap(),
    )
    .send()
    .await
    .expect("http sync push");
    assert_eq!(sync_resp.status(), StatusCode::OK);

    // Plain HTTP MUST NOT accept Primary's credential; Replica's local credential stays preserved!
    let http_replica_saved = http_replica.saved_config().await;
    assert_eq!(
        http_replica_saved.safe_bash_commands,
        vec!["echo over-http".to_string()]
    );
    assert_eq!(
        http_replica_saved.provider_accounts["openai_shared"].api_key,
        "sk-replica-local-preserved-key",
        "plain HTTP push MUST strip incoming credentials and preserve local keys"
    );

    // Plain HTTP GET /v1/peers/config-bundle MUST also strip credentials!
    let bundle_resp = signed_request(
        &plain_http_client(),
        reqwest::Method::GET,
        &http_replica.base_url,
        PATH_PEER_CONFIG_BUNDLE,
        "rogue-primary",
        CLUSTER_SECRET,
        now_secs_i64(),
        "http-bundle-strip-nonce-01",
        b"",
    )
    .send()
    .await
    .expect("http bundle pull");
    assert_eq!(bundle_resp.status(), StatusCode::OK);
    let pulled_http: PeerConfigBundleResponse = bundle_resp.json().await.expect("bundle json");
    assert!(!pulled_http.bundle.credentials_included);
    assert!(
        pulled_http
            .bundle
            .routes_and_providers
            .as_ref()
            .unwrap()
            .provider_accounts["openai_shared"]
            .api_key
            .is_empty()
    );

    // --- Part B: Real rustls + hybrid PQC HTTPS with custom CA cert ---
    let (cert_pem, key_pem) = generate_ecdsa_p256_localhost_pem();

    let mut cfg_tls_primary = ModelWardenConfig::default_valid();
    cfg_tls_primary.proxy.peer_cluster.enabled = true;
    cfg_tls_primary.proxy.peer_cluster.node_id = Some("tls-primary".into());
    cfg_tls_primary.proxy.peer_cluster.sync_topology = PeerSyncTopology::Primary;
    cfg_tls_primary
        .proxy
        .peer_cluster
        .scopes
        .provider_credentials = true;
    cfg_tls_primary
        .provider_accounts
        .insert("openai_shared".into(), primary_account.clone());

    let mut cfg_tls_replica_opt_out = ModelWardenConfig::default_valid();
    cfg_tls_replica_opt_out.proxy.peer_cluster.enabled = true;
    cfg_tls_replica_opt_out.proxy.peer_cluster.node_id = Some("tls-replica-opt-out".into());
    cfg_tls_replica_opt_out.proxy.peer_cluster.sync_topology = PeerSyncTopology::Replica;
    cfg_tls_replica_opt_out
        .proxy
        .peer_cluster
        .scopes
        .provider_credentials = false;
    cfg_tls_replica_opt_out
        .provider_accounts
        .insert("openai_shared".into(), replica_account.clone());

    let mut cfg_tls_replica_opt_in = ModelWardenConfig::default_valid();
    cfg_tls_replica_opt_in.proxy.peer_cluster.enabled = true;
    cfg_tls_replica_opt_in.proxy.peer_cluster.node_id = Some("tls-replica-opt-in".into());
    cfg_tls_replica_opt_in.proxy.peer_cluster.sync_topology = PeerSyncTopology::Replica;
    cfg_tls_replica_opt_in
        .proxy
        .peer_cluster
        .scopes
        .provider_credentials = true;
    cfg_tls_replica_opt_in
        .provider_accounts
        .insert("openai_shared".into(), replica_account.clone());

    let tls_primary = spawn_peer_proxy(
        cfg_tls_primary,
        Some(CLUSTER_SECRET),
        Some((cert_pem.clone(), key_pem.clone())),
    )
    .await;
    let tls_replica_opt_out = spawn_peer_proxy(
        cfg_tls_replica_opt_out,
        Some(CLUSTER_SECRET),
        Some((cert_pem.clone(), key_pem.clone())),
    )
    .await;
    let tls_replica_opt_in = spawn_peer_proxy(
        cfg_tls_replica_opt_in,
        Some(CLUSTER_SECRET),
        Some((cert_pem.clone(), key_pem.clone())),
    )
    .await;

    // Write the self-signed ECDSA CA cert into Primary's and Replica's directories.
    let primary_ca_path = tls_primary.dir().join("cluster-ca.pem");
    std::fs::write(&primary_ca_path, &cert_pem).expect("write primary ca pem");
    let opt_in_ca_path = tls_replica_opt_in.dir().join("cluster-ca.pem");
    std::fs::write(&opt_in_ca_path, &cert_pem).expect("write opt-in ca pem");

    tls_primary
        .update_config_and_save(|cfg| {
            cfg.proxy.peer_cluster.peers = vec![
                PeerNodeConfig {
                    id: "tls-replica-opt-out".into(),
                    base_url: tls_replica_opt_out.base_url.clone(),
                    priority: 2,
                    enabled: true,
                    ca_cert_path: Some(primary_ca_path.clone()),
                    client_api_key_file: None,
                    pinned_cert_sha256: None,
                },
                PeerNodeConfig {
                    id: "tls-replica-opt-in".into(),
                    base_url: tls_replica_opt_in.base_url.clone(),
                    priority: 2,
                    enabled: true,
                    ca_cert_path: Some(primary_ca_path.clone()),
                    client_api_key_file: None,
                    pinned_cert_sha256: None,
                },
            ];
            cfg.safe_bash_commands = vec!["echo over-https".into()];
        })
        .await;

    let push_summary = push_to_peers(&tls_primary.state, None, false)
        .await
        .expect("HTTPS push to both replicas must succeed");
    assert!(push_summary.contains("2 peer(s)"));

    // Opt-out Replica received portable settings, but MUST keep its own local credential!
    let opt_out_saved = tls_replica_opt_out.saved_config().await;
    assert_eq!(
        opt_out_saved.safe_bash_commands,
        vec!["echo over-https".to_string()]
    );
    assert_eq!(
        opt_out_saved.provider_accounts["openai_shared"].api_key, "sk-replica-local-preserved-key",
        "HTTPS receiver with provider_credentials=false MUST strip incoming credentials"
    );

    // Opt-in Replica over verified HTTPS MUST receive Primary's synced credential!
    let opt_in_saved = tls_replica_opt_in.saved_config().await;
    assert_eq!(
        opt_in_saved.safe_bash_commands,
        vec!["echo over-https".to_string()]
    );
    assert_eq!(
        opt_in_saved.provider_accounts["openai_shared"].api_key, "sk-primary-secret-token-xyz987",
        "HTTPS receiver with provider_credentials=true MUST sync credentials"
    );

    // Also verify pull_from_peer over verified HTTPS syncs rotated credential cleanly!
    tls_primary
        .update_config_and_save(|cfg| {
            cfg.provider_accounts
                .get_mut("openai_shared")
                .unwrap()
                .api_key = "sk-primary-rotated-https-key-777".into();
        })
        .await;
    tls_replica_opt_in
        .update_config_and_save(|cfg| {
            cfg.proxy.peer_cluster.peers = vec![PeerNodeConfig {
                id: "tls-primary".into(),
                base_url: tls_primary.base_url.clone(),
                priority: 1,
                enabled: true,
                ca_cert_path: Some(opt_in_ca_path.clone()),
                client_api_key_file: None,
                pinned_cert_sha256: None,
            }];
        })
        .await;
    pull_from_peer(&tls_replica_opt_in.state, Some("tls-primary"), false)
        .await
        .expect("HTTPS pull must succeed");
    assert_eq!(
        tls_replica_opt_in.saved_config().await.provider_accounts["openai_shared"].api_key,
        "sk-primary-rotated-https-key-777"
    );
}

#[tokio::test]
async fn test_6_live_runtime_session_coordination_replicates_immediately() {
    let mut cfg_a = ModelWardenConfig::default_valid();
    cfg_a.proxy.peer_cluster.enabled = true;
    cfg_a.proxy.peer_cluster.node_id = Some("runtime-a".into());
    cfg_a.proxy.peer_cluster.scopes.runtime_sessions = true;
    cfg_a.file_leases.mode = FileLeaseMode::Warn;
    cfg_a.file_leases.ttl_secs = 120;
    cfg_a.heuristics_only = true;

    let mut cfg_b = ModelWardenConfig::default_valid();
    cfg_b.proxy.peer_cluster.enabled = true;
    cfg_b.proxy.peer_cluster.node_id = Some("runtime-b".into());
    cfg_b.proxy.peer_cluster.scopes.runtime_sessions = true;
    cfg_b.file_leases.mode = FileLeaseMode::Deny;
    cfg_b.file_leases.ttl_secs = 120;

    let peer_a = spawn_peer_proxy(cfg_a, Some(CLUSTER_SECRET), None).await;
    let peer_b = spawn_peer_proxy(cfg_b, Some(CLUSTER_SECRET), None).await;

    peer_a
        .update_config_and_save(|cfg| {
            cfg.proxy.peer_cluster.peers = vec![PeerNodeConfig {
                id: "runtime-b".into(),
                base_url: peer_b.base_url.clone(),
                priority: 1,
                enabled: true,
                ca_cert_path: None,
                client_api_key_file: None,
                pinned_cert_sha256: None,
            }];
        })
        .await;
    peer_b
        .update_config_and_save(|cfg| {
            cfg.proxy.peer_cluster.peers = vec![PeerNodeConfig {
                id: "runtime-a".into(),
                base_url: peer_a.base_url.clone(),
                priority: 1,
                enabled: true,
                ca_cert_path: None,
                client_api_key_file: None,
                pinned_cert_sha256: None,
            }];
        })
        .await;

    let client = plain_http_client();
    let now_u64 = now_secs_i64() as u64;

    // 1. GoalUpsert & GoalClear via real /v1/hooks/session-goal endpoint on Proxy A
    let goal_set_resp = client
        .post(format!("{}/v1/hooks/session-goal", peer_a.base_url))
        .json(&json!({
            "client": "claude-code",
            "session_id": "sess-cluster-1",
            "action": "set",
            "goal": "Refactor peer cluster synchronization cleanly",
            "origin": "user_prompt_submit",
        }))
        .send()
        .await
        .expect("POST session-goal");
    assert_eq!(goal_set_resp.status(), StatusCode::OK);

    let scope = "claude-code:sess-cluster-1";
    let saw_goal = wait_until(Duration::from_secs(3), || {
        peer_b
            .state
            .session_goals
            .get_active(scope, now_u64)
            .as_deref()
            == Some("Refactor peer cluster synchronization cleanly")
    })
    .await;
    assert!(
        saw_goal,
        "Proxy B must immediately receive replicated GoalUpsert"
    );

    let goal_clear_resp = client
        .delete(format!("{}/v1/hooks/session-goal", peer_a.base_url))
        .json(&json!({
            "client": "claude-code",
            "session_id": "sess-cluster-1",
            "origin": "user_prompt_submit",
        }))
        .send()
        .await
        .expect("DELETE session-goal");
    assert_eq!(goal_clear_resp.status(), StatusCode::OK);

    let cleared_goal = wait_until(Duration::from_secs(3), || {
        peer_b
            .state
            .session_goals
            .get_active(scope, now_u64)
            .is_none()
    })
    .await;
    assert!(
        cleared_goal,
        "Proxy B must immediately apply replicated GoalClear"
    );

    // 2. SessionModeSet & SessionModeEnd via real /v1/hooks/session-mode endpoint on Proxy A
    let mode_set_resp = client
        .post(format!("{}/v1/hooks/session-mode", peer_a.base_url))
        .json(&json!({
            "client": "claude-code",
            "session_id": "sess-mode-1",
            "mode": "audit",
            "duration_secs": 300,
            "origin": "user_prompt_expansion",
        }))
        .send()
        .await
        .expect("POST session-mode set");
    assert_eq!(mode_set_resp.status(), StatusCode::OK);

    let saw_mode = wait_until(Duration::from_secs(3), || {
        peer_b
            .state
            .session_modes
            .active("claude-code", "sess-mode-1", now_secs_i64() as u64)
            == Some(Mode::Audit)
    })
    .await;
    assert!(
        saw_mode,
        "Proxy B must immediately receive replicated SessionModeSet"
    );

    let mode_end_resp = client
        .post(format!("{}/v1/hooks/session-mode", peer_a.base_url))
        .json(&json!({
            "client": "claude-code",
            "session_id": "sess-mode-1",
            "mode": "on",
            "origin": "user_prompt_expansion",
        }))
        .send()
        .await
        .expect("POST session-mode end");
    assert_eq!(mode_end_resp.status(), StatusCode::OK);

    let ended_mode = wait_until(Duration::from_secs(3), || {
        peer_b
            .state
            .session_modes
            .active("claude-code", "sess-mode-1", now_secs_i64() as u64)
            .is_none()
    })
    .await;
    assert!(
        ended_mode,
        "Proxy B must immediately apply replicated SessionModeEnd"
    );

    // 3. FileLeaseAcquire via real /v1/hooks/tool-call on Proxy A -> Lease conflict visible on Proxy B,
    //    then FileLeaseReleaseSession via real /v1/hooks/stop on Proxy A!
    let target_file = "/workspace/mw-cluster-shared-edit.rs";
    let hook_edit_resp = client
        .post(format!("{}/v1/hooks/tool-call", peer_a.base_url))
        .json(&json!({
            "client": "claude-code",
            "session_id": "sess-lease-holder",
            "tool_use_id": "tu-lease-1",
            "tool_name": "Edit",
            "tool_input": {
                "file_path": target_file,
                "old_string": "a",
                "new_string": "b"
            }
        }))
        .send()
        .await
        .expect("POST hook tool-call Edit");
    assert_eq!(hook_edit_resp.status(), StatusCode::OK);
    let hook_body: Value = hook_edit_resp.json().await.expect("hook tool-call json");
    assert!(
        peer_a
            .state
            .file_leases
            .active_leases(now_epoch_ms())
            .iter()
            .any(|lease| lease.path == target_file && lease.session_id == "sess-lease-holder"),
        "Proxy A itself must acquire lease on allowed Edit tool call; hook response={hook_body}"
    );

    let saw_lease = wait_until(Duration::from_secs(3), || {
        peer_b
            .state
            .file_leases
            .active_leases(now_epoch_ms())
            .iter()
            .any(|lease| lease.path == target_file && lease.session_id == "sess-lease-holder")
    })
    .await;
    assert!(
        saw_lease,
        "Proxy B must immediately hold replicated FileLeaseAcquire for {target_file}"
    );

    // A second session attempting to edit the same file on Proxy B hits the replicated lease!
    let conflict_check =
        peer_b
            .state
            .file_leases
            .check_conflicts(mw_core::file_leases::AcquireLeaseRequest {
                session_id: "sess-other-agent",
                client: Some("codex"),
                cwd: None,
                paths: &[target_file.to_string()],
                mode: FileLeaseMode::Deny,
                ttl_ms: 60_000,
                now_epoch_ms: now_epoch_ms(),
            });
    assert!(
        !conflict_check.conflicts().is_empty(),
        "Proxy B must detect cross-proxy file lease conflict for a competing session"
    );

    // Stop hook on Proxy A releases the session's leases across peers.
    let stop_resp = client
        .post(format!("{}/v1/hooks/stop", peer_a.base_url))
        .json(&json!({
            "client": "claude-code",
            "session_id": "sess-lease-holder",
        }))
        .send()
        .await
        .expect("POST hook stop");
    assert_eq!(stop_resp.status(), StatusCode::OK);

    let lease_released = wait_until(Duration::from_secs(3), || {
        peer_b
            .state
            .file_leases
            .active_leases(now_epoch_ms())
            .is_empty()
    })
    .await;
    assert!(
        lease_released,
        "Proxy B must immediately release replicated leases on FileLeaseReleaseSession"
    );

    // 4. ApprovalPreGrant: operator approves a queued card on Proxy A -> Proxy B's
    //    approvals_registry immediately grants consume-once pre-approval for the exact digest!
    let tool_args = json!({"command": "rm -rf /tmp/cluster-approval-target"});
    let expected_digest = call_digest("Bash", &tool_args);
    let registered = peer_a
        .state
        .approvals_registry
        .register_with_floor(
            RegisterRequest {
                session_id: "sess-approval-1".into(),
                trace_id: None,
                tool_name: "Bash".into(),
                call_id: "call-cluster-1".into(),
                args_redacted: tool_args.clone(),
                judge_reasoning: "Cluster queued approval test".into(),
                ttl_secs: 300,
                expiry_action: mw_core::config::ExpiryAction::Deny,
                want_hold: false,
                max_concurrent_holds: 4,
                call_digest: expected_digest,
            },
            HoldClass::Shared,
            AuditEvent::default(),
            Default::default(),
        )
        .expect("register queued approval on Proxy A");

    let decided = peer_a
        .state
        .approvals_registry
        .operator_decide(&registered.token, OperatorDecision::Approve);
    assert!(
        matches!(
            decided,
            mw_core::approvals::DecideOutcome::Resolved(
                mw_core::approvals::TerminalStatus::Approved
                    | mw_core::approvals::TerminalStatus::ApprovedNoClient
            )
        ),
        "operator_decide failed: {decided:?}"
    );

    let pre_grant_replicated = wait_until(Duration::from_secs(3), || {
        peer_b.state.approvals_registry.pre_approval_count() >= 1
    })
    .await;
    assert!(
        pre_grant_replicated,
        "Proxy B must immediately receive replicated ApprovalPreGrant"
    );
    assert!(
        peer_b
            .state
            .approvals_registry
            .take_pre_approval("sess-approval-1", expected_digest),
        "Proxy B must honor the exact replicated call_digest"
    );
    assert!(
        !peer_b
            .state
            .approvals_registry
            .take_pre_approval("sess-approval-1", expected_digest),
        "replicated pre-approval must remain consume-once"
    );
}

#[tokio::test]
async fn test_7_bidirectional_asymmetric_scopes_status_and_multi_push_no_false_conflict() {
    // Peer A opts into routes+safety+creds while Peer B opts into routes only
    // (over real HTTPS) with distinct local peer IDs (`peer.id != remote.node_id`).
    // Alternating A -> B -> A -> B pushes must track each peer's intersected digest
    // and alias (no false 409 conflict loop), status probe must report
    // `in_sync == Some(true)` over the intersected scope, and genuine offline
    // divergence on the shared route scope must still pause with 409 conflict
    // and converge cleanly on KeepLocal.
    let (cert_pem, key_pem) = generate_ecdsa_p256_localhost_pem();

    let mut account_a = ProviderAccountConfig {
        display_name: "Asymmetric OpenAI".into(),
        api_key: "sk-node-a-wide-secret".into(),
        ..ProviderAccountConfig::default()
    };
    account_a.transports.insert(
        "default".into(),
        ProviderTransportConfig {
            endpoint: "https://api.openai.example.test/v1".into(),
            format: ProviderFormat::OpenAI,
            auth_style: ProviderAuthStyle::Bearer,
            post_quantum_key_exchange: Some(true),
        },
    );
    let mut account_b = account_a.clone();
    account_b.api_key = "sk-node-b-local-secret".into();

    let mut cfg_a = ModelWardenConfig::default_valid();
    cfg_a.proxy.peer_cluster.enabled = true;
    cfg_a.proxy.peer_cluster.node_id = Some("asym-a".into());
    cfg_a.proxy.peer_cluster.sync_topology = PeerSyncTopology::Bidirectional;
    cfg_a.proxy.peer_cluster.scopes = PeerSyncScopes {
        runtime_sessions: true,
        routes_and_providers: true,
        safety_and_judge: true,
        provider_credentials: true,
    };
    cfg_a.safe_bash_commands = vec!["echo a-only-safety".into()];
    cfg_a
        .provider_accounts
        .insert("openai".into(), account_a.clone());

    let mut cfg_b = ModelWardenConfig::default_valid();
    cfg_b.proxy.peer_cluster.enabled = true;
    cfg_b.proxy.peer_cluster.node_id = Some("asym-b".into());
    cfg_b.proxy.peer_cluster.sync_topology = PeerSyncTopology::Bidirectional;
    cfg_b.proxy.peer_cluster.scopes = PeerSyncScopes {
        runtime_sessions: true,
        routes_and_providers: true,
        safety_and_judge: false,
        provider_credentials: false,
    };
    cfg_b.safe_bash_commands = vec!["echo b-preserved-safety".into()];
    cfg_b
        .provider_accounts
        .insert("openai".into(), account_b.clone());

    let mut peer_a = spawn_peer_proxy(
        cfg_a,
        Some(CLUSTER_SECRET),
        Some((cert_pem.clone(), key_pem.clone())),
    )
    .await;
    let mut peer_b = spawn_peer_proxy(
        cfg_b,
        Some(CLUSTER_SECRET),
        Some((cert_pem.clone(), key_pem.clone())),
    )
    .await;

    let ca_a = peer_a.dir().join("ca.pem");
    let ca_b = peer_b.dir().join("ca.pem");
    std::fs::write(&ca_a, &cert_pem).expect("write ca_a");
    std::fs::write(&ca_b, &cert_pem).expect("write ca_b");

    peer_a
        .update_config_and_save(|cfg| {
            // Deliberately use a configured local peer ID distinct from Peer B's `node_id` (`asym-b`).
            cfg.proxy.peer_cluster.peers = vec![PeerNodeConfig {
                id: "standby-slot-b".into(),
                base_url: peer_b.base_url.clone(),
                priority: 1,
                enabled: true,
                ca_cert_path: Some(ca_a.clone()),
                client_api_key_file: None,
                pinned_cert_sha256: None,
            }];
        })
        .await;
    peer_b
        .update_config_and_save(|cfg| {
            // Deliberately use a configured local peer ID distinct from Peer A's `node_id` (`asym-a`).
            cfg.proxy.peer_cluster.peers = vec![PeerNodeConfig {
                id: "primary-slot-a".into(),
                base_url: peer_a.base_url.clone(),
                priority: 1,
                enabled: true,
                ca_cert_path: Some(ca_b.clone()),
                client_api_key_file: None,
                pinned_cert_sha256: None,
            }];
        })
        .await;

    // Initial probe: routes match while safety & credentials differ on unopted scopes -> MUST report in_sync == Some(true)!
    let initial_health = peer_a
        .state
        .peer_cluster
        .probe_all_peers(&peer_a.state)
        .await;
    assert_eq!(initial_health.len(), 1);
    assert!(initial_health[0].healthy, "probe must succeed over HTTPS");
    assert_eq!(
        initial_health[0].in_sync,
        Some(true),
        "asymmetric scopes with identical shared routes must report in_sync=true: {:?}",
        initial_health[0]
    );

    // Push #1 from A -> B on shared routes scope: must succeed and preserve B's local safety + credential.
    peer_a
        .update_config_and_save(|cfg| {
            cfg.provider_accounts
                .get_mut("openai")
                .unwrap()
                .display_name = "Asymmetric OpenAI v1".into();
        })
        .await;
    push_to_peers(&peer_a.state, None, false)
        .await
        .expect("asymmetric push #1 must succeed");
    let b_after_1 = peer_b.saved_config().await;
    assert_eq!(
        b_after_1.provider_accounts["openai"].display_name,
        "Asymmetric OpenAI v1"
    );
    assert_eq!(
        b_after_1.safe_bash_commands,
        vec!["echo b-preserved-safety"]
    );
    assert_eq!(
        b_after_1.provider_accounts["openai"].api_key,
        "sk-node-b-local-secret"
    );

    // Push #2 from B -> A (alternating direction with distinct local peer IDs),
    // then Push #3 from A -> B: both MUST succeed without false 409 conflicts!
    peer_b
        .update_config_and_save(|cfg| {
            cfg.provider_accounts
                .get_mut("openai")
                .unwrap()
                .display_name = "Asymmetric OpenAI from-B".into();
        })
        .await;
    push_to_peers(&peer_b.state, None, false)
        .await
        .expect("alternating push B -> A must succeed with distinct peer.id != remote_node_id");
    let a_after_b = peer_a.saved_config().await;
    assert_eq!(
        a_after_b.provider_accounts["openai"].display_name,
        "Asymmetric OpenAI from-B"
    );
    assert_eq!(
        a_after_b.safe_bash_commands,
        vec!["echo a-only-safety"],
        "A's wider safety scope must stay untouched when B only opts into routes"
    );
    assert_eq!(
        a_after_b.provider_accounts["openai"].api_key, "sk-node-a-wide-secret",
        "A's credential must stay untouched when B has provider_credentials=false"
    );

    // Push #3 from A -> B with NO concurrent edits on B: MUST succeed (no false 409 conflict loop!).
    peer_a
        .update_config_and_save(|cfg| {
            cfg.provider_accounts
                .get_mut("openai")
                .unwrap()
                .display_name = "Asymmetric OpenAI v2".into();
        })
        .await;
    push_to_peers(&peer_a.state, None, false)
        .await
        .expect("asymmetric push #3 A -> B must succeed without false 409 conflict");
    let b_after_2 = peer_b.saved_config().await;
    assert_eq!(
        b_after_2.provider_accounts["openai"].display_name,
        "Asymmetric OpenAI v2"
    );
    assert!(!peer_a.state.peer_cluster.sync_state().conflict_paused);
    assert!(!peer_b.state.peer_cluster.sync_state().conflict_paused);

    // Probe after push #3 must still report in_sync == Some(true).
    let post_push_health = peer_a
        .state
        .peer_cluster
        .probe_all_peers(&peer_a.state)
        .await;
    assert_eq!(post_push_health[0].in_sync, Some(true));

    // Genuine offline divergence on the mutually enabled `routes_and_providers` scope MUST trigger 409 conflict!
    peer_a
        .update_config_and_save(|cfg| {
            cfg.provider_accounts
                .get_mut("openai")
                .unwrap()
                .display_name = "Asymmetric OpenAI A-div".into();
        })
        .await;
    peer_b
        .update_config_and_save(|cfg| {
            cfg.provider_accounts
                .get_mut("openai")
                .unwrap()
                .display_name = "Asymmetric OpenAI B-div".into();
        })
        .await;
    let err = push_to_peers(&peer_a.state, None, false)
        .await
        .expect_err("genuine divergence on shared scope must still conflict");
    assert!(
        err.contains("peer_sync_conflict"),
        "unexpected error: {err}"
    );

    // Resolve with KeepLocal on A, then verify subsequent push succeeds without re-triggering false conflict!
    resolve_conflict(&peer_a.state, PeerConflictResolution::KeepLocal)
        .await
        .expect("KeepLocal resolution must converge");
    assert_eq!(
        peer_b.saved_config().await.provider_accounts["openai"].display_name,
        "Asymmetric OpenAI A-div"
    );

    peer_a
        .update_config_and_save(|cfg| {
            cfg.provider_accounts
                .get_mut("openai")
                .unwrap()
                .display_name = "Asymmetric OpenAI v3-after-resolve".into();
        })
        .await;
    push_to_peers(&peer_a.state, None, false)
        .await
        .expect("push after KeepLocal resolution must succeed without looping");
    assert_eq!(
        peer_b.saved_config().await.provider_accounts["openai"].display_name,
        "Asymmetric OpenAI v3-after-resolve"
    );

    peer_a.stop().await;
    peer_b.stop().await;
}

#[tokio::test]
async fn test_8_two_click_cert_pinned_pairing_multi_peer_join_and_loopback_auto_convergence() {
    use mw_core::config::PeerPairingTokenPayload;
    use sha2::{Digest, Sha256};
    use tokio_rustls::rustls::pki_types::{CertificateDer, pem::PemObject};

    let nas_tls_pem = generate_ecdsa_p256_docker_mismatched_san_pem();
    let nas_leaf_der = CertificateDer::pem_slice_iter(&nas_tls_pem.0)
        .next()
        .expect("leaf cert")
        .expect("parse leaf cert");
    let expected_nas_fp = {
        let digest = Sha256::digest(nas_leaf_der.as_ref());
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        hex
    };
    let mut nas_cfg = ModelWardenConfig::default_valid();
    nas_cfg.proxy.peer_cluster.enabled = false;
    nas_cfg.proxy.peer_cluster.node_id = Some("NAS".into());
    nas_cfg.audit_only = true;
    let mut proxy_b = spawn_peer_proxy(nas_cfg, None, Some(nas_tls_pem.clone())).await;

    let mut desktop_cfg = ModelWardenConfig::default_valid();
    desktop_cfg.proxy.peer_cluster.enabled = false;
    desktop_cfg.proxy.peer_cluster.node_id = Some("desktop-primary".into());
    desktop_cfg.route.insert(
        "desktop-initial-route".into(),
        vec![ProviderConfig {
            name: "openai".into(),
            endpoint: "https://api.example.test/v1".into(),
            model: "gpt-5.4".into(),
            format: ProviderFormat::OpenAI,
            ..ProviderConfig::default()
        }],
    );
    let mut proxy_a = spawn_peer_proxy(desktop_cfg, None, None).await;

    let nas_port = proxy_b.saved_config().await.proxy.port;
    let host_header = format!("127.0.0.1:{nas_port}");
    let first_token = create_pairing_token(&proxy_b.state, Some(&host_header), None)
        .await
        .expect("mint first pairing token");
    assert_eq!(
        first_token.base_url,
        format!("https://127.0.0.1:{nas_port}")
    );
    assert_eq!(
        first_token.cert_sha256.as_deref(),
        Some(expected_nas_fp.as_str())
    );
    let decoded =
        PeerPairingTokenPayload::decode(&first_token.pairing_code).expect("decode mwpair code");
    assert_eq!(decoded.n, "NAS");

    // 5 bad attempts must wipe the active pairing code.
    for attempt in 0..5 {
        let mut forged = decoded.clone();
        forged.t = format!("{:064x}", attempt + 1);
        let forged_code = forged.encode().expect("encode forged pairing code");
        let err = pair_with_code(
            &proxy_a.state,
            PairWithCodeRequest {
                pairing_code: forged_code,
                priority: 2,
                sync_topology: PeerSyncTopology::Bidirectional,
                scopes: None,
                override_base_url: None,
                peer_id_override: None,
            },
        )
        .await
        .expect_err("forged one-time token must be rejected");
        assert!(err.contains("401") || err.contains("invalid"));
    }
    let wiped_err = pair_with_code(
        &proxy_a.state,
        PairWithCodeRequest {
            pairing_code: first_token.pairing_code.clone(),
            priority: 2,
            sync_topology: PeerSyncTopology::Bidirectional,
            scopes: None,
            override_base_url: None,
            peer_id_override: None,
        },
    )
    .await
    .expect_err("active pairing token must be wiped after 5 failed attempts");
    assert!(wiped_err.contains("403") || wiped_err.contains("No active pairing code"));

    // MITM rejection on wrong leaf certificate fingerprint.
    let rogue_tls_pem = generate_ecdsa_p256_docker_mismatched_san_pem();
    let mut rogue_proxy = spawn_peer_proxy(
        ModelWardenConfig::default_valid(),
        None,
        Some(rogue_tls_pem),
    )
    .await;
    let fresh_token = create_pairing_token(&proxy_b.state, Some(&host_header), None)
        .await
        .expect("mint fresh pairing token");
    let mitm_err = pair_with_code(
        &proxy_a.state,
        PairWithCodeRequest {
            pairing_code: fresh_token.pairing_code.clone(),
            priority: 2,
            sync_topology: PeerSyncTopology::Bidirectional,
            scopes: None,
            override_base_url: Some(rogue_proxy.base_url.clone()),
            peer_id_override: None,
        },
    )
    .await
    .expect_err("MITM proxy presenting wrong certificate must fail pinned TLS handshake");
    assert!(mitm_err.contains("Could not reach peer"));
    rogue_proxy.stop().await;

    // Cert-pinned 2-click pairing succeeds despite missing IP SAN & CA:FALSE.
    let summary = pair_with_code(
        &proxy_a.state,
        PairWithCodeRequest {
            pairing_code: fresh_token.pairing_code.clone(),
            priority: 2,
            sync_topology: PeerSyncTopology::Bidirectional,
            scopes: None,
            override_base_url: None,
            peer_id_override: None,
        },
    )
    .await
    .expect("cert-pinned pairing must succeed");
    assert!(summary.contains("NAS") && summary.contains("online and in sync"));

    // Single-use replay rejected.
    let replay_err = pair_with_code(
        &proxy_a.state,
        PairWithCodeRequest {
            pairing_code: fresh_token.pairing_code.clone(),
            priority: 2,
            sync_topology: PeerSyncTopology::Bidirectional,
            scopes: None,
            override_base_url: None,
            peer_id_override: None,
        },
    )
    .await
    .expect_err("consumed pairing code must fail");
    assert!(replay_err.contains("403") || replay_err.contains("401"));

    let a_saved = proxy_a.saved_config().await;
    let b_saved = proxy_b.saved_config().await;
    assert_eq!(a_saved.proxy.peer_cluster.peers.len(), 1);
    assert_eq!(
        a_saved.proxy.peer_cluster.peers[0]
            .pinned_cert_sha256
            .as_deref(),
        Some(expected_nas_fp.as_str())
    );
    assert!(
        a_saved.proxy.peer_cluster.peers[0]
            .ca_cert_path
            .as_ref()
            .is_some_and(|p| p.exists())
    );
    assert!(b_saved.route.contains_key("desktop-initial-route"));
    assert!(b_saved.audit_only);

    // Loopback 3-way auto-convergence: NAS edit -> Desktop auto-pulls.
    proxy_b
        .update_config_and_save(|cfg| {
            cfg.route.insert(
                "nas-added-route".into(),
                vec![ProviderConfig {
                    name: "openai".into(),
                    endpoint: "https://api.example.test/v1".into(),
                    model: "gpt-5.4-mini".into(),
                    format: ProviderFormat::OpenAI,
                    ..ProviderConfig::default()
                }],
            );
        })
        .await;
    reconcile_peer_cluster_tick(&proxy_a.state).await;
    assert!(
        proxy_a
            .saved_config()
            .await
            .route
            .contains_key("nas-added-route")
    );

    // Offline Desktop edit while NAS stayed on baseline -> auto-pushes without conflict.
    proxy_a
        .update_config_and_save(|cfg| {
            cfg.route.insert(
                "desktop-offline-route".into(),
                vec![ProviderConfig {
                    name: "openai".into(),
                    endpoint: "https://api.example.test/v1".into(),
                    model: "gpt-5.4".into(),
                    format: ProviderFormat::OpenAI,
                    ..ProviderConfig::default()
                }],
            );
        })
        .await;
    reconcile_peer_cluster_tick(&proxy_a.state).await;
    assert!(
        proxy_b
            .saved_config()
            .await
            .route
            .contains_key("desktop-offline-route")
    );
    assert!(!proxy_a.state.peer_cluster.sync_state().conflict_paused);

    // 3rd-node join reuses Desktop's existing cluster secret.
    let mut node_c_cfg = ModelWardenConfig::default_valid();
    node_c_cfg.proxy.peer_cluster.enabled = false;
    node_c_cfg.proxy.peer_cluster.node_id = Some("laptop-peer".into());
    let mut proxy_c = spawn_peer_proxy(node_c_cfg, None, None).await;
    let c_token = create_pairing_token(&proxy_c.state, None, None)
        .await
        .expect("mint pairing token on Proxy C");
    pair_with_code(
        &proxy_a.state,
        PairWithCodeRequest {
            pairing_code: c_token.pairing_code,
            priority: 1,
            sync_topology: PeerSyncTopology::Bidirectional,
            scopes: None,
            override_base_url: None,
            peer_id_override: None,
        },
    )
    .await
    .expect("3rd node join must succeed");
    let secret_a = std::fs::read_to_string(proxy_a.dir().join(PEER_CLUSTER_SECRET_FILE)).unwrap();
    let secret_c = std::fs::read_to_string(proxy_c.dir().join(PEER_CLUSTER_SECRET_FILE)).unwrap();
    assert_eq!(secret_a.trim(), secret_c.trim());

    let final_health = proxy_a
        .state
        .peer_cluster
        .probe_all_peers(&proxy_a.state)
        .await;
    assert_eq!(final_health.len(), 2);
    assert!(
        final_health
            .iter()
            .all(|h| h.healthy && h.in_sync == Some(true))
    );

    let _ = (
        PATH_PEER_PAIR,
        HEADER_PAIR_TIMESTAMP,
        HEADER_PAIR_NONCE,
        HEADER_PAIR_SIGNATURE,
    );

    proxy_a.stop().await;
    proxy_b.stop().await;
    proxy_c.stop().await;
}

#[tokio::test]
async fn test_9_cursor_advance_secret_rollback_and_mixed_tls_creds() {
    use mw_core::config::PeerPairingTokenPayload;
    use mw_proxy::peer_cluster::PeerPairEnrollRequest;

    // 1. Mutual Bidirectional pull -> probe cursor advance -> subsequent edit without false conflict.
    let mut cfg_a = ModelWardenConfig::default_valid();
    cfg_a.proxy.peer_cluster.enabled = true;
    cfg_a.proxy.peer_cluster.node_id = Some("mutual-a".into());
    cfg_a.proxy.peer_cluster.sync_topology = PeerSyncTopology::Bidirectional;
    cfg_a.provider_accounts.insert(
        "openai".into(),
        ProviderAccountConfig {
            display_name: "OpenAI".into(),
            api_key: "sk-must-not-leak-mixed-tls-9999".into(),
            api_keys: Vec::new(),
            api_key_ref: None,
            api_key_refs: Vec::new(),
            auth: None,
            transports: std::collections::BTreeMap::from([(
                "default".into(),
                ProviderTransportConfig {
                    endpoint: "https://api.example.test/v1".into(),
                    format: ProviderFormat::OpenAI,
                    auth_style: ProviderAuthStyle::Bearer,
                    post_quantum_key_exchange: None,
                },
            )]),
        },
    );
    let mut proxy_a = spawn_peer_proxy(cfg_a, Some(CLUSTER_SECRET), None).await;

    let mut cfg_b = ModelWardenConfig::default_valid();
    cfg_b.proxy.peer_cluster.enabled = true;
    cfg_b.proxy.peer_cluster.node_id = Some("mutual-b".into());
    cfg_b.proxy.peer_cluster.sync_topology = PeerSyncTopology::Bidirectional;
    let mut proxy_b = spawn_peer_proxy(cfg_b, Some(CLUSTER_SECRET), None).await;

    proxy_a
        .update_config_and_save(|cfg| {
            cfg.proxy.peer_cluster.peers = vec![PeerNodeConfig {
                id: "peer-slot-b".into(),
                base_url: proxy_b.base_url.clone(),
                priority: 1,
                enabled: true,
                ca_cert_path: None,
                client_api_key_file: None,
                pinned_cert_sha256: None,
            }];
        })
        .await;
    proxy_b
        .update_config_and_save(|cfg| {
            cfg.proxy.peer_cluster.peers = vec![PeerNodeConfig {
                id: "peer-slot-a".into(),
                base_url: proxy_a.base_url.clone(),
                priority: 1,
                enabled: true,
                ca_cert_path: None,
                client_api_key_file: None,
                pinned_cert_sha256: None,
            }];
        })
        .await;

    push_to_peers(&proxy_a.state, None, true)
        .await
        .expect("initial mutual push D1");
    let _ = proxy_b
        .state
        .peer_cluster
        .probe_all_peers(&proxy_b.state)
        .await;

    proxy_b
        .update_config_and_save(|cfg| {
            cfg.allowlist.push("mutual_edit_d2".into());
        })
        .await;
    reconcile_peer_cluster_tick(&proxy_a.state).await;
    assert!(
        proxy_a
            .saved_config()
            .await
            .allowlist
            .contains(&"mutual_edit_d2".to_string())
    );

    let b_health = proxy_b
        .state
        .peer_cluster
        .probe_all_peers(&proxy_b.state)
        .await;
    assert_eq!(b_health[0].in_sync, Some(true));

    proxy_b
        .update_config_and_save(|cfg| {
            cfg.allowlist.push("mutual_edit_d3".into());
        })
        .await;
    reconcile_peer_cluster_tick(&proxy_b.state).await;
    assert!(!proxy_b.state.peer_cluster.sync_state().conflict_paused);
    assert!(!proxy_a.state.peer_cluster.sync_state().conflict_paused);
    assert!(
        proxy_a
            .saved_config()
            .await
            .allowlist
            .contains(&"mutual_edit_d3".to_string())
    );

    // 2. Existing HTTP peer clamps `provider_credentials` when pairing a new HTTPS peer.
    let tls_pem_c = generate_ecdsa_p256_docker_mismatched_san_pem();
    let mut cfg_c = ModelWardenConfig::default_valid();
    cfg_c.proxy.peer_cluster.node_id = Some("https-node-c".into());
    let mut proxy_c = spawn_peer_proxy(cfg_c, None, Some(tls_pem_c)).await;
    let c_port = proxy_c.saved_config().await.proxy.port;
    let c_token = create_pairing_token(&proxy_c.state, Some(&format!("127.0.0.1:{c_port}")), None)
        .await
        .expect("mint pairing code on C");

    pair_with_code(
        &proxy_a.state,
        PairWithCodeRequest {
            pairing_code: c_token.pairing_code,
            priority: 2,
            sync_topology: PeerSyncTopology::Bidirectional,
            scopes: Some(PeerSyncScopes {
                provider_credentials: true,
                ..PeerSyncScopes::default()
            }),
            override_base_url: None,
            peer_id_override: None,
        },
    )
    .await
    .expect("pairing HTTPS peer C while HTTP peer B exists must clamp creds");

    let a_after_c = proxy_a.saved_config().await;
    let c_after_pair = proxy_c.saved_config().await;
    assert!(!a_after_c.proxy.peer_cluster.scopes.provider_credentials);
    assert!(!c_after_pair.proxy.peer_cluster.scopes.provider_credentials);
    assert!(
        c_after_pair
            .provider_accounts
            .get("openai")
            .is_some_and(|acct| acct.api_key.is_empty())
    );
    let post_c_health = proxy_a
        .state
        .peer_cluster
        .probe_all_peers(&proxy_a.state)
        .await;
    assert!(
        post_c_health
            .iter()
            .all(|h| h.healthy && h.in_sync == Some(true))
    );

    // 3. `handle_peer_pair` preserves existing `peer-cluster.secret` if config validation fails.
    let existing_secret = "existing-cluster-secret-must-survive-failed-pair-0123456789";
    let mut cfg_d = ModelWardenConfig::default_valid();
    cfg_d.proxy.peer_cluster.node_id = Some("node-d".into());
    let mut proxy_d = spawn_peer_proxy(cfg_d, Some(existing_secret), None).await;
    let d_token = create_pairing_token(&proxy_d.state, None, None)
        .await
        .expect("mint pairing code on D");
    let decoded_d = PeerPairingTokenPayload::decode(&d_token.pairing_code).unwrap();

    let mut bad_cfg = ModelWardenConfig::default_valid();
    bad_cfg.thresholds.allow_below = 0.9;
    bad_cfg.thresholds.deny_above = 0.2;
    let bad_bundle = extract_portable_bundle(&bad_cfg, &PeerSyncScopes::default());
    let bad_digest = bundle_digest(&bad_bundle);
    let bad_req = PeerPairEnrollRequest {
        sender_node_id: "bad-sender".into(),
        sender_version: None,
        cluster_shared_secret: "replacement-secret-that-must-not-overwrite-disk-999999".into(),
        requested_topology: PeerSyncTopology::Bidirectional,
        scopes: PeerSyncScopes::default(),
        initial_bundle: Some(bad_bundle),
        initial_bundle_digest: Some(bad_digest),
    };
    let body = serde_json::to_vec(&bad_req).unwrap();
    let ts = now_secs_i64();
    let nonce = "rollback-nonce-1";
    let sig = sign_peer_request(&decoded_d.t, "POST", PATH_PEER_PAIR, ts, nonce, &body);
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{}{}", proxy_d.base_url, PATH_PEER_PAIR))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(HEADER_PAIR_TIMESTAMP, ts.to_string())
        .header(HEADER_PAIR_NONCE, nonce)
        .header(HEADER_PAIR_SIGNATURE, sig)
        .body(body)
        .send()
        .await
        .expect("send invalid pair payload");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let disk_secret = std::fs::read_to_string(proxy_d.dir().join(PEER_CLUSTER_SECRET_FILE))
        .expect("read existing secret");
    assert_eq!(disk_secret.trim(), existing_secret);

    proxy_a.stop().await;
    proxy_b.stop().await;
    proxy_c.stop().await;
    proxy_d.stop().await;
}

#[tokio::test]
async fn test_10_inbound_peer_visibility_reciprocal_lan_pair_hostname_and_mutual_unpair() {
    use mw_proxy::peer_cluster::remove_peer_and_notify;

    let mut cfg_desktop = ModelWardenConfig::default_valid();
    cfg_desktop.proxy.peer_cluster.node_id = None;
    let mut desktop = spawn_peer_proxy(cfg_desktop, None, None).await;
    let initial_desktop_id = desktop
        .state
        .peer_cluster
        .effective_node_id(&desktop.saved_config().await);
    assert!(!initial_desktop_id.starts_with("127.0.0.1"));

    let nas_tls = generate_ecdsa_p256_docker_mismatched_san_pem();
    let mut cfg_nas = ModelWardenConfig::default_valid();
    cfg_nas.proxy.peer_cluster.node_id = Some("NAS".into());
    let mut nas = spawn_peer_proxy(cfg_nas, None, Some(nas_tls)).await;
    let nas_port = nas.saved_config().await.proxy.port;
    let nas_token = create_pairing_token(&nas.state, Some(&format!("127.0.0.1:{nas_port}")), None)
        .await
        .expect("mint pairing code on NAS");

    pair_with_code(
        &desktop.state,
        PairWithCodeRequest {
            pairing_code: nas_token.pairing_code,
            priority: 2,
            sync_topology: PeerSyncTopology::Bidirectional,
            scopes: None,
            override_base_url: None,
            peer_id_override: None,
        },
    )
    .await
    .expect("loopback desktop -> HTTPS NAS pairing must succeed");

    assert!(nas.saved_config().await.proxy.peer_cluster.peers.is_empty());
    let nas_state_after_pair = nas.state.peer_cluster.sync_state();
    let inbound_rec = nas_state_after_pair
        .inbound_peers
        .get(&initial_desktop_id)
        .expect("NAS must immediately record inbound peer on POST /v1/peers/pair");
    assert_eq!(inbound_rec.last_in_sync, Some(true));
    assert!(inbound_rec.over_tls);

    desktop
        .update_config_and_save(|cfg| {
            cfg.proxy.peer_cluster.node_id = Some("Desktop-Renamed".into());
        })
        .await;
    let _ = desktop
        .state
        .peer_cluster
        .probe_all_peers(&desktop.state)
        .await;
    let nas_state_after_rename = nas.state.peer_cluster.sync_state();
    assert!(
        !nas_state_after_rename
            .inbound_peers
            .contains_key(&initial_desktop_id)
    );
    assert_eq!(
        nas_state_after_rename
            .inbound_peers
            .get("Desktop-Renamed")
            .and_then(|r| r.last_in_sync),
        Some(true)
    );

    let remove_msg = remove_peer_and_notify(&desktop.state, "NAS")
        .await
        .expect("remove_peer_and_notify must succeed");
    assert!(remove_msg.contains("both proxies"));
    assert!(
        desktop
            .saved_config()
            .await
            .proxy
            .peer_cluster
            .peers
            .is_empty()
    );
    assert!(nas.state.peer_cluster.sync_state().inbound_peers.is_empty());

    // In Community Edition listeners remain loopback-only; pair over pinned TLS
    // and exercise authenticated `POST /v1/peers/register-reciprocal` directly
    // so reciprocal self-verification, cert pinning, and mutual unpair are covered.
    use mw_proxy::peer_cluster::{PATH_PEER_REGISTER_RECIPROCAL, PeerReciprocalRegisterRequest};

    let srv_a_tls = generate_ecdsa_p256_docker_mismatched_san_pem();
    let mut cfg_srv_a = ModelWardenConfig::default_valid();
    cfg_srv_a.proxy.peer_cluster.node_id = Some("server-alpha".into());
    let mut srv_a = spawn_peer_proxy(cfg_srv_a, None, Some(srv_a_tls)).await;
    let srv_a_port = srv_a.saved_config().await.proxy.port;
    let srv_a_fp =
        create_pairing_token(&srv_a.state, Some(&format!("127.0.0.1:{srv_a_port}")), None)
            .await
            .expect("read server-alpha TLS fingerprint")
            .cert_sha256
            .expect("server-alpha cert fingerprint");

    let srv_b_tls = generate_ecdsa_p256_docker_mismatched_san_pem();
    let mut cfg_srv_b = ModelWardenConfig::default_valid();
    cfg_srv_b.proxy.peer_cluster.node_id = Some("server-beta".into());
    let mut srv_b = spawn_peer_proxy(cfg_srv_b, None, Some(srv_b_tls)).await;
    let srv_b_port = srv_b.saved_config().await.proxy.port;
    let srv_b_token =
        create_pairing_token(&srv_b.state, Some(&format!("127.0.0.1:{srv_b_port}")), None)
            .await
            .expect("mint pairing code on Server B");

    pair_with_code(
        &srv_a.state,
        PairWithCodeRequest {
            pairing_code: srv_b_token.pairing_code,
            priority: 1,
            sync_topology: PeerSyncTopology::Bidirectional,
            scopes: None,
            override_base_url: None,
            peer_id_override: None,
        },
    )
    .await
    .expect("server-alpha -> server-beta pairing must succeed");

    let cluster_secret = std::fs::read_to_string(srv_a.dir().join(PEER_CLUSTER_SECRET_FILE))
        .expect("read shared cluster secret");
    let rec_req = PeerReciprocalRegisterRequest {
        sender_node_id: "server-alpha".into(),
        sender_base_url: srv_a.base_url.clone(),
        sender_cert_sha256: Some(srv_a_fp),
        priority: 1,
    };
    let rec_body = serde_json::to_vec(&rec_req).unwrap();
    let rec_ts = now_secs_i64();
    let rec_nonce = "ce-reciprocal-nonce-1";
    let rec_sig = sign_peer_request(
        cluster_secret.trim(),
        "POST",
        PATH_PEER_REGISTER_RECIPROCAL,
        rec_ts,
        rec_nonce,
        &rec_body,
    );
    let rec_client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();
    let rec_resp = rec_client
        .post(format!(
            "{}{}",
            srv_b.base_url, PATH_PEER_REGISTER_RECIPROCAL
        ))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(HEADER_PEER_NODE, "server-alpha")
        .header(HEADER_PEER_TIMESTAMP, rec_ts.to_string())
        .header(HEADER_PEER_NONCE, rec_nonce)
        .header(HEADER_PEER_SIGNATURE, rec_sig)
        .body(rec_body)
        .send()
        .await
        .expect("send reciprocal registration");
    assert_eq!(rec_resp.status(), StatusCode::OK);

    let b_after_mutual = srv_b.saved_config().await;
    assert_eq!(b_after_mutual.proxy.peer_cluster.peers.len(), 1);
    let rec_peer = &b_after_mutual.proxy.peer_cluster.peers[0];
    assert_eq!(rec_peer.id, "server-alpha");
    assert_eq!(rec_peer.priority, 1);
    assert!(rec_peer.pinned_cert_sha256.is_some());
    assert!(rec_peer.ca_cert_path.as_ref().is_some_and(|p| p.exists()));
    let b_health = srv_b.state.peer_cluster.probe_all_peers(&srv_b.state).await;
    assert_eq!(b_health.len(), 1);
    assert!(b_health[0].healthy);
    assert_eq!(b_health[0].in_sync, Some(true));

    let _ = remove_peer_and_notify(&srv_a.state, "server-beta")
        .await
        .expect("mutual unpair on LAN servers");
    assert!(
        srv_a
            .saved_config()
            .await
            .proxy
            .peer_cluster
            .peers
            .is_empty()
    );
    assert!(
        srv_b
            .saved_config()
            .await
            .proxy
            .peer_cluster
            .peers
            .is_empty()
    );

    desktop.stop().await;
    nas.stop().await;
    srv_a.stop().await;
    srv_b.stop().await;
}
