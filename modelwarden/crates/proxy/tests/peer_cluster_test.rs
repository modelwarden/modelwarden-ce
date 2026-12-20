//! Community Edition Pro+ boundary integration tests for `proxy.peer_cluster`,
//! `/health` cluster eligibility metadata, inbound `/v1/peers/*` fail-closed
//! gating, and inert outbound peer hooks.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::{Router, http::StatusCode, routing::any};
use mw_core::config::{
    ModelWardenConfig, PEER_CLUSTER_SECRET_FILE, PeerNodeConfig, PeerSyncTopology, validate_config,
};
use mw_core::sensitive_file::{private_test_tempdir, write_sensitive_file_sync};
use mw_proxy::client_discovery::CLIENT_DISCOVERY_FILE_NAME;
use mw_proxy::free_config::{effective_config, validate_startup};
use mw_proxy::peer_cluster::{
    PATH_PEER_CONFIG_BUNDLE, PATH_PEER_CONFIG_FORWARD, PATH_PEER_CONFIG_SYNC, PATH_PEER_PAIR,
    PATH_PEER_REGISTER_RECIPROCAL, PATH_PEER_SESSION_EVENT, PATH_PEER_STATUS, PATH_PEER_UNPAIR,
    PEER_CLUSTER_LICENSE_ERROR_CODE, PEER_CLUSTER_LICENSE_MESSAGE, PeerSessionEvent,
    broadcast_session_event, on_local_config_committed, reconcile_peer_cluster_tick,
};
use mw_proxy::server::build_router_with_config_path_and_kill_switch;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{RwLock, oneshot};

async fn spawn_sink_peer() -> (SocketAddr, Arc<AtomicUsize>, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind sink peer");
    let addr = listener.local_addr().expect("sink local_addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let app = Router::new().fallback(any(move || {
        let hits = Arc::clone(&hits_clone);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            StatusCode::OK
        }
    }));
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = stop_rx.await;
            })
            .await;
    });
    (addr, hits, stop_tx)
}

#[tokio::test]
async fn ce_strips_runtime_peer_cluster_closes_all_peer_routes_and_marks_health_ineligible() {
    let dir = private_test_tempdir().expect("private test tempdir");
    let config_path = dir.path().join("config.json");
    let secret_path = dir.path().join(PEER_CLUSTER_SECRET_FILE);
    write_sensitive_file_sync(
        &secret_path,
        b"super-strong-portable-cluster-secret-0123456789abcdef",
    )
    .expect("write peer secret");

    let (sink_addr, sink_hits, sink_stop) = spawn_sink_peer().await;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind CE proxy listener");
    let addr = listener.local_addr().expect("CE proxy local_addr");

    let mut raw_config = ModelWardenConfig::default_valid();
    raw_config.proxy.host = "127.0.0.1".into();
    raw_config.proxy.port = addr.port();
    raw_config.audit.enabled = false;
    raw_config.audit.persist_enabled = false;
    raw_config.config_watch.enabled = false;
    raw_config.logging.folder = dir.path().join("logs").display().to_string();
    raw_config.audit.log_dir = dir.path().join("audit").display().to_string();
    raw_config.proxy.peer_cluster.enabled = true;
    raw_config.proxy.peer_cluster.node_id = Some("ce-node-alpha".into());
    raw_config.proxy.peer_cluster.sync_topology = PeerSyncTopology::Bidirectional;
    raw_config.proxy.peer_cluster.auto_publish_client_discovery = true;
    raw_config.proxy.peer_cluster.scopes.provider_credentials = false;
    raw_config.proxy.peer_cluster.peers = vec![PeerNodeConfig {
        id: "remote-standby".into(),
        base_url: format!("http://{sink_addr}"),
        priority: 2,
        enabled: true,
        ca_cert_path: None,
        client_api_key_file: None,
        pinned_cert_sha256: None,
        share_approvals: false,
    }];

    // Portable config containing peer_cluster must validate cleanly.
    assert!(validate_config(&raw_config).is_ok());
    assert!(validate_startup(&raw_config, "127.0.0.1").is_ok());

    // Direct projection strips runtime peer_cluster fields.
    let projected = effective_config(&raw_config);
    assert!(!projected.proxy.peer_cluster.enabled);
    assert!(projected.proxy.peer_cluster.peers.is_empty());
    assert_eq!(
        projected.proxy.peer_cluster.sync_topology,
        PeerSyncTopology::Off
    );
    assert!(!projected.proxy.peer_cluster.auto_publish_client_discovery);

    write_sensitive_file_sync(
        &config_path,
        &serde_json::to_vec_pretty(&raw_config).expect("serialize config"),
    )
    .expect("write config.json");

    let built = build_router_with_config_path_and_kill_switch(
        Arc::new(RwLock::new(raw_config.clone())),
        config_path.clone(),
    );
    built
        .start_bound_listener(addr, false)
        .await
        .expect("start bound listener");

    // Live runtime state must hold the stripped CE effective config.
    {
        let live = built.state.config.read().await;
        assert!(!live.proxy.peer_cluster.enabled);
        assert!(live.proxy.peer_cluster.peers.is_empty());
        assert_eq!(live.proxy.peer_cluster.sync_topology, PeerSyncTopology::Off);
        assert!(!live.proxy.peer_cluster.auto_publish_client_discovery);
    }

    // client.json discovery must omit peer_cluster.peers even when raw config set auto_publish=true.
    let discovery_path = dir.path().join(CLIENT_DISCOVERY_FILE_NAME);
    let discovery_doc: Value =
        serde_json::from_slice(&std::fs::read(&discovery_path).expect("read client.json"))
            .expect("parse client.json");
    let endpoints = discovery_doc["endpoints"]
        .as_array()
        .expect("endpoints array");
    assert_eq!(
        endpoints.len(),
        1,
        "CE must not auto-publish peer_cluster peers to client.json: {endpoints:?}"
    );
    assert_eq!(
        endpoints[0]["base_url"],
        format!("http://127.0.0.1:{}", addr.port())
    );

    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let router = built.router;
    let state = built.state.clone();
    let _discovery_guard = built.client_discovery;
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

    let base_url = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. GET /health emits cluster_eligible=false and never emits cluster_license_hash.
    let health_resp = client
        .get(format!("{base_url}/health"))
        .send()
        .await
        .expect("GET /health");
    assert_eq!(health_resp.status(), reqwest::StatusCode::OK);
    let health_json: Value = health_resp.json().await.expect("parse /health JSON");
    assert_eq!(health_json["status"], "ok");
    assert_eq!(health_json["cluster_eligible"], false);
    assert!(
        health_json.get("cluster_license_hash").is_none(),
        "CE /health must never emit cluster_license_hash: {health_json}"
    );

    // 2. Every inbound /v1/peers/* endpoint fails closed with 403 license_required_for_peer_cluster.
    let expected_body = json!({
        "error": PEER_CLUSTER_LICENSE_ERROR_CODE,
        "message": PEER_CLUSTER_LICENSE_MESSAGE,
    });
    let endpoints_to_check = [
        (reqwest::Method::GET, PATH_PEER_STATUS),
        (reqwest::Method::POST, PATH_PEER_SESSION_EVENT),
        (reqwest::Method::POST, PATH_PEER_CONFIG_SYNC),
        (reqwest::Method::GET, PATH_PEER_CONFIG_BUNDLE),
        (reqwest::Method::POST, PATH_PEER_CONFIG_FORWARD),
        (reqwest::Method::POST, PATH_PEER_PAIR),
        (reqwest::Method::POST, PATH_PEER_REGISTER_RECIPROCAL),
        (reqwest::Method::POST, PATH_PEER_UNPAIR),
    ];

    for (method, path) in endpoints_to_check {
        let mut req = client
            .request(method.clone(), format!("{base_url}{path}"))
            .header("x-mw-peer-node", "attacker-pro-peer")
            .header("x-mw-peer-timestamp", "1800000000")
            .header("x-mw-peer-nonce", "deadbeef")
            .header("x-mw-peer-signature", "sha256=00");
        if method == reqwest::Method::POST {
            req = req.json(&json!({"probe": true}));
        }
        let resp = req.send().await.expect("request peer endpoint");
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::FORBIDDEN,
            "{method} {path}: expected 403 Forbidden"
        );
        let body: Value = resp.json().await.expect("parse 403 JSON");
        assert_eq!(
            body, expected_body,
            "{method} {path}: unexpected CE 403 payload"
        );
    }

    // 3. Background probing, config sync, and session broadcasts are inert no-ops (zero outbound hits).
    assert!(state.peer_cluster.probe_all_peers(&state).await.is_empty());
    reconcile_peer_cluster_tick(&state).await;
    on_local_config_committed(&state, &raw_config).await;
    broadcast_session_event(
        &state,
        PeerSessionEvent::GoalUpsert {
            scope: "sess-1".into(),
            goal_text: "ship v0.4.1".into(),
            now_secs: 1_800_000_000,
        },
    );
    state.peer_cluster.broadcast_session_event_with_config(
        &raw_config,
        PeerSessionEvent::FileLeaseReleaseSession {
            session_id: "sess-1".into(),
        },
    );
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(
        sink_hits.load(Ordering::SeqCst),
        0,
        "CE must never send outbound peer cluster requests"
    );

    let _ = stop_tx.send(());
    let _ = sink_stop.send(());
    let _ = handle.await;
}
