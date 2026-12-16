//! End-to-end async loopback integration tests for native `mw-proxy ha`
//! local HA ingress (`crates/proxy/src/ha_ingress.rs`).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::{
    Json, Router,
    body::Body,
    extract::{
        State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use futures::{SinkExt as _, StreamExt as _};
use mw_proxy::ha_ingress::{HaIngressConfig, HaPeerConfig, serve_with_listener};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message as WsMessage;

#[derive(Clone)]
struct MockPeerState {
    name: &'static str,
    hits: Arc<AtomicUsize>,
    sse_release: Arc<Notify>,
}

struct RunningMockPeer {
    addr: SocketAddr,
    stop_tx: Option<oneshot::Sender<()>>,
    handle: Option<JoinHandle<()>>,
    hits: Arc<AtomicUsize>,
    sse_release: Arc<Notify>,
}

impl RunningMockPeer {
    async fn stop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for RunningMockPeer {
    fn drop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

async fn bind_with_retry(addr: SocketAddr) -> TcpListener {
    let mut last_err = None;
    for _ in 0..20 {
        match TcpListener::bind(addr).await {
            Ok(listener) => return listener,
            Err(error) => {
                last_err = Some(error);
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
    panic!("failed to bind {addr}: {last_err:?}");
}

async fn spawn_mock_peer(addr: SocketAddr, name: &'static str) -> RunningMockPeer {
    let listener = bind_with_retry(addr).await;
    let bound_addr = listener.local_addr().expect("mock peer local_addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let sse_release = Arc::new(Notify::new());
    let state = MockPeerState {
        name,
        hits: Arc::clone(&hits),
        sse_release: Arc::clone(&sse_release),
    };
    let app = Router::new()
        .route("/health", get(mock_health))
        .route("/v1/chat/completions", post(mock_chat))
        .route("/v1/echo-auth", post(mock_echo_auth))
        .route("/v1/stream", get(mock_sse_stream))
        .route("/v1/ws", get(mock_ws_handler))
        .with_state(state);

    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let server = axum::serve(listener, app);
        tokio::select! {
            _ = server => {}
            _ = stop_rx => {}
        }
    });

    RunningMockPeer {
        addr: bound_addr,
        stop_tx: Some(stop_tx),
        handle: Some(handle),
        hits,
        sse_release,
    }
}

async fn mock_health(State(state): State<MockPeerState>) -> Json<Value> {
    Json(json!({ "status": "ok", "peer": state.name }))
}

async fn mock_chat(State(state): State<MockPeerState>, body: String) -> Response {
    let count = state.hits.fetch_add(1, Ordering::SeqCst) + 1;
    let mut resp = Json(json!({
        "peer": state.name,
        "hits": count,
        "echo_len": body.len(),
    }))
    .into_response();
    resp.headers_mut()
        .insert("x-mock-peer", HeaderValue::from_static(state.name));
    resp
}

async fn mock_echo_auth(State(state): State<MockPeerState>, headers: HeaderMap) -> Json<Value> {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    Json(json!({
        "peer": state.name,
        "authorization": auth,
    }))
}

async fn mock_sse_stream(State(state): State<MockPeerState>) -> Response {
    let (tx, rx) = mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(4);
    let peer_name = state.name;
    let release = Arc::clone(&state.sse_release);
    tokio::spawn(async move {
        let first = format!("data: {{\"peer\":\"{peer_name}\",\"chunk\":1}}\n\n");
        if tx.send(Ok(axum::body::Bytes::from(first))).await.is_err() {
            return;
        }
        release.notified().await;
        let second = format!("data: {{\"peer\":\"{peer_name}\",\"chunk\":2}}\n\n");
        let _ = tx.send(Ok(axum::body::Bytes::from(second))).await;
    });
    let stream = futures::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-cache")
        .body(Body::from_stream(stream))
        .expect("sse response")
}

async fn mock_ws_handler(
    State(state): State<MockPeerState>,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    let peer_name = state.name;
    ws.on_upgrade(move |socket| mock_ws_echo(socket, peer_name))
}

async fn mock_ws_echo(mut socket: WebSocket, peer_name: &'static str) {
    while let Some(Ok(message)) = socket.next().await {
        match message {
            Message::Text(text) => {
                let reply = format!("{peer_name}:{}", text.as_str());
                if socket.send(Message::Text(reply.into())).await.is_err() {
                    break;
                }
            }
            Message::Binary(data) => {
                if socket.send(Message::Binary(data)).await.is_err() {
                    break;
                }
            }
            Message::Close(_) => break,
            Message::Ping(_) | Message::Pong(_) => {}
        }
    }
}

struct RunningHa {
    addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    handle: Option<JoinHandle<Result<(), String>>>,
}

impl RunningHa {
    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    fn ws_url(&self, path: &str) -> String {
        format!("ws://{}{path}", self.addr)
    }

    async fn stop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.handle.take() {
            let result = tokio::time::timeout(Duration::from_secs(5), handle)
                .await
                .expect("HA ingress shutdown timed out")
                .expect("HA ingress task panicked");
            result.expect("HA ingress returned error");
        }
    }
}

impl Drop for RunningHa {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

async fn spawn_ha(peers: Vec<HaPeerConfig>) -> RunningHa {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind HA listener");
    let addr = listener.local_addr().expect("HA local_addr");
    let config = HaIngressConfig {
        listen: addr,
        tls: None,
        peers,
        health_check_interval_ms: 50,
        probe_timeout_ms: 300,
        connect_timeout_ms: 300,
        unhealthy_threshold: 2,
        healthy_threshold: 2,
    };
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(serve_with_listener(listener, config, shutdown_rx));
    RunningHa {
        addr,
        shutdown_tx: Some(shutdown_tx),
        handle: Some(handle),
    }
}

fn http_client() -> reqwest::Client {
    mw_core::tls::install_default_pqc_provider();
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("test http client")
}

fn peer_cfg(id: &str, addr: SocketAddr, priority: u32) -> HaPeerConfig {
    HaPeerConfig {
        id: id.to_string(),
        base_url: format!("http://{addr}"),
        priority,
        ca_cert_path: None,
        bearer_token_file: None,
        post_quantum_key_exchange: None,
    }
}

#[tokio::test]
async fn priority_failover_and_automatic_failback_to_primary() {
    let mut primary = spawn_mock_peer("127.0.0.1:0".parse().unwrap(), "primary").await;
    let primary_addr = primary.addr;
    let mut standby = spawn_mock_peer("127.0.0.1:0".parse().unwrap(), "standby").await;
    let mut ha = spawn_ha(vec![
        peer_cfg("primary", primary_addr, 1),
        peer_cfg("standby", standby.addr, 2),
    ])
    .await;

    let client = http_client();

    // 1. Initial traffic hits Priority #1 primary.
    let resp = client
        .post(ha.url("/v1/chat/completions"))
        .body(r#"{"model":"test"}"#)
        .send()
        .await
        .expect("initial request");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-mock-peer").unwrap(), "primary");
    let body: Value = resp.json().await.expect("json");
    assert_eq!(body["peer"], "primary");
    assert_eq!(primary.hits.load(Ordering::SeqCst), 1);
    assert_eq!(standby.hits.load(Ordering::SeqCst), 0);

    // 2. Shut down Primary #1 -> very next request transparently fails over to Standby #2.
    primary.stop().await;
    let resp = client
        .post(ha.url("/v1/chat/completions"))
        .body(r#"{"model":"test-failover"}"#)
        .send()
        .await
        .expect("failover request");
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.expect("json");
    assert_eq!(body["peer"], "standby");
    assert_eq!(standby.hits.load(Ordering::SeqCst), 1);

    let health: Value = client
        .get(ha.url("/health"))
        .send()
        .await
        .expect("health")
        .json()
        .await
        .expect("health json");
    assert_eq!(health["status"], "ok");
    assert_eq!(health["healthy_peers"], 1);
    assert_eq!(health["active_primary"], "standby");

    // 3. Restart Primary #1 on the same address and wait for `healthy_threshold` (2) probes.
    let mut primary_restarted = spawn_mock_peer(primary_addr, "primary").await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let statuses: Vec<Value> = client
            .get(ha.url("/ha/status"))
            .send()
            .await
            .expect("status")
            .json()
            .await
            .expect("status json");
        let primary_ready = statuses.iter().any(|entry| {
            entry["id"] == "primary"
                && entry["healthy"] == true
                && entry["consecutive_ok"].as_u64().unwrap_or(0) >= 2
        });
        if primary_ready {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "primary failed to recover before deadline: {statuses:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 4. Traffic automatically fails back to Priority #1.
    let resp = client
        .post(ha.url("/v1/chat/completions"))
        .body(r#"{"model":"test-failback"}"#)
        .send()
        .await
        .expect("failback request");
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.expect("json");
    assert_eq!(body["peer"], "primary");
    assert_eq!(primary_restarted.hits.load(Ordering::SeqCst), 1);

    ha.stop().await;
    primary_restarted.stop().await;
    standby.stop().await;
}

#[tokio::test]
async fn sse_streaming_passes_through_chunk_by_chunk_across_failover() {
    let mut primary = spawn_mock_peer("127.0.0.1:0".parse().unwrap(), "primary").await;
    let mut standby = spawn_mock_peer("127.0.0.1:0".parse().unwrap(), "standby").await;
    let mut ha = spawn_ha(vec![
        peer_cfg("primary", primary.addr, 1),
        peer_cfg("standby", standby.addr, 2),
    ])
    .await;

    let client = http_client();

    // Stream from Primary #1: first chunk MUST arrive before we release chunk 2.
    let resp = client
        .get(ha.url("/v1/stream"))
        .send()
        .await
        .expect("primary stream request");
    assert_eq!(resp.status(), StatusCode::OK);
    let mut stream = resp.bytes_stream();
    let first = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("first chunk arrived without buffering whole response")
        .expect("stream yielded chunk 1")
        .expect("chunk 1 bytes");
    let first_text = std::str::from_utf8(&first).expect("utf8");
    assert!(first_text.contains("\"peer\":\"primary\""), "{first_text}");
    assert!(first_text.contains("\"chunk\":1"), "{first_text}");

    primary.sse_release.notify_one();
    let mut rest = String::new();
    while let Some(chunk) = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("remaining primary chunks")
    {
        rest.push_str(std::str::from_utf8(&chunk.expect("chunk")).expect("utf8"));
    }
    assert!(rest.contains("\"chunk\":2"), "{rest}");

    // Stop Primary #1 -> stream transparently fails over to Standby #2 chunk-by-chunk.
    primary.stop().await;
    let resp = client
        .get(ha.url("/v1/stream"))
        .send()
        .await
        .expect("standby stream request");
    assert_eq!(resp.status(), StatusCode::OK);
    let mut stream = resp.bytes_stream();
    let first = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("first standby chunk arrived immediately")
        .expect("standby chunk 1")
        .expect("standby chunk 1 bytes");
    let first_text = std::str::from_utf8(&first).expect("utf8");
    assert!(first_text.contains("\"peer\":\"standby\""), "{first_text}");
    assert!(first_text.contains("\"chunk\":1"), "{first_text}");

    standby.sse_release.notify_one();
    let mut rest = String::new();
    while let Some(chunk) = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .expect("remaining standby chunks")
    {
        rest.push_str(std::str::from_utf8(&chunk.expect("chunk")).expect("utf8"));
    }
    assert!(rest.contains("\"chunk\":2"), "{rest}");

    ha.stop().await;
    standby.stop().await;
}

#[tokio::test]
async fn equal_priority_peers_are_session_sticky_and_distribute_distinct_sessions() {
    let mut peer_a = spawn_mock_peer("127.0.0.1:0".parse().unwrap(), "peer-a").await;
    let mut peer_b = spawn_mock_peer("127.0.0.1:0".parse().unwrap(), "peer-b").await;
    let mut ha = spawn_ha(vec![
        peer_cfg("peer-a", peer_a.addr, 1),
        peer_cfg("peer-b", peer_b.addr, 1),
    ])
    .await;

    let client = http_client();

    // Repeated requests with identical X-ModelWarden-Session-Id always hit the same peer.
    let mut pinned_peer: Option<String> = None;
    for _ in 0..6 {
        let body: Value = client
            .post(ha.url("/v1/chat/completions"))
            .header("X-ModelWarden-Session-Id", "session-fixed-alpha")
            .body("{}")
            .send()
            .await
            .expect("sticky request")
            .json()
            .await
            .expect("json");
        let chosen = body["peer"].as_str().expect("peer str").to_string();
        if let Some(expected) = &pinned_peer {
            assert_eq!(&chosen, expected, "same session ID must stay sticky");
        } else {
            pinned_peer = Some(chosen);
        }
    }

    // Distinct session IDs distribute across BOTH equal-priority peers and remain sticky on repeat.
    let mut assignments = HashMap::new();
    let mut counts = HashMap::<String, usize>::new();
    for index in 0..20 {
        let session_id = format!("session-dist-{index}");
        let body: Value = client
            .post(ha.url("/v1/chat/completions"))
            .header("X-ModelWarden-Session-Id", &session_id)
            .body("{}")
            .send()
            .await
            .expect("dist request")
            .json()
            .await
            .expect("json");
        let chosen = body["peer"].as_str().expect("peer str").to_string();
        *counts.entry(chosen.clone()).or_default() += 1;
        assignments.insert(session_id, chosen);
    }
    assert!(
        counts.get("peer-a").copied().unwrap_or(0) > 0
            && counts.get("peer-b").copied().unwrap_or(0) > 0,
        "distinct sessions must distribute across both equal-priority peers: {counts:?}"
    );

    for (session_id, expected_peer) in assignments {
        let body: Value = client
            .post(ha.url("/v1/chat/completions"))
            .header("X-ModelWarden-Session-Id", &session_id)
            .body("{}")
            .send()
            .await
            .expect("repeat dist request")
            .json()
            .await
            .expect("json");
        assert_eq!(
            body["peer"].as_str(),
            Some(expected_peer.as_str()),
            "repeat request for {session_id} drifted off its sticky peer"
        );
    }

    ha.stop().await;
    peer_a.stop().await;
    peer_b.stop().await;
}

#[tokio::test]
async fn zero_healthy_peers_fails_closed_with_503() {
    // Bind and immediately release two ports so connect attempts fail closed immediately.
    let dead_a = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind dead a")
        .local_addr()
        .expect("addr dead a");
    let dead_b = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind dead b")
        .local_addr()
        .expect("addr dead b");

    let mut ha = spawn_ha(vec![
        peer_cfg("dead-a", dead_a, 1),
        peer_cfg("dead-b", dead_b, 2),
    ])
    .await;

    let client = http_client();

    let health_resp = client
        .get(ha.url("/health"))
        .send()
        .await
        .expect("health request");
    assert_eq!(health_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let health: Value = health_resp.json().await.expect("health json");
    assert_eq!(health["status"], "unavailable");
    assert_eq!(health["healthy_peers"], 0);
    assert_eq!(health["total_peers"], 2);
    assert!(health["active_primary"].is_null());

    let proxy_resp = client
        .post(ha.url("/v1/chat/completions"))
        .body("{}")
        .send()
        .await
        .expect("proxy request");
    assert_eq!(proxy_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let err_body: Value = proxy_resp.json().await.expect("error json");
    assert_eq!(err_body["error"], "all_peers_unhealthy");

    ha.stop().await;
}

#[tokio::test]
async fn ha_status_never_leaks_bearer_token_secrets_and_rewrites_auth_header() {
    let dir = mw_core::sensitive_file::private_test_tempdir().expect("private tempdir");
    let secret = "mw-ha-secret-canary-do-not-leak-98765";
    let token_path = dir.path().join("peer-secret.token");
    mw_core::sensitive_file::write_sensitive_file_sync(&token_path, secret.as_bytes())
        .expect("write owner-only token file");

    let mut peer = spawn_mock_peer("127.0.0.1:0".parse().unwrap(), "secure-peer").await;
    let mut cfg = peer_cfg("secure-peer", peer.addr, 1);
    cfg.bearer_token_file = Some(token_path.clone());
    let mut ha = spawn_ha(vec![cfg]).await;

    let client = http_client();

    let echoed: Value = client
        .post(ha.url("/v1/echo-auth"))
        .header(header::AUTHORIZATION, "Bearer client-supplied-placeholder")
        .send()
        .await
        .expect("echo-auth request")
        .json()
        .await
        .expect("echo-auth json");
    assert_eq!(echoed["authorization"], format!("Bearer {secret}"));

    let status_text = client
        .get(ha.url("/ha/status"))
        .send()
        .await
        .expect("status request")
        .text()
        .await
        .expect("status text");
    assert!(
        !status_text.contains(secret),
        "/ha/status leaked bearer token secret: {status_text}"
    );
    assert!(
        !status_text.contains("peer-secret.token"),
        "/ha/status leaked bearer_token_file path: {status_text}"
    );

    let health_text = client
        .get(ha.url("/health"))
        .send()
        .await
        .expect("health request")
        .text()
        .await
        .expect("health text");
    assert!(!health_text.contains(secret));
    assert!(!health_text.contains("peer-secret.token"));

    ha.stop().await;
    peer.stop().await;
}

#[tokio::test]
async fn websocket_upgrade_fails_over_to_standby_and_bridges_frames() {
    mw_core::tls::install_default_pqc_provider();
    let mut primary = spawn_mock_peer("127.0.0.1:0".parse().unwrap(), "primary").await;
    let mut standby = spawn_mock_peer("127.0.0.1:0".parse().unwrap(), "standby").await;
    let mut ha = spawn_ha(vec![
        peer_cfg("primary", primary.addr, 1),
        peer_cfg("standby", standby.addr, 2),
    ])
    .await;

    let (mut ws, _) = tokio_tungstenite::connect_async(ha.ws_url("/v1/ws"))
        .await
        .expect("connect primary ws");
    ws.send(WsMessage::Text("hello-1".into()))
        .await
        .expect("send ws 1");
    let reply = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("ws reply 1 timeout")
        .expect("ws reply 1 stream")
        .expect("ws reply 1 ok");
    assert_eq!(reply, WsMessage::Text("primary:hello-1".into()));
    let _ = ws.close(None).await;

    // Stop primary and verify next WebSocket upgrade transparently fails over to standby.
    primary.stop().await;
    let (mut ws, _) = tokio_tungstenite::connect_async(ha.ws_url("/v1/ws"))
        .await
        .expect("connect failover ws");
    ws.send(WsMessage::Text("hello-2".into()))
        .await
        .expect("send ws 2");
    let reply = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("ws reply 2 timeout")
        .expect("ws reply 2 stream")
        .expect("ws reply 2 ok");
    assert_eq!(reply, WsMessage::Text("standby:hello-2".into()));
    let _ = ws.close(None).await;

    ha.stop().await;
    standby.stop().await;
}
