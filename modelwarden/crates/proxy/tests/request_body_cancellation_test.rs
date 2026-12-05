//! Request-body cancellation at the public HTTP boundary.
//!
//! The cancellation cases send a syntactically valid chunk followed by an
//! orderly client-side write shutdown before the terminating chunk. This is a
//! client abort while the JSON body is incomplete, rather than a deliberately
//! malformed JSON or chunk payload. The complete-body control proves that the
//! same route setup can reach the disposable upstream.

use mw_core::config::{ModelWardenConfig, ProviderConfig};
use mw_core::types::ProviderFormat;
use mw_proxy::server::{RouterBuildResult, build_router_with_config_path_and_kill_switch};
use serde_json::{Value, json};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

const CLIENT_KEY: &str = "request-body-cancel-client";
const ROUTE: &str = "request-body-cancel-route";

#[derive(Clone, Copy, Debug)]
enum Wire {
    Chat,
    Messages,
    Responses,
}

impl Wire {
    fn path(self) -> &'static str {
        match self {
            Self::Chat => "/v1/chat/completions",
            Self::Messages => "/v1/messages",
            Self::Responses => "/v1/responses",
        }
    }

    fn format(self) -> ProviderFormat {
        match self {
            Self::Chat => ProviderFormat::OpenAI,
            Self::Messages => ProviderFormat::Anthropic,
            Self::Responses => ProviderFormat::OpenAIResponses,
        }
    }

    fn request(self, stream: bool) -> Value {
        match self {
            Self::Chat => json!({
                "model": ROUTE,
                "messages": [{"role": "user", "content": "complete body control"}],
                "stream": stream,
            }),
            Self::Messages => json!({
                "model": ROUTE,
                "messages": [{"role": "user", "content": "complete body control"}],
                "max_tokens": 32,
                "stream": stream,
            }),
            Self::Responses => json!({
                "model": ROUTE,
                "input": "complete body control",
                "stream": stream,
            }),
        }
    }
}

#[derive(Clone)]
struct UpstreamState {
    expected_path: &'static str,
    accepted: Arc<AtomicUsize>,
    hits: Arc<AtomicUsize>,
    catalog_probes: Arc<AtomicUsize>,
    catalog_requests: Arc<Mutex<Vec<RoutedRequest>>>,
    routed_requests: Arc<Mutex<Vec<RoutedRequest>>>,
    unexpected_requests: Arc<Mutex<Vec<RoutedRequest>>>,
    hit_notify: Arc<Notify>,
}

#[derive(Debug, Clone)]
struct RoutedRequest {
    method: String,
    path: String,
    body: Vec<u8>,
}

impl UpstreamState {
    fn new(wire: Wire) -> Self {
        Self {
            expected_path: wire.path(),
            accepted: Arc::new(AtomicUsize::new(0)),
            hits: Arc::new(AtomicUsize::new(0)),
            catalog_probes: Arc::new(AtomicUsize::new(0)),
            catalog_requests: Arc::new(Mutex::new(Vec::new())),
            routed_requests: Arc::new(Mutex::new(Vec::new())),
            unexpected_requests: Arc::new(Mutex::new(Vec::new())),
            hit_notify: Arc::new(Notify::new()),
        }
    }
}

struct Server(JoinHandle<()>);

impl Drop for Server {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn serve_router(router: axum::Router) -> (std::net::SocketAddr, Server) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (address, Server(task))
}

async fn serve_upstream(state: UpstreamState) -> (std::net::SocketAddr, Server) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            state.accepted.fetch_add(1, Ordering::SeqCst);
            let connection_state = state.clone();
            tokio::spawn(async move {
                handle_upstream_connection(socket, connection_state).await;
            });
        }
    });
    (address, Server(task))
}

async fn handle_upstream_connection(mut socket: TcpStream, state: UpstreamState) {
    let mut request = Vec::new();
    let header_end = loop {
        let mut chunk = [0_u8; 4096];
        let Ok(read) = socket.read(&mut chunk).await else {
            return;
        };
        if read == 0 {
            return;
        }
        request.extend_from_slice(&chunk[..read]);
        if let Some(end) = request.windows(4).position(|window| window == b"\r\n\r\n") {
            break end + 4;
        }
        if request.len() > 1024 * 1024 {
            return;
        }
    };

    let header_bytes = &request[..header_end];
    let Some(request_line) = header_bytes.split(|byte| *byte == b'\n').next() else {
        return;
    };
    let Some(method) = request_line
        .split(|byte| *byte == b' ')
        .next()
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
    else {
        return;
    };
    let method = method.trim().to_string();
    let Some(path) = request_line
        .split(|byte| *byte == b' ')
        .nth(1)
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
    else {
        return;
    };
    let path = path.trim().to_string();

    let content_length = header_bytes
        .split(|byte| *byte == b'\n')
        .filter_map(|line| std::str::from_utf8(line).ok())
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        });
    let content_length = content_length.unwrap_or(0);
    while request.len() < header_end.saturating_add(content_length) {
        let mut chunk = [0_u8; 4096];
        let Ok(read) = socket.read(&mut chunk).await else {
            return;
        };
        if read == 0 {
            return;
        }
        request.extend_from_slice(&chunk[..read]);
    }
    let body_end = header_end.saturating_add(content_length).min(request.len());
    let body = request[header_end..body_end].to_vec();
    let record = RoutedRequest {
        method: method.clone(),
        path: path.clone(),
        body,
    };

    let response_body = if method.eq_ignore_ascii_case("GET") && path.ends_with("/models") {
        state.catalog_probes.fetch_add(1, Ordering::SeqCst);
        state.catalog_requests.lock().unwrap().push(record);
        // Model discovery parses `data` entries and requires a context/output
        // signal before it treats the catalog as known.
        r#"{"object":"list","data":[{"id":"fixture-model","object":"model","created":1,"owned_by":"fixture","context_length":4096,"max_completion_tokens":1024}]}"#
    } else if method.eq_ignore_ascii_case("POST") {
        state.hits.fetch_add(1, Ordering::SeqCst);
        if path == state.expected_path {
            state.routed_requests.lock().unwrap().push(record);
        } else {
            state.unexpected_requests.lock().unwrap().push(record);
        }
        state.hit_notify.notify_waiters();
        match path.as_str() {
            "/v1/messages" => {
                r#"{"id":"msg-body-control","type":"message","role":"assistant","model":"fixture-model","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}"#
            }
            "/v1/responses" => {
                r#"{"id":"resp-body-control","object":"response","status":"completed","model":"fixture-model","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}]}"#
            }
            _ => {
                r#"{"id":"chat-body-control","object":"chat.completion","created":1,"model":"fixture-model","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}"#
            }
        }
    } else {
        state.unexpected_requests.lock().unwrap().push(record);
        r#"{"error":"unexpected fixture request"}"#
    };
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        response_body.len(),
        response_body,
    );
    let _ = socket.write_all(response.as_bytes()).await;
    let _ = socket.shutdown().await;
}

async fn build_case(
    wire: Wire,
    upstream_address: std::net::SocketAddr,
) -> (
    tempfile::TempDir,
    RouterBuildResult,
    std::net::SocketAddr,
    Server,
) {
    let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.api_key = CLIENT_KEY.into();
    config.audit.log_dir = temp.path().join("audit").display().to_string();
    config.logging.folder = temp.path().join("logs").display().to_string();
    config.route.insert(
        ROUTE.into(),
        vec![ProviderConfig {
            name: "request-body-cancel-upstream".into(),
            endpoint: format!("http://{upstream_address}"),
            api_key: "fixture-upstream-key".into(),
            format: wire.format(),
            model: "fixture-model".into(),
            priority: 1,
            ..Default::default()
        }],
    );
    let config_path = temp.path().join("config.json");
    std::fs::write(&config_path, serde_json::to_vec(&config).unwrap()).unwrap();
    let built = build_router_with_config_path_and_kill_switch(
        Arc::new(tokio::sync::RwLock::new(config)),
        config_path,
    );
    let (proxy_address, proxy_server) = serve_router(built.router.clone()).await;
    (temp, built, proxy_address, proxy_server)
}

async fn send_partial_chunked_request(address: std::net::SocketAddr, wire: Wire) -> Vec<u8> {
    let mut socket = TcpStream::connect(address).await.unwrap();
    let body = serde_json::to_vec(&wire.request(true)).unwrap();
    let prefix_len = (body.len() / 2).max(1);
    let request_head = format!(
        "POST {} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {CLIENT_KEY}\r\nx-api-key: {CLIENT_KEY}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{prefix_len:X}\r\n",
        wire.path(),
    );
    socket.write_all(request_head.as_bytes()).await.unwrap();
    socket.write_all(&body[..prefix_len]).await.unwrap();
    socket.write_all(b"\r\n").await.unwrap();
    // The chunk itself is complete and the payload is a valid prefix of the
    // JSON request. The missing zero-sized chunk is the client cancellation.
    socket.shutdown().await.unwrap();

    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), socket.read_to_end(&mut response))
        .await
        .expect("proxy must finish the incomplete-body response")
        .expect("proxy response read");
    response
}

async fn wait_for_upstream_hit(state: &UpstreamState) {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let notified = state.hit_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if state.hits.load(Ordering::SeqCst) != 0 {
                break;
            }
            notified.await;
        }
    })
    .await
    .expect("complete request must reach the fake upstream");
    assert_eq!(state.hits.load(Ordering::SeqCst), 1);
}

async fn assert_no_request_records(built: &RouterBuildResult, upstream: &UpstreamState) {
    let catalog_probes = upstream.catalog_probes.load(Ordering::SeqCst);
    {
        let catalog_requests = upstream.catalog_requests.lock().unwrap();
        assert_eq!(catalog_requests.len(), catalog_probes);
        assert!(catalog_requests.iter().all(|request| {
            request.method.eq_ignore_ascii_case("GET") && request.path.ends_with("/models")
        }));
    }
    assert_eq!(upstream.hits.load(Ordering::SeqCst), 0);
    assert!(upstream.routed_requests.lock().unwrap().is_empty());
    assert!(upstream.unexpected_requests.lock().unwrap().is_empty());
    assert!(built.audit_store.is_empty());
    assert!(
        built
            .observability_store
            .read()
            .await
            .request_traffic_snapshot(chrono::Utc::now().timestamp())
            .requests
            .is_empty()
    );
    assert!(built.error_store.lock().unwrap().is_empty());
    assert!(built.failover_log.recent(10).is_empty());
}

#[tokio::test]
async fn incomplete_chunked_request_is_cancelled_before_provider_dispatch() {
    for wire in [Wire::Chat, Wire::Messages, Wire::Responses] {
        let upstream = UpstreamState::new(wire);
        let (upstream_address, _upstream_server) = serve_upstream(upstream.clone()).await;
        let (_temp, built, proxy_address, _proxy_server) = build_case(wire, upstream_address).await;
        let response = send_partial_chunked_request(proxy_address, wire).await;
        assert!(
            response.starts_with(b"HTTP/1.1 400") || response.starts_with(b"HTTP/1.1 408"),
            "{} cancellation should be rejected as an incomplete body, got {:?}",
            wire.path(),
            String::from_utf8_lossy(&response[..response.len().min(200)])
        );
        assert_no_request_records(&built, &upstream).await;
    }
}

#[tokio::test]
async fn complete_body_control_reaches_each_fake_provider_endpoint() {
    for wire in [Wire::Chat, Wire::Messages, Wire::Responses] {
        let upstream = UpstreamState::new(wire);
        let (upstream_address, _upstream_server) = serve_upstream(upstream.clone()).await;
        let (_temp, _built, proxy_address, _proxy_server) =
            build_case(wire, upstream_address).await;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .pool_max_idle_per_host(0)
            .build()
            .unwrap();
        let response = client
            .post(format!("http://{}{}", proxy_address, wire.path()))
            .bearer_auth(CLIENT_KEY)
            .header("x-api-key", CLIENT_KEY)
            .json(&wire.request(false))
            .send()
            .await
            .expect("complete body request should reach proxy");
        assert_eq!(
            response.status(),
            reqwest::StatusCode::OK,
            "{}",
            wire.path()
        );
        let _ = response.bytes().await.unwrap();
        wait_for_upstream_hit(&upstream).await;
        let requests = upstream.routed_requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, "POST");
        assert_eq!(requests[0].path, wire.path());
        assert!(!requests[0].body.is_empty());
        assert!(upstream.unexpected_requests.lock().unwrap().is_empty());
    }
}
