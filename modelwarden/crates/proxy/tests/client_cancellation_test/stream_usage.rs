//! Native stream cancellation and terminal usage on the wire.
//!
//! The loopback Ollama fixture gates the terminal after emitting visible
//! text. The mounted body probe records downstream EOF or cancellation, and
//! the native traffic ledger records the selected response.

use super::{KEY, Server, Wire, serve};
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{Request, State},
    http::{Method, StatusCode, header},
    middleware::{Next, from_fn_with_state},
    response::{IntoResponse, Response},
};
use futures::Stream;
use mw_core::{
    config::{ModelWardenConfig, ProviderConfig},
    types::ProviderFormat,
};
use mw_proxy::server::{RouterBuildResult, build_router_with_config_path_and_kill_switch};
use serde_json::{Value, json};
use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::sync::{Notify, RwLock};

const SESSION: &str = "stream-usage-cancel-session";
const USAGE_MARKER: &str = "stream-usage-marker";
const PROVIDER: &str = "stream-usage-upstream";
const PROMPT_TOKENS: u64 = 13;
const COMPLETION_TOKENS: u64 = 7;
const TOTAL_TOKENS: u64 = 20;

#[derive(Clone, Default)]
struct Peer {
    catalog_requests: Arc<AtomicUsize>,
    inference_posts: Arc<AtomicUsize>,
    prefix_sent: Arc<AtomicUsize>,
    completed: Arc<AtomicUsize>,
    drops: Arc<AtomicUsize>,
    ready_notify: Arc<Notify>,
    completed_notify: Arc<Notify>,
    drops_notify: Arc<Notify>,
    release: Arc<Notify>,
}

struct UpstreamStream {
    peer: Peer,
    phase: u8,
}

impl Drop for UpstreamStream {
    fn drop(&mut self) {
        self.peer.drops.fetch_add(1, Ordering::SeqCst);
        self.peer.drops_notify.notify_waiters();
    }
}

async fn upstream(State(peer): State<Peer>, request: Request) -> Response {
    if request.method() == Method::GET
        || (request.method() == Method::POST && request.uri().path() == "/api/show")
    {
        peer.catalog_requests.fetch_add(1, Ordering::SeqCst);
        return if request.uri().path() == "/api/show" {
            Json(json!({"model_info":{"llama.context_length":32768}})).into_response()
        } else {
            Json(json!({
                "models":[{"name":"fixture-model"}],
                "object":"list",
                "data":[{"id":"fixture-model","object":"model"}]
            }))
            .into_response()
        };
    }

    assert_eq!(request.method(), Method::POST);
    assert_eq!(request.uri().path(), "/api/chat");
    let bytes = axum::body::to_bytes(request.into_body(), 1024 * 1024)
        .await
        .expect("read native stream request");
    let body: Value = serde_json::from_slice(&bytes).expect("native stream request JSON");
    assert_eq!(body["stream"], true);
    peer.inference_posts.fetch_add(1, Ordering::SeqCst);

    let stream =
        futures::stream::unfold(UpstreamStream { peer, phase: 0 }, |mut state| async move {
            match state.phase {
                0 => {
                    state.phase = 1;
                    state.peer.prefix_sent.store(1, Ordering::SeqCst);
                    state.peer.ready_notify.notify_waiters();
                    Some((
                        Ok::<_, std::io::Error>(Bytes::from(format!(
                            "{}\n",
                            json!({
                                "model":"fixture-model",
                                "message":{"role":"assistant","content":USAGE_MARKER},
                                "done":false
                            })
                        ))),
                        state,
                    ))
                }
                1 => {
                    // Register before publishing readiness so a release
                    // observed immediately after the barrier cannot be lost.
                    let release = state.peer.release.notified();
                    state.peer.ready_notify.notify_waiters();
                    release.await;
                    state.phase = 2;
                    state.peer.completed.store(1, Ordering::SeqCst);
                    state.peer.completed_notify.notify_waiters();
                    Some((
                        Ok::<_, std::io::Error>(Bytes::from(format!(
                            "{}\n",
                            json!({
                                "model":"fixture-model",
                                "message":{"role":"assistant","content":""},
                                "done":true,
                                "prompt_eval_count":PROMPT_TOKENS,
                                "eval_count":COMPLETION_TOKENS
                            })
                        ))),
                        state,
                    ))
                }
                _ => None,
            }
        });
    (
        [(header::CONTENT_TYPE, "application/x-ndjson")],
        Body::from_stream(stream),
    )
        .into_response()
}

#[derive(Clone, Default)]
struct BodyProbe {
    started: Arc<AtomicUsize>,
    returned: Arc<AtomicUsize>,
    cancelled: Arc<AtomicUsize>,
    started_notify: Arc<Notify>,
    returned_notify: Arc<Notify>,
    cancelled_notify: Arc<Notify>,
}

struct BodyLifetime {
    inner: Option<axum::body::BodyDataStream>,
    probe: BodyProbe,
    completed: bool,
}

impl Stream for BodyLifetime {
    type Item = Result<Bytes, axum::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.probe.started.fetch_add(1, Ordering::SeqCst) == 0 {
            self.probe.started_notify.notify_waiters();
        }
        match Pin::new(self.inner.as_mut().expect("body stream remains owned")).poll_next(cx) {
            Poll::Ready(None) => {
                self.completed = true;
                self.probe.returned.fetch_add(1, Ordering::SeqCst);
                self.probe.returned_notify.notify_waiters();
                Poll::Ready(None)
            }
            other => other,
        }
    }
}

impl Drop for BodyLifetime {
    fn drop(&mut self) {
        let inner = self.inner.take();
        drop(inner);
        if !self.completed {
            self.probe.cancelled.fetch_add(1, Ordering::SeqCst);
            self.probe.cancelled_notify.notify_waiters();
        }
    }
}

async fn observe_stream_body(
    State(probe): State<BodyProbe>,
    request: Request,
    next: Next,
) -> Response {
    if request.uri().path() != Wire::Chat.path() {
        return next.run(request).await;
    }
    let response = next.run(request).await;
    let (parts, body) = response.into_parts();
    let stream = BodyLifetime {
        inner: Some(body.into_data_stream()),
        probe,
        completed: false,
    };
    Response::from_parts(parts, Body::from_stream(stream))
}

struct Fixture {
    built: RouterBuildResult,
    peer: Peer,
    probe: BodyProbe,
    base: String,
    _upstream_task: Server,
    _proxy_task: Server,
    _temp: tempfile::TempDir,
}

async fn fixture() -> Fixture {
    let temp =
        mw_core::sensitive_file::private_test_tempdir().expect("stream usage fixture TempDir");
    let peer = Peer::default();
    let (upstream_base, upstream_task) =
        serve(Router::new().fallback(upstream).with_state(peer.clone())).await;

    let mut config = ModelWardenConfig::default_valid();
    config.api_key = KEY.into();
    config.enabled = true;
    config.heuristics_only = true;
    config.audit.log_dir = temp.path().join("audit").display().to_string();
    config.logging.folder = temp.path().join("logs").display().to_string();
    config.kill_switch.sentinel_path = temp.path().join("sentinel").display().to_string();
    config.route.insert(
        "cancel-route".into(),
        vec![ProviderConfig {
            name: PROVIDER.into(),
            endpoint: format!("{upstream_base}/api/chat"),
            api_key: "fixture-native-key".into(),
            format: ProviderFormat::Ollama,
            model: "fixture-model".into(),
            priority: 1,
            ..Default::default()
        }],
    );
    let path = temp.path().join("config.json");
    mw_core::sensitive_file::write_sensitive_file_sync(
        &path,
        &serde_json::to_vec(&config).expect("serialize fixture config"),
    )
    .expect("write fixture config");

    let built = build_router_with_config_path_and_kill_switch(Arc::new(RwLock::new(config)), path);
    let probe = BodyProbe::default();
    let router = built
        .router
        .clone()
        .layer(from_fn_with_state(probe.clone(), observe_stream_body));
    let (base, proxy_task) = serve(router).await;
    Fixture {
        built,
        peer,
        probe,
        base,
        _upstream_task: upstream_task,
        _proxy_task: proxy_task,
        _temp: temp,
    }
}

async fn wait_for(counter: &AtomicUsize, notify: &Notify, expected: usize, message: &'static str) {
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            if counter.load(Ordering::SeqCst) >= expected {
                return;
            }
            let notified = notify.notified();
            if counter.load(Ordering::SeqCst) >= expected {
                return;
            }
            notified.await;
        }
    })
    .await
    .expect(message);
}

async fn wait_for_routed_request(fixture: &Fixture) {
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            let routed = fixture
                .built
                .observability_store
                .read()
                .await
                .request_traffic_snapshot(chrono::Utc::now().timestamp())
                .requests
                .iter()
                .any(|entry| entry.session_id.as_deref() == Some(SESSION));
            if routed && fixture.peer.inference_posts.load(Ordering::SeqCst) == 1 {
                return;
            }
            // The routed-request write and provider prefix are independent
            // observations. Either readiness Notify may fire before the
            // ledger writer commits, so re-poll the actual ledger predicate
            // instead of depending on a notification that can be missed.
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("native stream must commit its routed request before terminal release");
}

fn request(client: &reqwest::Client, base: &str) -> reqwest::Request {
    client
        .post(format!("{base}{}", Wire::Chat.path()))
        .bearer_auth(KEY)
        .header("x-api-key", KEY)
        .header("x-modelwarden-session", SESSION)
        .json(&Wire::Chat.request())
        .build()
        .expect("build stream usage request")
}

async fn assert_native_observations(fixture: &Fixture) {
    let snapshot = fixture
        .built
        .observability_store
        .read()
        .await
        .request_traffic_snapshot(chrono::Utc::now().timestamp());
    assert_eq!(snapshot.requests.len(), 1, "one selected upstream response");
    let row = &snapshot.requests[0];
    assert_eq!(row.session_id.as_deref(), Some(SESSION));
    assert_eq!(row.provider, PROVIDER);
    assert_eq!(row.route, "cancel-route");
    assert_eq!(row.model, "fixture-model");
    assert!(
        fixture.built.audit_store.is_empty(),
        "transparent bypass must not audit"
    );
    assert!(
        fixture.built.error_store.lock().unwrap().is_empty(),
        "normal streaming and client close must not report an error"
    );
}

#[tokio::test]
async fn native_stream_cancel_drops_the_body_waiting_for_the_terminal() {
    let fixture = fixture().await;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .pool_max_idle_per_host(0)
        .build()
        .expect("build stream usage client");
    let task = tokio::spawn({
        let request_client = client.clone();
        let request = request(&request_client, &fixture.base);
        async move {
            let response = request_client
                .execute(request)
                .await
                .expect("stream response");
            let status = response.status();
            let body = response.bytes().await.expect("stream response body");
            (status, body)
        }
    });

    wait_for_routed_request(&fixture).await;
    wait_for(
        &fixture.peer.prefix_sent,
        &fixture.peer.ready_notify,
        1,
        "native upstream must emit its initial text frame",
    )
    .await;
    wait_for(
        &fixture.probe.started,
        &fixture.probe.started_notify,
        1,
        "mounted response body must be polled before terminal release",
    )
    .await;

    assert_eq!(fixture.peer.completed.load(Ordering::SeqCst), 0);
    assert!(
        !task.is_finished(),
        "the client body is still waiting for the upstream terminal"
    );

    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    drop(client);
    wait_for(
        &fixture.probe.cancelled,
        &fixture.probe.cancelled_notify,
        1,
        "downstream body owner must drop after client cancellation",
    )
    .await;
    wait_for(
        &fixture.peer.drops,
        &fixture.peer.drops_notify,
        1,
        "native upstream body must be released after downstream cancellation",
    )
    .await;
    assert_native_observations(&fixture).await;
    assert_eq!(fixture.peer.completed.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.peer.inference_posts.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.probe.returned.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.probe.cancelled.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn native_stream_completion_emits_one_terminal_usage_frame() {
    let fixture = fixture().await;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .pool_max_idle_per_host(0)
        .build()
        .expect("build stream usage completion client");
    let request = request(&client, &fixture.base);
    let response_task = tokio::spawn(async move {
        let response = client
            .execute(request)
            .await
            .expect("stream completion response");
        let status = response.status();
        let body = response.bytes().await.expect("stream completion body");
        (status, body)
    });

    wait_for_routed_request(&fixture).await;
    wait_for(
        &fixture.probe.started,
        &fixture.probe.started_notify,
        1,
        "normal native response body must be polled",
    )
    .await;
    fixture.peer.release.notify_one();
    wait_for(
        &fixture.peer.completed,
        &fixture.peer.completed_notify,
        1,
        "normal native upstream must produce its terminal usage frame",
    )
    .await;
    let (status, body) = tokio::time::timeout(Duration::from_secs(4), response_task)
        .await
        .expect("normal native stream must complete")
        .expect("normal native stream task");
    assert_eq!(status, StatusCode::OK);
    let body_text = String::from_utf8_lossy(&body);
    assert!(body_text.contains(USAGE_MARKER));
    let frames = body_text
        .lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .filter(|payload| *payload != "[DONE]")
        .map(|payload| serde_json::from_str::<Value>(payload).expect("Chat SSE JSON"))
        .collect::<Vec<_>>();
    let usage_frames = frames
        .iter()
        .filter(|frame| frame["usage"].is_object())
        .collect::<Vec<_>>();
    assert_eq!(usage_frames.len(), 1, "one wire usage frame");
    assert_eq!(usage_frames[0]["choices"][0]["finish_reason"], "stop");
    assert_eq!(
        frames
            .iter()
            .filter(|frame| frame["choices"][0]["finish_reason"] == "stop")
            .count(),
        1,
        "one terminal finish reason"
    );
    assert_eq!(usage_frames[0]["usage"]["prompt_tokens"], PROMPT_TOKENS);
    assert_eq!(
        usage_frames[0]["usage"]["completion_tokens"],
        COMPLETION_TOKENS
    );
    assert_eq!(usage_frames[0]["usage"]["total_tokens"], TOTAL_TOKENS);
    assert_eq!(
        body_text
            .lines()
            .filter(|line| *line == "data: [DONE]")
            .count(),
        1
    );
    assert!(
        frames
            .iter()
            .all(|frame| frame["choices"][0]["delta"]["tool_calls"].is_null())
    );
    wait_for(
        &fixture.probe.returned,
        &fixture.probe.returned_notify,
        1,
        "normal native response body must finish",
    )
    .await;
    wait_for(
        &fixture.peer.drops,
        &fixture.peer.drops_notify,
        1,
        "normal native upstream body must be released",
    )
    .await;

    assert_native_observations(&fixture).await;
    assert_eq!(fixture.peer.inference_posts.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.probe.returned.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.probe.cancelled.load(Ordering::SeqCst), 0);
}
