//! Cancellation of a buffered bridge before its terminal upstream frame.
//!
//! The mounted handler waits for the real upstream body after selecting the
//! response. A middleware probe observes the handler's drop. The completion
//! control checks the native routed-request ledger and wire usage.

use super::{KEY, Server, Wire, serve};
use axum::{
    Json, Router,
    body::Body,
    extract::{Request, State},
    http::{Method, StatusCode, header},
    middleware::{Next, from_fn_with_state},
    response::{IntoResponse, Response},
};
use mw_core::{
    config::{ModelWardenConfig, ProviderConfig},
    types::ProviderFormat,
};
use mw_proxy::server::{RouterBuildResult, build_router_with_config_path_and_kill_switch};
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::sync::{Notify, RwLock};

const USAGE_MARKER: &str = "preprocessing-usage-marker";
const SESSION: &str = "preprocessing-cancel-session";
const PROMPT_TOKENS: u32 = 13;
const COMPLETION_TOKENS: u32 = 7;
const TOTAL_TOKENS: u32 = 20;

#[derive(Clone, Default)]
struct UsagePeer {
    catalog_gets: Arc<AtomicUsize>,
    hits: Arc<AtomicUsize>,
    inference_models: Arc<std::sync::Mutex<Vec<String>>>,
    ready: Arc<AtomicUsize>,
    completed: Arc<AtomicUsize>,
    drops: Arc<AtomicUsize>,
    release: Arc<Notify>,
}

struct UsageStream {
    peer: UsagePeer,
    phase: u8,
}

impl Drop for UsageStream {
    fn drop(&mut self) {
        self.peer.drops.fetch_add(1, Ordering::SeqCst);
    }
}

async fn usage_upstream(State(peer): State<UsagePeer>, request: Request) -> Response {
    if request.method() == Method::GET {
        peer.catalog_gets.fetch_add(1, Ordering::SeqCst);
        return Json(json!({
            "object":"list",
            "data":[{"id":"fixture-model","object":"model"}]
        }))
        .into_response();
    }
    assert_eq!(request.method(), Method::POST);
    let bytes = axum::body::to_bytes(request.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["model"], "fixture-model");
    peer.inference_models
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .push(
            body["model"]
                .as_str()
                .expect("preprocessing inference body must carry a model")
                .to_owned(),
        );
    peer.hits.fetch_add(1, Ordering::SeqCst);

    let stream = futures::stream::unfold(UsageStream { peer, phase: 0 }, |mut state| async move {
        match state.phase {
            0 => {
                // The forwarding layer validates one real SSE event
                // before returning upstream headers to the proxy. Emit a
                // nonterminal prefix first so the routed-request ledger
                // can commit; the real completion gate is in phase 1.
                state.phase = 1;
                Some((
                    Ok::<_, std::io::Error>(format!(
                        "data: {}\n\n",
                        json!({
                            "id":"preprocessing-usage",
                            "object":"chat.completion.chunk",
                            "model":"fixture-model",
                            "choices":[{"index":0,"delta":{"role":"assistant","content":USAGE_MARKER},"finish_reason":null}]
                        })
                    )),
                    state,
                ))
            }
            1 => {
                // Register the wait before publishing readiness. This
                // preserves the Notify permit even if the test releases
                // immediately after observing the actual body poll.
                let release_peer = state.peer.clone();
                let release = release_peer.release.notified();
                state.peer.ready.store(1, Ordering::SeqCst);
                release.await;
                state.phase = 2;
                state.peer.completed.store(1, Ordering::SeqCst);
                Some((
                    Ok::<_, std::io::Error>(format!(
                        "data: {}\n\ndata: [DONE]\n\n",
                        json!({
                            "id":"preprocessing-usage",
                            "object":"chat.completion.chunk",
                            "choices":[{"index":0,"delta":{},"finish_reason":"stop"}],
                            "usage":{"prompt_tokens":PROMPT_TOKENS,"completion_tokens":COMPLETION_TOKENS,"total_tokens":TOTAL_TOKENS}
                        })
                    )),
                    state,
                ))
            }
            _ => None,
        }
    });
    (
        [(header::CONTENT_TYPE, "text/event-stream")],
        Body::from_stream(stream),
    )
        .into_response()
}

#[derive(Clone, Default)]
struct HandlerProbe {
    started: Arc<AtomicUsize>,
    returned: Arc<AtomicUsize>,
    cancelled: Arc<AtomicUsize>,
}

struct HandlerLifetime {
    probe: HandlerProbe,
    returned: bool,
}

impl Drop for HandlerLifetime {
    fn drop(&mut self) {
        if !self.returned {
            self.probe.cancelled.fetch_add(1, Ordering::SeqCst);
        }
    }
}

async fn observe_proxy_request(
    State(probe): State<HandlerProbe>,
    request: Request,
    next: Next,
) -> Response {
    if request.uri().path() != Wire::Messages.path() {
        return next.run(request).await;
    }
    probe.started.fetch_add(1, Ordering::SeqCst);
    let mut lifetime = HandlerLifetime {
        probe: probe.clone(),
        returned: false,
    };
    let response = next.run(request).await;
    lifetime.returned = true;
    probe.returned.fetch_add(1, Ordering::SeqCst);
    response
}

struct Fixture {
    built: RouterBuildResult,
    peer: UsagePeer,
    probe: HandlerProbe,
    base: String,
    _upstream_task: Server,
    _proxy_task: Server,
    _temp: tempfile::TempDir,
}

async fn fixture() -> Fixture {
    fixture_with_model("fixture-model").await
}

async fn fixture_with_model(provider_model: &str) -> Fixture {
    let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let peer = UsagePeer::default();
    let (upstream_url, upstream_task) = serve(
        Router::new()
            .fallback(usage_upstream)
            .with_state(peer.clone()),
    )
    .await;

    let mut config = ModelWardenConfig::default_valid();
    config.api_key = KEY.into();
    config.heuristics_only = true;
    config.enabled = true;
    config.audit.log_dir = temp.path().join("audit").display().to_string();
    config.logging.folder = temp.path().join("logs").display().to_string();
    config.kill_switch.sentinel_path = temp.path().join("sentinel").display().to_string();
    config.route.insert(
        "cancel-route".into(),
        vec![ProviderConfig {
            name: "preprocessing-upstream".into(),
            endpoint: upstream_url.clone(),
            api_key: "fixture-upstream-key".into(),
            format: ProviderFormat::OpenAI,
            model: provider_model.into(),
            priority: 1,
            ..Default::default()
        }],
    );
    let path = temp.path().join("config.json");
    std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    let built = build_router_with_config_path_and_kill_switch(Arc::new(RwLock::new(config)), path);
    let probe = HandlerProbe::default();
    let proxy_router = built
        .router
        .clone()
        .layer(from_fn_with_state(probe.clone(), observe_proxy_request));
    let (base, proxy_task) = serve(proxy_router).await;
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

async fn wait_for_peer_ready(built: &RouterBuildResult, peer: &UsagePeer) {
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            let routed = built
                .observability_store
                .read()
                .await
                .request_traffic_snapshot(chrono::Utc::now().timestamp())
                .requests
                .iter()
                .any(|entry| entry.session_id.as_deref() == Some(SESSION));
            if peer.hits.load(Ordering::SeqCst) == 1
                && peer.ready.load(Ordering::SeqCst) == 1
                && routed
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("real inference POST must reach the finite usage provider");
}

async fn wait_for_peer_completed(peer: &UsagePeer) {
    tokio::time::timeout(Duration::from_secs(4), async {
        while peer.completed.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("finite upstream response must reach its terminal body");
}

async fn wait_for_peer_drop(peer: &UsagePeer) {
    tokio::time::timeout(Duration::from_secs(4), async {
        while peer.drops.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("finite upstream body must be released");
}

async fn wait_for_handler_cancel(probe: &HandlerProbe) {
    tokio::time::timeout(Duration::from_secs(4), async {
        while probe.cancelled.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("mounted proxy handler must drop after client disconnect");
}

async fn assert_routed_request(built: &RouterBuildResult) {
    let snapshot = built
        .observability_store
        .read()
        .await
        .request_traffic_snapshot(chrono::Utc::now().timestamp());
    assert_eq!(snapshot.requests.len(), 1, "exactly one selected request");
    let row = &snapshot.requests[0];
    assert_eq!(row.session_id.as_deref(), Some(SESSION));
    assert_eq!(row.provider, "preprocessing-upstream");
    assert_eq!(row.route, "cancel-route");
    assert_eq!(row.model, "fixture-model");
}

fn request(client: &reqwest::Client, base: &str, session: &str) -> reqwest::Request {
    client
        .post(format!("{base}{}", Wire::Messages.path()))
        .bearer_auth(KEY)
        .header("x-api-key", KEY)
        .header("x-modelwarden-session", session)
        .json(&Wire::Messages.request())
        .build()
        .unwrap()
}

async fn run_cancellation(fixture: &Fixture) {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();
    let request = request(&client, &fixture.base, SESSION);
    let response_task = tokio::spawn({
        let request_client = client.clone();
        async move { request_client.execute(request).await }
    });

    wait_for_peer_ready(&fixture.built, &fixture.peer).await;
    assert_eq!(fixture.probe.started.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.peer.completed.load(Ordering::SeqCst), 0);
    assert!(
        !response_task.is_finished(),
        "the buffered bridge waits for the upstream terminal before headers"
    );

    response_task.abort();
    assert!(response_task.await.unwrap_err().is_cancelled());
    drop(client);
    wait_for_handler_cancel(&fixture.probe).await;
    wait_for_peer_drop(&fixture.peer).await;
    assert_eq!(fixture.probe.returned.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.probe.cancelled.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.peer.completed.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.peer.hits.load(Ordering::SeqCst), 1);
    assert!(fixture.built.audit_store.is_empty());
    assert!(fixture.built.error_store.lock().unwrap().is_empty());
    assert_routed_request(&fixture.built).await;
}

#[tokio::test]
async fn buffered_preprocessing_cancel_drops_the_unfinished_upstream_body() {
    let fixture = fixture().await;
    run_cancellation(&fixture).await;
}

#[tokio::test]
async fn buffered_preprocessing_cancel_uses_effective_padded_override_identity() {
    let fixture = fixture_with_model("  fixture-model  ").await;
    run_cancellation(&fixture).await;
    let inference_models = fixture
        .peer
        .inference_models
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    assert_eq!(inference_models.len(), 1);
    assert_eq!(inference_models[0], "fixture-model");
}

#[tokio::test]
async fn buffered_preprocessing_completion_emits_terminal_wire_usage() {
    let fixture = fixture().await;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();
    let request = request(&client, &fixture.base, SESSION);
    let request_task = tokio::spawn({
        let request_client = client.clone();
        async move { request_client.execute(request).await }
    });

    wait_for_peer_ready(&fixture.built, &fixture.peer).await;
    fixture.peer.release.notify_one();
    let response = tokio::time::timeout(Duration::from_secs(4), request_task)
        .await
        .expect("normal buffered response must complete")
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.bytes().await.unwrap();
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains(USAGE_MARKER));
    let frames = text
        .lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .map(|payload| serde_json::from_str::<Value>(payload).expect("Messages SSE JSON"))
        .collect::<Vec<_>>();
    let terminal_usage = frames
        .iter()
        .filter(|frame| frame["type"] == "message_delta")
        .collect::<Vec<_>>();
    assert_eq!(terminal_usage.len(), 1, "one terminal usage frame");
    let usage = &terminal_usage[0]["usage"];
    assert_eq!(usage["input_tokens"], PROMPT_TOKENS);
    assert_eq!(usage["output_tokens"], COMPLETION_TOKENS);
    assert_eq!(
        usage["input_tokens"].as_u64().unwrap() + usage["output_tokens"].as_u64().unwrap(),
        u64::from(TOTAL_TOKENS)
    );
    assert_eq!(
        frames
            .iter()
            .filter(|frame| frame["type"] == "message_stop")
            .count(),
        1,
        "one terminal stop"
    );
    assert!(
        frames
            .iter()
            .all(|frame| frame["content_block"]["type"] != "tool_use")
    );
    wait_for_peer_completed(&fixture.peer).await;
    wait_for_peer_drop(&fixture.peer).await;
    assert_routed_request(&fixture.built).await;
    assert_eq!(fixture.probe.started.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.probe.returned.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.probe.cancelled.load(Ordering::SeqCst), 0);
    assert!(fixture.built.audit_store.is_empty());
    assert!(fixture.built.error_store.lock().unwrap().is_empty());
    assert_eq!(fixture.peer.hits.load(Ordering::SeqCst), 1);
    drop(client);
}
