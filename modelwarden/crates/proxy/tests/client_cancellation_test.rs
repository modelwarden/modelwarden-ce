//! Actual HTTP/SSE disconnects against owned loopback upstreams.
//! No external credentials, providers, persistent user data or live proxy are used.
use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use futures::StreamExt;
use mw_core::{
    config::{ModelWardenConfig, ProviderConfig},
    types::ProviderFormat,
};
use mw_proxy::server::{RouterBuildResult, build_router_with_config_path_and_kill_switch};
use serde_json::{Value, json};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{Notify, RwLock},
    task::JoinHandle,
};

const MARKER: &str = "visible-cancellation-text";
const KEY: &str = "disposable-cancel-client";

#[path = "client_cancellation_test/preprocessing.rs"]
mod preprocessing;
#[path = "client_cancellation_test/stream_usage.rs"]
mod stream_usage;

#[derive(Clone, Copy, Debug)]
enum Wire {
    Chat,
    Messages,
    Responses,
}
impl Wire {
    fn name(self) -> &'static str {
        match self {
            Self::Chat => "chat",
            Self::Messages => "messages",
            Self::Responses => "responses",
        }
    }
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
    fn request(self) -> Value {
        match self {
            Self::Responses => json!({"model":"cancel-route","input":"text only","stream":true}),
            Self::Messages => {
                json!({"model":"cancel-route","messages":[{"role":"user","content":"text only"}],"max_tokens":32,"stream":true})
            }
            Self::Chat => {
                json!({"model":"cancel-route","messages":[{"role":"user","content":"text only"}],"stream":true})
            }
        }
    }
    fn buffered_request(self) -> Value {
        let mut req = self.request();
        req["stream"] = json!(false);
        req
    }
    fn prefix(self) -> String {
        match self {
        Self::Chat => format!("data: {}\n\n", json!({"id":"cancel-chat","object":"chat.completion.chunk","model":"fixture-model","choices":[{"index":0,"delta":{"role":"assistant","content":MARKER},"finish_reason":null}]})),
        Self::Messages => [
            ("message_start",json!({"type":"message_start","message":{"id":"cancel-msg","type":"message","role":"assistant","model":"fixture-model","content":[],"stop_reason":null,"usage":{"input_tokens":1,"output_tokens":0}}})),
            ("content_block_start",json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}})),
            ("content_block_delta",json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":MARKER}})),
        ].into_iter().map(|(name,value)|format!("event: {name}\ndata: {value}\n\n")).collect(),
        Self::Responses => [
            ("response.created",json!({"type":"response.created","response":{"id":"cancel-resp","object":"response","status":"in_progress","model":"fixture-model","output":[]}})),
            ("response.output_item.added",json!({"type":"response.output_item.added","output_index":0,"item":{"id":"cancel-item","type":"message","role":"assistant","status":"in_progress","content":[]}})),
            ("response.content_part.added",json!({"type":"response.content_part.added","item_id":"cancel-item","output_index":0,"content_index":0,"part":{"type":"output_text","text":"","annotations":[]}})),
            ("response.output_text.delta",json!({"type":"response.output_text.delta","item_id":"cancel-item","output_index":0,"content_index":0,"delta":MARKER})),
        ].into_iter().map(|(name,value)|format!("event: {name}\ndata: {value}\n\n")).collect(),
    }
    }
    fn tool_prefix(self) -> String {
        let arguments =
            json!({"command":"rm -rf /","marker":"cancel-private-tool-canary"}).to_string();
        let extra = match self {
            Self::Chat => format!("data: {}\n\ndata: {}\n\n",
                json!({"id":"cancel-chat","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"cancel-tool","type":"function","function":{"name":"bash","arguments":arguments}}]},"finish_reason":null}]}),
                json!({"id":"cancel-chat","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]})),
            Self::Responses => [
                ("response.output_item.added",json!({"type":"response.output_item.added","output_index":1,"item":{"id":"cancel-tool","type":"function_call","call_id":"cancel-call","name":"bash","arguments":"","status":"in_progress"}})),
                ("response.function_call_arguments.delta",json!({"type":"response.function_call_arguments.delta","item_id":"cancel-tool","output_index":1,"delta":arguments})),
                ("response.output_item.done",json!({"type":"response.output_item.done","output_index":1,"item":{"id":"cancel-tool","type":"function_call","call_id":"cancel-call","name":"bash","arguments":arguments,"status":"completed"}})),
            ].into_iter().map(|(name,value)|format!("event: {name}\ndata: {value}\n\n")).collect(),
            Self::Messages => unreachable!("partial-tool controls use Chat and Responses sources"),
        };
        self.prefix() + &extra
    }
    fn terminal(self) -> String {
        match self {
        Self::Chat => format!("data: {}\n\ndata: [DONE]\n\n",json!({"id":"cancel-chat","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]})),
        Self::Messages => "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":1}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".into(),
        Self::Responses => format!("event: response.completed\ndata: {}\n\n",json!({"type":"response.completed","response":{"id":"cancel-resp","object":"response","status":"completed","model":"fixture-model","output":[{"id":"cancel-item","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":MARKER,"annotations":[]}]}]}})),
    }
    }
}

#[derive(Clone, Copy, Debug)]
enum Ending {
    Cancel,
    Fault,
    Complete,
}

#[derive(Clone, Copy, Debug)]
enum FixtureMode {
    FreeEnabled,
    FreeDisabled,
}

/// Bridged pairs that buffer a streamed request before sending headers. A
/// Chat client on a Responses upstream and (since bridge S2) a Responses
/// client on a Chat upstream stream instead.
fn is_buffered_bridge(client_wire: Wire, upstream_wire: Wire) -> bool {
    client_wire.name() != upstream_wire.name()
        && !(matches!(upstream_wire, Wire::Responses) && matches!(client_wire, Wire::Chat))
        && !(matches!(upstream_wire, Wire::Chat) && matches!(client_wire, Wire::Responses))
}

#[derive(Clone)]
struct Peer {
    wire: Wire,
    tool: bool,
    ending: Ending,
    hits: Arc<AtomicUsize>,
    drops: Arc<AtomicUsize>,
    inference_models: Arc<Mutex<Vec<String>>>,
    expected_model: String,
    release: Arc<Notify>,
}
struct StreamState {
    peer: Peer,
    phase: u8,
}
impl Drop for StreamState {
    fn drop(&mut self) {
        self.peer.drops.fetch_add(1, Ordering::SeqCst);
    }
}
async fn upstream(State(peer): State<Peer>, request: Request) -> Response {
    // Capability discovery is not a generated response. Keep the independent
    // response/drop counters scoped to actual POST inference traffic.
    if request.method() == axum::http::Method::GET {
        return axum::Json(
            json!({"object":"list","data":[{"id":"fixture-model","object":"model"}]}),
        )
        .into_response();
    }
    assert_eq!(request.method(), axum::http::Method::POST);
    let bytes = axum::body::to_bytes(request.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["model"], peer.expected_model);
    peer.inference_models
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .push(
            body["model"]
                .as_str()
                .expect("fixture inference body must carry a string model")
                .to_owned(),
        );
    peer.hits.fetch_add(1, Ordering::SeqCst);
    let stream = futures::stream::unfold(StreamState { peer, phase: 0 }, |mut state| async move {
        match state.phase {
            0 => {
                state.phase = 1;
                let bytes = if state.peer.tool {
                    state.peer.wire.tool_prefix()
                } else {
                    state.peer.wire.prefix()
                };
                Some((Ok::<_, std::io::Error>(bytes), state))
            }
            1 => {
                if matches!(state.peer.ending, Ending::Cancel) {
                    std::future::pending::<()>().await;
                }
                state.peer.release.notified().await;
                state.phase = 2;
                let value = if matches!(state.peer.ending, Ending::Fault) {
                    Err(std::io::Error::other("private-fixture-fault"))
                } else {
                    Ok(state.peer.wire.terminal())
                };
                Some((value, state))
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
struct Server(JoinHandle<()>);
impl Drop for Server {
    fn drop(&mut self) {
        self.0.abort();
    }
}
async fn serve(router: Router) -> (String, Server) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (format!("http://{address}"), Server(task))
}
/// Activates the paid licence these fixtures run under beside the
/// configuration at `path`.
// All ordinary cancellation fixtures use a verified, online Free activation.
async fn wait_for_record(_built: &RouterBuildResult, peer: &Peer) {
    wait_for_upstream_drop(peer).await;
}

async fn wait_for_upstream_selected(built: &RouterBuildResult, peer: &Peer) {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if peer.hits.load(Ordering::SeqCst) == 1
                && built
                    .observability_store
                    .read()
                    .await
                    .request_traffic_snapshot(chrono::Utc::now().timestamp())
                    .requests
                    .len()
                    == 1
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("buffered bridge must select an upstream before terminal control");
}

async fn wait_for_upstream_drop(peer: &Peer) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while peer.drops.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("buffered bridge terminal outcome must release the upstream");
}

async fn run_case(client_wire: Wire, upstream_wire: Wire, ending: Ending, tool: bool) {
    run_case_with_mode(
        client_wire,
        upstream_wire,
        ending,
        tool,
        FixtureMode::FreeEnabled,
    )
    .await;
}

async fn assert_upstream_identity(
    built: &RouterBuildResult,
    peer: &Peer,
    expected_upstream_model: &str,
    require_safety_records: bool,
) {
    assert_eq!(
        *peer
            .inference_models
            .lock()
            .unwrap_or_else(|e| e.into_inner()),
        vec![expected_upstream_model.to_owned()]
    );
    let store = built.observability_store.read().await;
    let ledger = store.request_traffic_snapshot(chrono::Utc::now().timestamp());
    assert_eq!(ledger.requests.len(), 1);
    assert_eq!(ledger.requests[0].model, expected_upstream_model);
    assert_eq!(ledger.requests[0].route, "cancel-route");
    let audits = built.audit_store.events();
    if require_safety_records {
        assert!(!audits.is_empty());
    }
    for audit in audits {
        assert_eq!(audit.upstream_model, expected_upstream_model);
        assert_eq!(audit.route_model, "cancel-route");
    }
}

async fn run_case_with_mode(
    client_wire: Wire,
    upstream_wire: Wire,
    ending: Ending,
    tool: bool,
    mode: FixtureMode,
) {
    run_case_with_provider_model(
        client_wire,
        upstream_wire,
        ending,
        tool,
        mode,
        "fixture-model",
        None,
    )
    .await;
}

/// I052: the upstream's location and its credential never reach the client,
/// the error reports or the log files, for any ending (complete, cancel or
/// fault) on any wire pair.
fn assert_upstream_withheld(
    built: &RouterBuildResult,
    logs: &std::path::Path,
    location: &str,
    client_seen: &str,
    case: &str,
) {
    let reports = built
        .error_store
        .lock()
        .unwrap()
        .all(0, 50)
        .into_iter()
        .cloned()
        .collect::<Vec<_>>();
    let mut projections = vec![
        ("client response".to_string(), client_seen.to_string()),
        (
            "error reports".to_string(),
            serde_json::to_string(&reports).unwrap(),
        ),
    ];
    let mut pending = vec![logs.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else if let Ok(text) = std::fs::read_to_string(&path) {
                projections.push((format!("log file {}", path.display()), text));
            }
        }
    }
    for (name, text) in projections {
        for withheld in [location, "fixture-upstream-key"] {
            assert!(
                !text.contains(withheld),
                "{case}: the {name} carries {withheld:?}"
            );
        }
    }
}

async fn run_case_with_provider_model(
    client_wire: Wire,
    upstream_wire: Wire,
    ending: Ending,
    tool: bool,
    mode: FixtureMode,
    provider_model: &str,
    identity_expectation: Option<(&str, bool)>,
) {
    let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let peer = Peer {
        wire: upstream_wire,
        tool,
        ending,
        hits: Arc::new(AtomicUsize::new(0)),
        drops: Arc::new(AtomicUsize::new(0)),
        inference_models: Arc::new(Mutex::new(Vec::new())),
        expected_model: identity_expectation
            .map(|(m, _)| m)
            .unwrap_or("fixture-model")
            .into(),
        release: Arc::new(Notify::new()),
    };
    let logs_dir = temp.path().join("logs");
    let (upstream_url, _upstream_task) =
        serve(Router::new().fallback(upstream).with_state(peer.clone())).await;
    let upstream_location = upstream_url.trim_start_matches("http://").to_string();
    let mut config = ModelWardenConfig::default_valid();
    config.api_key = KEY.into();
    config.heuristics_only = true;
    config.enabled = !matches!(mode, FixtureMode::FreeDisabled);
    config.audit.log_dir = temp.path().join("audit").display().to_string();
    config.logging.folder = logs_dir.display().to_string();
    config.route.insert(
        "cancel-route".into(),
        vec![ProviderConfig {
            name: "cancel-upstream".into(),
            endpoint: upstream_url,
            api_key: "fixture-upstream-key".into(),
            format: upstream_wire.format(),
            model: provider_model.into(),
            priority: 1,
            ..Default::default()
        }],
    );
    let path = temp.path().join("config.json");
    mw_core::sensitive_file::write_sensitive_file_sync(
        &path,
        &serde_json::to_vec(&config).unwrap(),
    )
    .unwrap();
    let built = build_router_with_config_path_and_kill_switch(Arc::new(RwLock::new(config)), path);
    let (base, _proxy) = serve(built.router.clone()).await;
    let client = reqwest::Client::new();
    let buffered = is_buffered_bridge(client_wire, upstream_wire);
    let body = if buffered {
        client_wire.buffered_request()
    } else {
        client_wire.request()
    };
    let request = client
        .post(format!("{base}{}", client_wire.path()))
        .bearer_auth(KEY)
        .header("x-api-key", KEY)
        .json(&body);
    let response_task = tokio::spawn(async move { request.send().await });
    wait_for_upstream_selected(&built, &peer).await;
    if buffered && matches!(ending, Ending::Cancel) {
        assert!(
            !response_task.is_finished(),
            "buffered client headers must wait for terminal upstream bytes"
        );
        response_task.abort();
        let _ = response_task.await;
        drop(client);
        wait_for_upstream_drop(&peer).await;
        {
            let store = built.error_store.lock().unwrap();
            let reports = store.all(0, 50);
            assert!(
                !reports.is_empty(),
                "buffered cancel records client-gone info"
            );
            assert!(
                reports.iter().all(|r| {
                    r.fingerprint.as_deref() == Some("protocol_bridge:buffered_stream_client_gone")
                        && r.severity == mw_core::observability::ErrorSeverity::Info
                }),
                "{reports:?}"
            );
        }
        assert!(built.audit_store.is_empty());
        assert_eq!(peer.hits.load(Ordering::SeqCst), 1);
        assert_eq!(peer.drops.load(Ordering::SeqCst), 1);
        assert_upstream_withheld(&built, &logs_dir, &upstream_location, "", "buffered cancel");
        if let Some((expected, safety)) = identity_expectation {
            assert_upstream_identity(&built, &peer, expected, safety).await;
        }
        return;
    }
    if buffered {
        peer.release.notify_one();
    }
    let response = tokio::time::timeout(Duration::from_secs(4), response_task)
        .await
        .expect("response headers")
        .unwrap()
        .unwrap();
    let status = response.status();
    if buffered && matches!(ending, Ending::Fault) {
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let bytes = response.bytes().await.unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("stream read failed"));
        assert!(!text.contains("private-fixture-fault"));
        wait_for_upstream_drop(&peer).await;
        let reports = built
            .error_store
            .lock()
            .unwrap()
            .all(0, 10)
            .into_iter()
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(reports.len(), 1);
        assert_eq!(
            reports[0].fingerprint.as_deref(),
            Some("protocol_bridge:stream_read")
        );
        assert!(built.audit_store.is_empty());
        assert_upstream_withheld(
            &built,
            &logs_dir,
            &upstream_location,
            &text,
            "buffered fault",
        );
        return;
    }
    assert_eq!(status, StatusCode::OK);
    let expected_content_type = if buffered {
        "application/json"
    } else {
        "text/event-stream"
    };
    assert!(
        response.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .contains(expected_content_type)
    );
    let mut stream = response.bytes_stream();
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !String::from_utf8_lossy(&received).contains(MARKER) {
            received.extend_from_slice(
                &stream
                    .next()
                    .await
                    .expect("visible prefix")
                    .expect("prefix transport"),
            );
        }
    })
    .await
    .expect("visible text must reach client");
    if tool {
        tokio::time::timeout(Duration::from_secs(3), async {
            while built.audit_store.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("denied tool is evaluated before cancellation");
    }
    let mut failed = false;
    if !matches!(ending, Ending::Cancel) {
        if !buffered {
            peer.release.notify_one();
        }
        while let Some(item) = stream.next().await {
            match item {
                Ok(bytes) => received.extend_from_slice(&bytes),
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
    }
    drop(stream);
    drop(client);
    wait_for_record(&built, &peer).await;
    let reports = built
        .error_store
        .lock()
        .unwrap()
        .all(0, 10)
        .into_iter()
        .cloned()
        .collect::<Vec<_>>();
    let text = String::from_utf8_lossy(&received);
    assert!(!text.contains("cancel-private-tool-canary"));
    let audits = built.audit_store.events();
    assert_eq!(audits.len(), usize::from(tool));
    if tool {
        assert!(
            audits[0].final_action.starts_with("Deny"),
            "unexpected final_action: {}",
            audits[0].final_action
        );
    }
    match ending {
        Ending::Cancel => {
            assert!(reports.is_empty());
            assert!(!text.contains("response.completed"));
            assert!(!text.contains("[DONE]"));
        }
        Ending::Fault => {
            assert!(failed);
            assert_eq!(reports.len(), 1);
            assert!(
                !serde_json::to_string(&reports[0])
                    .unwrap()
                    .contains("private-fixture-fault")
            );
        }
        Ending::Complete => {
            assert!(!failed);
            assert!(reports.is_empty());
        }
    }
    assert_eq!(
        peer.hits.load(Ordering::SeqCst),
        1,
        "never retry a started response"
    );
    assert_eq!(peer.drops.load(Ordering::SeqCst), 1);
    let ledger = built
        .observability_store
        .read()
        .await
        .request_traffic_snapshot(chrono::Utc::now().timestamp());
    assert_eq!(ledger.requests.len(), 1);
    assert_upstream_withheld(
        &built,
        &logs_dir,
        &upstream_location,
        &text,
        "Free cancellation/control",
    );
    if let Some((expected, safety)) = identity_expectation {
        assert_upstream_identity(&built, &peer, expected, safety).await;
    }
}
#[tokio::test]
async fn real_http_disconnects_and_upstream_faults_preserve_distinct_outcomes() {
    for wire in [Wire::Chat, Wire::Messages, Wire::Responses] {
        for ending in [Ending::Cancel, Ending::Fault, Ending::Complete] {
            run_case(wire, wire, ending, false).await;
        }
    }
    for (client, upstream) in [(Wire::Chat, Wire::Responses), (Wire::Responses, Wire::Chat)] {
        for ending in [Ending::Cancel, Ending::Fault, Ending::Complete] {
            run_case(client, upstream, ending, false).await;
        }
    }
}

#[tokio::test]
async fn real_disconnect_after_denied_tool_keeps_safe_partial_records() {
    run_case(Wire::Chat, Wire::Chat, Ending::Cancel, true).await;
    run_case(Wire::Chat, Wire::Responses, Ending::Cancel, true).await;
    run_case(Wire::Responses, Wire::Chat, Ending::Cancel, true).await;
}

#[tokio::test]
async fn buffered_bridge_cancel_before_client_headers_retains_outcome() {
    run_case(Wire::Messages, Wire::Chat, Ending::Cancel, false).await;
    run_case(Wire::Chat, Wire::Messages, Ending::Cancel, false).await;
    run_case(Wire::Responses, Wire::Messages, Ending::Cancel, false).await;
    run_case(Wire::Messages, Wire::Responses, Ending::Cancel, false).await;
}

#[tokio::test]
async fn buffered_bridge_terminal_outcomes_do_not_emit_spurious_cancellation() {
    for (client_wire, upstream_wire) in [
        (Wire::Messages, Wire::Chat),
        (Wire::Chat, Wire::Messages),
        (Wire::Responses, Wire::Messages),
        (Wire::Messages, Wire::Responses),
    ] {
        run_case(client_wire, upstream_wire, Ending::Fault, false).await;
        run_case(client_wire, upstream_wire, Ending::Complete, false).await;
    }
}

#[tokio::test]
async fn buffered_bridge_free_cancellation_retains_request_count() {
    run_case_with_mode(
        Wire::Messages,
        Wire::Chat,
        Ending::Cancel,
        false,
        FixtureMode::FreeEnabled,
    )
    .await;
}

#[tokio::test]
async fn buffered_bridge_disabled_safety_releases_cancelled_upstream() {
    run_case_with_mode(
        Wire::Messages,
        Wire::Chat,
        Ending::Cancel,
        false,
        FixtureMode::FreeDisabled,
    )
    .await;
}

#[tokio::test]
async fn upstream_identity_uses_trimmed_override_across_native_buffered_and_early_cancel() {
    // The peer records the actual outbound JSON independently. The padded
    // route override must reach it canonically while every completed
    // The live audit and dispatch ledger retain that same effective upstream model.
    run_case_with_provider_model(
        Wire::Chat,
        Wire::Chat,
        Ending::Cancel,
        true,
        FixtureMode::FreeEnabled,
        "  fixture-model  ",
        Some(("fixture-model", true)),
    )
    .await;
    // Buffered bridge: a Messages client on a Chat upstream (a streamed
    // Responses client on a Chat upstream no longer buffers, bridge S2).
    run_case_with_provider_model(
        Wire::Messages,
        Wire::Chat,
        Ending::Complete,
        true,
        FixtureMode::FreeEnabled,
        "  fixture-model  ",
        Some(("fixture-model", true)),
    )
    .await;
    run_case_with_provider_model(
        Wire::Messages,
        Wire::Chat,
        Ending::Cancel,
        false,
        FixtureMode::FreeEnabled,
        "  fixture-model  ",
        Some(("fixture-model", false)),
    )
    .await;
    // Streamed Responses-to-Chat bridge, cancelled after visible text.
    run_case_with_provider_model(
        Wire::Responses,
        Wire::Chat,
        Ending::Cancel,
        false,
        FixtureMode::FreeEnabled,
        "  fixture-model  ",
        Some(("fixture-model", false)),
    )
    .await;
}

#[tokio::test]
async fn upstream_identity_falls_back_to_raw_request_model_for_empty_overrides() {
    for provider_model in ["", "   "] {
        run_case_with_provider_model(
            Wire::Chat,
            Wire::Chat,
            Ending::Complete,
            false,
            FixtureMode::FreeEnabled,
            provider_model,
            Some(("cancel-route", false)),
        )
        .await;
    }
}
