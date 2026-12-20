use super::*;

use mw_core::allocations::{
    AllocationDraft, AllocationKind, AllocationMutation, AllocationVerdict,
};
use mw_core::observability::error_monitoring::ErrorCategory;
use tokio::{io::AsyncWriteExt, sync::oneshot};

struct AllocationResponseFixture {
    runtime: crate::allocations_runtime::AllocationsRuntime,
    view: crate::allocations_runtime::AllocationRequestView,
    config: ModelWardenConfig,
    // The response pipeline writes baseline audit-chain evidence even when
    // paid audit persistence is disabled. Keep every path disposable and
    // alive for the duration of the fixture so these tests never touch the
    // repository or a user's existing audit history.
    _audit_dir: tempfile::TempDir,
}

fn test_config() -> (ModelWardenConfig, tempfile::TempDir) {
    let audit_dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let audit_log_dir = audit_dir.path().join("audit-log");
    let signing_key_path = audit_dir.path().join("audit-chain-signing-key");
    mw_core::sensitive_file::write_sensitive_file_sync(&signing_key_path, &[7u8; 32]).unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.heuristics_only = true;
    config.allocations.enabled = true;
    config.audit.enabled = true;
    config.audit.log_allowed = true;
    config.audit.log_denied = true;
    config.audit.persist_enabled = false;
    config.audit.log_dir = audit_log_dir.to_string_lossy().into_owned();
    config.audit_chain.signing_key_path = signing_key_path.to_string_lossy().into_owned();
    config.wrapper_runtime.workspace_root = "/tmp/modelwarden-response-allocation-test".into();
    (config, audit_dir)
}

fn test_entry(endpoint: &str) -> mw_core::types::ProviderEntry {
    mw_core::types::ProviderEntry {
        auth_style: None,
        transport_inferred: false,
        api_keys: Vec::new(),
        context_window: None,
        context_window_source: None,
        name: "allocation-response-provider".into(),
        endpoint: endpoint.into(),
        api_key: String::new(),
        auth: None,
        format: ProviderFormat::OpenAI,
        priority: 1,
        model: "allocation-response-model".into(),
        chatgpt_subscription: false,
        claude_subscription_endpoint: false,
        account_ref: None,
        time_schedule: None,
        thinking_profile: None,
        transparent_forward: false,
        thinking_wire: None,
        output_limit: None,
        native_thinking_budgets: false,
        thinking_rounding: Default::default(),
        post_quantum_key_exchange: None,
        session_header: None,
        parameter_overrides: None,
    }
}

async fn allocation_fixture(
    command: &str,
    errors: Arc<std::sync::Mutex<ErrorStore>>,
) -> AllocationResponseFixture {
    let (config, audit_dir) = test_config();
    let runtime = crate::allocations_runtime::AllocationsRuntime::new(None, errors);
    let prepared = runtime
        .prepare_config(config.allocations.clone(), chrono::Utc::now())
        .await
        .unwrap();
    let version = runtime.commit_config(prepared).unwrap();
    runtime
        .mutate(
            version,
            AllocationMutation::AddManual(AllocationDraft {
                tool_name: "bash".into(),
                kind: AllocationKind::Exact,
                pattern: command.into(),
                verdict: AllocationVerdict::Allow,
                confidence: 99,
                risk_tier: 1,
                pinned: false,
                route_scope: None,
            }),
            chrono::Utc::now(),
        )
        .await
        .unwrap();
    let capture = runtime.begin_request_capture().await;
    let view = capture.capture_view(&config.allocations).unwrap().unwrap();
    drop(capture);
    AllocationResponseFixture {
        runtime,
        view,
        config,
        _audit_dir: audit_dir,
    }
}

async fn allocation_overflow_fixture(
    errors: Arc<std::sync::Mutex<ErrorStore>>,
) -> AllocationResponseFixture {
    let (config, audit_dir) = test_config();
    let source = mw_core::allocations::AllocationStore::new(config.allocations.clone()).unwrap();
    let first = source
        .apply(
            0,
            AllocationMutation::AddManual(AllocationDraft {
                tool_name: "bash".into(),
                kind: AllocationKind::Exact,
                pattern: "echo buffered-first-applied".into(),
                verdict: AllocationVerdict::Allow,
                confidence: 99,
                risk_tier: 1,
                pinned: false,
                route_scope: None,
            }),
            chrono::Utc::now(),
        )
        .unwrap();
    source
        .apply(
            first.version,
            AllocationMutation::AddManual(AllocationDraft {
                tool_name: "bash".into(),
                kind: AllocationKind::Exact,
                pattern: "echo buffered-second-overflow".into(),
                verdict: AllocationVerdict::Allow,
                confidence: 99,
                risk_tier: 1,
                pinned: false,
                route_scope: None,
            }),
            chrono::Utc::now(),
        )
        .unwrap();
    let mut document = source.snapshot().document;
    let overflow = document
        .entries
        .iter_mut()
        .find(|entry| entry.pattern == "echo buffered-second-overflow")
        .unwrap();
    overflow.counts.seen = u64::MAX;
    overflow.counts.allowed = u64::MAX;

    let runtime = crate::allocations_runtime::AllocationsRuntime::new(None, errors);
    let prepared = runtime
        .prepare_config(config.allocations.clone(), chrono::Utc::now())
        .await
        .unwrap();
    let version = runtime.commit_config(prepared).unwrap();
    let imported = runtime
        .mutate(
            version,
            AllocationMutation::Import {
                document: serde_json::to_value(document).unwrap(),
            },
            chrono::Utc::now(),
        )
        .await
        .unwrap();
    runtime
        .mutate(
            imported.version,
            AllocationMutation::Approve {
                ids: imported.ids,
                pin: false,
            },
            chrono::Utc::now(),
        )
        .await
        .unwrap();
    let capture = runtime.begin_request_capture().await;
    let view = capture.capture_view(&config.allocations).unwrap().unwrap();
    drop(capture);
    AllocationResponseFixture {
        runtime,
        view,
        config,
        _audit_dir: audit_dir,
    }
}

struct ResponseStores {
    errors: Arc<std::sync::Mutex<ErrorStore>>,
    traces: Arc<RwLock<TraceStore>>,
    replays: Arc<RwLock<SessionReplayStore>>,
    audit: Arc<InMemoryAuditStore>,
}

impl ResponseStores {
    fn new(errors: Arc<std::sync::Mutex<ErrorStore>>) -> Self {
        Self {
            errors,
            traces: Arc::new(RwLock::new(TraceStore::new())),
            replays: Arc::new(RwLock::new(SessionReplayStore::new())),
            audit: Arc::new(InMemoryAuditStore::new(16)),
        }
    }
}

fn response_context<'a>(
    response: ForwardedResponse,
    entry: &'a mw_core::types::ProviderEntry,
    config: &'a ModelWardenConfig,
    request_body: &'a Value,
    view: crate::allocations_runtime::AllocationRequestView,
    stores: &ResponseStores,
    trace_id: Uuid,
) -> ProviderResponseContext<'a> {
    let pipeline = crate::pipeline::template::template_for_test(
        config,
        crate::pipeline::template::TemplateParts {
            audit_store: Some(stores.audit.clone()),
            trace_store: Some(stores.traces.clone()),
            ..Default::default()
        },
    );
    let wrapper: Arc<dyn WrapperClient + Send + Sync> = Arc::new(LoopbackWrapper::with_config(
        WrapperConfig::for_workspace("/tmp/modelwarden-response-allocation-test"),
    ));
    ProviderResponseContext {
        context_fit: None,
        allocation_view: Some(view),
        health_outcome: None,
        parser_format: entry.format.clone(),
        leakage: None,
        behavioral_detector: None,
        response,
        entry,
        config,
        request_body: Some(request_body),
        dlp_notice: None,
        route_canonical: Some("allocation-response-route".into()),
        route_key: Some("allocation-response-route".into()),
        session_id: "allocation-response-test".into(),
        trace_id,
        pipeline,
        wrapper,
        judge_concurrency: JudgeConcurrencyLimiter::default(),
        audit_store: stores.audit.clone(),
        observability_store: None,
        trace_store: Some(stores.traces.clone()),
        session_replay_store: Some(stores.replays.clone()),
        error_store: Some(stores.errors.clone()),
        total_blocks: None,
        approvals_runtime: None,
        provider_credentials: None,
        wrapper_credentials: None,
        logging_snapshot: None,
        approvals_kill_switch: None,
        approvals_entitled: None,
        session_denial_tracker: None,
        session_is_explicit: true,
        judge_client_root: None,
        client_identity: None,
        client_context: None,
        wrapper_peer: Default::default(),
        approval_scope: Default::default(),
        enforcement_mode: None,
        served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
    }
}

async fn spawn_sse_server(body: Vec<u8>) -> reqwest::Response {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            super::tests::read_fixture_request_headers(&mut stream)
                .await
                .expect("raw SSE fixture request headers");
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            stream.write_all(header.as_bytes()).await.ok();
            stream.write_all(&body).await.ok();
            stream.flush().await.ok();
        }
    });
    reqwest::Client::new()
        .get(format!("http://{address}"))
        .send()
        .await
        .unwrap()
}

async fn spawn_split_sse_server(
    first: Vec<u8>,
    second: Vec<u8>,
) -> (reqwest::Response, oneshot::Sender<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (release, released) = oneshot::channel();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            super::tests::read_fixture_request_headers(&mut stream)
                .await
                .expect("raw SSE fixture request headers");
            let content_length = first.len() + second.len();
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {content_length}\r\n\r\n"
            );
            stream.write_all(header.as_bytes()).await.ok();
            stream.write_all(&first).await.ok();
            stream.flush().await.ok();
            // The consumer releases the later provider chunk only after it
            // has observed the first Allow bytes from this response body.
            let _ = released.await;
            stream.write_all(&second).await.ok();
            stream.flush().await.ok();
        }
    });
    let response = reqwest::Client::new()
        .get(format!("http://{address}"))
        .send()
        .await
        .unwrap();
    (response, release)
}

fn anthropic_sse_event(event: &str, value: Value) -> Vec<u8> {
    format!(
        "event: {event}\ndata: {}\n\n",
        serde_json::to_string(&value).unwrap()
    )
    .into_bytes()
}

fn assert_anthropic_tool_chunk_parses(
    raw_event: &[u8],
    expected_index: usize,
    expected_call_id: Option<&str>,
    expected_name: Option<&str>,
    expected_args: Option<&str>,
) {
    match crate::stream_events::parse_stream_event(ProviderFormat::Anthropic, raw_event) {
        crate::streaming::ProviderStreamEvent::ToolCallChunks(chunks) => {
            assert_eq!(chunks.len(), 1);
            let update = &chunks[0].update;
            assert_eq!(update.index, expected_index);
            assert_eq!(update.call_id.as_deref(), expected_call_id);
            assert_eq!(update.name.as_deref(), expected_name);
            assert_eq!(update.args_chunk.as_deref(), expected_args);
        }
        parsed => panic!("Anthropic tool event parsed as {parsed:?}: {:?}", raw_event),
    }
}

fn assert_anthropic_tool_stop_parses(raw_event: &[u8], expected_index: usize) {
    assert_eq!(
        crate::stream_events::parse_stream_event(ProviderFormat::Anthropic, raw_event),
        crate::streaming::ProviderStreamEvent::FinalizeToolCall {
            index: expected_index,
        }
    );
}

fn assert_one_allocation_error(stores: &ResponseStores) {
    let errors = stores.errors.lock().unwrap();
    assert_eq!(errors.len(), 1);
    let reports = errors.all(0, 1);
    let report = &reports[0];
    assert_eq!(report.category, ErrorCategory::InternalError);
    assert_eq!(
        report.fingerprint.as_deref(),
        Some("allocations.evaluation_unavailable")
    );
}

async fn assert_error_trace_and_replay(
    stores: &ResponseStores,
    trace_id: Uuid,
    expected_status: &str,
) {
    let traces = stores.traces.read().await;
    let trace = traces.get(trace_id).expect("allocation Error trace");
    assert_eq!(trace.spans[0].status, SpanStatus::Error);
    assert_eq!(trace.tool_call_count, 0);
    drop(traces);

    let replays = stores.replays.read().await.list_sessions_owned(0, 10);
    assert_eq!(replays.len(), 1);
    assert_eq!(replays[0].status, expected_status);
    assert_eq!(replays[0].trace_id, Some(trace_id));
    let response = serde_json::to_string(&replays[0].response_body_redacted).unwrap();
    assert!(!response.contains("tool_calls"));
    assert!(!response.contains("[DONE]"));
}

#[tokio::test]
async fn buffered_stopped_allocation_runtime_returns_safe_503_with_error_receipts() {
    check_stopped_allocation_error_identity(
        "allocation-response-model",
        "allocation-response-model",
    )
    .await;
}

#[tokio::test]
async fn buffered_allocation_error_identity_uses_effective_override_and_raw_route() {
    for (configured, expected) in [
        (
            "  allocation-response-model \t",
            "allocation-response-model",
        ),
        ("", "raw-allocation-alias"),
        (" \t", "raw-allocation-alias"),
    ] {
        check_stopped_allocation_error_identity(configured, expected).await;
    }
}

async fn check_stopped_allocation_error_identity(configured: &str, expected: &str) {
    let errors = Arc::new(std::sync::Mutex::new(ErrorStore::new()));
    let fixture = allocation_fixture("echo buffered-stopped", errors.clone()).await;
    fixture.runtime.stop_and_flush().await.unwrap();
    let stores = ResponseStores::new(errors);
    let mut entry = test_entry("http://127.0.0.1:9/v1/chat/completions");
    entry.model = configured.into();
    let request_body = json!({"model":"raw-allocation-alias","messages":[]});
    let upstream_body = serde_json::to_vec(&json!({
        "id": "chatcmpl-allocation-buffered",
        "object": "chat.completion",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "tool_calls": [{
                    "id": "call-buffered-stopped",
                    "type": "function",
                    "function": {
                        "name": "bash",
                        "arguments": "{\"command\":\"echo buffered-stopped\"}"
                    }
                }]
            },
            "finish_reason": "tool_calls"
        }]
    }))
    .unwrap();
    let trace_id = Uuid::new_v4();
    let response = provider_response(response_context(
        ForwardedResponse {
            status: 200,
            headers: HeaderMap::new(),
            body: ForwardedBody::Bytes(upstream_body),
            prefix_bytes: None,
            opening_error: None,
            precollected_bridged_sse: None,
        },
        &entry,
        &fixture.config,
        &request_body,
        fixture.view,
        &stores,
        trace_id,
    ))
    .await;

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()["retry-after"], "1");
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        value.pointer("/error/code").and_then(Value::as_str),
        Some("allocation_runtime_unavailable")
    );
    assert_eq!(
        value.pointer("/error/message").and_then(Value::as_str),
        Some(crate::allocations_runtime::ALLOCATION_UNAVAILABLE_MESSAGE)
    );
    assert!(!String::from_utf8_lossy(&body).contains("buffered-stopped"));
    assert_one_allocation_error(&stores);
    assert_error_trace_and_replay(&stores, trace_id, "503").await;
    let traces = stores.traces.read().await;
    let trace = traces
        .get(trace_id)
        .expect("retained allocation failure trace");
    assert_eq!(trace.upstream_model, expected);
    assert_eq!(trace.route_model, "allocation-response-route");
    let replays = stores.replays.read().await.list_sessions_owned(0, 10);
    assert_eq!(replays[0].upstream_model, expected);
    assert_eq!(replays[0].model, "raw-allocation-alias");
    assert_eq!(replays[0].route_model, "allocation-response-route");
    assert!(stores.audit.events().is_empty());
}

#[tokio::test]
async fn buffered_second_observation_failure_retains_only_completed_diagnostics() {
    check_buffered_second_observation_failure(false).await;
}

#[tokio::test]
async fn buffered_cancellation_during_allocation_error_trace_keeps_503() {
    check_buffered_second_observation_failure(true).await;
}

async fn check_buffered_second_observation_failure(cancel: bool) {
    let errors = Arc::new(std::sync::Mutex::new(ErrorStore::new()));
    let fixture = allocation_overflow_fixture(errors.clone()).await;
    let stores = ResponseStores::new(errors);
    let entry = test_entry("http://127.0.0.1:9/v1/chat/completions");
    let request_body = json!({"model":"allocation-response-model","messages":[]});
    let upstream_body = serde_json::to_vec(&json!({
        "id": "chatcmpl-allocation-buffered-partial",
        "object": "chat.completion",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "tool_calls": [
                    {
                        "id": "call-buffered-first-applied",
                        "type": "function",
                        "function": {
                            "name": "bash",
                            "arguments": "{\"command\":\"echo buffered-first-applied\"}"
                        }
                    },
                    {
                        "id": "call-buffered-second-overflow",
                        "type": "function",
                        "function": {
                            "name": "bash",
                            "arguments": "{\"command\":\"echo buffered-second-overflow\"}"
                        }
                    }
                ]
            },
            "finish_reason": "tool_calls"
        }]
    }))
    .unwrap();
    let trace_id = Uuid::new_v4();
    let trace_lock = if cancel {
        Some(stores.traces.write().await)
    } else {
        None
    };
    let mut response = Box::pin(provider_response(response_context(
        ForwardedResponse {
            status: 200,
            headers: HeaderMap::new(),
            body: ForwardedBody::Bytes(upstream_body),
            prefix_bytes: None,
            opening_error: None,
            precollected_bridged_sse: None,
        },
        &entry,
        &fixture.config,
        &request_body,
        fixture.view,
        &stores,
        trace_id,
    )));
    if cancel {
        tokio::select! {
            biased;
            _ = &mut response => panic!("trace write must wait for the held store lock"),
            result = tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    if stores.errors.lock().unwrap().len() == 1 && stores.audit.events().len() == 1 { break; }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }) => result.expect("actual observation failure and prior audit must be recorded"),
        }
        // Poll once more with both runtime receipts present, so the cancelled
        // operation is the error Trace write, after the failure was decided.
        assert!(futures::poll!(&mut response).is_pending());
        drop(response);
        drop(trace_lock);
        tokio::time::timeout(Duration::from_secs(3), async {
            while stores.replays.read().await.len() != 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("known allocation failure must survive cancellation of its trace waiter");
    } else {
        let response = response.await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            value.pointer("/error/code").and_then(Value::as_str),
            Some("allocation_runtime_unavailable")
        );
        let body = String::from_utf8_lossy(&body);
        assert!(!body.contains("tool_calls"));
        assert!(!body.contains("call-buffered-first-applied"));
        assert!(!body.contains("call-buffered-second-overflow"));
    }

    {
        let reports = stores.errors.lock().unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(
            reports.all(0, 1)[0].fingerprint.as_deref(),
            Some("allocations.observe_failed")
        );
    }

    let snapshot = fixture.runtime.snapshot().await;
    let first = snapshot
        .snapshot
        .document
        .entries
        .iter()
        .find(|entry| entry.pattern == "echo buffered-first-applied")
        .unwrap();
    assert_eq!(first.counts.seen, 1);
    assert_eq!(first.counts.allowed, 1);
    let second = snapshot
        .snapshot
        .document
        .entries
        .iter()
        .find(|entry| entry.pattern == "echo buffered-second-overflow")
        .unwrap();
    assert_eq!(second.counts.seen, u64::MAX);
    assert_eq!(second.counts.allowed, u64::MAX);

    let audit = stores.audit.events();
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].tool_name, "bash");
    assert_eq!(audit[0].final_action, "Allow");

    let traces = stores.traces.read().await;
    let trace = traces
        .get(trace_id)
        .expect("partial allocation Error trace");
    assert_eq!(trace.spans[0].status, SpanStatus::Error);
    assert_eq!(trace.tool_call_count, 1);
    assert!(
        trace
            .spans
            .iter()
            .any(|span| span.stage == TraceStage::HeuristicEval)
    );
    assert!(
        trace
            .spans
            .iter()
            .any(|span| span.stage == TraceStage::Arbitration)
    );
    assert!(
        trace
            .spans
            .iter()
            .any(|span| span.stage == TraceStage::AuditRecord)
    );
    drop(traces);

    let replays = stores.replays.read().await.list_sessions_owned(0, 10);
    assert_eq!(replays.len(), 1);
    assert_eq!(replays[0].status, "503");
    assert_eq!(replays[0].trace_id, Some(trace_id));
    assert_eq!(replays[0].tool_calls.len(), 1);
    assert_eq!(replays[0].tool_calls[0].name, "bash");
    assert_eq!(
        replays[0].tool_calls[0]
            .arguments_redacted
            .get("command")
            .and_then(Value::as_str),
        Some("echo buffered-first-applied")
    );
    let replay_body = serde_json::to_string(&replays[0].response_body_redacted).unwrap();
    assert!(!replay_body.contains("tool_calls"));
    assert!(!replay_body.contains("call-buffered-first-applied"));
    assert!(!replay_body.contains("call-buffered-second-overflow"));
}

#[tokio::test]
async fn native_stream_allocation_failure_has_no_tool_or_success_terminal() {
    let errors = Arc::new(std::sync::Mutex::new(ErrorStore::new()));
    let fixture = allocation_fixture("echo stream-stopped", errors.clone()).await;
    fixture.runtime.stop_and_flush().await.unwrap();
    let stores = ResponseStores::new(errors);
    let upstream = spawn_sse_server(
        b"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call-stream-stopped\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"echo stream-stopped\\\"}\"}}]},\"finish_reason\":null}]}\n\ndata: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n".to_vec(),
    )
    .await;
    let entry = test_entry("http://127.0.0.1/stream");
    let request_body = json!({"model":"allocation-response-model","messages":[],"stream":true});
    let trace_id = Uuid::new_v4();
    let response = provider_response(response_context(
        ForwardedResponse {
            status: 200,
            headers: upstream.headers().clone(),
            body: ForwardedBody::Stream(upstream),
            prefix_bytes: None,
            opening_error: None,
            precollected_bridged_sse: None,
        },
        &entry,
        &fixture.config,
        &request_body,
        fixture.view,
        &stores,
        trace_id,
    ))
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let (bytes, error) = collect_stream_error(response.into_body()).await;
    assert!(error.contains(crate::allocations_runtime::ALLOCATION_UNAVAILABLE_MESSAGE));
    assert!(!String::from_utf8_lossy(&bytes).contains("tool_calls"));
    assert!(!String::from_utf8_lossy(&bytes).contains("finish_reason"));
    assert!(!String::from_utf8_lossy(&bytes).contains("[DONE]"));
    assert_one_allocation_error(&stores);
    assert_error_trace_and_replay(&stores, trace_id, "500").await;
    assert!(stores.audit.events().is_empty());
}

#[tokio::test]
async fn native_stream_eof_salvage_allocation_failure_is_terminal_error() {
    let errors = Arc::new(std::sync::Mutex::new(ErrorStore::new()));
    let fixture = allocation_fixture("echo eof-stopped", errors.clone()).await;
    fixture.runtime.stop_and_flush().await.unwrap();
    let stores = ResponseStores::new(errors);
    let upstream = spawn_sse_server(
        b"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call-eof-stopped\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"echo eof-stopped\\\"}\"}}]},\"finish_reason\":null}]}".to_vec(),
    )
    .await;
    let entry = test_entry("http://127.0.0.1/eof");
    let request_body = json!({"model":"allocation-response-model","messages":[],"stream":true});
    let trace_id = Uuid::new_v4();
    let response = provider_response(response_context(
        ForwardedResponse {
            status: 200,
            headers: upstream.headers().clone(),
            body: ForwardedBody::Stream(upstream),
            prefix_bytes: None,
            opening_error: None,
            precollected_bridged_sse: None,
        },
        &entry,
        &fixture.config,
        &request_body,
        fixture.view,
        &stores,
        trace_id,
    ))
    .await;

    let (bytes, error) = collect_stream_error(response.into_body()).await;
    assert!(error.contains(crate::allocations_runtime::ALLOCATION_UNAVAILABLE_MESSAGE));
    assert!(!String::from_utf8_lossy(&bytes).contains("tool_calls"));
    assert!(!String::from_utf8_lossy(&bytes).contains("finish_reason"));
    assert!(!String::from_utf8_lossy(&bytes).contains("[DONE]"));
    assert_one_allocation_error(&stores);
    assert_error_trace_and_replay(&stores, trace_id, "500").await;
    assert!(stores.audit.events().is_empty());
}

#[tokio::test]
async fn native_stream_split_chunk_retains_delivered_allow_before_later_observation_failure() {
    let errors = Arc::new(std::sync::Mutex::new(ErrorStore::new()));
    let fixture = allocation_overflow_fixture(errors.clone()).await;
    let stores = ResponseStores::new(errors);
    // Anthropic permits multiple tool blocks in one message and finalizes
    // each block independently, giving this native adapter a valid
    // after-delivery boundary. OpenAI Responses finalizes all pending calls
    // only at response.completed, so it cannot express this split fixture.
    let mut first = Vec::new();
    let message_start = anthropic_sse_event(
        "message_start",
        json!({
            "type":"message_start",
            "message":{
                "id":"msg-native-split",
                "type":"message",
                "role":"assistant",
                "model":"claude-test",
                "content":[],
                "stop_reason":null,
                "stop_sequence":null,
                "usage":{"input_tokens":1,"output_tokens":0}
            }
        }),
    );
    assert_eq!(
        crate::stream_events::parse_stream_event(ProviderFormat::Anthropic, &message_start),
        crate::streaming::ProviderStreamEvent::Passthrough
    );
    first.extend(message_start);
    let first_start = anthropic_sse_event(
        "content_block_start",
        json!({
            "type":"content_block_start",
            "index":0,
            "content_block":{"type":"tool_use","id":"call-native-first-applied","name":"bash","input":{}}
        }),
    );
    assert_anthropic_tool_chunk_parses(
        &first_start,
        0,
        Some("call-native-first-applied"),
        Some("bash"),
        None,
    );
    first.extend(first_start);
    let first_delta = anthropic_sse_event(
        "content_block_delta",
        json!({
            "type":"content_block_delta",
            "index":0,
            "delta":{"type":"input_json_delta","partial_json":"{\"command\":\"echo buffered-first-applied\"}"}
        }),
    );
    assert_anthropic_tool_chunk_parses(
        &first_delta,
        0,
        None,
        None,
        Some("{\"command\":\"echo buffered-first-applied\"}"),
    );
    first.extend(first_delta);
    let first_stop = anthropic_sse_event(
        "content_block_stop",
        json!({"type":"content_block_stop","index":0}),
    );
    assert_anthropic_tool_stop_parses(&first_stop, 0);
    first.extend(first_stop);
    let mut second = Vec::new();
    let second_start = anthropic_sse_event(
        "content_block_start",
        json!({
            "type":"content_block_start",
            "index":1,
            "content_block":{"type":"tool_use","id":"call-native-second-overflow","name":"bash","input":{}}
        }),
    );
    assert_anthropic_tool_chunk_parses(
        &second_start,
        1,
        Some("call-native-second-overflow"),
        Some("bash"),
        None,
    );
    second.extend(second_start);
    let second_delta = anthropic_sse_event(
        "content_block_delta",
        json!({
            "type":"content_block_delta",
            "index":1,
            "delta":{"type":"input_json_delta","partial_json":"{\"command\":\"echo buffered-second-overflow\"}"}
        }),
    );
    assert_anthropic_tool_chunk_parses(
        &second_delta,
        1,
        None,
        None,
        Some("{\"command\":\"echo buffered-second-overflow\"}"),
    );
    second.extend(second_delta);
    let second_stop = anthropic_sse_event(
        "content_block_stop",
        json!({"type":"content_block_stop","index":1}),
    );
    assert_anthropic_tool_stop_parses(&second_stop, 1);
    second.extend(second_stop);
    let message_delta = anthropic_sse_event(
        "message_delta",
        json!({
            "type":"message_delta",
            "delta":{"stop_reason":"tool_use","stop_sequence":null},
            "usage":{"output_tokens":2}
        }),
    );
    assert_eq!(
        crate::stream_events::parse_stream_event(ProviderFormat::Anthropic, &message_delta),
        crate::streaming::ProviderStreamEvent::TerminalDelta
    );
    second.extend(message_delta);
    let message_stop = anthropic_sse_event("message_stop", json!({"type":"message_stop"}));
    assert_eq!(
        crate::stream_events::parse_stream_event(ProviderFormat::Anthropic, &message_stop),
        crate::streaming::ProviderStreamEvent::EndOfMessage
    );
    second.extend(message_stop);
    let (upstream, release) = spawn_split_sse_server(first, second).await;
    let mut entry = test_entry("http://127.0.0.1/split");
    entry.format = ProviderFormat::Anthropic;
    let request_body = json!({"model":"allocation-response-model","messages":[],"stream":true});
    let trace_id = Uuid::new_v4();
    let response = provider_response(response_context(
        ForwardedResponse {
            status: 200,
            headers: upstream.headers().clone(),
            body: ForwardedBody::Stream(upstream),
            prefix_bytes: None,
            opening_error: None,
            precollected_bridged_sse: None,
        },
        &entry,
        &fixture.config,
        &request_body,
        fixture.view,
        &stores,
        trace_id,
    ))
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    let mut response_body = response.into_body().into_data_stream();
    let mut bytes = Vec::new();
    // The isolated audit fixture is local and bounded; two seconds covers a
    // broken barrier or provider stream without turning a failed test into a
    // long-lived Cargo lock holder.
    let first_delivery = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let mut first_identity = false;
        let mut first_arguments = false;
        loop {
            let frame = response_body
                .next()
                .await
                .expect("first native provider chunk should be delivered");
            match frame {
                Ok(data) => {
                    bytes.extend_from_slice(&data);
                    let first_body = String::from_utf8_lossy(&bytes);
                    first_identity |= first_body.contains("call-native-first-applied");
                    first_arguments |= first_body.contains("echo buffered-first-applied");
                    assert!(!first_body.contains("call-native-second-overflow"));
                    if first_identity && first_arguments {
                        break;
                    }
                }
                Err(error) => panic!("first native provider chunk failed: {error}"),
            }
        }
    })
    .await;
    assert!(
        first_delivery.is_ok(),
        "first Allow delivery should complete before the split timeout; received {} bytes: {}",
        bytes.len(),
        String::from_utf8_lossy(&bytes)
    );
    release
        .send(())
        .expect("split provider should accept the release signal");
    let mut body_errors = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while let Some(frame) = response_body.next().await {
            match frame {
                Ok(data) => bytes.extend_from_slice(&data),
                Err(error) => body_errors.push(error.to_string()),
            }
        }
    })
    .await
    .expect("later allocation failure should complete before the split timeout");
    let body = String::from_utf8_lossy(&bytes);
    assert_eq!(body_errors.len(), 1, "body errors: {body_errors:?}");
    assert!(body_errors[0].contains(crate::allocations_runtime::ALLOCATION_UNAVAILABLE_MESSAGE));
    assert!(body.contains("call-native-first-applied"));
    assert!(body.contains("echo buffered-first-applied"));
    assert!(!body.contains("call-native-second-overflow"));
    assert!(!body.contains("echo buffered-second-overflow"));
    assert!(!body.contains("[DONE]"));
    assert!(!body.contains("message_stop"));

    {
        let reports = stores.errors.lock().unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(
            reports.all(0, 1)[0].fingerprint.as_deref(),
            Some("allocations.observe_failed")
        );
    }

    let snapshot = fixture.runtime.snapshot().await;
    let first_entry = snapshot
        .snapshot
        .document
        .entries
        .iter()
        .find(|entry| entry.pattern == "echo buffered-first-applied")
        .unwrap();
    assert_eq!(first_entry.counts.seen, 1);
    assert_eq!(first_entry.counts.allowed, 1);
    let second_entry = snapshot
        .snapshot
        .document
        .entries
        .iter()
        .find(|entry| entry.pattern == "echo buffered-second-overflow")
        .unwrap();
    assert_eq!(second_entry.counts.seen, u64::MAX);
    assert_eq!(second_entry.counts.allowed, u64::MAX);

    let audit = stores.audit.events();
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].tool_name, "bash");
    assert_eq!(audit[0].final_action, "Allow");
    assert_eq!(
        audit[0]
            .tool_args_redacted
            .get("command")
            .and_then(Value::as_str),
        Some("echo buffered-first-applied")
    );

    let traces = stores.traces.read().await;
    let trace = traces.get(trace_id).expect("split allocation Error trace");
    assert_eq!(trace.spans[0].status, SpanStatus::Error);
    assert_eq!(trace.tool_call_count, 1);
    assert!(
        trace
            .spans
            .iter()
            .any(|span| span.stage == TraceStage::HeuristicEval)
    );
    assert!(
        trace
            .spans
            .iter()
            .any(|span| span.stage == TraceStage::Arbitration)
    );
    assert!(
        trace
            .spans
            .iter()
            .any(|span| span.stage == TraceStage::AuditRecord)
    );
    drop(traces);

    let replays = stores.replays.read().await.list_sessions_owned(0, 10);
    assert_eq!(replays.len(), 1);
    assert_eq!(replays[0].status, "500");
    assert_eq!(replays[0].trace_id, Some(trace_id));
    assert_eq!(replays[0].tool_calls.len(), 1);
    assert_eq!(replays[0].tool_calls[0].name, "bash");
    assert_eq!(
        replays[0].tool_calls[0]
            .arguments_redacted
            .get("command")
            .and_then(Value::as_str),
        Some("echo buffered-first-applied")
    );
    let replay_body = serde_json::to_string(&replays[0].response_body_redacted).unwrap();
    assert!(!replay_body.contains("call-native-second-overflow"));
    assert!(!replay_body.contains("echo buffered-second-overflow"));
}

async fn collect_stream_error(body: Body) -> (Vec<u8>, String) {
    let mut body = body.into_data_stream();
    let mut bytes = Vec::new();
    while let Some(frame) = body.next().await {
        match frame {
            Ok(data) => bytes.extend_from_slice(&data),
            Err(error) => return (bytes, error.to_string()),
        }
    }
    panic!("allocation stream unexpectedly completed without an error")
}
