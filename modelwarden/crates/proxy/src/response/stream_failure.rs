use super::*;
use crate::protocol_bridge::WireProtocol;

const FAILURE_MESSAGE: &str = "upstream returned an in-band stream failure";

/// Share native error/incomplete classification without retaining upstream text.
/// A bridge also rejects unrecognized success-envelope statuses: those cannot
/// safely be converted into a completed response in another protocol.
pub(super) fn classify_frame(
    frame: &[u8],
    protocol: WireProtocol,
    parser_format: &ProviderFormat,
) -> Option<NativeStreamDisposition> {
    let sse = parse_sse(frame)?;
    let data = sse.data.trim();
    let value = serde_json::from_str::<Value>(data).ok();
    // JSON data.type is strictly authoritative; sse.event is fallback only.
    let event = value
        .as_ref()
        .and_then(|value| value.get("type"))
        .and_then(Value::as_str)
        .or(sse.event.as_deref());
    let classified = crate::token_usage::classify_terminal(
        parser_format.clone(),
        sse.event.as_deref(),
        data,
        value.as_ref(),
    );
    if matches!(classified, Some(NativeStreamDisposition::Failed(_))) {
        return classified;
    }
    if protocol == WireProtocol::Responses
        && matches!(event, Some("response.completed" | "response.done"))
    {
        return Some(
            match value
                .as_ref()
                .and_then(|value| value.pointer("/response/status"))
                .and_then(Value::as_str)
            {
                Some("completed") | None => NativeStreamDisposition::Completed,
                Some("incomplete") => classified.unwrap_or(NativeStreamDisposition::Incomplete(
                    crate::token_usage::NativeStreamIncompleteReason::Other,
                )),
                Some(_) => NativeStreamDisposition::Failed(NativeStreamFailure {
                    kind: NativeStreamFailureKind::ResponsesFailed,
                    context_overflow: false,
                }),
            },
        );
    }
    if protocol == WireProtocol::Messages && event == Some("message_stop") {
        return Some(NativeStreamDisposition::Completed);
    }
    classified
}

/// Buffered SSE obeys the same first-terminal rule as the streaming collector.
/// An error after a successful terminal cannot change an already-ended turn.
pub(super) fn first_failure(
    body: &[u8],
    protocol: WireProtocol,
    parser_format: &ProviderFormat,
) -> Option<NativeStreamFailureKind> {
    let mut pending = body.to_vec();
    let mut frames = drain_complete_sse_events(&mut pending);
    if !pending.is_empty() {
        frames.push(pending);
    }
    for frame in frames {
        match classify_frame(&frame, protocol, parser_format) {
            Some(NativeStreamDisposition::Failed(failure)) => return Some(failure.kind),
            Some(_) => return None,
            None => {}
        }
    }
    None
}

pub(super) struct FailureContext<'a> {
    pub failure: NativeStreamFailureKind,
    pub bytes_received: usize,
    pub source: WireProtocol,
    pub target: WireProtocol,
    pub entry: &'a mw_core::types::ProviderEntry,
    pub config: &'a ModelWardenConfig,
    pub request_body: Option<&'a Value>,
    pub requested_model: &'a str,
    pub route_canonical: Option<String>,
    pub session_id: &'a str,
    pub trace_id: Uuid,
    pub started_at: i64,
    pub error_store: &'a Option<Arc<std::sync::Mutex<ErrorStore>>>,
    pub trace_store: &'a Option<Arc<RwLock<TraceStore>>>,
    pub replay_store: &'a Option<Arc<RwLock<SessionReplayStore>>>,
}

/// Finalize the real operational outcome before returning a retryable error.
/// The owned task survives cancellation of the client waiter; no upstream error
/// payload or fabricated tool evaluation enters Trace, Replay, Errors or Audit.
pub(super) async fn response(context: FailureContext<'_>) -> Response {
    let response = bridge_error_response(FAILURE_MESSAGE.into(), context.target);
    let final_body = wire_error_body(
        FAILURE_MESSAGE,
        "server_error",
        "bridge_unavailable",
        "api_error",
        context.target,
    )
    .into_bytes();
    let completed_at = current_unix_ms().max(context.started_at);
    let elapsed_ms = completed_at.saturating_sub(context.started_at) as u64;
    let entry = context.entry.clone();
    let provider_model = upstream_request_model(&entry, context.requested_model).to_owned();
    let route_model = context
        .route_canonical
        .clone()
        .unwrap_or_else(|| context.requested_model.to_owned());
    let config = context.config.clone();
    let request_body = context.request_body.cloned();
    let session_id = context.session_id.to_owned();
    let error_store = context.error_store.clone();
    let trace_store = if context.config.enabled {
        context.trace_store.clone()
    } else {
        None
    };
    let replay_store = if context.config.enabled {
        context.replay_store.clone()
    } else {
        None
    };
    let bypassed = false;
    let trace_id = context.trace_id;
    let source = context.source;
    let target = context.target;
    let started_at = context.started_at;
    let classification = context.failure.classification();
    let bytes_received = context.bytes_received;
    let route_canonical = context.route_canonical;
    let finalization = tokio::spawn(async move {
        if !trace_id.is_nil()
            && let Some(store) = &trace_store
        {
            store.write().await.push(Trace {
                reasoning_effort: None,
                context_fit: None,
                trace_id,
                spans: vec![mw_core::observability::trace::make_span(
                    trace_id,
                    None,
                    TraceStage::ResponseStream,
                    started_at,
                    elapsed_ms,
                    SpanStatus::Error,
                )],
                started_at,
                completed_at: Some(completed_at),
                tool_call_count: 0,
                wire_format: source.provider_format().as_wire_format().into(),
                upstream_provider_name: entry.name.clone(),
                upstream_model: provider_model.clone(),
                route_model: route_model.clone(),
            });
        }
        let retained_trace_id = retained_trace_id(&trace_store, trace_id).await;
        if let Some(store) = error_store {
            crate::error_capture::push_with_request_stack(
                &mut store.lock().unwrap_or_else(|e| e.into_inner()),
                ErrorReport::new(
                    ErrorCategory::UpstreamError,
                    ErrorSeverity::Error,
                    format!(
                        "Provider '{}' ({provider_model}) {FAILURE_MESSAGE}",
                        entry.name
                    ),
                    String::new(),
                )
                .with_fingerprint(format!(
                    "protocol_bridge:stream_terminal:{classification}:{}:{provider_model}",
                    entry.name
                ))
                .with_metadata(json!({
                    "classification": classification,
                    "provider": entry.name,
                    "provider_model": provider_model,
                    "route_model": route_model,
                    "session_id": session_id,
                    "trace_id": retained_trace_id,
                    "terminal": true,
                    "upstream_http_status": 200,
                    "status": 503,
                    "elapsed_ms": elapsed_ms,
                    "bytes_received": bytes_received,
                    "source_protocol": source.label(),
                    "target_protocol": target.label(),
                })),
            );
        }
        let mut replay_entry = entry;
        replay_entry.format = source.provider_format();
        record_session_replay(ReplayRecordContext {
            store: &replay_store,
            entry: &replay_entry,
            config: &config,
            request_body: request_body.as_ref(),
            original_response_body: &final_body,
            final_response_body: &final_body,
            session_id: &session_id,
            trace_id: retained_trace_id,
            status: StatusCode::SERVICE_UNAVAILABLE,
            evaluations: &[],
            latency_ms: elapsed_ms,
            bypassed,
            route_canonical,
        })
        .await;
    });
    if let Err(error) = finalization.await {
        tracing::error!(%error, "bridge stream failure diagnostic finalization failed");
    }
    response
}
