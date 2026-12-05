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
    let event = sse
        .event
        .as_deref()
        .or_else(|| value.as_ref()?.get("type")?.as_str());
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

#[allow(dead_code)]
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
}

/// Finalize the real operational outcome before returning a retryable error.
/// The owned task survives cancellation of the client waiter; no upstream error
/// payload or fabricated tool evaluation enters Trace, Replay, Errors or Audit.
pub(super) async fn response(context: FailureContext<'_>) -> Response {
    let provider_model = upstream_request_model(context.entry, context.requested_model);
    let route_model = context
        .route_canonical
        .as_deref()
        .unwrap_or(context.requested_model);
    let elapsed_ms = current_unix_ms().saturating_sub(context.started_at).max(0) as u64;
    if let Some(store) = context.error_store {
        crate::error_capture::push_with_request_stack(
            &mut store.lock().unwrap_or_else(|e| e.into_inner()),
            ErrorReport::new(
                ErrorCategory::UpstreamError,
                ErrorSeverity::Error,
                format!(
                    "Provider '{}' ({provider_model}) {FAILURE_MESSAGE}",
                    context.entry.name
                ),
                String::new(),
            )
            .with_fingerprint(format!(
                "protocol_bridge:stream_terminal:{}:{}:{provider_model}",
                context.failure.classification(),
                context.entry.name
            ))
            .with_metadata(json!({
                "classification": context.failure.classification(), "provider": context.entry.name,
                "provider_model": provider_model, "route_model": route_model,
                "session_id": context.session_id, "trace_id": context.trace_id,
                "terminal": true, "upstream_http_status": 200, "status": 503,
                "elapsed_ms": elapsed_ms, "bytes_received": context.bytes_received,
                "source_protocol": context.source.label(), "target_protocol": context.target.label()
            })),
        );
    }
    bridge_error_response(FAILURE_MESSAGE.into(), context.target)
}
