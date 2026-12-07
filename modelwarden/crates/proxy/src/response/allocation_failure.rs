use super::*;
use crate::allocations_runtime::{ALLOCATION_UNAVAILABLE_MESSAGE, AllocationFailure};
use crate::protocol_bridge::WireProtocol;
use mw_core::observability::trace::make_span;

#[derive(Debug)]
pub(super) struct BufferedFailure {
    pub cause: AllocationFailure,
    pub evaluations: Vec<Evaluation>,
}

pub(super) struct BufferedFailureContext<'a> {
    pub failure: BufferedFailure,
    pub protocol: WireProtocol,
    pub entry: &'a mw_core::types::ProviderEntry,
    pub config: &'a ModelWardenConfig,
    pub request_body: Option<&'a Value>,
    pub route_canonical: Option<String>,
    pub session_id: &'a str,
    pub trace_id: Uuid,
    pub started_at: i64,
    pub error_store: &'a Option<Arc<std::sync::Mutex<ErrorStore>>>,
    pub trace_store: &'a Option<Arc<RwLock<TraceStore>>>,
    pub replay_store: &'a Option<Arc<RwLock<SessionReplayStore>>>,
}

/// Own diagnostic finalization before the first await: dropping the response
/// waiter must not turn an allocation failure into an absent/successful receipt.
pub(super) async fn buffered_response(context: BufferedFailureContext<'_>) -> Response {
    let trace_id = if context.trace_store.is_some() {
        context.trace_id
    } else {
        Uuid::nil()
    };
    let response = allocation_unavailable_response(
        context.failure.cause,
        context.protocol,
        context.error_store.as_ref(),
        context.session_id,
        trace_id,
    );
    let final_body = wire_error_body(
        ALLOCATION_UNAVAILABLE_MESSAGE,
        "server_error",
        "allocation_runtime_unavailable",
        "overloaded_error",
        context.protocol,
    )
    .into_bytes();
    let completed_at = current_unix_time_millis().max(context.started_at);
    let elapsed = completed_at.saturating_sub(context.started_at) as u64;
    let mut entry = context.entry.clone();
    entry.format = match context.protocol {
        WireProtocol::ChatCompletions => ProviderFormat::OpenAI,
        WireProtocol::Messages => ProviderFormat::Anthropic,
        WireProtocol::Responses => ProviderFormat::OpenAIResponses,
    };
    let config = context.config.clone();
    let request_body = context.request_body.cloned();
    let session_id = context.session_id.to_owned();
    let route_canonical = context.route_canonical;
    let trace_store = context.trace_store.clone();
    let replay_store = context.replay_store.clone();
    let evaluations = context.failure.evaluations;
    let started_at = context.started_at;
    let finalization = tokio::spawn(async move {
        if !trace_id.is_nil()
            && let Some(store) = &trace_store
        {
            let requested_model = request_model(request_body.as_ref()).unwrap_or(&entry.model);
            let mut store = store.write().await;
            if store.get(trace_id).is_none() {
                store.push(Trace {
                    reasoning_effort: None,
                    context_fit: None,
                    trace_id,
                    spans: vec![make_span(
                        trace_id,
                        None,
                        TraceStage::SafetyPipeline,
                        started_at,
                        elapsed,
                        SpanStatus::Error,
                    )],
                    started_at,
                    completed_at: Some(completed_at),
                    tool_call_count: evaluations.len().min(u32::MAX as usize) as u32,
                    wire_format: entry.format.as_wire_format().into(),
                    upstream_provider_name: entry.name.clone(),
                    upstream_model: upstream_request_model(&entry, requested_model).into(),
                    route_model: route_canonical
                        .clone()
                        .unwrap_or_else(|| requested_model.into()),
                });
            }
        }
        record_session_replay(ReplayRecordContext {
            store: &replay_store,
            entry: &entry,
            config: &config,
            request_body: request_body.as_ref(),
            original_response_body: &[],
            final_response_body: &final_body,
            session_id: &session_id,
            trace_id: retained_trace_id(&trace_store, trace_id).await,
            status: StatusCode::SERVICE_UNAVAILABLE,
            evaluations: &evaluations,
            latency_ms: elapsed,
            bypassed: false,
            route_canonical,
        })
        .await;
    });
    if let Err(error) = finalization.await {
        tracing::error!(%error, "allocation response diagnostic finalization failed");
    }
    response
}
