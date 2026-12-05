use super::*;
use crate::allocations_runtime::AllocationFailure;
use crate::protocol_bridge::WireProtocol;

#[derive(Debug)]
pub(super) struct BufferedFailure {
    pub cause: AllocationFailure,
}

pub(super) struct BufferedFailureContext<'a> {
    pub failure: BufferedFailure,
    pub protocol: WireProtocol,
    pub session_id: &'a str,
    pub trace_id: Uuid,
    pub error_store: &'a Option<Arc<std::sync::Mutex<ErrorStore>>>,
}

/// Own diagnostic finalization before the first await: dropping the response
/// waiter must not turn an allocation failure into an absent/successful receipt.
pub(super) async fn buffered_response(context: BufferedFailureContext<'_>) -> Response {
    allocation_unavailable_response(
        context.failure.cause,
        context.protocol,
        context.error_store.as_ref(),
        context.session_id,
        context.trace_id,
    )
}
