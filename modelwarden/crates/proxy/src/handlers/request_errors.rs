use axum::{
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};

use crate::protocol_bridge::WireProtocol;

/// Render a local validation failure in the requesting client's wire format.
/// Validation producers must remove payload details from the supplied message.
pub(super) fn invalid_request_response(protocol: WireProtocol, message: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        [(header::CONTENT_TYPE, "application/json")],
        crate::response::wire_error_body(
            message,
            "invalid_request_error",
            "invalid_request",
            "invalid_request_error",
            protocol,
        ),
    )
        .into_response()
}

/// An unknown model is a client selection error, not an upstream outage.
/// Keep the response protocol-aware without reflecting the supplied model,
/// which may contain endpoint details or accidentally supplied credentials.
pub(super) fn no_route_response(protocol: WireProtocol) -> Response {
    (
        StatusCode::BAD_REQUEST,
        [(header::CONTENT_TYPE, "application/json")],
        crate::response::wire_error_body(
            "The requested model is not configured",
            "invalid_request_error",
            "model_not_found",
            "invalid_request_error",
            protocol,
        ),
    )
        .into_response()
}
