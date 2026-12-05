//! Shared Free image refusal/error rendering and exact zero-dispatch ledger refund.
use crate::{protocol_bridge::WireProtocol, response::upstream_failure_response, server::AppState};
use axum::response::{IntoResponse, Response};
use mw_core::observability::error_monitoring::{ErrorCategory, ErrorReport, ErrorSeverity};
use serde_json::Value;

pub(crate) fn legacy_no_provider_400(
    state: &AppState,
    model: &str,
    protocol: WireProtocol,
) -> Response {
    let message = format!("No provider for model {model} supports image input");
    record_image_validation_warning(state, model, &message);
    super::request_errors::invalid_request_response(protocol, &message)
}

/// Build + record + respond for the NoCapableAvailable outcome.
/// Returns the client-facing `Response`.
pub(crate) fn no_capable_available_response(
    state: &AppState,
    model: &str,
    attempts: &[crate::image_routing::ImageAttempt],
    stage_marker: &str,
    bypass_engaged: bool,
    cooldown_secs: u64,
    protocol: WireProtocol,
) -> Response {
    let rendered = crate::response::image_route_exhausted_message(
        model,
        stage_marker,
        attempts,
        bypass_engaged,
    );
    if attempts.is_empty() {
        return legacy_no_provider_400(state, model, protocol);
    }
    record_all_provider_failure(state, model, &rendered);
    upstream_failure_response(rendered, cooldown_secs, protocol)
}

/// Build + record + respond for the AllProvidersFailed outcome.
///
/// `retry_after_secs` is the FINAL terminal value computed by the handler
/// via `crate::retry::terminal_retry_after_secs` (cooldown floor, upstream
/// `Retry-After` clamped by the cap when honoring is enabled).
#[allow(clippy::too_many_arguments)]
pub(crate) fn all_providers_failed_response(
    state: &AppState,
    model: &str,
    error: &str,
    attempts: &[crate::image_routing::ImageAttempt],
    stage_marker: Option<&str>,
    retry_after_secs: u64,
    protocol: WireProtocol,
    failure: Option<&crate::forward::UpstreamFailure>,
) -> Response {
    let rendered = crate::response::image_route_all_failed_message(stage_marker, error, attempts);
    record_all_provider_failure(state, model, &rendered);
    // A missing model: when the bindings ran out on a 404, the client gets a
    // 404 — never a 502 or a 503 "overloaded". The body follows the security
    // reviewer's rule (,
    // The upstream's own body raw when the last binding speaks the client's
    // wire, and on any other wire the upstream's message inside the client's
    // own error envelope, capped and redacted. Only when every attempt ended in
    // a missing-model 404 (rule 3): a route whose first binding was overloaded
    // and whose last model is gone keeps the retryable answer, not a "model not
    // found".
    if let Some(failure) = failure
        && failure.status == 404
        && !attempts.is_empty()
        && attempts.iter().all(|attempt| attempt.status == 404)
        && let Some(body) = failure.upstream_body.as_ref()
    {
        if same_wire(protocol, failure.upstream_format.clone()) {
            return (
                axum::http::StatusCode::NOT_FOUND,
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                body.clone(),
            )
                .into_response();
        }
        let message = missing_model_message(body);
        return (
            axum::http::StatusCode::NOT_FOUND,
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            crate::response::wire_error_body(
                &message,
                "invalid_request_error",
                "model_not_found",
                "invalid_request_error",
                protocol,
            ),
        )
            .into_response();
    }
    upstream_failure_response(rendered, retry_after_secs, protocol)
}

/// Whether an upstream on `format` speaks the client's `protocol` wire, so its
/// 404 body can be passed through unchanged.
fn same_wire(protocol: WireProtocol, format: Option<mw_core::types::ProviderFormat>) -> bool {
    use mw_core::types::ProviderFormat;
    match (protocol, format) {
        (WireProtocol::Messages, Some(ProviderFormat::Anthropic)) => true,
        (WireProtocol::ChatCompletions, Some(ProviderFormat::OpenAI | ProviderFormat::Ollama)) => {
            true
        }
        (WireProtocol::Responses, Some(ProviderFormat::OpenAIResponses)) => true,
        // An unknown or foreign wire is never assumed to be the client's.
        _ => false,
    }
}

/// The message a cross-wire 404 carries into the client's envelope: the
/// upstream's `error.message` (or `message`), else the body text — redacted of
/// credential-shaped content and capped, so a foreign error body cannot leak a
/// secret or a wall of text through another wire.
pub(crate) fn missing_model_message(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let message = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|value| {
            value
                .pointer("/error/message")
                .and_then(Value::as_str)
                .or_else(|| value.get("message").and_then(Value::as_str))
                .map(str::to_owned)
        })
        .unwrap_or_else(|| text.trim().to_owned());
    // Redact first, cap second: a credential is replaced whole, never cut.
    let redacted = mw_core::redaction::redact_text(&message);
    cap_message(redacted)
}

/// An error message capped to about 2 KB on a character boundary.
fn cap_message(message: String) -> String {
    const MAX_MESSAGE_BYTES: usize = 2_048;
    if message.len() <= MAX_MESSAGE_BYTES {
        return message;
    }
    let mut end = MAX_MESSAGE_BYTES;
    while end > 0 && !message.is_char_boundary(end) {
        end -= 1;
    }
    let mut capped = message[..end].to_owned();
    capped.push('…');
    capped
}

/// Moved verbatim from the three handler files (byte-identical copies).
pub(crate) fn record_all_provider_failure(state: &AppState, model: &str, error: &str) {
    let mut es = state.error_store.lock().unwrap_or_else(|e| e.into_inner());
    crate::error_capture::push_with_request_stack(
        &mut es,
        ErrorReport::new(
            ErrorCategory::UpstreamError,
            ErrorSeverity::Error,
            format!("All providers failed for model {model}: {error}"),
            String::new(),
        )
        .with_fingerprint(format!("upstream_terminal:all_providers_failed:{model}"))
        .with_metadata(serde_json::json!({
            "model": model,
            "classification": "all_providers_failed",
            "terminal": true,
        })),
    );
}

pub(crate) fn record_no_available_provider_failure(state: &AppState, model: &str) {
    let mut store = state.error_store.lock().unwrap_or_else(|e| e.into_inner());
    crate::error_capture::push_with_request_stack(
        &mut store,
        ErrorReport::new(
            ErrorCategory::UpstreamError,
            ErrorSeverity::Error,
            format!("No available providers for model: {model}"),
            String::new(),
        )
        .with_fingerprint(format!("upstream_terminal:no_available_providers:{model}"))
        .with_metadata(serde_json::json!({
            "model": model,
            "classification": "no_available_providers",
            "terminal": true,
        })),
    );
}

fn record_image_validation_warning(state: &AppState, model: &str, message: &str) {
    let mut store = state.error_store.lock().unwrap_or_else(|e| e.into_inner());
    crate::error_capture::push_with_request_stack(
        &mut store,
        ErrorReport::new(
            ErrorCategory::UpstreamError,
            ErrorSeverity::Warning,
            format!("Image request has no capable provider for model {model}: {message}"),
            String::new(),
        )
        .with_fingerprint(format!("request_validation:image_unsupported:{model}"))
        .with_metadata(serde_json::json!({
            "model": model,
            "classification": "unsupported_image_input",
            "terminal": false,
        })),
    );
}
