//! A configured native format and its HTTP compatibility envelope are separate
//! response contracts. Resolve only that declared pair; never use upstream
//! server/model labels as authority or accept a body containing both envelopes.
use super::*;

fn select(
    configured: &ProviderFormat,
    preferred: &ProviderFormat,
    value: &Value,
) -> Result<ProviderFormat, ()> {
    // Learned Chat/Messages flips already identify a different wire family.
    // Explicit native HTTP adapters normalize before entering this boundary.
    if !matches!(preferred, ProviderFormat::OpenAI | ProviderFormat::Mcp) {
        return Ok(preferred.clone());
    }
    let native = match configured {
        ProviderFormat::Gemini => value.get("candidates").is_some(),
        ProviderFormat::Bedrock => value.get("output").is_some() || value.get("content").is_some(),
        ProviderFormat::Ollama => value.get("message").is_some(),
        ProviderFormat::Mcp => value.get("content").is_some() || value.get("tool_calls").is_some(),
        _ => return Ok(preferred.clone()),
    };
    // Even malformed or empty competing envelopes are ambiguous. In particular,
    // an attacker cannot hide native calls by adding `choices: []` or null.
    let compatibility = value.get("choices").is_some();
    match (native, compatibility) {
        (true, true) => Err(()),
        (true, false) => Ok(configured.clone()),
        (false, true) => Ok(ProviderFormat::OpenAI),
        (false, false) => Ok(preferred.clone()),
    }
}

pub(super) fn prepare(
    context: &mut ProviderResponseContext<'_>,
    client_protocol: crate::protocol_bridge::WireProtocol,
) -> Option<Response> {
    if !context.config.enabled
        || !(200..300).contains(&context.response.status)
        || crate::native_ollama::is_native(context.entry)
        || crate::native_gemini::is_native(context.entry)
    {
        return None;
    }
    let ForwardedBody::Bytes(body) = &context.response.body else {
        return None;
    };
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        return None;
    };
    match select(&context.entry.format, &context.parser_format, &value) {
        Ok(format) => {
            context.parser_format = format;
            if let Some(observer) = context.leakage.as_mut() {
                observer.set_wire_formats(
                    context.parser_format.clone(),
                    audit_response_format(context.entry, &context.parser_format),
                );
            }
            None
        }
        Err(()) => {
            let message =
                "Upstream response contains conflicting native and compatibility envelopes";
            if let Some(tracker) = &context.health_outcome {
                tracker.cool_stream_error(502, message, false);
            }
            record_bridge_report(
                &context.error_store,
                ErrorSeverity::Error,
                "ambiguous_upstream_response",
                message.into(),
                context.trace_id,
            );
            Some(
                Response::builder()
                    .status(StatusCode::BAD_GATEWAY)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(wire_error_body(
                        message,
                        "server_error",
                        "ambiguous_upstream_response",
                        "api_error",
                        client_protocol,
                    )))
                    .expect("controlled upstream-format error response"),
            )
        }
    }
}
