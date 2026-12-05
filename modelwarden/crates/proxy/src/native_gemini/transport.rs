use super::{CodecError, normalizer::Normalizer};
use crate::{
    forward::{ForwardedBody, ForwardedResponse},
    protocol_bridge::{BridgeError, ForwardedProtocolResponse, WireProtocol},
};
use axum::{
    body::Bytes,
    http::{HeaderMap, Method, header},
};
use mw_core::{
    config::UpstreamTimeoutConfig, observability::error_monitoring::ErrorStore,
    types::ProviderEntry,
};
use serde_json::Value;
use std::{sync::Mutex, time::Duration};

const MAX_FRAME_BYTES: usize = 1024 * 1024;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn forward(
    client: &reqwest::Client,
    errors: &Mutex<ErrorStore>,
    timeouts: &UpstreamTimeoutConfig,
    entry: &ProviderEntry,
    support: &crate::request_analysis::BindingParameterSupport,
    headers: HeaderMap,
    protocol: WireProtocol,
    body: Value,
    on_dispatch: &mut (dyn FnMut() + Send),
) -> Result<ForwardedProtocolResponse, BridgeError> {
    if entry.transparent_forward {
        let path = reqwest::Url::parse(&entry.endpoint)
            .map_err(|_| BridgeError::InvalidRequest(CodecError::InvalidEndpoint.to_string()))?
            .path()
            .to_owned();
        let encoded = serde_json::to_vec(&body)
            .map_err(|_| BridgeError::InvalidRequest(CodecError::InvalidRequest.to_string()))?;
        let response = crate::forward::forward_response_with_timeouts_on_dispatch_with_support(
            client,
            Some(errors),
            entry,
            support,
            &Method::POST,
            &path,
            headers,
            encoded,
            timeouts,
            on_dispatch,
        )
        .await?;
        return Ok(ForwardedProtocolResponse {
            response,
            request_body: body,
            protocol,
            bridged: false,
            // A native binding's own request is never fitted by the bridge.
            thinking_strip_retry: None,
            transport_flip: None,
        });
    }
    validate_original_controls(protocol, &body)
        .map_err(|error| BridgeError::InvalidRequest(error.to_string()))?;
    // C7 and Gemini defect 4: read the client's level from any wire before the
    // conversion, resolve it, and emit it as `generationConfig.thinkingConfig`
    // after the native body exists. The client's own reasoning fields have no
    // Gemini form, so they are stripped either way: a request without a usable
    // level is answered, never refused.
    let native_thinking = crate::thinking_wire::gemini_native_thinking(entry, &body);
    let mut body = body;
    let stripped = strip_reasoning_controls(&mut body);
    if native_thinking.is_none() && !stripped.is_empty() {
        tracing::debug!(
            provider = %entry.name,
            dropped = ?stripped,
            "dropped reasoning controls the native Gemini adapter has no level for"
        );
    }
    let mut chat =
        crate::protocol_bridge::convert_request(protocol, WireProtocol::ChatCompletions, body)?;
    // A dialect-neutral request still carries the OpenAI SDK's defaults
    // (`store:false`, `stream_options.include_usage`, `max_completion_tokens`,
    // a `tools[].function.strict` flag). Only the inert shapes go; the
    // allow-list in `from_chat_request` stays the loud backstop for the rest.
    let dropped = strip_non_openai_controls(&mut chat);
    if !dropped.is_empty() {
        tracing::debug!(
            provider = %entry.name,
            dropped = ?dropped,
            "dropped Chat controls the native Gemini adapter cannot express"
        );
    }
    let mut native =
        super::from_chat_request(&chat).map_err(|e| BridgeError::InvalidRequest(e.to_string()))?;
    if let Some(plan) = &native_thinking {
        crate::thinking_wire::emit_gemini_native(plan, &mut native);
    }
    let mut target = entry.clone();
    target.endpoint = super::request_url(entry, chat["stream"] == true)
        .map_err(|e| BridgeError::InvalidRequest(e.to_string()))?;
    let path = reqwest::Url::parse(&target.endpoint)
        .map_err(|_| BridgeError::InvalidRequest(CodecError::InvalidEndpoint.to_string()))?
        .path()
        .to_owned();
    let encoded = serde_json::to_vec(&native)
        .map_err(|_| BridgeError::InvalidRequest(CodecError::InvalidRequest.to_string()))?;
    let first_frame_wait_secs =
        timeouts.sse_first_event_wait_secs(crate::context_gate::approximate_input_tokens(&encoded));
    let mut response = crate::forward::forward_response_with_timeouts_on_dispatch_with_support(
        client,
        Some(errors),
        &target,
        support,
        &Method::POST,
        &path,
        headers,
        encoded,
        timeouts,
        on_dispatch,
    )
    .await?;
    if (200..300).contains(&response.status) {
        response = normalize(response, &entry.model, first_frame_wait_secs)
            .await
            .map_err(|e| BridgeError::Upstream(e.to_string().into()))?;
    }
    Ok(ForwardedProtocolResponse {
        response,
        request_body: chat,
        protocol: WireProtocol::ChatCompletions,
        bridged: protocol != WireProtocol::ChatCompletions,
        // A native binding's own request is never fitted by the bridge.
        thinking_strip_retry: None,
        transport_flip: None,
    })
}

/// Conversion removes these fields for ordinary compatibility forwarding.
/// Admit only their neutral values here: native Gemini has no corresponding
/// background job, stored-response history, inclusion or truncation contract.
/// Inspect the original wire body so an active control cannot disappear first.
/// The client's reasoning controls, which have no form on the native Gemini
/// wire (the level travels as `thinkingConfig`): Chat `reasoning_effort`,
/// Responses `reasoning.effort`, Messages `output_config.effort` and
/// `thinking`. Returns what was removed; a `disabled` thinking is not a drop,
/// it is honoured as off.
fn strip_reasoning_controls(body: &mut Value) -> Vec<String> {
    let Some(object) = body.as_object_mut() else {
        return Vec::new();
    };
    let mut removed = crate::thinking_profiles::strip_effort_fields(object);
    if let Some(config) = object
        .get_mut("output_config")
        .and_then(Value::as_object_mut)
        && config.remove("effort").is_some()
    {
        removed.push("output_config.effort".to_string());
    }
    if object
        .get("output_config")
        .and_then(Value::as_object)
        .is_some_and(serde_json::Map::is_empty)
    {
        object.remove("output_config");
    }
    if let Some(thinking) = object.remove("thinking") {
        let kind = thinking
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if kind != "disabled" {
            removed.push(format!("thinking.{kind}"));
        }
    }
    removed
}

/// Drop the Chat fields no non-OpenAI dialect can express before
/// [`super::from_chat_request`] sees them, so an OpenAI SDK client's defaults
/// (`store: false`, `stream_options: {include_usage: true}`,
/// `tools[].function.strict: false`) no longer buy a 400 from a native Gemini
/// binding.
///
/// The names and their value conditions are the shared
/// [`crate::protocol_bridge::NON_OPENAI_CHAT_FIELDS`] table, not a copy, so the
/// Gemini drop and the Chat -> Messages drop cannot drift. Anything the table
/// calls non-inert is left in place and still refused by the allow-list.
pub(super) fn strip_non_openai_controls(body: &mut Value) -> Vec<String> {
    let Some(object) = body.as_object_mut() else {
        return Vec::new();
    };
    let mut removed = Vec::new();
    for key in crate::protocol_bridge::NON_OPENAI_CHAT_FIELDS {
        if object
            .get(*key)
            .is_some_and(|value| crate::protocol_bridge::chat_field_is_inert(key, value))
        {
            object.remove(*key);
            removed.push((*key).to_string());
        }
    }
    // `text` is inert only as the bare verbosity block. A `text` carrying
    // `format` is a schema contract with no Gemini form, and the
    // Responses -> Chat bridge does not turn it into `response_format`, so it
    // stays refused rather than silently answering unconstrained.
    if object
        .get("text")
        .and_then(Value::as_object)
        .is_some_and(|text| text.len() == 1 && text.contains_key("verbosity"))
    {
        object.remove("text");
        removed.push("text".to_string());
    }
    removed
}

fn validate_original_controls(protocol: WireProtocol, body: &Value) -> Result<(), CodecError> {
    match protocol {
        WireProtocol::Responses => {
            for (key, neutral) in [
                ("background", serde_json::json!(false)),
                ("store", serde_json::json!(false)),
                ("previous_response_id", Value::Null),
                ("include", serde_json::json!([])),
                ("truncation", serde_json::json!("disabled")),
            ] {
                if body.get(key).is_some_and(|value| value != &neutral) {
                    return Err(CodecError::UnsupportedParameter);
                }
            }
        }
        WireProtocol::Messages => {
            // Claude Code sends `adaptive` (or `enabled` with a budget) on
            // every turn; those are stripped before the conversion and never
            // refused. Only an unknown shape is.
            if body.get("thinking").is_some_and(|thinking| {
                !thinking
                    .get("type")
                    .and_then(Value::as_str)
                    .is_some_and(|kind| matches!(kind, "disabled" | "adaptive" | "enabled"))
            }) {
                return Err(CodecError::UnsupportedParameter);
            }
        }
        WireProtocol::ChatCompletions => {}
    }
    Ok(())
}

async fn normalize(
    response: ForwardedResponse,
    model: &str,
    first_frame_wait_secs: u64,
) -> Result<ForwardedResponse, CodecError> {
    let ForwardedResponse {
        status,
        mut headers,
        body,
        prefix_bytes,
    } = response;
    for name in [
        header::CONTENT_LENGTH,
        header::CONTENT_ENCODING,
        header::ETAG,
    ] {
        headers.remove(name);
    }
    let (body, prefix, kind) = match body {
        ForwardedBody::Bytes(bytes) => {
            if bytes.len() > MAX_FRAME_BYTES {
                return Err(CodecError::FrameTooLarge);
            }
            let frame = serde_json::from_slice(&bytes).map_err(|_| CodecError::InvalidResponse)?;
            let value = Normalizer::new(model).convert(frame, false)?;
            let bytes = serde_json::to_vec(&value).map_err(|_| CodecError::InvalidResponse)?;
            (ForwardedBody::Bytes(bytes), None, "application/json")
        }
        ForwardedBody::Stream(upstream) => {
            let mut stream = NativeStream {
                upstream,
                normalizer: Normalizer::new(model),
                buffer: Vec::new(),
                chunk: Bytes::from(prefix_bytes.unwrap_or_default()),
                cursor: 0,
                eof: false,
            };
            let first =
                tokio::time::timeout(Duration::from_secs(first_frame_wait_secs), stream.next())
                    .await
                    .map_err(|_| CodecError::FirstFrameTimeout)??
                    .ok_or(CodecError::MissingTerminal)?;
            let stream = futures::stream::try_unfold(stream, |mut state| async move {
                Ok::<_, CodecError>(state.next().await?.map(|frame| (frame, state)))
            });
            let mut response = axum::http::Response::new(reqwest::Body::wrap_stream(stream));
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                axum::http::HeaderValue::from_static("text/event-stream"),
            );
            (
                ForwardedBody::Stream(response.into()),
                Some(first.to_vec()),
                "text/event-stream",
            )
        }
    };
    headers.insert(
        header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static(kind),
    );
    Ok(ForwardedResponse {
        status,
        headers,
        body,
        prefix_bytes: prefix,
    })
}

struct NativeStream {
    upstream: reqwest::Response,
    normalizer: Normalizer,
    buffer: Vec<u8>,
    chunk: Bytes,
    cursor: usize,
    eof: bool,
}

impl NativeStream {
    async fn next(&mut self) -> Result<Option<Bytes>, CodecError> {
        if self.eof {
            return Ok(None);
        }
        loop {
            if let Some(frame) = crate::stream_sse::drain_next_complete_sse_event(&mut self.buffer)
            {
                let Some(event) = crate::stream_sse::parse_sse(&frame) else {
                    if std::str::from_utf8(&frame).is_err() {
                        return Err(CodecError::InvalidResponse);
                    }
                    continue;
                };
                let value =
                    serde_json::from_str(&event.data).map_err(|_| CodecError::InvalidResponse)?;
                let normalized = self.normalizer.convert(value, true)?;
                return Ok(Some(Bytes::from(format!("data: {}\n\n", normalized))));
            }
            if self.cursor < self.chunk.len() {
                let remaining = &self.chunk[self.cursor..];
                let length = remaining
                    .iter()
                    .position(|b| *b == b'\n')
                    .map_or(remaining.len(), |i| i + 1);
                if self.buffer.len().saturating_add(length) > MAX_FRAME_BYTES {
                    return Err(CodecError::FrameTooLarge);
                }
                self.buffer.extend_from_slice(&remaining[..length]);
                self.cursor += length;
                continue;
            }
            match self
                .upstream
                .chunk()
                .await
                .map_err(|_| CodecError::ReadFailed)?
            {
                Some(bytes) => {
                    self.chunk = bytes;
                    self.cursor = 0;
                }
                None => {
                    self.eof = true;
                    if self.buffer.iter().any(|b| !b.is_ascii_whitespace())
                        || !self.normalizer.terminal
                    {
                        return Err(CodecError::MissingTerminal);
                    }
                    return Ok(Some(Bytes::from_static(b"data: [DONE]\n\n")));
                }
            }
        }
    }
}
