use super::{CodecError, NdjsonDecoder};
use crate::{
    forward::{ForwardedBody, ForwardedResponse},
    protocol_bridge::{BridgeError, ForwardedProtocolResponse, WireProtocol},
};
use axum::body::Bytes;
use axum::http::{HeaderMap, Method, header};
use mw_core::{
    config::UpstreamTimeoutConfig,
    observability::error_monitoring::ErrorStore,
    types::{ProviderEntry, ProviderFormat},
};
use serde_json::{Value, json};
use std::{collections::HashSet, sync::Mutex, time::Duration};

const MAX_FRAME_BYTES: usize = 1024 * 1024;
const MAX_TOOL_CALLS: usize = 1024;

/// An explicit native endpoint preserves existing Ollama-labelled OpenAI
/// compatibility gateways. Query/fragment text cannot select a transport.
pub(crate) fn is_native(entry: &ProviderEntry) -> bool {
    !entry.transparent_forward && native_endpoint(entry)
}

pub(crate) fn native_endpoint(entry: &ProviderEntry) -> bool {
    matches!(entry.format, ProviderFormat::Ollama)
        && reqwest::Url::parse(&entry.endpoint)
            .is_ok_and(|url| url.path().trim_end_matches('/').ends_with("/api/chat"))
}

/// Only parsers/encoders use this internal representation. Audit, trace and
/// replay retain the actual upstream identity in entry.format.
#[cfg(test)]
pub(crate) fn response_format(entry: &ProviderEntry) -> ProviderFormat {
    if is_native(entry) {
        ProviderFormat::OpenAI
    } else {
        entry.format.clone()
    }
}

pub(crate) fn prepare_native_request(
    client_protocol: WireProtocol,
    entry: &ProviderEntry,
    body: Value,
) -> Result<(Value, Value), BridgeError> {
    let client_supplied = crate::protocol_bridge::snapshot_client_parameters(&body);
    let mut chat = crate::protocol_bridge::convert_request_for_native_codec(client_protocol, body)?;
    crate::protocol_bridge::apply_native_chat_parameter_overrides(
        &mut chat,
        entry,
        client_supplied,
        crate::protocol_bridge::NativeChatTarget::Ollama,
    );
    let native = super::from_chat_request(&chat)
        .map_err(|error| BridgeError::InvalidRequest(error.to_string()))?;
    Ok((chat, native))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn forward(
    client: &reqwest::Client,
    error_store: &Mutex<ErrorStore>,
    timeouts: &UpstreamTimeoutConfig,
    entry: &ProviderEntry,
    support: &crate::request_analysis::BindingParameterSupport,
    headers: HeaderMap,
    client_protocol: WireProtocol,
    body: Value,
    on_dispatch: &mut (dyn FnMut() + Send),
) -> Result<ForwardedProtocolResponse, BridgeError> {
    if entry.transparent_forward {
        let encoded = serde_json::to_vec(&body)
            .map_err(|_| BridgeError::InvalidRequest(CodecError::InvalidRequest.to_string()))?;
        let response = crate::forward::forward_response_with_timeouts_on_dispatch_with_support(
            client,
            Some(error_store),
            entry,
            support,
            &Method::POST,
            "/api/chat",
            headers,
            encoded,
            timeouts,
            on_dispatch,
        )
        .await?;
        return Ok(ForwardedProtocolResponse {
            response,
            request_body: body,
            protocol: client_protocol,
            bridged: false,
            // A native binding's own request is never fitted by the bridge.
            context_fit: None,
            thinking_strip_retry: None,
            transport_flip: None,
        });
    }
    let (chat, native) = prepare_native_request(client_protocol, entry, body)?;
    let encoded = serde_json::to_vec(&native)
        .map_err(|_| BridgeError::InvalidRequest(CodecError::InvalidRequest.to_string()))?;
    let first_frame_wait_secs =
        timeouts.sse_first_event_wait_secs(crate::context_gate::approximate_input_tokens(&encoded));
    let mut response = crate::forward::forward_response_with_timeouts_on_dispatch_with_support(
        client,
        Some(error_store),
        entry,
        support,
        &Method::POST,
        "/api/chat",
        headers,
        encoded,
        timeouts,
        on_dispatch,
    )
    .await?;
    if (200..300).contains(&response.status) {
        response = normalize(response, &entry.model, first_frame_wait_secs)
            .await
            .map_err(|error| BridgeError::Upstream(error.to_string().into()))?;
    }
    Ok(ForwardedProtocolResponse {
        response,
        request_body: chat,
        protocol: WireProtocol::ChatCompletions,
        bridged: client_protocol != WireProtocol::ChatCompletions,
        // A native binding's own request is never fitted by the bridge.
        context_fit: None,
        thinking_strip_retry: None,
        transport_flip: None,
    })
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
        ..
    } = response;
    for name in [
        header::CONTENT_LENGTH,
        header::CONTENT_ENCODING,
        header::ETAG,
    ] {
        headers.remove(name);
    }
    let normalizer = Normalizer::new(model);
    let (body, prefix_bytes, content_type) = match body {
        ForwardedBody::Bytes(bytes) => {
            if bytes.len() > MAX_FRAME_BYTES {
                return Err(CodecError::FrameTooLarge);
            }
            // Non-streaming must be one JSON document, including pretty JSON.
            // Never collapse unexpected NDJSON by retaining only its last frame.
            let value: Value =
                serde_json::from_slice(&bytes).map_err(|_| CodecError::MalformedFrame)?;
            let bytes = serde_json::to_vec(&value).map_err(|_| CodecError::InvalidResponse)?;
            let mut decoder = NdjsonDecoder::new(MAX_FRAME_BYTES)?;
            let mut frame = None;
            decoder.push(&bytes, |value| frame = Some(value))?;
            decoder.finish(|value| frame = Some(value))?;
            let frame = frame.ok_or(CodecError::InvalidResponse)?;
            let value = normalizer.buffered(frame)?;
            let bytes = serde_json::to_vec(&value).map_err(|_| CodecError::InvalidResponse)?;
            (ForwardedBody::Bytes(bytes), None, "application/json")
        }
        ForwardedBody::Stream(upstream) => {
            let mut stream = NativeStream {
                upstream,
                decoder: NdjsonDecoder::new(MAX_FRAME_BYTES)?,
                chunk: Bytes::new(),
                cursor: 0,
                normalizer,
            };
            // One deadline: dribbling bytes cannot extend the first-frame wait.
            let first =
                tokio::time::timeout(Duration::from_secs(first_frame_wait_secs), stream.next())
                    .await
                    .map_err(|_| CodecError::FirstFrameTimeout)??
                    .ok_or(CodecError::MissingTerminal)?;
            let stream = futures::stream::try_unfold(stream, |mut state| async move {
                Ok::<_, CodecError>(state.next().await?.map(|bytes| (bytes, state)))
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
        content_type
            .parse()
            .map_err(|_| CodecError::InvalidResponse)?,
    );
    Ok(ForwardedResponse {
        status,
        headers,
        body,
        prefix_bytes,
        opening_error: None,
        precollected_bridged_sse: None,
    })
}

struct NativeStream {
    upstream: reqwest::Response,
    decoder: NdjsonDecoder,
    chunk: Bytes,
    cursor: usize,
    normalizer: Normalizer,
}

impl NativeStream {
    async fn next(&mut self) -> Result<Option<Bytes>, CodecError> {
        while !self.decoder.is_terminal() {
            let mut frame = None;
            if self.cursor < self.chunk.len() {
                let remaining = &self.chunk[self.cursor..];
                let length = remaining
                    .iter()
                    .position(|b| *b == b'\n')
                    .map_or(remaining.len(), |index| index + 1);
                self.decoder
                    .push(&remaining[..length], |value| frame = Some(value))?;
                self.cursor += length;
            } else if let Some(chunk) = self
                .upstream
                .chunk()
                .await
                .map_err(|_| CodecError::ReadFailed)?
            {
                self.chunk = chunk;
                self.cursor = 0;
            } else {
                self.decoder.finish(|value| frame = Some(value))?;
            }
            if let Some(frame) = frame {
                return self.normalizer.stream(frame).map(Some);
            }
        }
        Ok(None)
    }
}

struct Normalizer {
    id: String,
    model: String,
    created: i64,
    next_tool: u64,
    ids: HashSet<String>,
    indices: HashSet<u64>,
}

impl Normalizer {
    fn new(model: &str) -> Self {
        Self {
            id: format!("chatcmpl-{}", uuid::Uuid::new_v4()),
            model: model.into(),
            created: chrono::Utc::now().timestamp(),
            next_tool: 0,
            ids: HashSet::new(),
            indices: HashSet::new(),
        }
    }

    fn message(&mut self, frame: &Value) -> Result<Value, CodecError> {
        let mut message = json!({"role":"assistant", "content":frame["message"]["content"].as_str().unwrap_or("")});
        if let Some(thinking) = frame["message"]["thinking"].as_str() {
            message["reasoning_content"] = json!(thinking);
        }
        if let Some(calls) = frame["message"]["tool_calls"].as_array() {
            let mut converted = Vec::new();
            for call in calls {
                if self.ids.len() >= MAX_TOOL_CALLS {
                    return Err(CodecError::FrameTooLarge);
                }
                let function = &call["function"];
                let name = function["name"]
                    .as_str()
                    .ok_or(CodecError::InvalidResponse)?;
                let index = function["index"].as_u64().unwrap_or(self.next_tool);
                self.next_tool = index.checked_add(1).ok_or(CodecError::InvalidResponse)?;
                let id = call["id"]
                    .as_str()
                    .filter(|id| !id.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("ollama:{index}:{name}"));
                if !self.ids.insert(id.clone()) || !self.indices.insert(index) {
                    return Err(CodecError::InvalidResponse);
                }
                // Malformed strings remain inspectable by the safety pipeline.
                let arguments = function["arguments"]
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| function["arguments"].to_string());
                converted.push(json!({"index":index,"id":id,"type":"function","function":{"name":name,"arguments":arguments}}));
            }
            message["tool_calls"] = Value::Array(converted);
        }
        Ok(message)
    }

    fn finish_reason(&self, frame: &Value) -> &'static str {
        if frame["done_reason"] == "length" {
            "length"
        } else if !self.ids.is_empty() {
            "tool_calls"
        } else {
            "stop"
        }
    }

    fn usage(frame: &Value) -> Option<Value> {
        let input = frame.get("prompt_eval_count").and_then(Value::as_u64);
        let output = frame.get("eval_count").and_then(Value::as_u64);
        let cached = frame
            .get("prompt_eval_cached_count")
            .and_then(Value::as_u64);
        let reasoning = frame
            .get("eval_thinking_count")
            .or_else(|| frame.get("reasoning_tokens"))
            .or_else(|| frame.get("thinking_tokens"))
            .and_then(Value::as_u64);
        if input.is_none() && output.is_none() && cached.is_none() && reasoning.is_none() {
            return None;
        }
        let mut usage = serde_json::Map::new();
        if let Some(prompt_tokens) = input {
            usage.insert("prompt_tokens".into(), json!(prompt_tokens));
        }
        if let Some(completion_tokens) = output {
            usage.insert("completion_tokens".into(), json!(completion_tokens));
        }
        if let (Some(prompt_tokens), Some(completion_tokens)) = (input, output) {
            usage.insert(
                "total_tokens".into(),
                json!(prompt_tokens.saturating_add(completion_tokens)),
            );
        }
        if let Some(cached) = cached {
            usage.insert(
                "prompt_tokens_details".into(),
                json!({"cached_tokens": cached}),
            );
        }
        if let Some(reasoning) = reasoning {
            let clamped = output.map_or(reasoning, |c| reasoning.min(c));
            usage.insert(
                "completion_tokens_details".into(),
                json!({"reasoning_tokens": clamped}),
            );
        }
        Some(Value::Object(usage))
    }

    fn buffered(mut self, frame: Value) -> Result<Value, CodecError> {
        if frame["done"] != true {
            return Err(CodecError::MissingTerminal);
        }
        let message = self.message(&frame)?;
        let mut value = json!({"id":self.id,"object":"chat.completion","created":self.created,"model":self.model,
            "choices":[{"index":0,"message":message,"finish_reason":self.finish_reason(&frame)}]});
        if let Some(usage) = Self::usage(&frame) {
            value["usage"] = usage;
        }
        Self::logprobs(&frame, &mut value);
        Ok(value)
    }

    fn stream(&mut self, frame: Value) -> Result<Bytes, CodecError> {
        let message = self.message(&frame)?;
        let mut value = json!({"id":self.id,"object":"chat.completion.chunk","created":self.created,"model":self.model,
            "choices":[{"index":0,"delta":message,"finish_reason":null}]});
        if frame["done"] == true {
            value["choices"][0]["finish_reason"] = json!(self.finish_reason(&frame));
            if let Some(usage) = Self::usage(&frame) {
                value["usage"] = usage;
            }
        }
        Self::logprobs(&frame, &mut value);
        let mut wire = String::new();
        if value["choices"][0]["delta"]["tool_calls"]
            .as_array()
            .is_some_and(|calls| !calls.is_empty())
        {
            // Native frames may mix complete calls, thinking and visible text.
            // Keep non-tool deltas independent so per-call buffering cannot
            // discard their reasoning, identity or probability metadata.
            let mut text = value.clone();
            if let Some(delta) = text["choices"][0]["delta"].as_object_mut() {
                delta.remove("tool_calls");
            }
            text["choices"][0]["finish_reason"] = Value::Null;
            if let Some(object) = text.as_object_mut() {
                object.remove("usage");
            }
            wire.push_str(&format!("data: {text}\n\n"));
            if let Some(delta) = value["choices"][0]["delta"].as_object_mut() {
                delta.remove("content");
                delta.remove("reasoning_content");
            }
            if let Some(choice) = value["choices"][0].as_object_mut() {
                choice.remove("logprobs");
            }
        }
        wire.push_str(&format!("data: {value}\n\n"));
        if frame["done"] == true {
            wire.push_str("data: [DONE]\n\n");
        }
        Ok(Bytes::from(wire))
    }

    fn logprobs(frame: &Value, value: &mut Value) {
        if frame["logprobs"].is_array() {
            value["choices"][0]["logprobs"] = json!({"content":frame["logprobs"]});
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_ollama_normalizer_extracts_and_clamps_reasoning_tokens() {
        let buffered = Normalizer::new("qwen3")
            .buffered(json!({
                "message": {"role": "assistant", "content": "ok"},
                "done": true,
                "done_reason": "stop",
                "prompt_eval_count": 120,
                "eval_count": 40,
                "eval_thinking_count": 25
            }))
            .unwrap();
        assert_eq!(
            buffered["usage"]["completion_tokens_details"]["reasoning_tokens"],
            25
        );

        let clamped = Normalizer::new("qwen3")
            .buffered(json!({
                "message": {"role": "assistant", "content": "ok"},
                "done": true,
                "done_reason": "stop",
                "prompt_eval_count": 10,
                "eval_count": 15,
                "thinking_tokens": 99
            }))
            .unwrap();
        assert_eq!(
            clamped["usage"]["completion_tokens_details"]["reasoning_tokens"],
            15
        );
    }
}
