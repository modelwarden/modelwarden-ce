//! Incremental encoding of safety-processed native Ollama Chat frames.
//! Text is emitted immediately; only the bounded Responses terminal snapshot
//! retains completed text. Native tool calls carry complete arguments.
use super::CodecError;
use crate::protocol_bridge::WireProtocol;
use axum::{
    body::{Body, Bytes},
    response::Response,
};
use futures::{Stream, StreamExt};
use mw_core::observability::error_monitoring::{
    ErrorCategory, ErrorReport, ErrorSeverity, ErrorStore,
};
use mw_core::types::ProviderFormat;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

const MAX_SNAPSHOT_BYTES: usize = 50 * 1024 * 1024;
type Source = Pin<Box<dyn Stream<Item = Result<Bytes, axum::Error>> + Send>>;

#[cfg(test)]
#[path = "client_stream_tests.rs"]
mod tests;

/// Request-local ownership of a failure introduced by the final encoder.
/// An upstream body error remains owned by its original response driver.
#[derive(Clone, Default)]
pub(crate) struct EncodingFailure(Arc<AtomicBool>);

impl EncodingFailure {
    #[cfg(test)]
    pub(crate) fn occurred(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

pub(crate) fn encode(
    response: Response,
    target: WireProtocol,
    model: &str,
    max_incomplete_event_bytes: usize,
    errors: Option<Arc<Mutex<ErrorStore>>>,
    trace_id: uuid::Uuid,
) -> Response {
    encode_with_source(
        response,
        target,
        model,
        max_incomplete_event_bytes,
        errors,
        trace_id,
        ProviderFormat::Ollama,
    )
}

pub(crate) fn encode_with_source(
    response: Response,
    target: WireProtocol,
    model: &str,
    max_incomplete_event_bytes: usize,
    errors: Option<Arc<Mutex<ErrorStore>>>,
    trace_id: uuid::Uuid,
    source_format: ProviderFormat,
) -> Response {
    let (mut parts, body) = response.into_parts();
    parts.headers.remove(axum::http::header::CONTENT_LENGTH);
    let failure = EncodingFailure::default();
    parts.extensions.insert(failure.clone());
    let state = State {
        source: Box::pin(body.into_data_stream()),
        pending: Vec::new(),
        chunk: Bytes::new(),
        cursor: 0,
        max_incomplete_event_bytes,
        encoder: Encoder::new(target, model, source_format.clone()),
        errors,
        trace_id,
        failure,
        source_format,
        source_ended: false,
    };
    let stream = futures::stream::try_unfold(state, |mut state| async move {
        match state.next().await {
            Ok(bytes) => Ok(bytes.map(|bytes| (bytes, state))),
            // The response driver already reports and finalizes upstream body
            // errors. Propagate them without inventing a second encoder fault.
            Err(CodecError::ReadFailed) => Err(ClientStreamError {
                message: source_error_message(&state.source_format, CodecError::ReadFailed),
            }),
            Err(error) => {
                state.failure.0.store(true, Ordering::Release);
                let classification = source_classification(&state.source_format);
                if let Some(store) = &state.errors {
                    let report = ErrorReport::new(
                        ErrorCategory::UpstreamError,
                        ErrorSeverity::Error,
                        source_error_message(&state.source_format, error),
                        String::new(),
                    ).with_fingerprint(classification)
                        .with_metadata(json!({"classification":classification,
                            "source_format":source_slug(&state.source_format),
                            "trace_id":(!state.trace_id.is_nil()).then(|| state.trace_id.to_string())}));
                    store.lock().unwrap_or_else(|e| e.into_inner()).push(report);
                }
                Err(ClientStreamError {
                    message: source_error_message(&state.source_format, error),
                })
            }
        }
    });
    Response::from_parts(parts, Body::from_stream(stream))
}

#[derive(Debug)]
struct ClientStreamError {
    message: String,
}

impl std::fmt::Display for ClientStreamError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for ClientStreamError {}

fn source_slug(source_format: &ProviderFormat) -> &'static str {
    match source_format {
        ProviderFormat::Gemini => "gemini",
        ProviderFormat::Ollama => "ollama",
        _ => "native",
    }
}

fn source_classification(source_format: &ProviderFormat) -> &'static str {
    match source_format {
        ProviderFormat::Gemini => "native_gemini_client_stream",
        ProviderFormat::Ollama => "native_ollama_client_stream",
        _ => "native_provider_client_stream",
    }
}

fn source_error_message(source_format: &ProviderFormat, error: CodecError) -> String {
    match source_format {
        ProviderFormat::Gemini => error
            .to_string()
            .replacen("native Ollama", "native Gemini", 1),
        ProviderFormat::Ollama => error.to_string(),
        _ => format!("native provider client stream failed: {error:?}"),
    }
}

struct State {
    source: Source,
    pending: Vec<u8>,
    chunk: Bytes,
    cursor: usize,
    max_incomplete_event_bytes: usize,
    encoder: Encoder,
    errors: Option<Arc<Mutex<ErrorStore>>>,
    trace_id: uuid::Uuid,
    failure: EncodingFailure,
    source_format: ProviderFormat,
    /// The source has ended: never read again, and `pending` is closed input.
    source_ended: bool,
}

impl State {
    /// Complete events may exceed the incomplete-event budget. Keep only an
    /// unfinished suffix between reads; consume coalesced frames by cursor so
    /// a large transport chunk does not require repeated front-of-Vec moves.
    fn take_frame(&mut self) -> Result<Option<Bytes>, CodecError> {
        let remaining = &self.chunk[self.cursor..];
        if remaining.is_empty() {
            return Ok(None);
        }
        let boundary_end = if self.pending.is_empty() {
            None
        } else {
            // The longest delimiter is CRLF CRLF. A delimiter split across
            // reads needs at most three bytes from either side of the join.
            let tail = &self.pending[self.pending.len().saturating_sub(3)..];
            let head = &remaining[..remaining.len().min(3)];
            let mut boundary = [0; 6];
            boundary[..tail.len()].copy_from_slice(tail);
            boundary[tail.len()..tail.len() + head.len()].copy_from_slice(head);
            crate::stream_sse::next_complete_sse_event_bounds(
                &boundary[..tail.len() + head.len()],
                0,
            )
            .map(|(_, end)| end - tail.len())
        };
        let end = boundary_end.or_else(|| {
            crate::stream_sse::next_complete_sse_event_bounds(remaining, 0).map(|(_, end)| end)
        });
        if let Some(end) = end {
            let frame = if self.pending.is_empty() {
                self.chunk.slice(self.cursor..self.cursor + end)
            } else {
                self.pending.extend_from_slice(&remaining[..end]);
                Bytes::from(std::mem::take(&mut self.pending))
            };
            self.cursor += end;
            return Ok(Some(frame));
        }
        if self.pending.len().saturating_add(remaining.len()) > self.max_incomplete_event_bytes {
            return Err(CodecError::ClientIncompleteEventTooLarge);
        }
        self.pending.extend_from_slice(remaining);
        self.cursor = self.chunk.len();
        Ok(None)
    }

    /// At the source's end every byte is in `pending`, read as closed input: a
    /// last event whose blank line ends in a lone CR is complete (review #27036).
    fn take_closed_frame(&mut self) -> Option<Bytes> {
        crate::stream_sse::drain_next_sse_event(&mut self.pending, true).map(Bytes::from)
    }

    async fn next(&mut self) -> Result<Option<Bytes>, CodecError> {
        while !self.encoder.done {
            let frame = if self.source_ended {
                let Some(frame) = self.take_closed_frame() else {
                    return Err(CodecError::MissingTerminal);
                };
                Some(frame)
            } else {
                self.take_frame()?
            };
            if let Some(frame) = frame {
                let Some(event) = crate::stream_sse::parse_sse(&frame) else {
                    continue;
                };
                let wire = self.encoder.event(&event.data)?;
                if !wire.is_empty() {
                    return Ok(Some(Bytes::from(wire)));
                }
            } else {
                match self.source.next().await {
                    Some(Ok(chunk)) => {
                        self.chunk = chunk;
                        self.cursor = 0;
                    }
                    Some(Err(_)) => return Err(CodecError::ReadFailed),
                    None => self.source_ended = true,
                }
            }
        }
        Ok(None)
    }
}

struct Encoder {
    target: WireProtocol,
    id: String,
    model: String,
    started: bool,
    done: bool,
    sequence: u64,
    output: Vec<Value>,
    open_text: Option<(usize, bool)>,
    tool_ids: HashSet<String>,
    bytes: usize,
    finish_reason: String,
    usage: Value,
    source_format: ProviderFormat,
}

impl Encoder {
    fn new(target: WireProtocol, model: &str, source_format: ProviderFormat) -> Self {
        Self {
            target,
            id: format!("resp-{}", uuid::Uuid::new_v4()),
            model: model.into(),
            started: false,
            done: false,
            sequence: 0,
            output: Vec::new(),
            open_text: None,
            tool_ids: HashSet::new(),
            bytes: 0,
            finish_reason: "stop".into(),
            usage: json!({}),
            source_format,
        }
    }

    fn push(&mut self, wire: &mut Vec<u8>, mut event: Value) {
        if self.target == WireProtocol::Responses {
            event["sequence_number"] = json!(self.sequence);
            self.sequence += 1;
        }
        wire.extend_from_slice(
            format!(
                "event: {}\ndata: {event}\n\n",
                event["type"].as_str().unwrap_or("error")
            )
            .as_bytes(),
        );
    }

    fn event(&mut self, data: &str) -> Result<Vec<u8>, CodecError> {
        let mut wire = Vec::new();
        if data.trim() == "[DONE]" {
            self.finish(&mut wire);
            return Ok(wire);
        }
        let value: Value = serde_json::from_str(data).map_err(|_| CodecError::MalformedFrame)?;
        if value.get("error").is_some() || value["type"] == "error" {
            self.done = true;
            let message = format!(
                "Native {} upstream stream failed",
                match &self.source_format {
                    ProviderFormat::Gemini => "Gemini",
                    ProviderFormat::Ollama => "Ollama",
                    _ => "provider",
                }
            );
            self.push(
                &mut wire,
                json!({"type":"error","error":{"type":"upstream_error","message":message}}),
            );
            return Ok(wire);
        }
        if !self.started {
            self.started = true;
            if let Some(id) = value["id"].as_str() {
                self.id = id.into();
            }
            match self.target {
                WireProtocol::Messages => self.push(&mut wire, json!({"type":"message_start","message":{
                    "id":self.id,"type":"message","role":"assistant","model":self.model,"content":[],
                    "stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":0,"output_tokens":0}}})),
                WireProtocol::Responses => self.push(&mut wire, json!({"type":"response.created","response":{
                    "id":self.id,"object":"response","status":"in_progress","model":self.model,"output":[]}})),
                WireProtocol::ChatCompletions => return Err(CodecError::InvalidResponse),
            }
        }
        if let Some(usage_obj) = value.get("usage").and_then(Value::as_object) {
            if !self.usage.is_object() {
                self.usage = Value::Object(serde_json::Map::new());
            }
            if let Some(dest) = self.usage.as_object_mut() {
                merge_usage_fields(dest, usage_obj);
            }
        }
        let Some(choice) = value["choices"].as_array().and_then(|c| c.first()) else {
            return Ok(wire);
        };
        let delta = &choice["delta"];
        for (field, thinking) in [("reasoning_content", true), ("content", false)] {
            if let Some(text) = delta[field].as_str().filter(|s| !s.is_empty()) {
                self.text(&mut wire, text, thinking)?;
            }
        }
        if let Some(calls) = delta["tool_calls"].as_array() {
            for call in calls {
                self.tool(&mut wire, call)?;
            }
        }
        if let Some(reason) = choice["finish_reason"].as_str() {
            self.finish_reason = reason.into();
        }
        Ok(wire)
    }

    fn reserve(&mut self, length: usize) -> Result<(), CodecError> {
        self.bytes = self
            .bytes
            .checked_add(length)
            .filter(|n| *n <= MAX_SNAPSHOT_BYTES)
            .ok_or(CodecError::ClientSnapshotTooLarge)?;
        if self.output.len() >= 4096 {
            return Err(CodecError::ClientOutputItemLimit);
        }
        Ok(())
    }

    fn text(&mut self, wire: &mut Vec<u8>, text: &str, thinking: bool) -> Result<(), CodecError> {
        self.reserve(text.len())?;
        if self
            .open_text
            .is_some_and(|(_, existing)| existing != thinking)
        {
            self.close_text(wire);
        }
        let index = if let Some((index, _)) = self.open_text {
            index
        } else {
            let index = self.output.len();
            let id = format!("{}_item_{index}", self.id);
            let item = if thinking {
                json!({"id":id,"type":"reasoning","summary":[{"type":"summary_text","text":""}]})
            } else {
                json!({"id":id,"type":"message","role":"assistant","status":"in_progress","content":[{"type":"output_text","text":"","annotations":[]}]})
            };
            self.output.push(item.clone());
            self.open_text = Some((index, thinking));
            if self.target == WireProtocol::Messages {
                let block = if thinking {
                    json!({"type":"thinking","thinking":""})
                } else {
                    json!({"type":"text","text":""})
                };
                self.push(
                    wire,
                    json!({"type":"content_block_start","index":index,"content_block":block}),
                );
            } else {
                self.push(
                    wire,
                    json!({"type":"response.output_item.added","output_index":index,"item":item}),
                );
                if !thinking {
                    self.push(wire,json!({"type":"response.content_part.added","output_index":index,"item_id":id,"content_index":0,
                        "part":{"type":"output_text","text":"","annotations":[]}}));
                } else {
                    self.push(wire,json!({"type":"response.reasoning_summary_part.added","output_index":index,"item_id":id,"summary_index":0,
                        "part":{"type":"summary_text","text":""}}));
                }
            }
            index
        };
        let key = if thinking { "summary" } else { "content" };
        if self.target == WireProtocol::Responses {
            let Value::String(previous) = &mut self.output[index][key][0]["text"] else {
                return Err(CodecError::InvalidResponse);
            };
            previous.push_str(text);
        }
        if self.target == WireProtocol::Messages {
            let delta = if thinking {
                json!({"type":"thinking_delta","thinking":text})
            } else {
                json!({"type":"text_delta","text":text})
            };
            self.push(
                wire,
                json!({"type":"content_block_delta","index":index,"delta":delta}),
            );
        } else {
            let ty = if thinking {
                "response.reasoning_summary_text.delta"
            } else {
                "response.output_text.delta"
            };
            let mut event = json!({"type":ty,"output_index":index,"item_id":self.output[index]["id"],"delta":text});
            event[if thinking {
                "summary_index"
            } else {
                "content_index"
            }] = json!(0);
            self.push(wire, event);
        }
        Ok(())
    }

    fn close_text(&mut self, wire: &mut Vec<u8>) {
        let Some((index, thinking)) = self.open_text.take() else {
            return;
        };
        if self.target == WireProtocol::Messages {
            self.push(wire, json!({"type":"content_block_stop","index":index}));
            return;
        }
        let key = if thinking { "summary" } else { "content" };
        let ty = if thinking {
            "response.reasoning_summary_text.done"
        } else {
            "response.output_text.done"
        };
        let item = &self.output[index];
        let mut event = json!({"type":ty,"output_index":index,"item_id":item["id"],"text":item[key][0]["text"]});
        event[if thinking {
            "summary_index"
        } else {
            "content_index"
        }] = json!(0);
        self.push(wire, event);
        let mut part = json!({"type":if thinking {"response.reasoning_summary_part.done"} else {"response.content_part.done"},
            "output_index":index,"item_id":self.output[index]["id"],"part":self.output[index][key][0]});
        part[if thinking {
            "summary_index"
        } else {
            "content_index"
        }] = json!(0);
        self.push(wire, part);
        self.output[index]["status"] = json!("completed");
        self.push(wire,json!({"type":"response.output_item.done","output_index":index,"item":self.output[index]}));
    }

    fn tool(&mut self, wire: &mut Vec<u8>, call: &Value) -> Result<(), CodecError> {
        let id = call["id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or(CodecError::InvalidResponse)?;
        let name = call["function"]["name"]
            .as_str()
            .ok_or(CodecError::InvalidResponse)?;
        let args = call["function"]["arguments"]
            .as_str()
            .ok_or(CodecError::InvalidResponse)?;
        let thought_signature = call
            .pointer("/extra_content/google/thought_signature")
            .map(|value| value.as_str().ok_or(CodecError::InvalidResponse))
            .transpose()?;
        self.reserve(
            id.len()
                .saturating_add(name.len())
                .saturating_add(args.len())
                .saturating_add(thought_signature.map_or(0, str::len)),
        )?;
        if !self.tool_ids.insert(id.into()) {
            return Err(CodecError::InvalidResponse);
        }
        self.close_text(wire);
        let index = self.output.len();
        let item_id = format!("{}_item_{index}", self.id);
        let mut item = json!({"id":item_id,"type":"function_call","status":"completed","call_id":id,"name":name,"arguments":args});
        if let Some(signature) = thought_signature {
            item["extra_content"] = json!({"google":{"thought_signature":signature}});
        }
        self.output.push(item.clone());
        if self.target == WireProtocol::Messages {
            let mut block = json!({"type":"tool_use","id":id,"name":name,"input":{}});
            if let Some(signature) = thought_signature {
                block["extra_content"] = json!({"google":{"thought_signature":signature}});
            }
            self.push(
                wire,
                json!({"type":"content_block_start","index":index,"content_block":block}),
            );
            self.push(wire,json!({"type":"content_block_delta","index":index,"delta":{"type":"input_json_delta","partial_json":args}}));
            self.push(wire, json!({"type":"content_block_stop","index":index}));
        } else {
            let mut initial = item.clone();
            initial["arguments"] = json!("");
            initial["status"] = json!("in_progress");
            self.push(
                wire,
                json!({"type":"response.output_item.added","output_index":index,"item":initial}),
            );
            self.push(wire,json!({"type":"response.function_call_arguments.delta","output_index":index,"item_id":item_id,"delta":args}));
            self.push(wire,json!({"type":"response.function_call_arguments.done","output_index":index,"item_id":item_id,"arguments":args}));
            self.push(
                wire,
                json!({"type":"response.output_item.done","output_index":index,"item":item}),
            );
        }
        Ok(())
    }

    fn finish(&mut self, wire: &mut Vec<u8>) {
        self.close_text(wire);
        self.done = true;
        if self.target == WireProtocol::Messages {
            let stop = if self.finish_reason == "length" {
                "max_tokens"
            } else if !self.tool_ids.is_empty() {
                "tool_use"
            } else {
                "end_turn"
            };
            let mut usage_map = serde_json::Map::new();
            let cached = self
                .usage
                .pointer("/prompt_tokens_details/cached_tokens")
                .and_then(Value::as_u64);
            if let Some(prompt) = self.usage.get("prompt_tokens").and_then(Value::as_u64) {
                let cached_clamped = cached.unwrap_or(0).min(prompt);
                usage_map.insert("input_tokens".into(), json!(prompt - cached_clamped));
                if let Some(c) = cached {
                    usage_map.insert("cache_read_input_tokens".into(), json!(c));
                }
            } else if let Some(c) = cached {
                usage_map.insert("cache_read_input_tokens".into(), json!(c));
            }
            if let Some(cw) = self
                .usage
                .get("cache_creation_input_tokens")
                .and_then(Value::as_u64)
            {
                usage_map.insert("cache_creation_input_tokens".into(), json!(cw));
            }
            if let Some(output) = self.usage.get("completion_tokens").and_then(Value::as_u64) {
                usage_map.insert("output_tokens".into(), json!(output));
            }
            let mut delta_event =
                json!({"type":"message_delta","delta":{"stop_reason":stop,"stop_sequence":null}});
            if !usage_map.is_empty() {
                delta_event["usage"] = Value::Object(usage_map);
            }
            self.push(wire, delta_event);
            self.push(wire, json!({"type":"message_stop"}));
        } else {
            let truncated = self.finish_reason == "length";
            let mut response = json!({"id":self.id,"object":"response","model":self.model,"status":if truncated {"incomplete"} else {"completed"},
                "output":self.output});
            if let Some(mapped_usage) =
                crate::bridge_responses_encoder::responses_usage(&self.usage)
            {
                response["usage"] = mapped_usage;
            }
            if truncated {
                response["incomplete_details"] = json!({"reason":"max_output_tokens"});
            }
            self.push(wire,json!({"type":if truncated {"response.incomplete"} else {"response.completed"},"response":response}));
        }
    }
}

fn merge_usage_fields(
    dest: &mut serde_json::Map<String, Value>,
    src: &serde_json::Map<String, Value>,
) {
    for (key, value) in src {
        if value.is_null() {
            continue;
        }
        if let (Some(existing_obj), Some(src_obj)) = (
            dest.get_mut(key).and_then(Value::as_object_mut),
            value.as_object(),
        ) {
            merge_usage_fields(existing_obj, src_obj);
        } else {
            dest.insert(key.clone(), value.clone());
        }
    }
}
