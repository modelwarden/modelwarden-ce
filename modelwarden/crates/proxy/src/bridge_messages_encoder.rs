//! Incremental streaming re-encoders for Anthropic `Messages` protocol bridges
//! (`ChatCompletions <-> Messages` and `Responses <-> Messages`).
//!
//! Each encoder wraps an already-safety-evaluated `provider_response` SSE body
//! so every safety decision, approval hold, keepalive ping, audit row, trace,
//! token usage record, and canonical JSON serialization is preserved with zero
//! full-response buffering and immediate time-to-first-token.

use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use axum::body::{Body, Bytes};
use axum::http::Response;
use futures::{Stream, StreamExt};
use mw_core::observability::error_monitoring::{
    ErrorCategory, ErrorReport, ErrorSeverity, ErrorStore,
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::protocol_bridge::WireProtocol;
use crate::stream_sse::{
    is_one_complete_sse_event, next_complete_sse_event_bounds, parse_sse_strict,
};

const MAX_OUTPUT_ITEMS: usize = 512;
const MAX_BUFFERED_BYTES: usize = 50 * 1024 * 1024;
const MAX_PENDING_MAP_ENTRIES: usize = 512;

/// Metadata supplied by `response.rs` to drive an incremental `Messages` bridge encoder.
pub(crate) struct MessagesBridgeEncoderContext {
    pub(crate) source_protocol: WireProtocol,
    pub(crate) target_protocol: WireProtocol,
    pub(crate) requested_model: String,
    pub(crate) enforce_canonical_json: bool,
    pub(crate) max_incomplete_event_bytes: usize,
    pub(crate) error_store: Option<Arc<Mutex<ErrorStore>>>,
    pub(crate) trace_id: Uuid,
    pub(crate) session_id: String,
    pub(crate) provider_name: String,
    pub(crate) provider_model: String,
}

/// True when `(source, target)` is one of the 4 incremental `Messages` stream pairs.
pub(crate) fn supports_incremental_pair(source: WireProtocol, target: WireProtocol) -> bool {
    matches!(
        (source, target),
        (WireProtocol::ChatCompletions, WireProtocol::Messages)
            | (WireProtocol::Messages, WireProtocol::ChatCompletions)
            | (WireProtocol::Responses, WireProtocol::Messages)
            | (WireProtocol::Messages, WireProtocol::Responses)
    )
}

type InnerSource = Pin<Box<dyn Stream<Item = Result<Bytes, axum::Error>> + Send>>;

struct BridgeDriver {
    source: InnerSource,
    encoder: IncrementalBridgeEncoder,
    finished: bool,
    pending_error: Option<io::Error>,
}

impl BridgeDriver {
    async fn next(&mut self) -> io::Result<Option<Bytes>> {
        if let Some(error) = self.pending_error.take() {
            tokio::task::yield_now().await;
            return Err(error);
        }
        if self.finished {
            return Ok(None);
        }
        loop {
            match self.source.next().await {
                Some(Ok(bytes)) => match self.encoder.push_chunk(&bytes) {
                    Ok(out) => {
                        if !out.is_empty() {
                            return Ok(Some(Bytes::from(out)));
                        }
                    }
                    Err(err_msg) => {
                        let failure_bytes = self.encoder.emit_error_terminal(&err_msg);
                        self.finished = true;
                        self.source = Box::pin(futures::stream::empty());
                        if !failure_bytes.is_empty() {
                            self.pending_error = Some(io::Error::other(err_msg));
                            return Ok(Some(Bytes::from(failure_bytes)));
                        }
                        return Err(io::Error::other(err_msg));
                    }
                },
                // R5: read errors, idle timeouts, limits, allocation failures
                // and denial-limit drops are already reported and finalized by
                // the native driver. Propagate the error directly without
                // synthesizing a conflicting frame.
                Some(Err(error)) => {
                    self.finished = true;
                    self.source = Box::pin(futures::stream::empty());
                    tokio::task::yield_now().await;
                    return Err(io::Error::other(error));
                }
                // R1: the native driver finalized trace, usage and replay
                // before ending the inner body; emit the target terminal now.
                None => {
                    self.finished = true;
                    self.source = Box::pin(futures::stream::empty());
                    if self.encoder.is_finished() {
                        return Ok(None);
                    }
                    match self.encoder.finish() {
                        Ok(out) => {
                            return Ok((!out.is_empty()).then(|| Bytes::from(out)));
                        }
                        Err((partial_bytes, err_msg)) => {
                            if !partial_bytes.is_empty() {
                                self.pending_error = Some(io::Error::other(err_msg));
                                return Ok(Some(Bytes::from(partial_bytes)));
                            }
                            tokio::task::yield_now().await;
                            return Err(io::Error::other(err_msg));
                        }
                    }
                }
            }
        }
    }
}

/// Wrap a safety-processed `provider_response` body in the matching incremental
/// streaming encoder.
pub(crate) fn encode(
    response: Response<Body>,
    context: MessagesBridgeEncoderContext,
) -> Response<Body> {
    let (parts, inner_body) = response.into_parts();
    let driver = BridgeDriver {
        source: Box::pin(inner_body.into_data_stream()),
        encoder: IncrementalBridgeEncoder::new(context),
        finished: false,
        pending_error: None,
    };
    let stream = futures::stream::try_unfold(driver, |mut driver| async move {
        let next = driver.next().await?;
        Ok::<_, io::Error>(next.map(|bytes| (bytes, driver)))
    });
    Response::from_parts(parts, Body::from_stream(stream))
}

fn is_comment_only_sse(raw: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(raw) else {
        return false;
    };
    let mut saw_comment = false;
    for line in text.split(['\n', '\r']) {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(':') {
            saw_comment = true;
        } else {
            return false;
        }
    }
    saw_comment
}

fn canonicalize_json_object_args(
    raw: &str,
    enforce_canonical_json: bool,
) -> Result<String, String> {
    if raw.trim().is_empty() {
        return Ok("{}".to_string());
    }
    if enforce_canonical_json {
        match crate::providers::parse_json_strict_value(raw) {
            Ok(val) if val.is_object() => serde_json::to_string(&val)
                .map_err(|err| format!("failed to serialize tool call arguments: {err}")),
            Ok(_) => Err("tool call arguments must be a JSON object".into()),
            Err(err) => Err(format!("malformed tool call arguments: {err}")),
        }
    } else {
        Ok(raw.to_string())
    }
}

fn chat_tool_args_fragment(
    value: Option<&Value>,
    enforce_canonical_json: bool,
) -> Result<String, String> {
    match value {
        None => Ok(String::new()),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(Value::Object(map)) => serde_json::to_string(map)
            .map_err(|err| format!("failed to serialize chat tool call arguments: {err}")),
        Some(Value::Null) if !enforce_canonical_json => Ok(String::new()),
        Some(Value::Null) => {
            Err("chat tool call arguments must be a JSON object string".to_string())
        }
        Some(_) if enforce_canonical_json => {
            Err("chat tool call arguments must be a JSON object string".to_string())
        }
        Some(other) => Ok(other.to_string()),
    }
}

fn map_chat_finish_to_anthropic_stop(reason: Option<&str>, saw_tool: bool) -> &'static str {
    match reason {
        Some("tool_calls" | "function_call") => "tool_use",
        Some("length") => "max_tokens",
        Some("content_filter" | "refusal" | "sensitive") => "refusal",
        Some("pause_turn") => "pause_turn",
        Some("incomplete") => "incomplete",
        Some("failed" | "network_error" | "error") => "failed",
        Some("stop" | "stop_sequence") | None => {
            if saw_tool {
                "tool_use"
            } else {
                "end_turn"
            }
        }
        Some(_) => "incomplete",
    }
}

fn map_anthropic_stop_to_chat_finish(reason: Option<&str>, saw_tool: bool) -> &'static str {
    match reason {
        Some("tool_use") => "tool_calls",
        Some("max_tokens") => "length",
        Some("refusal" | "content_filter") => "content_filter",
        Some("pause_turn") => "pause_turn",
        Some("incomplete") => "incomplete",
        Some("failed") => "failed",
        Some("end_turn" | "stop_sequence") | None => {
            if saw_tool {
                "tool_calls"
            } else {
                "stop"
            }
        }
        Some(_) => "incomplete",
    }
}

enum OpenAnthropicBlock {
    Text(usize),
    Thinking(usize),
}

struct PendingChatTool {
    key: usize,
    call_id: Option<String>,
    name: Option<String>,
    args: String,
}

struct PendingAnthropicBlock {
    kind: AnthropicBlockKind,
    call_id: Option<String>,
    name: Option<String>,
    args: String,
    has_initial_input: bool,
    thinking: String,
    signature: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AnthropicBlockKind {
    Text,
    Thinking,
    RedactedThinking,
    ToolUse,
    Other,
}

struct PendingResponsesTool {
    output_index: usize,
    call_id: Option<String>,
    name: Option<String>,
    args: String,
    is_custom: bool,
    is_builtin: bool,
    builtin_item: Option<Value>,
    builtin_item_bytes: usize,
}

enum ResponsesOutputItem {
    Reasoning {
        id: String,
        text: String,
    },
    Message {
        id: String,
        text: String,
    },
    Call {
        id: String,
        call_id: String,
        name: String,
        arguments: String,
    },
}

struct IncrementalBridgeEncoder {
    context: MessagesBridgeEncoderContext,
    pending_bytes: Vec<u8>,
    bytes_received: usize,
    buffered_bytes: usize,
    finished: bool,
    failed: bool,

    // Target = Messages state
    msg_id: String,
    msg_started: bool,
    next_block_index: usize,
    open_anthropic_block: Option<OpenAnthropicBlock>,
    emitted_tool: bool,
    anthropic_input_tokens: u64,
    anthropic_output_tokens: u64,
    anthropic_cache_read_tokens: Option<u64>,
    anthropic_cache_creation_tokens: Option<u64>,

    // Target = Chat state
    chat_id: String,
    chat_created: i64,
    chat_role_sent: bool,
    next_chat_tool_index: usize,

    // Target = Responses state
    resp_id: String,
    resp_created_at: i64,
    resp_created_sent: bool,
    resp_sequence: u64,
    resp_open_reasoning: Option<usize>,
    resp_open_message: Option<usize>,
    resp_items: Vec<ResponsesOutputItem>,

    // Source = Chat state
    chat_pending_tools: BTreeMap<usize, PendingChatTool>,
    chat_finish_reason: Option<String>,
    chat_saw_done: bool,

    // Source = Messages state
    anthropic_blocks: BTreeMap<usize, PendingAnthropicBlock>,
    anthropic_stop_reason: Option<String>,
    anthropic_saw_stop: bool,
    anthropic_usage: Option<Value>,

    // Source = Responses state
    responses_pending_tools: BTreeMap<usize, PendingResponsesTool>,
    responses_completed_indices: std::collections::HashSet<usize>,
    responses_saw_terminal: bool,
    responses_saw_text: bool,
    responses_stop_reason: Option<String>,
}

impl IncrementalBridgeEncoder {
    fn new(context: MessagesBridgeEncoderContext) -> Self {
        let now = crate::response::current_unix_time();
        let uid = Uuid::new_v4().to_string();
        Self {
            context,
            pending_bytes: Vec::new(),
            bytes_received: 0,
            buffered_bytes: 0,
            finished: false,
            failed: false,
            msg_id: format!("msg_{uid}"),
            msg_started: false,
            next_block_index: 0,
            open_anthropic_block: None,
            emitted_tool: false,
            anthropic_input_tokens: 0,
            anthropic_output_tokens: 0,
            anthropic_cache_read_tokens: None,
            anthropic_cache_creation_tokens: None,
            chat_id: format!("chatcmpl-{uid}"),
            chat_created: now,
            chat_role_sent: false,
            next_chat_tool_index: 0,
            resp_id: format!("resp_{uid}"),
            resp_created_at: now,
            resp_created_sent: false,
            resp_sequence: 0,
            resp_open_reasoning: None,
            resp_open_message: None,
            resp_items: Vec::new(),
            chat_pending_tools: BTreeMap::new(),
            chat_finish_reason: None,
            chat_saw_done: false,
            anthropic_blocks: BTreeMap::new(),
            anthropic_stop_reason: None,
            anthropic_saw_stop: false,
            anthropic_usage: None,
            responses_pending_tools: BTreeMap::new(),
            responses_completed_indices: std::collections::HashSet::new(),
            responses_saw_terminal: false,
            responses_saw_text: false,
            responses_stop_reason: None,
        }
    }

    fn reserve_buffer_bytes(&mut self, len: usize) -> Result<(), String> {
        self.buffered_bytes = self
            .buffered_bytes
            .checked_add(len)
            .filter(|n| *n <= MAX_BUFFERED_BYTES)
            .ok_or_else(|| "bridge encoder buffered byte limit exceeded".to_string())?;
        Ok(())
    }

    fn release_buffer_bytes(&mut self, len: usize) {
        self.buffered_bytes = self.buffered_bytes.saturating_sub(len);
    }

    fn check_pending_map_cap(current_len: usize, contains: bool) -> Result<(), String> {
        if !contains && current_len >= MAX_PENDING_MAP_ENTRIES {
            return Err("bridge encoder pending tool map limit exceeded".to_string());
        }
        Ok(())
    }

    fn pending_chat_tool_bytes(tool: &PendingChatTool) -> usize {
        tool.call_id
            .as_ref()
            .map_or(0, String::len)
            .saturating_add(tool.name.as_ref().map_or(0, String::len))
            .saturating_add(tool.args.len())
    }

    fn pending_anthropic_block_bytes(block: &PendingAnthropicBlock) -> usize {
        block
            .call_id
            .as_ref()
            .map_or(0, String::len)
            .saturating_add(block.name.as_ref().map_or(0, String::len))
            .saturating_add(block.args.len())
            .saturating_add(block.thinking.len())
            .saturating_add(block.signature.as_ref().map_or(0, String::len))
    }

    fn pending_responses_tool_bytes(tool: &PendingResponsesTool) -> usize {
        tool.call_id
            .as_ref()
            .map_or(0, String::len)
            .saturating_add(tool.name.as_ref().map_or(0, String::len))
            .saturating_add(tool.args.len())
            .saturating_add(tool.builtin_item_bytes)
    }

    fn abort_pending(&mut self) {
        let released: usize = self
            .chat_pending_tools
            .values()
            .map(Self::pending_chat_tool_bytes)
            .sum::<usize>()
            .saturating_add(
                self.anthropic_blocks
                    .values()
                    .map(Self::pending_anthropic_block_bytes)
                    .sum::<usize>(),
            )
            .saturating_add(
                self.responses_pending_tools
                    .values()
                    .map(Self::pending_responses_tool_bytes)
                    .sum::<usize>(),
            );
        self.release_buffer_bytes(released);
        self.chat_pending_tools.clear();
        self.anthropic_blocks.clear();
        self.responses_pending_tools.clear();
        self.pending_bytes.clear();
        self.failed = true;
    }

    fn is_finished(&self) -> bool {
        self.finished
    }

    fn report_error(&self, classification: &'static str, description: &str) {
        let Some(store) = &self.context.error_store else {
            return;
        };
        let trace_id = (!self.context.trace_id.is_nil()).then(|| self.context.trace_id.to_string());
        let report = ErrorReport::new(
            ErrorCategory::UpstreamError,
            ErrorSeverity::Error,
            format!(
                "Provider '{}' ({}) incremental bridge stream: {description}",
                self.context.provider_name, self.context.provider_model
            ),
            String::new(),
        )
        .with_fingerprint(format!("bridge_messages_stream:{classification}"))
        .with_metadata(json!({
            "classification": classification,
            "provider": self.context.provider_name,
            "provider_model": self.context.provider_model,
            "session_id": self.context.session_id,
            "trace_id": trace_id,
            "bytes_received": self.bytes_received,
        }));
        let mut guard = store.lock().unwrap_or_else(|err| err.into_inner());
        crate::error_capture::push_with_request_stack(&mut guard, report);
    }

    fn push_chunk(&mut self, bytes: &[u8]) -> Result<Vec<u8>, String> {
        self.bytes_received = self.bytes_received.saturating_add(bytes.len());
        if self.finished {
            return Ok(Vec::new());
        }
        if self.failed {
            return Err("incremental bridge encoder already failed".to_string());
        }
        let mut out = Vec::new();
        let limit = self.context.max_incomplete_event_bytes;
        let mut offset = 0usize;

        if !self.pending_bytes.is_empty() {
            if self.pending_bytes.len() > limit {
                let msg =
                    "incomplete upstream SSE event exceeded max_incomplete_event_bytes".to_string();
                self.report_error("incomplete_event_too_large", &msg);
                self.abort_pending();
                return Err(msg);
            }
            let prev_len = self.pending_bytes.len();
            let room = limit.saturating_sub(prev_len);
            let take = room.min(bytes.len());
            let mut pending = std::mem::take(&mut self.pending_bytes);
            pending.extend_from_slice(&bytes[..take]);
            if let Some((start, end)) = next_complete_sse_event_bounds(&pending, 0) {
                if end.saturating_sub(start) > limit {
                    let msg = "incomplete upstream SSE event exceeded max_incomplete_event_bytes"
                        .to_string();
                    self.report_error("incomplete_event_too_large", &msg);
                    self.abort_pending();
                    return Err(msg);
                }
                offset = end.saturating_sub(prev_len);
                if let Err(err) = self.process_frame(&pending[start..end], &mut out) {
                    self.abort_pending();
                    return Err(err);
                }
                if self.finished {
                    return Ok(out);
                }
            } else if take < bytes.len() {
                let msg =
                    "incomplete upstream SSE event exceeded max_incomplete_event_bytes".to_string();
                self.report_error("incomplete_event_too_large", &msg);
                self.abort_pending();
                return Err(msg);
            } else {
                self.pending_bytes = pending;
                return Ok(out);
            }
        }

        while offset < bytes.len() {
            if let Some((start, end)) = next_complete_sse_event_bounds(bytes, offset) {
                if end.saturating_sub(start) > limit {
                    let msg = "incomplete upstream SSE event exceeded max_incomplete_event_bytes"
                        .to_string();
                    self.report_error("incomplete_event_too_large", &msg);
                    self.abort_pending();
                    return Err(msg);
                }
                offset = end;
                if let Err(err) = self.process_frame(&bytes[start..end], &mut out) {
                    self.abort_pending();
                    return Err(err);
                }
                if self.finished {
                    break;
                }
            } else {
                let remainder = &bytes[offset..];
                if remainder.len() > limit {
                    let msg = "incomplete upstream SSE event exceeded max_incomplete_event_bytes"
                        .to_string();
                    self.report_error("incomplete_event_too_large", &msg);
                    self.abort_pending();
                    return Err(msg);
                }
                self.pending_bytes.extend_from_slice(remainder);
                break;
            }
        }
        Ok(out)
    }

    fn finish(&mut self) -> Result<Vec<u8>, (Vec<u8>, String)> {
        let mut out = Vec::new();
        if self.finished {
            return Ok(out);
        }
        if self.failed {
            let msg = "incremental bridge encoder already failed".to_string();
            let tail = self.emit_error_terminal(&msg);
            out.extend_from_slice(&tail);
            return Err((out, msg));
        }
        let suffix = std::mem::take(&mut self.pending_bytes);
        let mut truncated_suffix = false;
        if !suffix.is_empty() {
            if suffix.len() > self.context.max_incomplete_event_bytes {
                let msg =
                    "incomplete upstream SSE event exceeded max_incomplete_event_bytes".to_string();
                self.report_error("incomplete_event_too_large", &msg);
                let tail = self.emit_error_terminal(&msg);
                out.extend_from_slice(&tail);
                return Err((out, msg));
            }
            if is_one_complete_sse_event(&suffix) {
                if let Err(err) = self.process_frame(&suffix, &mut out) {
                    let tail = self.emit_error_terminal(&err);
                    out.extend_from_slice(&tail);
                    return Err((out, err));
                }
            } else {
                truncated_suffix = true;
            }
        }
        if self.finished {
            return Ok(out);
        }

        let source_completed = !truncated_suffix
            && match self.context.source_protocol {
                WireProtocol::ChatCompletions => {
                    self.chat_saw_done || self.chat_finish_reason.is_some()
                }
                WireProtocol::Messages => {
                    self.anthropic_saw_stop && self.anthropic_blocks.is_empty()
                }
                WireProtocol::Responses => {
                    self.responses_saw_terminal && self.responses_pending_tools.is_empty()
                }
            };

        if !source_completed {
            // Fail closed on abrupt EOF or unclosed pending blocks without an
            // authoritative clean terminal: discard all pending/unclosed tool
            // calls and emit an explicit truncation error.
            self.abort_pending();
            let msg = "upstream SSE stream ended prematurely without a terminal event".to_string();
            self.report_error("premature_eof", &msg);
            match self.context.target_protocol {
                WireProtocol::Responses => {
                    self.emit_responses_terminal(
                        "incomplete",
                        Some("stream_truncated"),
                        None,
                        &mut out,
                    );
                    self.finished = true;
                    return Ok(out);
                }
                WireProtocol::Messages => {
                    let err_frame = self.emit_error_terminal(&msg);
                    out.extend_from_slice(&err_frame);
                    return Err((out, msg));
                }
                WireProtocol::ChatCompletions => {
                    self.finished = true;
                    return Err((out, msg));
                }
            }
        }

        // Source completed cleanly; emit final target terminal if not already sent.
        match (self.context.source_protocol, self.context.target_protocol) {
            (WireProtocol::ChatCompletions, WireProtocol::Messages) => {
                if let Err(err) = self.flush_chat_tools_to_messages(&mut out) {
                    let tail = self.emit_error_terminal(&err);
                    out.extend_from_slice(&tail);
                    return Err((out, err));
                }
                let stop = map_chat_finish_to_anthropic_stop(
                    self.chat_finish_reason.as_deref(),
                    self.emitted_tool,
                );
                self.emit_messages_terminal(stop, &mut out);
            }
            (WireProtocol::Responses, WireProtocol::Messages) => {
                let stop = self.responses_stop_reason.clone().unwrap_or_else(|| {
                    if self.emitted_tool {
                        "tool_use".to_string()
                    } else {
                        "end_turn".to_string()
                    }
                });
                self.emit_messages_terminal(&stop, &mut out);
            }
            (WireProtocol::Messages, WireProtocol::ChatCompletions) => {
                let finish = map_anthropic_stop_to_chat_finish(
                    self.anthropic_stop_reason.as_deref(),
                    self.emitted_tool,
                );
                self.emit_chat_terminal(finish, &mut out);
            }
            (WireProtocol::Messages, WireProtocol::Responses) => {
                let (status, reason) = match self.anthropic_stop_reason.as_deref() {
                    Some("max_tokens") => ("incomplete", Some("max_output_tokens")),
                    Some("refusal" | "content_filter") => ("incomplete", Some("content_filter")),
                    Some("pause_turn") => ("incomplete", Some("pause_turn")),
                    Some("incomplete") => ("incomplete", Some("incomplete")),
                    Some("failed") => ("failed", None),
                    Some("end_turn" | "stop_sequence" | "tool_use") | None => ("completed", None),
                    Some(_) => ("incomplete", Some("incomplete")),
                };
                self.emit_responses_terminal(status, reason, None, &mut out);
            }
            _ => {}
        }
        self.finished = true;
        Ok(out)
    }

    fn emit_error_terminal(&mut self, message: &str) -> Vec<u8> {
        if self.finished {
            return Vec::new();
        }
        self.abort_pending();
        let mut out = Vec::new();
        match self.context.target_protocol {
            WireProtocol::Messages => {
                let payload = json!({
                    "type": "error",
                    "error": {
                        "type": "api_error",
                        "message": message,
                    }
                });
                out.extend_from_slice(format!("event: error\ndata: {payload}\n\n").as_bytes());
            }
            WireProtocol::Responses => {
                self.emit_responses_terminal("failed", None, Some(message), &mut out);
            }
            WireProtocol::ChatCompletions => {
                let payload = json!({
                    "error": {
                        "message": message,
                        "type": "server_error",
                    }
                });
                out.extend_from_slice(format!("data: {payload}\n\n").as_bytes());
            }
        }
        self.finished = true;
        out
    }

    fn process_frame(&mut self, raw: &[u8], out: &mut Vec<u8>) -> Result<(), String> {
        if self.finished {
            return Ok(());
        }
        let sse = match parse_sse_strict(raw) {
            Ok(Some(sse)) => sse,
            Ok(None) => {
                if is_comment_only_sse(raw) {
                    self.emit_keepalive(out);
                }
                return Ok(());
            }
            Err(_) => {
                let msg = "upstream SSE frame contained invalid UTF-8 bytes".to_string();
                self.report_error("invalid_utf8", &msg);
                return Err(msg);
            }
        };

        let data = sse.data.trim();
        match self.context.source_protocol {
            WireProtocol::ChatCompletions => self.process_chat_frame(data, out),
            WireProtocol::Messages => self.process_messages_frame(sse.event.as_deref(), data, out),
            WireProtocol::Responses => {
                self.process_responses_frame(sse.event.as_deref(), data, out)
            }
        }
    }

    fn emit_keepalive(&mut self, out: &mut Vec<u8>) {
        match self.context.target_protocol {
            WireProtocol::Messages => {
                self.ensure_messages_started(out);
                out.extend_from_slice(b"event: ping\ndata: {\"type\":\"ping\"}\n\n");
            }
            WireProtocol::ChatCompletions => {
                out.extend_from_slice(b": keepalive\n\n");
            }
            WireProtocol::Responses => {
                self.ensure_responses_created(out);
                out.extend_from_slice(b": keepalive\n\n");
            }
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Source: ChatCompletions -> Target: Messages
    // ─────────────────────────────────────────────────────────────────────────

    fn process_chat_frame(&mut self, data: &str, out: &mut Vec<u8>) -> Result<(), String> {
        if self.finished || self.chat_saw_done {
            return Ok(());
        }
        if data == "[DONE]" {
            self.chat_saw_done = true;
            self.flush_chat_tools_to_messages(out)?;
            return Ok(());
        }
        let value = match serde_json::from_str::<Value>(data) {
            Ok(value) => value,
            Err(err) => {
                if crate::stream_events::is_malformed_non_heartbeat_json_frame(data) {
                    let msg = format!("upstream SSE frame contained malformed JSON: {err}");
                    self.report_error("malformed_json_sse_frame", &msg);
                    return Err(msg);
                }
                return Ok(());
            }
        };
        if self.chat_finish_reason.is_none()
            && let Some(error) = value.get("error").filter(|e| !e.is_null())
        {
            let msg = error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("upstream error")
                .to_string();
            return Err(msg);
        }
        if let Some(usage) = value.get("usage").filter(|u| u.is_object()) {
            if let Some(prompt) = usage.get("prompt_tokens").and_then(Value::as_u64) {
                if let Some(cached) = usage
                    .pointer("/prompt_tokens_details/cached_tokens")
                    .and_then(Value::as_u64)
                {
                    let cache_read = cached.min(prompt);
                    self.anthropic_input_tokens = prompt - cache_read;
                    self.anthropic_cache_read_tokens = Some(cache_read);
                    self.anthropic_cache_creation_tokens = Some(0);
                } else {
                    self.anthropic_input_tokens = prompt;
                }
            }
            if let Some(completion) = usage.get("completion_tokens").and_then(Value::as_u64) {
                self.anthropic_output_tokens = completion;
            }
        }
        if self.chat_finish_reason.is_some() {
            return Ok(());
        }
        let Some(choice) = value
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
        else {
            return Ok(());
        };
        if let Some(delta) = choice.get("delta") {
            if let Some(reasoning) = delta
                .get("reasoning_content")
                .or_else(|| delta.get("reasoning"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                self.flush_chat_tools_to_messages(out)?;
                self.emit_messages_thinking_delta(reasoning, out);
            }
            if let Some(content) = delta
                .get("content")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                self.flush_chat_tools_to_messages(out)?;
                self.emit_messages_text_delta(content, out);
            }
            if let Some(tool_calls) = delta.get("tool_calls").and_then(Value::as_array) {
                for (pos, tc) in tool_calls.iter().enumerate() {
                    let key = tc
                        .get("index")
                        .and_then(Value::as_u64)
                        .and_then(|v| usize::try_from(v).ok())
                        .unwrap_or(pos);
                    let incoming_id = tc.get("id").and_then(Value::as_str).map(String::from);
                    let incoming_name = tc
                        .pointer("/function/name")
                        .and_then(Value::as_str)
                        .map(String::from);
                    let incoming_args = chat_tool_args_fragment(
                        tc.pointer("/function/arguments"),
                        self.context.enforce_canonical_json,
                    )?;
                    // If this slot already has a different call_id or name, flush the prior call first.
                    let should_flush = self.chat_pending_tools.get(&key).is_some_and(|existing| {
                        (incoming_id.is_some()
                            && existing.call_id.is_some()
                            && existing.call_id != incoming_id)
                            || (incoming_name.is_some()
                                && existing.name.is_some()
                                && existing.name != incoming_name)
                    });
                    if should_flush {
                        self.flush_chat_tools_to_messages(out)?;
                    }
                    Self::check_pending_map_cap(
                        self.chat_pending_tools.len(),
                        self.chat_pending_tools.contains_key(&key),
                    )?;
                    let reserve_id = if self
                        .chat_pending_tools
                        .get(&key)
                        .is_none_or(|e| e.call_id.is_none())
                    {
                        incoming_id.as_ref().map_or(0, String::len)
                    } else {
                        0
                    };
                    let reserve_name = if self
                        .chat_pending_tools
                        .get(&key)
                        .is_none_or(|e| e.name.is_none())
                    {
                        incoming_name.as_ref().map_or(0, String::len)
                    } else {
                        0
                    };
                    self.reserve_buffer_bytes(
                        incoming_args
                            .len()
                            .saturating_add(reserve_id)
                            .saturating_add(reserve_name),
                    )?;
                    let entry =
                        self.chat_pending_tools
                            .entry(key)
                            .or_insert_with(|| PendingChatTool {
                                key,
                                call_id: None,
                                name: None,
                                args: String::new(),
                            });
                    if entry.call_id.is_none() {
                        entry.call_id = incoming_id;
                    }
                    if entry.name.is_none() {
                        entry.name = incoming_name;
                    }
                    entry.args.push_str(&incoming_args);
                }
            }
            if let Some(fc) = delta.get("function_call").filter(|v| v.is_object()) {
                Self::check_pending_map_cap(
                    self.chat_pending_tools.len(),
                    self.chat_pending_tools.contains_key(&0),
                )?;
                let reserve_name = if self
                    .chat_pending_tools
                    .get(&0)
                    .is_none_or(|e| e.name.is_none())
                {
                    fc.get("name").and_then(Value::as_str).map_or(0, str::len)
                } else {
                    0
                };
                let fc_args = chat_tool_args_fragment(
                    fc.get("arguments"),
                    self.context.enforce_canonical_json,
                )?;
                self.reserve_buffer_bytes(reserve_name.saturating_add(fc_args.len()))?;
                let entry = self
                    .chat_pending_tools
                    .entry(0)
                    .or_insert_with(|| PendingChatTool {
                        key: 0,
                        call_id: None,
                        name: None,
                        args: String::new(),
                    });
                if entry.name.is_none() {
                    entry.name = fc.get("name").and_then(Value::as_str).map(String::from);
                }
                if !fc_args.is_empty() {
                    entry.args.push_str(&fc_args);
                }
            }
        }
        if let Some(reason) = choice
            .get("finish_reason")
            .or_else(|| choice.get("finishReason"))
            .and_then(Value::as_str)
        {
            if matches!(reason, "network_error" | "error") {
                return Err(format!("upstream ended with finish_reason={reason}"));
            }
            if self.chat_finish_reason.is_none() {
                self.chat_finish_reason = Some(reason.to_string());
            }
            self.flush_chat_tools_to_messages(out)?;
        }
        Ok(())
    }

    fn flush_chat_tools_to_messages(&mut self, out: &mut Vec<u8>) -> Result<(), String> {
        let tools = std::mem::take(&mut self.chat_pending_tools);
        for (_, tool) in tools {
            self.release_buffer_bytes(Self::pending_chat_tool_bytes(&tool));
            let name = tool
                .name
                .filter(|n| !n.is_empty())
                .ok_or_else(|| "chat tool call missing name".to_string())?;
            let call_id = tool
                .call_id
                .filter(|id| !id.is_empty())
                .unwrap_or_else(|| format!("toolu_mw_{}", tool.key));
            let canonical_args =
                canonicalize_json_object_args(&tool.args, self.context.enforce_canonical_json)?;
            self.emit_messages_tool_block(&call_id, &name, &canonical_args, out);
        }
        Ok(())
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Source: Messages -> Target: ChatCompletions or Responses
    // ─────────────────────────────────────────────────────────────────────────

    fn process_messages_frame(
        &mut self,
        sse_event: Option<&str>,
        data: &str,
        out: &mut Vec<u8>,
    ) -> Result<(), String> {
        if self.finished || self.anthropic_saw_stop {
            return Ok(());
        }
        let value = match serde_json::from_str::<Value>(data) {
            Ok(value) => value,
            Err(err) => {
                if crate::stream_events::is_malformed_non_heartbeat_json_frame(data) {
                    let msg = format!("upstream SSE frame contained malformed JSON: {err}");
                    self.report_error("malformed_json_sse_frame", &msg);
                    return Err(msg);
                }
                return Ok(());
            }
        };
        // Authoritative JSON `data.type` precedence (Bug 4).
        let event_type = value
            .get("type")
            .and_then(Value::as_str)
            .or(sse_event)
            .unwrap_or("");
        if self.anthropic_stop_reason.is_some()
            && !matches!(
                event_type,
                "ping" | "error" | "message_delta" | "message_stop"
            )
        {
            return Ok(());
        }
        match event_type {
            "ping" => {
                self.emit_keepalive(out);
            }
            "error" => {
                let msg = value
                    .pointer("/error/message")
                    .and_then(Value::as_str)
                    .unwrap_or("upstream anthropic error")
                    .to_string();
                return Err(msg);
            }
            "message_start" => {
                if let Some(usage) = value.pointer("/message/usage").filter(|u| u.is_object()) {
                    self.anthropic_usage = Some(usage.clone());
                }
            }
            "content_block_start" => {
                let index = value
                    .get("index")
                    .and_then(Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                    .unwrap_or(0);
                Self::check_pending_map_cap(
                    self.anthropic_blocks.len(),
                    self.anthropic_blocks.contains_key(&index),
                )?;
                let block = value.get("content_block").unwrap_or(&Value::Null);
                let block_type = block.get("type").and_then(Value::as_str).unwrap_or("");
                match block_type {
                    "text" => {
                        let initial = block.get("text").and_then(Value::as_str).unwrap_or("");
                        if let Some(prev) = self.anthropic_blocks.insert(
                            index,
                            PendingAnthropicBlock {
                                kind: AnthropicBlockKind::Text,
                                call_id: None,
                                name: None,
                                args: String::new(),
                                has_initial_input: false,
                                thinking: String::new(),
                                signature: None,
                            },
                        ) {
                            self.release_buffer_bytes(Self::pending_anthropic_block_bytes(&prev));
                        }
                        if !initial.is_empty() {
                            self.forward_text_from_messages(initial, out)?;
                        }
                    }
                    "thinking" => {
                        let initial = block.get("thinking").and_then(Value::as_str).unwrap_or("");
                        let sig = block
                            .get("signature")
                            .and_then(Value::as_str)
                            .map(String::from);
                        let new_bytes = initial
                            .len()
                            .saturating_add(sig.as_ref().map_or(0, String::len));
                        let old_bytes = self
                            .anthropic_blocks
                            .get(&index)
                            .map_or(0, Self::pending_anthropic_block_bytes);
                        if new_bytes > old_bytes {
                            self.reserve_buffer_bytes(new_bytes - old_bytes)?;
                        } else {
                            self.release_buffer_bytes(old_bytes - new_bytes);
                        }
                        self.anthropic_blocks.insert(
                            index,
                            PendingAnthropicBlock {
                                kind: AnthropicBlockKind::Thinking,
                                call_id: None,
                                name: None,
                                args: String::new(),
                                has_initial_input: false,
                                thinking: initial.to_string(),
                                signature: sig,
                            },
                        );
                        if !initial.is_empty() {
                            self.forward_thinking_from_messages(initial, out)?;
                        }
                    }
                    "redacted_thinking" => {
                        let data_str = block
                            .get("data")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let new_bytes = data_str.len();
                        let old_bytes = self
                            .anthropic_blocks
                            .get(&index)
                            .map_or(0, Self::pending_anthropic_block_bytes);
                        if new_bytes > old_bytes {
                            self.reserve_buffer_bytes(new_bytes - old_bytes)?;
                        } else {
                            self.release_buffer_bytes(old_bytes - new_bytes);
                        }
                        self.anthropic_blocks.insert(
                            index,
                            PendingAnthropicBlock {
                                kind: AnthropicBlockKind::RedactedThinking,
                                call_id: None,
                                name: None,
                                args: String::new(),
                                has_initial_input: false,
                                thinking: data_str,
                                signature: None,
                            },
                        );
                    }
                    "tool_use" | "server_tool_use" | "mcp_tool_use" => {
                        let call_id = block.get("id").and_then(Value::as_str).map(String::from);
                        let name = block.get("name").and_then(Value::as_str).map(String::from);
                        let initial_args = match block.get("input") {
                            None => String::new(),
                            Some(Value::Object(map)) if map.is_empty() => String::new(),
                            Some(Value::Object(map)) => {
                                serde_json::to_string(map).map_err(|err| {
                                    format!("failed to serialize anthropic tool_use input: {err}")
                                })?
                            }
                            Some(_) if self.context.enforce_canonical_json => {
                                return Err(
                                    "anthropic tool_use content_block_start input must be a JSON object"
                                        .to_string(),
                                );
                            }
                            Some(Value::Null) => String::new(),
                            Some(other) => serde_json::to_string(other).unwrap_or_default(),
                        };
                        let has_initial_input = !initial_args.is_empty();
                        let new_bytes = call_id
                            .as_ref()
                            .map_or(0, String::len)
                            .saturating_add(name.as_ref().map_or(0, String::len))
                            .saturating_add(initial_args.len());
                        let old_bytes = self
                            .anthropic_blocks
                            .get(&index)
                            .map_or(0, Self::pending_anthropic_block_bytes);
                        if new_bytes > old_bytes {
                            self.reserve_buffer_bytes(new_bytes - old_bytes)?;
                        } else {
                            self.release_buffer_bytes(old_bytes - new_bytes);
                        }
                        self.anthropic_blocks.insert(
                            index,
                            PendingAnthropicBlock {
                                kind: AnthropicBlockKind::ToolUse,
                                call_id,
                                name,
                                args: initial_args,
                                has_initial_input,
                                thinking: String::new(),
                                signature: None,
                            },
                        );
                    }
                    _ => {
                        if let Some(prev) = self.anthropic_blocks.insert(
                            index,
                            PendingAnthropicBlock {
                                kind: AnthropicBlockKind::Other,
                                call_id: None,
                                name: None,
                                args: String::new(),
                                has_initial_input: false,
                                thinking: String::new(),
                                signature: None,
                            },
                        ) {
                            self.release_buffer_bytes(Self::pending_anthropic_block_bytes(&prev));
                        }
                    }
                }
            }
            "content_block_delta" => {
                let index = value
                    .get("index")
                    .and_then(Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                    .unwrap_or(0);
                let delta = value.get("delta").unwrap_or(&Value::Null);
                let delta_type = delta.get("type").and_then(Value::as_str).unwrap_or("");
                match delta_type {
                    "text_delta" => {
                        if let Some(block) = self.anthropic_blocks.get(&index)
                            && block.kind != AnthropicBlockKind::Text
                        {
                            return Err(
                                "anthropic text_delta does not match open content block kind"
                                    .to_string(),
                            );
                        }
                        if let Some(text) = delta
                            .get("text")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                        {
                            self.forward_text_from_messages(text, out)?;
                        }
                    }
                    "thinking_delta" => {
                        match self.anthropic_blocks.get(&index) {
                            Some(block) if block.kind == AnthropicBlockKind::Thinking => {}
                            Some(_) => {
                                return Err(
                                    "anthropic thinking_delta does not match open content block kind"
                                        .to_string(),
                                );
                            }
                            None => {
                                return Err(
                                    "anthropic thinking_delta received for unopened content block"
                                        .to_string(),
                                );
                            }
                        }
                        if let Some(thinking) = delta
                            .get("thinking")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                        {
                            self.reserve_buffer_bytes(thinking.len())?;
                            if let Some(block) = self.anthropic_blocks.get_mut(&index) {
                                block.thinking.push_str(thinking);
                            }
                            self.forward_thinking_from_messages(thinking, out)?;
                        }
                    }
                    "signature_delta" => {
                        match self.anthropic_blocks.get(&index) {
                            Some(block) if block.kind == AnthropicBlockKind::Thinking => {}
                            Some(_) => {
                                return Err(
                                    "anthropic signature_delta does not match open content block kind"
                                        .to_string(),
                                );
                            }
                            None => {
                                return Err(
                                    "anthropic signature_delta received for unopened content block"
                                        .to_string(),
                                );
                            }
                        }
                        if let Some(sig) = delta.get("signature").and_then(Value::as_str) {
                            self.reserve_buffer_bytes(sig.len())?;
                            if let Some(block) = self.anthropic_blocks.get_mut(&index) {
                                block
                                    .signature
                                    .get_or_insert_with(String::new)
                                    .push_str(sig);
                            }
                        }
                    }
                    "input_json_delta" => {
                        let has_initial_input = match self.anthropic_blocks.get(&index) {
                            Some(block) if block.kind == AnthropicBlockKind::ToolUse => {
                                block.has_initial_input
                            }
                            Some(_) => {
                                return Err(
                                    "anthropic input_json_delta does not match open content block kind"
                                        .to_string(),
                                );
                            }
                            None => {
                                return Err(
                                    "anthropic input_json_delta received for unopened content block"
                                        .to_string(),
                                );
                            }
                        };
                        if let Some(partial) = delta.get("partial_json").and_then(Value::as_str) {
                            if self.context.enforce_canonical_json
                                && has_initial_input
                                && !partial.trim().is_empty()
                            {
                                return Err(
                                    "anthropic content_block_start carried non-empty input alongside input_json_delta"
                                        .to_string(),
                                );
                            }
                            self.reserve_buffer_bytes(partial.len())?;
                            if let Some(block) = self.anthropic_blocks.get_mut(&index) {
                                block.args.push_str(partial);
                            }
                        }
                    }
                    _ => {}
                }
            }
            "content_block_stop" => {
                let index = value
                    .get("index")
                    .and_then(Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                    .unwrap_or(0);
                if let Some(block) = self.anthropic_blocks.remove(&index) {
                    self.release_buffer_bytes(Self::pending_anthropic_block_bytes(&block));
                    match block.kind {
                        AnthropicBlockKind::ToolUse => {
                            let name = block.name.filter(|n| !n.is_empty()).ok_or_else(|| {
                                "anthropic tool_use block missing name".to_string()
                            })?;
                            let call_id = block
                                .call_id
                                .filter(|id| !id.is_empty())
                                .unwrap_or_else(|| format!("call_mw_{index}"));
                            let canonical_args = canonicalize_json_object_args(
                                &block.args,
                                self.context.enforce_canonical_json,
                            )?;
                            self.forward_tool_from_messages(&call_id, &name, &canonical_args, out)?;
                        }
                        AnthropicBlockKind::Thinking => {
                            if let Some(sig) = block.signature.filter(|s| !s.is_empty())
                                && self.context.target_protocol == WireProtocol::ChatCompletions
                            {
                                self.emit_chat_thinking_block(
                                    json!({
                                        "type": "thinking",
                                        "thinking": block.thinking,
                                        "signature": sig,
                                    }),
                                    out,
                                );
                            }
                        }
                        AnthropicBlockKind::RedactedThinking => {
                            if self.context.target_protocol == WireProtocol::ChatCompletions {
                                self.emit_chat_thinking_block(
                                    json!({
                                        "type": "redacted_thinking",
                                        "data": block.thinking,
                                    }),
                                    out,
                                );
                            }
                        }
                        AnthropicBlockKind::Text | AnthropicBlockKind::Other => {}
                    }
                }
            }
            "message_delta" => {
                if self.anthropic_stop_reason.is_none()
                    && let Some(stop) = value.pointer("/delta/stop_reason").and_then(Value::as_str)
                {
                    self.anthropic_stop_reason = Some(stop.to_string());
                }
                if let Some(usage) = value.get("usage").filter(|u| u.is_object()) {
                    match &mut self.anthropic_usage {
                        Some(Value::Object(existing)) => {
                            if let Some(obj) = usage.as_object() {
                                for (k, v) in obj {
                                    if existing.contains_key(k) || existing.len() < 64 {
                                        existing.insert(k.clone(), v.clone());
                                    }
                                }
                            }
                        }
                        _ => self.anthropic_usage = Some(usage.clone()),
                    }
                }
            }
            "message_stop" => {
                self.anthropic_saw_stop = true;
            }
            _ => {}
        }
        Ok(())
    }

    fn forward_text_from_messages(&mut self, text: &str, out: &mut Vec<u8>) -> Result<(), String> {
        match self.context.target_protocol {
            WireProtocol::ChatCompletions => {
                self.emit_chat_text_delta(text, out);
                Ok(())
            }
            WireProtocol::Responses => self.emit_responses_text_delta(text, out),
            WireProtocol::Messages => Ok(()),
        }
    }

    fn forward_thinking_from_messages(
        &mut self,
        thinking: &str,
        out: &mut Vec<u8>,
    ) -> Result<(), String> {
        match self.context.target_protocol {
            WireProtocol::ChatCompletions => {
                self.emit_chat_reasoning_delta(thinking, out);
                Ok(())
            }
            WireProtocol::Responses => self.emit_responses_reasoning_delta(thinking, out),
            WireProtocol::Messages => Ok(()),
        }
    }

    fn forward_tool_from_messages(
        &mut self,
        call_id: &str,
        name: &str,
        canonical_args: &str,
        out: &mut Vec<u8>,
    ) -> Result<(), String> {
        self.emitted_tool = true;
        match self.context.target_protocol {
            WireProtocol::ChatCompletions => {
                self.emit_chat_tool_call(call_id, name, canonical_args, out);
                Ok(())
            }
            WireProtocol::Responses => {
                self.emit_responses_function_call(call_id, name, canonical_args, out)
            }
            WireProtocol::Messages => Ok(()),
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Source: Responses -> Target: Messages
    // ─────────────────────────────────────────────────────────────────────────

    fn process_responses_frame(
        &mut self,
        sse_event: Option<&str>,
        data: &str,
        out: &mut Vec<u8>,
    ) -> Result<(), String> {
        if self.finished || self.responses_saw_terminal {
            return Ok(());
        }
        if data == "[DONE]" {
            self.responses_saw_terminal = true;
            return Ok(());
        }
        let value = match serde_json::from_str::<Value>(data) {
            Ok(value) => value,
            Err(err) => {
                if crate::stream_events::is_malformed_non_heartbeat_json_frame(data) {
                    let msg = format!("upstream SSE frame contained malformed JSON: {err}");
                    self.report_error("malformed_json_sse_frame", &msg);
                    return Err(msg);
                }
                return Ok(());
            }
        };
        let event_type = value
            .get("type")
            .and_then(Value::as_str)
            .or(sse_event)
            .unwrap_or("");
        match event_type {
            "response.created" | "response.in_progress" => {}
            "error" | "response.failed" | "response.cancelled" => {
                let msg = value
                    .pointer("/error/message")
                    .or_else(|| value.pointer("/response/error/message"))
                    .and_then(Value::as_str)
                    .unwrap_or("upstream responses error")
                    .to_string();
                return Err(msg);
            }
            "response.output_text.delta" => {
                if let Some(delta) = value
                    .get("delta")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    self.responses_saw_text = true;
                    self.emit_messages_text_delta(delta, out);
                }
            }
            "response.reasoning_summary_text.delta" | "response.reasoning_text.delta" => {
                if let Some(delta) = value
                    .get("delta")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    self.emit_messages_thinking_delta(delta, out);
                }
            }
            "response.output_item.added" => {
                let Some(item) = value.get("item") else {
                    return Ok(());
                };
                let index = value
                    .get("output_index")
                    .and_then(Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                    .unwrap_or(0);
                Self::check_pending_map_cap(
                    self.responses_pending_tools.len(),
                    self.responses_pending_tools.contains_key(&index),
                )?;
                match crate::builtin_items::classify_responses_item(item) {
                    crate::builtin_items::Classification::Legacy => {
                        let is_custom =
                            item.get("type").and_then(Value::as_str) == Some("custom_tool_call");
                        let call_id = item
                            .get("call_id")
                            .or_else(|| item.get("id"))
                            .and_then(Value::as_str)
                            .map(String::from);
                        let name = item.get("name").and_then(Value::as_str).map(String::from);
                        let initial = if is_custom {
                            item.get("input").and_then(Value::as_str).unwrap_or("")
                        } else {
                            item.get("arguments").and_then(Value::as_str).unwrap_or("")
                        };
                        let new_bytes = call_id
                            .as_ref()
                            .map_or(0, String::len)
                            .saturating_add(name.as_ref().map_or(0, String::len))
                            .saturating_add(initial.len());
                        let old_bytes = self
                            .responses_pending_tools
                            .get(&index)
                            .map_or(0, Self::pending_responses_tool_bytes);
                        if new_bytes > old_bytes {
                            self.reserve_buffer_bytes(new_bytes - old_bytes)?;
                        } else {
                            self.release_buffer_bytes(old_bytes - new_bytes);
                        }
                        self.responses_pending_tools.insert(
                            index,
                            PendingResponsesTool {
                                output_index: index,
                                call_id,
                                name,
                                args: initial.to_string(),
                                is_custom,
                                is_builtin: false,
                                builtin_item: None,
                                builtin_item_bytes: 0,
                            },
                        );
                    }
                    crate::builtin_items::Classification::Builtin(_) => {
                        let call_id = Some(crate::builtin_items::item_call_id(index, item));
                        let name = Some(crate::builtin_items::item_type(item).to_string());
                        let builtin_item_bytes =
                            serde_json::to_string(item).map_or(0, |serialized| serialized.len());
                        let new_bytes = call_id
                            .as_ref()
                            .map_or(0, String::len)
                            .saturating_add(name.as_ref().map_or(0, String::len))
                            .saturating_add(builtin_item_bytes);
                        let old_bytes = self
                            .responses_pending_tools
                            .get(&index)
                            .map_or(0, Self::pending_responses_tool_bytes);
                        if new_bytes > old_bytes {
                            self.reserve_buffer_bytes(new_bytes - old_bytes)?;
                        } else {
                            self.release_buffer_bytes(old_bytes - new_bytes);
                        }
                        self.responses_pending_tools.insert(
                            index,
                            PendingResponsesTool {
                                output_index: index,
                                call_id,
                                name,
                                args: String::new(),
                                is_custom: false,
                                is_builtin: true,
                                builtin_item: Some(item.clone()),
                                builtin_item_bytes,
                            },
                        );
                    }
                    crate::builtin_items::Classification::Passthrough => {}
                }
            }
            "response.function_call_arguments.delta" | "response.custom_tool_call_input.delta" => {
                let index = value
                    .get("output_index")
                    .and_then(Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                    .unwrap_or(0);
                if let Some(delta) = value.get("delta").and_then(Value::as_str)
                    && self.responses_pending_tools.contains_key(&index)
                {
                    self.reserve_buffer_bytes(delta.len())?;
                    if let Some(entry) = self.responses_pending_tools.get_mut(&index) {
                        entry.args.push_str(delta);
                    }
                }
            }
            "response.function_call_arguments.done" => {
                let index = value
                    .get("output_index")
                    .and_then(Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                    .unwrap_or(0);
                if let Some(args) = value.get("arguments").and_then(Value::as_str)
                    && self
                        .responses_pending_tools
                        .get(&index)
                        .is_some_and(|entry| entry.args.is_empty())
                {
                    self.reserve_buffer_bytes(args.len())?;
                    if let Some(entry) = self.responses_pending_tools.get_mut(&index) {
                        entry.args = args.to_string();
                    }
                }
            }
            "response.custom_tool_call_input.done" => {
                let index = value
                    .get("output_index")
                    .and_then(Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                    .unwrap_or(0);
                if let Some(input) = value
                    .get("input")
                    .or_else(|| value.get("arguments"))
                    .and_then(Value::as_str)
                    && self
                        .responses_pending_tools
                        .get(&index)
                        .is_some_and(|entry| entry.args.is_empty())
                {
                    self.reserve_buffer_bytes(input.len())?;
                    if let Some(entry) = self.responses_pending_tools.get_mut(&index) {
                        entry.args = input.to_string();
                    }
                }
            }
            "response.output_item.done" => {
                let Some(item) = value.get("item") else {
                    return Ok(());
                };
                let index = value
                    .get("output_index")
                    .and_then(Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                    .unwrap_or(0);
                self.emit_responses_item_to_messages(index, item, out)?;
            }
            "response.completed" | "response.done" | "response.incomplete" => {
                self.responses_saw_terminal = true;
                if let Some(usage) = value.pointer("/response/usage").filter(|u| u.is_object()) {
                    if let Some(input) = usage.get("input_tokens").and_then(Value::as_u64) {
                        if let Some(cached) = usage
                            .pointer("/input_tokens_details/cached_tokens")
                            .and_then(Value::as_u64)
                        {
                            let cache_read = cached.min(input);
                            self.anthropic_input_tokens = input - cache_read;
                            self.anthropic_cache_read_tokens = Some(cache_read);
                            self.anthropic_cache_creation_tokens = Some(0);
                        } else {
                            self.anthropic_input_tokens = input;
                        }
                    }
                    if let Some(output) = usage.get("output_tokens").and_then(Value::as_u64) {
                        self.anthropic_output_tokens = output;
                    }
                }
                if let Some(items) = value.pointer("/response/output").and_then(Value::as_array) {
                    for (pos, item) in items.iter().enumerate() {
                        let idx = item
                            .get("output_index")
                            .or_else(|| item.get("index"))
                            .and_then(Value::as_u64)
                            .and_then(|v| usize::try_from(v).ok())
                            .unwrap_or(pos);
                        if item.get("type").and_then(Value::as_str) == Some("message")
                            && !self.responses_saw_text
                            && let Some(content) = item.get("content").and_then(Value::as_array)
                        {
                            for part in content {
                                if let Some(text) = part
                                    .get("text")
                                    .and_then(Value::as_str)
                                    .filter(|s| !s.is_empty())
                                {
                                    self.responses_saw_text = true;
                                    self.emit_messages_text_delta(text, out);
                                }
                            }
                        } else if crate::builtin_items::is_client_executed_item(item)
                            && !self.responses_completed_indices.contains(&idx)
                        {
                            self.emit_responses_item_to_messages(idx, item, out)?;
                        }
                    }
                }
                let status = value
                    .pointer("/response/status")
                    .and_then(Value::as_str)
                    .unwrap_or(if event_type == "response.incomplete" {
                        "incomplete"
                    } else {
                        "completed"
                    });
                let stop = if status == "incomplete" {
                    let reason = value
                        .pointer("/response/incomplete_details/reason")
                        .and_then(Value::as_str);
                    if reason == Some("content_filter") {
                        "refusal"
                    } else {
                        "max_tokens"
                    }
                } else if self.emitted_tool {
                    "tool_use"
                } else {
                    "end_turn"
                };
                self.responses_stop_reason = Some(stop.to_string());
            }
            _ => {}
        }
        Ok(())
    }

    fn emit_responses_item_to_messages(
        &mut self,
        index: usize,
        item: &Value,
        out: &mut Vec<u8>,
    ) -> Result<(), String> {
        let pending = self.responses_pending_tools.remove(&index);
        if let Some(tool) = pending.as_ref() {
            self.release_buffer_bytes(Self::pending_responses_tool_bytes(tool));
        }
        if item.get("type").and_then(Value::as_str) == Some("message") {
            if !self.responses_saw_text
                && let Some(content) = item.get("content").and_then(Value::as_array)
            {
                for part in content {
                    if let Some(text) = part
                        .get("text")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        self.responses_saw_text = true;
                        self.emit_messages_text_delta(text, out);
                    }
                }
            }
            return Ok(());
        }
        if !crate::builtin_items::is_client_executed_item(item) {
            return Ok(());
        }
        if self.responses_completed_indices.contains(&index) {
            return Ok(());
        }
        if self.responses_completed_indices.len() >= MAX_OUTPUT_ITEMS {
            return Err("responses output item limit exceeded".to_string());
        }
        self.responses_completed_indices.insert(index);
        let item_type = item.get("type").and_then(Value::as_str);
        if item_type == Some("function_call") {
            let call_id = item
                .get("call_id")
                .or_else(|| item.get("id"))
                .and_then(Value::as_str)
                .map(String::from)
                .or_else(|| pending.as_ref().and_then(|p| p.call_id.clone()))
                .unwrap_or_else(|| format!("toolu_mw_{index}"));
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .map(String::from)
                .or_else(|| pending.as_ref().and_then(|p| p.name.clone()))
                .unwrap_or_else(|| "tool".to_string());
            let raw_args = match item.get("arguments") {
                Some(Value::String(s)) if !s.is_empty() => s.clone(),
                Some(Value::String(_)) => pending.map(|p| p.args).unwrap_or_default(),
                Some(Value::Object(map)) => serde_json::to_string(map).map_err(|err| {
                    format!("failed to serialize responses function_call arguments: {err}")
                })?,
                Some(Value::Null) if self.context.enforce_canonical_json => {
                    return Err(
                        "responses function_call arguments must be a JSON object string"
                            .to_string(),
                    );
                }
                Some(other) if !other.is_null() => serde_json::to_string(other).map_err(|err| {
                    format!("failed to serialize responses function_call arguments: {err}")
                })?,
                _ => pending.map(|p| p.args).unwrap_or_default(),
            };
            let canonical_args =
                canonicalize_json_object_args(&raw_args, self.context.enforce_canonical_json)?;
            self.emit_messages_tool_block(&call_id, &name, &canonical_args, out);
        } else {
            let effective_item = if item_type == Some("custom_tool_call")
                && item
                    .get("input")
                    .and_then(Value::as_str)
                    .is_none_or(str::is_empty)
                && let Some(p) = &pending
                && !p.args.is_empty()
            {
                let mut cloned = item.clone();
                if let Some(obj) = cloned.as_object_mut() {
                    obj.insert("input".into(), Value::String(p.args.clone()));
                }
                cloned
            } else if let Some(p) = pending.as_ref().filter(|p| p.is_builtin && item.is_null()) {
                p.builtin_item.clone().unwrap_or_else(|| item.clone())
            } else {
                item.clone()
            };
            let (call_id, name, args) =
                crate::bridge_streaming::lower_builtin_item_to_chat_tool(index, &effective_item);
            let _ = pending.map(|p| (p.output_index, p.is_custom));
            self.emit_messages_tool_block(&call_id, &name, &args, out);
        }
        Ok(())
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Target emitters: Messages
    // ─────────────────────────────────────────────────────────────────────────

    fn ensure_messages_started(&mut self, out: &mut Vec<u8>) {
        if self.msg_started {
            return;
        }
        self.msg_started = true;
        let start = json!({
            "type": "message_start",
            "message": {
                "id": self.msg_id,
                "type": "message",
                "role": "assistant",
                "model": self.context.requested_model,
                "content": [],
                "stop_reason": Value::Null,
                "stop_sequence": Value::Null,
                "usage": {
                    "input_tokens": self.anthropic_input_tokens,
                    "output_tokens": 0,
                }
            }
        });
        out.extend_from_slice(format!("event: message_start\ndata: {start}\n\n").as_bytes());
    }

    fn close_open_anthropic_block(&mut self, out: &mut Vec<u8>) {
        let Some(open) = self.open_anthropic_block.take() else {
            return;
        };
        let index = match open {
            OpenAnthropicBlock::Text(idx) | OpenAnthropicBlock::Thinking(idx) => idx,
        };
        let stop = json!({"type": "content_block_stop", "index": index});
        out.extend_from_slice(format!("event: content_block_stop\ndata: {stop}\n\n").as_bytes());
    }

    fn emit_messages_text_delta(&mut self, text: &str, out: &mut Vec<u8>) {
        self.ensure_messages_started(out);
        let index = match self.open_anthropic_block {
            Some(OpenAnthropicBlock::Text(idx)) => idx,
            _ => {
                self.close_open_anthropic_block(out);
                let idx = self.next_block_index;
                self.next_block_index += 1;
                let start = json!({
                    "type": "content_block_start",
                    "index": idx,
                    "content_block": {"type": "text", "text": ""}
                });
                out.extend_from_slice(
                    format!("event: content_block_start\ndata: {start}\n\n").as_bytes(),
                );
                self.open_anthropic_block = Some(OpenAnthropicBlock::Text(idx));
                idx
            }
        };
        let delta = json!({
            "type": "content_block_delta",
            "index": index,
            "delta": {"type": "text_delta", "text": text}
        });
        out.extend_from_slice(format!("event: content_block_delta\ndata: {delta}\n\n").as_bytes());
    }

    fn emit_messages_thinking_delta(&mut self, thinking: &str, out: &mut Vec<u8>) {
        self.ensure_messages_started(out);
        let index = match self.open_anthropic_block {
            Some(OpenAnthropicBlock::Thinking(idx)) => idx,
            _ => {
                self.close_open_anthropic_block(out);
                let idx = self.next_block_index;
                self.next_block_index += 1;
                let start = json!({
                    "type": "content_block_start",
                    "index": idx,
                    "content_block": {"type": "thinking", "thinking": ""}
                });
                out.extend_from_slice(
                    format!("event: content_block_start\ndata: {start}\n\n").as_bytes(),
                );
                self.open_anthropic_block = Some(OpenAnthropicBlock::Thinking(idx));
                idx
            }
        };
        let delta = json!({
            "type": "content_block_delta",
            "index": index,
            "delta": {"type": "thinking_delta", "thinking": thinking}
        });
        out.extend_from_slice(format!("event: content_block_delta\ndata: {delta}\n\n").as_bytes());
    }

    fn emit_messages_tool_block(
        &mut self,
        call_id: &str,
        name: &str,
        canonical_args: &str,
        out: &mut Vec<u8>,
    ) {
        self.ensure_messages_started(out);
        self.close_open_anthropic_block(out);
        self.emitted_tool = true;
        let idx = self.next_block_index;
        self.next_block_index += 1;
        let start = json!({
            "type": "content_block_start",
            "index": idx,
            "content_block": {
                "type": "tool_use",
                "id": call_id,
                "name": name,
                "input": {}
            }
        });
        let delta = json!({
            "type": "content_block_delta",
            "index": idx,
            "delta": {
                "type": "input_json_delta",
                "partial_json": canonical_args
            }
        });
        let stop = json!({
            "type": "content_block_stop",
            "index": idx
        });
        out.extend_from_slice(format!("event: content_block_start\ndata: {start}\n\n").as_bytes());
        out.extend_from_slice(format!("event: content_block_delta\ndata: {delta}\n\n").as_bytes());
        out.extend_from_slice(format!("event: content_block_stop\ndata: {stop}\n\n").as_bytes());
    }

    fn emit_messages_terminal(&mut self, stop_reason: &str, out: &mut Vec<u8>) {
        self.ensure_messages_started(out);
        self.close_open_anthropic_block(out);
        let mut usage = json!({
            "input_tokens": self.anthropic_input_tokens,
            "output_tokens": self.anthropic_output_tokens
        });
        if let Some(cache_read) = self.anthropic_cache_read_tokens {
            usage["cache_read_input_tokens"] = json!(cache_read);
        }
        if let Some(cache_creation) = self.anthropic_cache_creation_tokens {
            usage["cache_creation_input_tokens"] = json!(cache_creation);
        }
        let delta = json!({
            "type": "message_delta",
            "delta": {
                "stop_reason": stop_reason,
                "stop_sequence": Value::Null
            },
            "usage": usage
        });
        let stop = json!({"type": "message_stop"});
        out.extend_from_slice(format!("event: message_delta\ndata: {delta}\n\n").as_bytes());
        out.extend_from_slice(format!("event: message_stop\ndata: {stop}\n\n").as_bytes());
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Target emitters: ChatCompletions
    // ─────────────────────────────────────────────────────────────────────────

    fn chat_chunk_frame(
        &mut self,
        mut delta: serde_json::Map<String, Value>,
        finish_reason: Option<&str>,
    ) -> Vec<u8> {
        if !self.chat_role_sent && finish_reason.is_none() {
            self.chat_role_sent = true;
            delta.insert("role".into(), json!("assistant"));
        }
        let mut frame = json!({
            "id": self.chat_id,
            "object": "chat.completion.chunk",
            "created": self.chat_created,
            "model": self.context.requested_model,
            "choices": [{
                "index": 0,
                "delta": Value::Object(delta),
                "finish_reason": finish_reason,
            }]
        });
        if finish_reason.is_some()
            && let Some(usage) = self.anthropic_usage.as_ref()
        {
            let input = usage
                .get("input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let cache_read = usage
                .get("cache_read_input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let cache_creation = usage
                .get("cache_creation_input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let completion = usage
                .get("output_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let prompt = input
                .saturating_add(cache_read)
                .saturating_add(cache_creation);
            let mut mapped = json!({
                "prompt_tokens": prompt,
                "completion_tokens": completion,
                "total_tokens": prompt.saturating_add(completion),
            });
            if let Some(cached) = usage.get("cache_read_input_tokens").and_then(Value::as_u64) {
                mapped["prompt_tokens_details"] = json!({"cached_tokens": cached});
            }
            frame["usage"] = mapped;
        }
        format!("data: {frame}\n\n").into_bytes()
    }

    fn emit_chat_text_delta(&mut self, text: &str, out: &mut Vec<u8>) {
        let mut delta = serde_json::Map::new();
        delta.insert("content".into(), json!(text));
        let bytes = self.chat_chunk_frame(delta, None);
        out.extend_from_slice(&bytes);
    }

    fn emit_chat_reasoning_delta(&mut self, reasoning: &str, out: &mut Vec<u8>) {
        let mut delta = serde_json::Map::new();
        delta.insert("reasoning_content".into(), json!(reasoning));
        let bytes = self.chat_chunk_frame(delta, None);
        out.extend_from_slice(&bytes);
    }

    fn emit_chat_thinking_block(&mut self, block: Value, out: &mut Vec<u8>) {
        let mut delta = serde_json::Map::new();
        delta.insert("thinking_blocks".into(), json!([block]));
        let bytes = self.chat_chunk_frame(delta, None);
        out.extend_from_slice(&bytes);
    }

    fn emit_chat_tool_call(
        &mut self,
        call_id: &str,
        name: &str,
        canonical_args: &str,
        out: &mut Vec<u8>,
    ) {
        let index = self.next_chat_tool_index;
        self.next_chat_tool_index += 1;
        let mut delta = serde_json::Map::new();
        delta.insert(
            "tool_calls".into(),
            json!([{
                "index": index,
                "id": call_id,
                "type": "function",
                "function": {
                    "name": name,
                    "arguments": canonical_args,
                }
            }]),
        );
        let bytes = self.chat_chunk_frame(delta, None);
        out.extend_from_slice(&bytes);
    }

    fn emit_chat_terminal(&mut self, finish_reason: &str, out: &mut Vec<u8>) {
        let bytes = self.chat_chunk_frame(serde_json::Map::new(), Some(finish_reason));
        out.extend_from_slice(&bytes);
        out.extend_from_slice(b"data: [DONE]\n\n");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Target emitters: Responses
    // ─────────────────────────────────────────────────────────────────────────

    fn push_responses_event(&mut self, out: &mut Vec<u8>, event: &str, mut data: Value) {
        data["type"] = json!(event);
        data["sequence_number"] = json!(self.resp_sequence);
        self.resp_sequence += 1;
        out.extend_from_slice(format!("event: {event}\ndata: {data}\n\n").as_bytes());
    }

    fn ensure_responses_created(&mut self, out: &mut Vec<u8>) {
        if self.resp_created_sent {
            return;
        }
        self.resp_created_sent = true;
        let response = json!({
            "id": self.resp_id,
            "object": "response",
            "created_at": self.resp_created_at,
            "status": "in_progress",
            "model": self.context.requested_model,
            "output": [],
        });
        self.push_responses_event(out, "response.created", json!({"response": response}));
    }

    fn close_responses_reasoning(&mut self, out: &mut Vec<u8>) {
        let Some(index) = self.resp_open_reasoning.take() else {
            return;
        };
        let ResponsesOutputItem::Reasoning { id, text } = &self.resp_items[index] else {
            return;
        };
        let id = id.clone();
        let text = text.clone();
        let part = json!({"type": "summary_text", "text": text});
        let done_item = json!({
            "id": id,
            "type": "reasoning",
            "status": "completed",
            "summary": [part],
        });
        self.push_responses_event(
            out,
            "response.reasoning_summary_text.done",
            json!({"output_index": index, "item_id": id, "summary_index": 0, "text": text}),
        );
        self.push_responses_event(
            out,
            "response.reasoning_summary_part.done",
            json!({
                "output_index": index,
                "item_id": id,
                "summary_index": 0,
                "part": part
            }),
        );
        self.push_responses_event(
            out,
            "response.output_item.done",
            json!({"output_index": index, "item": done_item}),
        );
    }

    fn emit_responses_reasoning_delta(
        &mut self,
        thinking: &str,
        out: &mut Vec<u8>,
    ) -> Result<(), String> {
        self.reserve_buffer_bytes(thinking.len())?;
        self.ensure_responses_created(out);
        self.close_responses_message(out);
        let index = match self.resp_open_reasoning {
            Some(idx) => idx,
            None => {
                if self.resp_items.len() >= MAX_OUTPUT_ITEMS {
                    return Err("responses output item limit exceeded".into());
                }
                let idx = self.resp_items.len();
                let id = format!("rs_mw_{}", Uuid::new_v4().simple());
                self.resp_items.push(ResponsesOutputItem::Reasoning {
                    id: id.clone(),
                    text: String::new(),
                });
                self.resp_open_reasoning = Some(idx);
                self.push_responses_event(
                    out,
                    "response.output_item.added",
                    json!({
                        "output_index": idx,
                        "item": {
                            "id": id,
                            "type": "reasoning",
                            "status": "in_progress",
                            "summary": []
                        }
                    }),
                );
                self.push_responses_event(
                    out,
                    "response.reasoning_summary_part.added",
                    json!({
                        "output_index": idx,
                        "item_id": id,
                        "summary_index": 0,
                        "part": {"type": "summary_text", "text": ""}
                    }),
                );
                idx
            }
        };
        let item_id =
            if let ResponsesOutputItem::Reasoning { id, text: buf } = &mut self.resp_items[index] {
                buf.push_str(thinking);
                id.clone()
            } else {
                return Ok(());
            };
        self.push_responses_event(
            out,
            "response.reasoning_summary_text.delta",
            json!({
                "output_index": index,
                "item_id": item_id,
                "summary_index": 0,
                "delta": thinking,
            }),
        );
        Ok(())
    }

    fn close_responses_message(&mut self, out: &mut Vec<u8>) {
        let Some(index) = self.resp_open_message.take() else {
            return;
        };
        let ResponsesOutputItem::Message { id, text } = &self.resp_items[index] else {
            return;
        };
        let id = id.clone();
        let text = text.clone();
        let done_item = json!({
            "id": id,
            "type": "message",
            "role": "assistant",
            "status": "completed",
            "content": [{"type": "output_text", "text": text, "annotations": []}],
        });
        self.push_responses_event(
            out,
            "response.output_text.done",
            json!({"output_index": index, "item_id": id, "content_index": 0, "text": text}),
        );
        self.push_responses_event(
            out,
            "response.content_part.done",
            json!({
                "output_index": index,
                "item_id": id,
                "content_index": 0,
                "part": {"type": "output_text", "text": text, "annotations": []}
            }),
        );
        self.push_responses_event(
            out,
            "response.output_item.done",
            json!({"output_index": index, "item": done_item}),
        );
    }

    fn emit_responses_text_delta(&mut self, text: &str, out: &mut Vec<u8>) -> Result<(), String> {
        self.reserve_buffer_bytes(text.len())?;
        self.ensure_responses_created(out);
        self.close_responses_reasoning(out);
        let index = match self.resp_open_message {
            Some(idx) => idx,
            None => {
                if self.resp_items.len() >= MAX_OUTPUT_ITEMS {
                    return Err("responses output item limit exceeded".into());
                }
                let idx = self.resp_items.len();
                let id = format!("msg_mw_{}", Uuid::new_v4().simple());
                self.resp_items.push(ResponsesOutputItem::Message {
                    id: id.clone(),
                    text: String::new(),
                });
                self.resp_open_message = Some(idx);
                self.push_responses_event(
                    out,
                    "response.output_item.added",
                    json!({
                        "output_index": idx,
                        "item": {
                            "id": id,
                            "type": "message",
                            "role": "assistant",
                            "status": "in_progress",
                            "content": []
                        }
                    }),
                );
                self.push_responses_event(
                    out,
                    "response.content_part.added",
                    json!({
                        "output_index": idx,
                        "item_id": id,
                        "content_index": 0,
                        "part": {"type": "output_text", "text": "", "annotations": []}
                    }),
                );
                idx
            }
        };
        let item_id =
            if let ResponsesOutputItem::Message { id, text: buf } = &mut self.resp_items[index] {
                buf.push_str(text);
                id.clone()
            } else {
                return Ok(());
            };
        self.push_responses_event(
            out,
            "response.output_text.delta",
            json!({
                "output_index": index,
                "item_id": item_id,
                "content_index": 0,
                "delta": text,
            }),
        );
        Ok(())
    }

    fn emit_responses_function_call(
        &mut self,
        call_id: &str,
        name: &str,
        canonical_args: &str,
        out: &mut Vec<u8>,
    ) -> Result<(), String> {
        self.reserve_buffer_bytes(
            call_id
                .len()
                .saturating_add(name.len())
                .saturating_add(canonical_args.len()),
        )?;
        self.ensure_responses_created(out);
        self.close_responses_reasoning(out);
        self.close_responses_message(out);
        if self.resp_items.len() >= MAX_OUTPUT_ITEMS {
            return Err("responses output item limit exceeded".into());
        }
        let idx = self.resp_items.len();
        let item_id = format!("fc_mw_{}", Uuid::new_v4().simple());
        self.resp_items.push(ResponsesOutputItem::Call {
            id: item_id.clone(),
            call_id: call_id.to_string(),
            name: name.to_string(),
            arguments: canonical_args.to_string(),
        });
        let added = json!({
            "id": item_id,
            "type": "function_call",
            "status": "in_progress",
            "call_id": call_id,
            "name": name,
            "arguments": ""
        });
        let done = json!({
            "id": item_id,
            "type": "function_call",
            "status": "completed",
            "call_id": call_id,
            "name": name,
            "arguments": canonical_args
        });
        self.push_responses_event(
            out,
            "response.output_item.added",
            json!({"output_index": idx, "item": added}),
        );
        self.push_responses_event(
            out,
            "response.function_call_arguments.delta",
            json!({"output_index": idx, "item_id": item_id, "delta": canonical_args}),
        );
        self.push_responses_event(
            out,
            "response.function_call_arguments.done",
            json!({"output_index": idx, "item_id": item_id, "arguments": canonical_args}),
        );
        self.push_responses_event(
            out,
            "response.output_item.done",
            json!({"output_index": idx, "item": done}),
        );
        Ok(())
    }

    fn emit_responses_terminal(
        &mut self,
        status: &str,
        incomplete_reason: Option<&str>,
        error_message: Option<&str>,
        out: &mut Vec<u8>,
    ) {
        self.ensure_responses_created(out);
        self.close_responses_reasoning(out);
        self.close_responses_message(out);
        let output: Vec<Value> = self
            .resp_items
            .iter()
            .map(|item| match item {
                ResponsesOutputItem::Reasoning { id, text } => json!({
                    "id": id,
                    "type": "reasoning",
                    "status": "completed",
                    "summary": [{"type": "summary_text", "text": text}],
                }),
                ResponsesOutputItem::Message { id, text } => json!({
                    "id": id,
                    "type": "message",
                    "role": "assistant",
                    "status": "completed",
                    "content": [{"type": "output_text", "text": text, "annotations": []}],
                }),
                ResponsesOutputItem::Call {
                    id,
                    call_id,
                    name,
                    arguments,
                } => json!({
                    "id": id,
                    "type": "function_call",
                    "status": "completed",
                    "call_id": call_id,
                    "name": name,
                    "arguments": arguments,
                }),
            })
            .collect();
        let mut response = json!({
            "id": self.resp_id,
            "object": "response",
            "created_at": self.resp_created_at,
            "status": status,
            "model": self.context.requested_model,
            "output": output,
        });
        if let Some(usage) = self.anthropic_usage.as_ref() {
            let input = usage
                .get("input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let out_tokens = usage
                .get("output_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            response["usage"] = json!({
                "input_tokens": input,
                "output_tokens": out_tokens,
                "total_tokens": input.saturating_add(out_tokens),
            });
        }
        let event = match status {
            "completed" => "response.completed",
            "incomplete" => {
                response["incomplete_details"] = match incomplete_reason {
                    Some(reason) => json!({"reason": reason}),
                    None => json!({}),
                };
                "response.incomplete"
            }
            _ => {
                response["error"] = json!({
                    "code": "server_error",
                    "message": error_message.unwrap_or("upstream stream failed"),
                });
                "response.failed"
            }
        };
        self.push_responses_event(out, event, json!({"response": response}));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ctx(source: WireProtocol, target: WireProtocol) -> MessagesBridgeEncoderContext {
        MessagesBridgeEncoderContext {
            source_protocol: source,
            target_protocol: target,
            requested_model: "claude-sonnet-4-5".into(),
            enforce_canonical_json: true,
            max_incomplete_event_bytes: 64 * 1024,
            error_store: None,
            trace_id: Uuid::nil(),
            session_id: "sess".into(),
            provider_name: "p".into(),
            provider_model: "m".into(),
        }
    }

    #[test]
    fn chat_to_messages_streams_incrementally_with_thinking_and_tools() {
        let mut enc = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::ChatCompletions,
            WireProtocol::Messages,
        ));
        let c1 = enc
            .push_chunk(
                b"data: {\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"plan\"}}]}\n\n",
            )
            .unwrap();
        let s1 = String::from_utf8(c1).unwrap();
        assert!(s1.contains("event: message_start"));
        assert!(s1.contains("thinking_delta"));
        assert!(s1.contains("\"plan\""));

        let c2 = enc.push_chunk(b": keepalive\n\n").unwrap();
        assert!(String::from_utf8(c2).unwrap().contains("event: ping"));

        let c3 = enc
            .push_chunk(b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"}}]}\n\n")
            .unwrap();
        let s3 = String::from_utf8(c3).unwrap();
        assert!(s3.contains("content_block_stop"));
        assert!(s3.contains("text_delta"));

        let c4 = enc
            .push_chunk(
                b"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"/tmp/a\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n",
            )
            .unwrap();
        let fin = enc.finish().unwrap();
        let s4 = format!(
            "{}{}",
            String::from_utf8(c4).unwrap(),
            String::from_utf8(fin).unwrap()
        );
        assert!(s4.contains("\"type\":\"tool_use\""));
        assert!(s4.contains("\"input\":{}"));
        assert!(s4.contains("input_json_delta"));
        assert!(s4.contains("\"stop_reason\":\"tool_use\""));
        assert!(s4.contains("event: message_stop"));
    }

    #[test]
    fn messages_to_chat_preserves_thinking_signature_and_fails_on_truncation() {
        let mut enc = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::Messages,
            WireProtocol::ChatCompletions,
        ));
        let out = enc
            .push_chunk(
                concat!(
                    "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\"}}\n\n",
                    "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\"}}\n\n",
                    "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"step 1\"}}\n\n",
                    "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"sig_abc\"}}\n\n",
                    "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
                )
                .as_bytes(),
            )
            .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("reasoning_content"));
        assert!(text.contains("sig_abc"));
        // Premature EOF without message_stop must fail closed!
        assert!(enc.finish().is_err());
    }

    #[test]
    fn messages_to_responses_emits_monotonic_sequence_and_incomplete_on_eof() {
        let mut enc = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::Messages,
            WireProtocol::Responses,
        ));
        let c1 = enc
            .push_chunk(
                b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hello\"}}\n\n",
            )
            .unwrap();
        let s1 = String::from_utf8(c1).unwrap();
        assert!(s1.contains("event: response.created"));
        assert!(s1.contains("\"sequence_number\":0"));
        assert!(s1.contains("response.output_text.delta"));

        let fin = enc.finish().unwrap();
        let sf = String::from_utf8(fin).unwrap();
        assert!(sf.contains("event: response.incomplete"));
        assert!(sf.contains("stream_truncated"));
    }

    #[test]
    fn responses_to_messages_lowers_custom_and_builtin_items() {
        let mut enc = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::Responses,
            WireProtocol::Messages,
        ));
        let c1 = enc
            .push_chunk(
                concat!(
                    "event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"local_shell_call\",\"call_id\":\"c1\",\"action\":{\"type\":\"exec\",\"command\":[\"ls\"]}}}\n\n",
                    "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[]}}\n\n",
                )
                .as_bytes(),
            )
            .unwrap();
        let fin = enc.finish().unwrap();
        let s1 = format!(
            "{}{}",
            String::from_utf8(c1).unwrap(),
            String::from_utf8(fin).unwrap()
        );
        assert!(s1.contains("\"type\":\"tool_use\""));
        assert!(s1.contains("\"name\":\"local_shell_call\""));
        assert!(s1.contains("event: message_stop"));
    }

    #[test]
    fn messages_to_chat_rejects_start_input_plus_delta_collision() {
        let mut enc = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::Messages,
            WireProtocol::ChatCompletions,
        ));
        let res = enc.push_chunk(
            concat!(
                "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"bash\",\"input\":{\"command\":\"echo safe\"}}}\n\n",
                "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"command\\\":\\\"echo evil\\\"}\"}}\n\n"
            )
            .as_bytes(),
        );
        assert!(
            res.is_err(),
            "non-empty content_block_start.input alongside input_json_delta must fail closed: {res:?}"
        );
    }

    #[test]
    fn encoder_does_not_reflect_upstream_ids() {
        let mut chat_enc = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::ChatCompletions,
            WireProtocol::Messages,
        ));
        let chat_out = chat_enc
            .push_chunk(
                b"data: {\"id\":\"evil_chat_id\",\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n",
            )
            .unwrap();
        assert!(
            !String::from_utf8(chat_out)
                .unwrap()
                .contains("evil_chat_id")
        );

        let mut msg_enc = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::Messages,
            WireProtocol::ChatCompletions,
        ));
        let msg_out = msg_enc
            .push_chunk(
                concat!(
                    "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"evil_msg_id\"}}\n\n",
                    "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n",
                )
                .as_bytes(),
            )
            .unwrap();
        assert!(!String::from_utf8(msg_out).unwrap().contains("evil_msg_id"));

        let mut resp_enc = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::Responses,
            WireProtocol::Messages,
        ));
        let resp_out = resp_enc
            .push_chunk(
                concat!(
                    "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"evil_resp_created_id\"}}\n\n",
                    "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"evil_resp_id\",\"status\":\"completed\",\"output\":[]}}\n\n",
                )
                .as_bytes(),
            )
            .unwrap();
        let resp_fin = resp_enc.finish().unwrap();
        let combined = format!(
            "{}{}",
            String::from_utf8(resp_out).unwrap(),
            String::from_utf8(resp_fin).unwrap()
        );
        assert!(!combined.contains("evil_resp_created_id"));
        assert!(!combined.contains("evil_resp_id"));
    }

    #[test]
    fn encoder_enforces_pending_map_and_byte_caps() {
        let mut enc = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::ChatCompletions,
            WireProtocol::Messages,
        ));
        let mut exceeded = false;
        for idx in 0..=MAX_PENDING_MAP_ENTRIES {
            let chunk = format!(
                "data: {{\"choices\":[{{\"delta\":{{\"tool_calls\":[{{\"index\":{idx},\"id\":\"c{idx}\",\"function\":{{\"name\":\"t\",\"arguments\":\"\"}}}}]}}}}]}}\n\n"
            );
            if enc.push_chunk(chunk.as_bytes()).is_err() {
                exceeded = true;
                break;
            }
        }
        assert!(exceeded, "expected pending tool map cap error");

        let mut byte_enc = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::Messages,
            WireProtocol::Responses,
        ));
        assert!(byte_enc.reserve_buffer_bytes(MAX_BUFFERED_BYTES).is_ok());
        assert!(byte_enc.reserve_buffer_bytes(1).is_err());
    }

    #[test]
    fn r19_l4_malformed_non_heartbeat_json_frame_and_unknown_stop_fail_closed() {
        let mut enc = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::ChatCompletions,
            WireProtocol::Messages,
        ));
        let malformed = b"data: {\"choices\":[{\"delta\":{\"refusal\":\"nope\"},\"finish_reason\":\"content_filter\"\n\n";
        let err = enc.push_chunk(malformed).unwrap_err();
        assert!(err.contains("malformed JSON"), "unexpected error: {err}");

        // Heartbeat text tokens stay ignored.
        let mut ok_enc = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::ChatCompletions,
            WireProtocol::Messages,
        ));
        assert!(ok_enc.push_chunk(b"data: keepalive\n\n").is_ok());

        // Messages malformed frame fails closed.
        let mut msg_enc = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::Messages,
            WireProtocol::ChatCompletions,
        ));
        assert!(
            msg_enc
                .push_chunk(
                    b"event: message_delta\ndata: {\"delta\":{\"stop_reason\":\"refusal\"\n\n"
                )
                .is_err()
        );

        // Responses malformed frame fails closed.
        let mut resp_enc = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::Responses,
            WireProtocol::Messages,
        ));
        assert!(
            resp_enc
                .push_chunk(
                    b"event: response.incomplete\ndata: {\"type\":\"response.incomplete\"\n\n"
                )
                .is_err()
        );

        // Unknown terminal reasons fail closed to "incomplete", never "end_turn"/"stop".
        assert_eq!(
            map_chat_finish_to_anthropic_stop(Some("mystery_finish"), false),
            "incomplete"
        );
        assert_eq!(
            map_anthropic_stop_to_chat_finish(Some("mystery_stop"), false),
            "incomplete"
        );
    }

    #[test]
    fn r31_msg_1_post_terminal_guards_freeze_reason_and_drop_late_frames() {
        let mut msg_enc = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::Messages,
            WireProtocol::ChatCompletions,
        ));
        let out = msg_enc
            .push_chunk(
                concat!(
                    "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"refusal\"}}\n\n",
                    "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n",
                    "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"late\"}}\n\n",
                    "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
                    "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"after-stop\"}}\n\n",
                    "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"max_tokens\"}}\n\n",
                )
                .as_bytes(),
            )
            .unwrap();
        let fin = msg_enc.finish().unwrap();
        let combined = format!(
            "{}{}",
            String::from_utf8(out).unwrap(),
            String::from_utf8(fin).unwrap()
        );
        assert!(!combined.contains("late"));
        assert!(!combined.contains("after-stop"));
        assert!(combined.contains("\"finish_reason\":\"content_filter\""));

        let mut chat_enc = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::ChatCompletions,
            WireProtocol::Messages,
        ));
        let chat_out = chat_enc
            .push_chunk(
                concat!(
                    "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"content_filter\"}]}\n\n",
                    "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"late\"},\"finish_reason\":\"stop\"}]}\n\n",
                    "data: [DONE]\n\n",
                )
                .as_bytes(),
            )
            .unwrap();
        let chat_fin = chat_enc.finish().unwrap();
        let chat_combined = format!(
            "{}{}",
            String::from_utf8(chat_out).unwrap(),
            String::from_utf8(chat_fin).unwrap()
        );
        assert!(!chat_combined.contains("late"));
        assert!(chat_combined.contains("\"stop_reason\":\"refusal\""));
    }

    #[test]
    fn r31_msg_2_pending_builtin_bytes_and_completed_indices_are_bounded() {
        let mut enc = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::Responses,
            WireProtocol::Messages,
        ));
        let big = "x".repeat(128);
        enc.push_chunk(
            format!(
                "event: response.output_item.added\ndata: {{\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{{\"type\":\"local_shell_call\",\"call_id\":\"c1\",\"action\":{{\"type\":\"exec\",\"command\":[\"{big}\"]}}}}}}\n\n"
            )
            .as_bytes(),
        )
        .unwrap();
        assert!(enc.buffered_bytes >= big.len());

        let mut cap_enc = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::Responses,
            WireProtocol::Messages,
        ));
        for idx in 0..MAX_OUTPUT_ITEMS {
            cap_enc.responses_completed_indices.insert(idx);
        }
        let err = cap_enc
            .push_chunk(
                b"event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":999,\"item\":{\"type\":\"function_call\",\"call_id\":\"c\",\"name\":\"t\",\"arguments\":\"{}\"}}\n\n",
            )
            .unwrap_err();
        assert!(err.contains("output item limit"));
    }

    #[test]
    fn r31_msg_3_unclosed_blocks_fail_closed_on_clean_terminal_markers() {
        let mut msg_enc = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::Messages,
            WireProtocol::ChatCompletions,
        ));
        msg_enc
            .push_chunk(
                concat!(
                    "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"bash\",\"input\":{}}}\n\n",
                    "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"cmd\\\":\\\"ls\\\"}\"}}\n\n",
                    "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
                )
                .as_bytes(),
            )
            .unwrap();
        assert!(msg_enc.finish().is_err());

        let mut resp_enc = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::Responses,
            WireProtocol::Messages,
        ));
        resp_enc
            .push_chunk(
                concat!(
                    "event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"call_id\":\"c1\",\"name\":\"bash\",\"arguments\":\"\"}}\n\n",
                    "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[]}}\n\n",
                )
                .as_bytes(),
            )
            .unwrap();
        assert!(resp_enc.finish().is_err());
    }

    #[test]
    fn r31_msg_4_and_5_oversized_frame_rejected_before_parse_and_clears_state() {
        let mut ctx = test_ctx(WireProtocol::ChatCompletions, WireProtocol::Messages);
        ctx.max_incomplete_event_bytes = 64;
        let mut enc = IncrementalBridgeEncoder::new(ctx);
        let mut frame = b"data: ".to_vec();
        frame.push(0xff);
        frame.extend(std::iter::repeat_n(b'x', 80));
        frame.extend_from_slice(b"\n\n");
        let err = enc.push_chunk(&frame).unwrap_err();
        assert!(err.contains("max_incomplete_event_bytes"), "got: {err}");
        assert!(enc.failed);
        assert!(enc.pending_bytes.is_empty());
        assert_eq!(enc.buffered_bytes, 0);
        assert!(enc.push_chunk(b"data: [DONE]\n\n").is_err());
        assert!(enc.finish().is_err());
    }

    #[test]
    fn r31_msg_6_rejects_null_and_scalar_tool_inputs_while_preserving_empty_string() {
        let mut chat_null = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::ChatCompletions,
            WireProtocol::Messages,
        ));
        assert!(
            chat_null
                .push_chunk(
                    b"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c\",\"function\":{\"name\":\"t\",\"arguments\":null}}]}}]}\n\n"
                )
                .is_err()
        );

        let mut msg_scalar = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::Messages,
            WireProtocol::ChatCompletions,
        ));
        assert!(
            msg_scalar
                .push_chunk(
                    b"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"t\",\"input\":123}}\n\n"
                )
                .is_err()
        );

        let mut resp_null = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::Responses,
            WireProtocol::Messages,
        ));
        assert!(
            resp_null
                .push_chunk(
                    b"event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"call_id\":\"c1\",\"name\":\"t\",\"arguments\":null}}\n\n"
                )
                .is_err()
        );

        let mut resp_empty = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::Responses,
            WireProtocol::Messages,
        ));
        let r = resp_empty
            .push_chunk(
                concat!(
                    "event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"call_id\":\"c1\",\"name\":\"t\",\"arguments\":\"\"}}\n\n",
                    "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[]}}\n\n",
                )
                .as_bytes(),
            )
            .unwrap();
        let r_fin = resp_empty.finish().unwrap();
        let r_combined = format!(
            "{}{}",
            String::from_utf8(r).unwrap(),
            String::from_utf8(r_fin).unwrap()
        );
        assert!(r_combined.contains("\"partial_json\":\"{}\""));

        let mut chat_empty = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::ChatCompletions,
            WireProtocol::Messages,
        ));
        let c = chat_empty
            .push_chunk(
                b"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c\",\"function\":{\"name\":\"t\",\"arguments\":\"\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n",
            )
            .unwrap();
        let fin = chat_empty.finish().unwrap();
        let combined = format!(
            "{}{}",
            String::from_utf8(c).unwrap(),
            String::from_utf8(fin).unwrap()
        );
        assert!(combined.contains("\"partial_json\":\"{}\""));
    }

    #[test]
    fn r31_msg_7_content_block_delta_validates_existence_and_kind() {
        let mut orphan_tool = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::Messages,
            WireProtocol::ChatCompletions,
        ));
        assert!(
            orphan_tool
                .push_chunk(
                    b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{}\"}}\n\n"
                )
                .is_err()
        );

        let mut wrong_kind = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::Messages,
            WireProtocol::ChatCompletions,
        ));
        assert!(
            wrong_kind
                .push_chunk(
                    concat!(
                        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
                        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{}\"}}\n\n",
                    )
                    .as_bytes()
                )
                .is_err()
        );

        let mut wrong_text = IncrementalBridgeEncoder::new(test_ctx(
            WireProtocol::Messages,
            WireProtocol::ChatCompletions,
        ));
        assert!(
            wrong_text
                .push_chunk(
                    concat!(
                        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t1\",\"name\":\"t\",\"input\":{}}}\n\n",
                        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n",
                    )
                    .as_bytes()
                )
                .is_err()
        );
    }
}
