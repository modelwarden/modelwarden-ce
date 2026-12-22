//! Streamed Responses events for a Responses client on a Chat Completions
//! upstream (plan `streaming-chat-to-responses-bridge`, slices S1 and S2).
//!
//! Safety stays with the native Chat path. `provider_response` runs the
//! upstream through `StreamPipeline(OpenAI)` and its response driver, which
//! own evaluation, approval holds, audit, trace, token usage, replay and
//! cancellation. This module only re-frames that safety-processed output as
//! Responses events. It decides what may surface, when the stream ends and
//! how items are identified:
//! - only `choices[0].delta` content and tool calls, `finish_reason` and
//!   top-level `usage` are read (plan §3.1); ModelWarden notices become their
//!   own message items (§3.3);
//! - each tool call becomes one complete `function_call` item, emitted when
//!   its run closes, so `added` and `done` carry the same identity (§3.4);
//! - the terminal is emitted once, after the inner body has ended, so native
//!   finalization has already run (R1);
//! - an encoder failure discards every event staged from the inner chunk
//!   that caused it, reports once, drops the inner body and ends the client
//!   stream with an error (R6).
//!
//! Tool identity (§3.4, J1). The pipeline releases each evaluated call as one
//! contiguous run inside one inner chunk, keyed by a collision-proof `ToolKey`
//! (`Indexed(u64)` for `tool_calls` and `Legacy` for legacy `function_call`).
//! A remapped index
//! collision cannot be attributed from the client side, so every visible
//! collision fails closed (`tool_identity_ambiguous`) instead of delivering a
//! call that was not evaluated as delivered.

use std::{
    collections::HashSet,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
};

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
use uuid::Uuid;

use crate::protocol_bridge::ResponsesToolNames;
use crate::stream_sse::next_complete_sse_event_bounds;
use crate::token_usage::{NativeStreamDisposition, classify_terminal};

/// Same fixed text as `response/stream_failure.rs` (private there). Upstream
/// error text is never copied to the client.
const IN_BAND_FAILURE_MESSAGE: &str = "upstream returned an in-band stream failure";
const FINISH_FAILURE_MESSAGE: &str = "upstream ended the stream with an error finish reason";
const ENCODER_FAILURE_MESSAGE: &str =
    "ModelWarden stopped this response: the upstream stream could not be translated safely";
/// Every notice the pipeline, the approvals runtime, DLP and the license
/// runtime synthesize starts with this prefix.
const NOTICE_PREFIX: &str = "[ModelWarden";
/// `streaming.rs` `JUDGE_UNAVAILABLE_TEXT` (private there).
const JUDGE_UNAVAILABLE_TEXT: &str = "[Judge unavailable]";
const MAX_OUTPUT_ITEMS: usize = 4096;

type Source = Pin<Box<dyn Stream<Item = Result<Bytes, axum::Error>> + Send>>;

/// Request facts the encoder needs after `provider_response` has consumed the
/// provider context.
pub(crate) struct EncoderContext {
    /// The model the client asked for; echoed in every response object.
    pub(crate) requested_model: String,
    /// `config.enabled && !bypass_safety`: the input is `StreamPipeline`
    /// output and each tool run arrives whole. Otherwise it is raw upstream
    /// bytes (transparent bypass) and calls are assembled per key.
    pub(crate) contiguous_tools: bool,
    /// Per-request nonce matching `StreamPipeline::with_notice_marker`. Only
    /// envelope-free frames carrying this exact marker are promoted to
    /// ModelWarden notice items; `None` in bypass mode disables promotion.
    pub(crate) notice_marker: Option<String>,
    pub(crate) max_incomplete_event_bytes: usize,
    pub(crate) error_store: Option<Arc<Mutex<ErrorStore>>>,
    pub(crate) trace_id: Uuid,
    pub(crate) session_id: String,
    pub(crate) provider_name: String,
    pub(crate) provider_model: String,
    pub(crate) route_model: String,
    /// Maps Chat function names back to the client's `name`/`namespace`.
    pub(crate) tool_names: ResponsesToolNames,
}

/// Wrap the native Chat streaming response. Status and headers are the
/// caller's; only the body is re-encoded.
pub(crate) fn encode(response: Response, context: EncoderContext) -> Response {
    encode_with(response, Encoder::new(context))
}

fn encode_with(response: Response, encoder: Encoder) -> Response {
    let (parts, body) = response.into_parts();
    let driver = Driver {
        source: Box::pin(body.into_data_stream()),
        encoder,
        finished: false,
        pending_error: None,
    };
    let stream = futures::stream::try_unfold(driver, |mut driver| async move {
        let next = driver.next().await?;
        Ok::<_, io::Error>(next.map(|bytes| (bytes, driver)))
    });
    Response::from_parts(parts, Body::from_stream(stream))
}

struct Driver {
    source: Source,
    encoder: Encoder,
    finished: bool,
    pending_error: Option<io::Error>,
}

impl Driver {
    async fn next(&mut self) -> io::Result<Option<Bytes>> {
        if let Some(error) = self.pending_error.take() {
            flush_before_error().await;
            return Err(error);
        }
        if self.finished {
            return Ok(None);
        }
        loop {
            match self.source.next().await {
                Some(Ok(chunk)) => match self.encoder.chunk(&chunk) {
                    Ok(staged) if staged.is_empty() => continue,
                    Ok(staged) => return Ok(Some(Bytes::from(staged))),
                    Err(trip) => return Ok(Some(self.trip(trip))),
                },
                // R5: read errors, idle timeouts, limits, allocation failures
                // and the denial-limit drop are already reported and
                // finalized by the native driver. Native clients get the same
                // signal: no synthetic event.
                Some(Err(error)) => {
                    self.release_source();
                    flush_before_error().await;
                    return Err(io::Error::other(error));
                }
                // R1: the native driver finalized trace, usage and replay
                // before it ended the body.
                None => {
                    self.release_source();
                    return match self.encoder.finish() {
                        Ok(terminal) => Ok(Some(Bytes::from(terminal))),
                        Err(trip) => Ok(Some(self.trip(trip))),
                    };
                }
            }
        }
    }

    fn release_source(&mut self) {
        self.finished = true;
        self.source = Box::pin(futures::stream::empty());
    }

    /// R6: report and terminate, then drop the inner body. Dropping it before
    /// its end cancels the native stream (replay 499, trace `Skipped`); after
    /// its end, native finalization has already recorded its outcome.
    fn trip(&mut self, trip: Trip) -> Bytes {
        let failed = self.encoder.fail(trip);
        self.release_source();
        self.pending_error = Some(io::Error::other(format!(
            "bridged Responses stream stopped: {}",
            trip.classification()
        )));
        Bytes::from(failed)
    }
}

/// Let the server write what the body already yielded before an error ends
/// it. hyper's HTTP/1 dispatcher returns a body error before it flushes its
/// write buffer, so an event yielded in the same poll (the R6
/// `response.failed`, or the last chunk before an inner error) would never
/// reach the client. One pending poll lets it flush first.
async fn flush_before_error() {
    tokio::task::yield_now().await;
}

/// Encoder-owned failures (R6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Trip {
    IncompleteEventTooLarge,
    SnapshotTooLarge,
    OutputItemLimit,
    ToolIdentityAmbiguous,
    InvalidUtf8,
    MalformedToolArguments,
    MalformedJsonFrame,
}

impl Trip {
    fn classification(self) -> &'static str {
        match self {
            Self::IncompleteEventTooLarge => "incomplete_event_too_large",
            Self::SnapshotTooLarge => "snapshot_too_large",
            Self::OutputItemLimit => "output_item_limit",
            Self::ToolIdentityAmbiguous => "tool_identity_ambiguous",
            Self::InvalidUtf8 => "invalid_utf8",
            Self::MalformedToolArguments => "malformed_tool_arguments",
            Self::MalformedJsonFrame => "malformed_json_sse_frame",
        }
    }

    fn description(self) -> &'static str {
        match self {
            Self::IncompleteEventTooLarge => {
                "an incomplete upstream event exceeded max_incomplete_event_bytes"
            }
            Self::SnapshotTooLarge => "the response snapshot exceeded the bridged stream limit",
            Self::OutputItemLimit => "the response exceeded the output item limit",
            Self::ToolIdentityAmbiguous => {
                "the upstream's tool calls cannot be matched to their evaluated calls (an index reused, a name changed or missing)"
            }
            Self::InvalidUtf8 => "the upstream SSE frame contained invalid UTF-8 bytes",
            Self::MalformedToolArguments => {
                "the tool call arguments failed strict canonical JSON object validation"
            }
            Self::MalformedJsonFrame => {
                "the upstream SSE frame contained malformed non-heartbeat JSON"
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Terminal {
    Completed,
    Incomplete(Option<&'static str>),
    Failed(&'static str),
}

enum Flow {
    Continue,
    /// A classified failure frame: the rest of the input is ignored (R3).
    Stop,
}

struct MessageItem {
    id: String,
    text: String,
}

struct CallItem {
    id: String,
    call_id: String,
    name: String,
    namespace: Option<String>,
    arguments: String,
    thought_signature: Option<String>,
}

enum Item {
    Message(MessageItem),
    Call(CallItem),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ToolKey {
    Indexed(u64),
    Legacy,
}

impl ToolKey {
    fn fallback_index(self) -> usize {
        match self {
            Self::Indexed(index) => index as usize,
            Self::Legacy => crate::streaming::LEGACY_FUNCTION_CALL_INDEX,
        }
    }
}

/// One tool-call fragment from `choices[0].delta`.
struct ToolFrame {
    /// Collision-proof Chat `index` (`position` when absent) or `Legacy` for
    /// a legacy `function_call` (cannot collide with `index == 1 << 20`).
    key: ToolKey,
    /// Only a non-empty `id` counts (n3).
    call_id: Option<String>,
    /// Any string `name`, even `""`, as the pipeline treats it (J1).
    name: Option<String>,
    arguments: Option<String>,
    /// A pipeline disarm frame: complete in itself (contiguous mode only).
    disarm: bool,
    thought_signature: Option<String>,
}

impl ToolFrame {
    fn retained_len(&self) -> usize {
        self.call_id
            .as_ref()
            .map_or(0, String::len)
            .saturating_add(self.name.as_ref().map_or(0, String::len))
            .saturating_add(self.arguments.as_ref().map_or(0, String::len))
            .saturating_add(self.thought_signature.as_ref().map_or(0, String::len))
    }
}

/// The fragments of one call, accumulated until its run closes.
struct ToolRun {
    key: ToolKey,
    name: Option<String>,
    call_id: Option<String>,
    arguments: String,
    thought_signature: Option<String>,
}

impl ToolRun {
    fn start(frame: ToolFrame) -> Self {
        Self {
            key: frame.key,
            name: frame.name,
            call_id: frame.call_id,
            arguments: frame.arguments.unwrap_or_default(),
            thought_signature: frame.thought_signature,
        }
    }

    /// Continue the run with the next fragment at its key (§3.4 rules 1, 2
    /// and 4). A same-name frame continues; a nameless preamble adopts the
    /// first name; anything that implies a second call at the key fails.
    fn merge(&mut self, frame: ToolFrame) -> Result<(), Trip> {
        if let (Some(existing_id), Some(incoming_id)) = (&self.call_id, &frame.call_id)
            && existing_id != incoming_id
        {
            return Err(Trip::ToolIdentityAmbiguous);
        }
        if let Some(name) = frame.name {
            match &self.name {
                // Rule 1: the pipeline remapped this frame to another call.
                Some(existing) if *existing != name => return Err(Trip::ToolIdentityAmbiguous),
                // Rule 4: the legacy API names its single call once.
                Some(_) if self.key == ToolKey::Legacy && !self.arguments.is_empty() => {
                    return Err(Trip::ToolIdentityAmbiguous);
                }
                Some(_) => {}
                // Rule 2: arguments before the name may belong to another call.
                None if !self.arguments.is_empty() => return Err(Trip::ToolIdentityAmbiguous),
                None => self.name = Some(name),
            }
        }
        if let Some(arguments) = frame.arguments {
            self.arguments.push_str(&arguments);
        }
        if self.call_id.is_none() {
            self.call_id = frame.call_id;
        }
        if frame.thought_signature.is_some() {
            self.thought_signature = frame.thought_signature;
        }
        Ok(())
    }
}

/// Item state at the start of an inner chunk. A trip restores it, so the
/// terminal never lists an item or text the client did not receive.
#[derive(Clone, Copy)]
struct Checkpoint {
    items: usize,
    open_message: Option<(usize, usize)>,
    sequence: u64,
    created: bool,
    retained_bytes: usize,
}

struct Encoder {
    context: EncoderContext,
    response_id: String,
    created_at: i64,
    created: bool,
    sequence: u64,
    /// Unterminated suffix carried between inner chunks.
    pending: Vec<u8>,
    items: Vec<Item>,
    open_message: Option<usize>,
    /// Contiguous mode: the run being read. It closes at a key change, text,
    /// a notice, a batch boundary or the end of the inner chunk.
    open_tool: Option<ToolRun>,
    /// Contiguous mode: keys whose run closed in this batch (rule 3).
    closed_keys: HashSet<ToolKey>,
    /// Bypass mode: one run per key, emitted whole at the batch boundary.
    bypass_runs: Vec<ToolRun>,
    retained_bytes: usize,
    max_retained_bytes: usize,
    max_items: usize,
    usage: Option<Value>,
    finish_reason: Option<Value>,
    saw_done: bool,
    /// Native first-terminal rule: classification stops at `[DONE]` or at
    /// the first failure frame (`token_usage::observe_sse_event`).
    terminal_classified: bool,
    terminal_emitted: bool,
    failed: bool,
    ignored_tool_shape_reported: bool,
    bytes_received: usize,
}

impl Encoder {
    fn new(context: EncoderContext) -> Self {
        Self {
            context,
            response_id: format!("resp_mw_{}", Uuid::new_v4()),
            created_at: crate::response::current_unix_time(),
            created: false,
            sequence: 0,
            pending: Vec::new(),
            items: Vec::new(),
            open_message: None,
            open_tool: None,
            closed_keys: HashSet::new(),
            bypass_runs: Vec::new(),
            retained_bytes: 0,
            max_retained_bytes: crate::response::MAX_BRIDGED_STREAM_BYTES,
            max_items: MAX_OUTPUT_ITEMS,
            usage: None,
            finish_reason: None,
            saw_done: false,
            terminal_classified: false,
            terminal_emitted: false,
            failed: false,
            ignored_tool_shape_reported: false,
            bytes_received: 0,
        }
    }

    /// Stage everything one inner chunk produces. The caller writes it as a
    /// single client write, or discards it whole on a trip.
    fn chunk(&mut self, chunk: &[u8]) -> Result<Vec<u8>, Trip> {
        self.bytes_received = self.bytes_received.saturating_add(chunk.len());
        if self.failed || self.terminal_emitted {
            // R3: keep draining so the native driver finalizes its Error
            // outcome; nothing after a failure frame or terminal surfaces.
            return Ok(Vec::new());
        }
        let checkpoint = self.checkpoint();
        let mut staged = Vec::new();
        let limit = self.context.max_incomplete_event_bytes;
        let mut offset = 0usize;

        if !self.pending.is_empty() {
            if self.pending.len() > limit {
                self.pending.clear();
                self.restore(checkpoint);
                return Err(Trip::IncompleteEventTooLarge);
            }
            let prev_len = self.pending.len();
            let room = limit.saturating_sub(prev_len);
            let take = room.min(chunk.len());
            let mut pending = std::mem::take(&mut self.pending);
            pending.extend_from_slice(&chunk[..take]);
            if let Some((start, end)) = next_complete_sse_event_bounds(&pending, 0) {
                if end.saturating_sub(start) > limit {
                    self.restore(checkpoint);
                    return Err(Trip::IncompleteEventTooLarge);
                }
                offset = end.saturating_sub(prev_len);
                match self.frame(&pending[start..end], true, &mut staged) {
                    Ok(Flow::Continue) => {}
                    Ok(Flow::Stop) => offset = chunk.len(),
                    Err(trip) => {
                        self.restore(checkpoint);
                        return Err(trip);
                    }
                }
            } else if take < chunk.len() {
                self.restore(checkpoint);
                return Err(Trip::IncompleteEventTooLarge);
            } else {
                self.pending = pending;
                offset = chunk.len();
            }
        }

        while offset < chunk.len() {
            if let Some((start, end)) = next_complete_sse_event_bounds(chunk, offset) {
                if end.saturating_sub(start) > limit {
                    self.restore(checkpoint);
                    return Err(Trip::IncompleteEventTooLarge);
                }
                offset = end;
                match self.frame(&chunk[start..end], true, &mut staged) {
                    Ok(Flow::Continue) => {}
                    Ok(Flow::Stop) => break,
                    Err(trip) => {
                        self.restore(checkpoint);
                        return Err(trip);
                    }
                }
            } else {
                let remainder = &chunk[offset..];
                if remainder.len() > limit {
                    self.restore(checkpoint);
                    return Err(Trip::IncompleteEventTooLarge);
                }
                self.pending.extend_from_slice(remainder);
                break;
            }
        }

        // A pipeline run never spans inner chunks.
        if !self.failed
            && let Err(trip) = self.close_tool(&mut staged)
        {
            self.restore(checkpoint);
            return Err(trip);
        }
        Ok(staged)
    }

    /// R1: the inner body ended. Emit exactly one terminal.
    fn finish(&mut self) -> Result<Vec<u8>, Trip> {
        if self.terminal_emitted {
            return Ok(Vec::new());
        }
        let checkpoint = self.checkpoint();
        let mut out = Vec::new();
        let suffix = std::mem::take(&mut self.pending);
        let mut truncated_suffix = false;
        if !self.failed {
            if !suffix.is_empty() {
                if suffix.len() > self.context.max_incomplete_event_bytes {
                    self.restore(checkpoint);
                    return Err(Trip::IncompleteEventTooLarge);
                }
                if crate::stream_sse::is_one_complete_sse_event(&suffix) {
                    if let Err(trip) = self.frame(&suffix, true, &mut out) {
                        self.restore(checkpoint);
                        return Err(trip);
                    }
                } else {
                    // Fail closed on truncated trailing bytes: never salvage
                    // an unterminated suffix or mask it as completed.
                    truncated_suffix = true;
                }
            }
            if !self.failed && !truncated_suffix && (self.finish_reason.is_some() || self.saw_done)
            {
                if let Err(trip) = self.batch_boundary(&mut out) {
                    self.restore(checkpoint);
                    return Err(trip);
                }
            } else if !self.failed {
                // Abrupt EOF without finish_reason or [DONE]: drop any
                // unclosed tool runs rather than releasing incomplete calls.
                self.open_tool = None;
                self.bypass_runs.clear();
            }
        }
        let terminal = if self.failed {
            Terminal::Failed(IN_BAND_FAILURE_MESSAGE)
        } else {
            finish_terminal(self.finish_reason.as_ref(), self.saw_done, truncated_suffix)
        };
        if terminal == Terminal::Failed(FINISH_FAILURE_MESSAGE) {
            // Native does not classify these finish reasons: it records
            // Success and replay 200. The client must not see a success.
            self.report(
                ErrorSeverity::Error,
                "upstream_finish_error",
                "the upstream ended the stream with finish_reason network_error or error",
            );
        }
        self.terminal(terminal, &mut out);
        Ok(out)
    }

    /// R6, after `chunk`/`finish` restored the chunk's checkpoint. Calls that
    /// were still being read are never emitted.
    fn fail(&mut self, trip: Trip) -> Vec<u8> {
        if self.terminal_emitted {
            return Vec::new();
        }
        self.pending.clear();
        self.open_tool = None;
        self.bypass_runs.clear();
        self.usage = None;
        self.report(
            ErrorSeverity::Error,
            trip.classification(),
            trip.description(),
        );
        let mut out = Vec::new();
        self.terminal(Terminal::Failed(ENCODER_FAILURE_MESSAGE), &mut out);
        out
    }

    fn frame(&mut self, raw: &[u8], framed: bool, out: &mut Vec<u8>) -> Result<Flow, Trip> {
        if self.terminal_emitted {
            return Ok(Flow::Continue);
        }
        let sse = match crate::stream_sse::parse_sse_strict(raw) {
            Ok(Some(sse)) => sse,
            Ok(None) => {
                // Hold pings and other comment frames go out verbatim, in order,
                // without a sequence number. An unterminated suffix is never
                // forwarded: the terminal event would continue its line.
                if framed && is_comment_frame(raw) {
                    self.ensure_created(out);
                    out.extend_from_slice(raw);
                }
                return Ok(Flow::Continue);
            }
            Err(_) => return Err(Trip::InvalidUtf8),
        };
        let data = sse.data.trim();
        if self.saw_done {
            if data == "[DONE]" {
                return Ok(Flow::Continue);
            }
            let Ok(value) = serde_json::from_str::<Value>(data) else {
                return Ok(Flow::Continue);
            };
            if let Some(text) = value
                .get("choices")
                .and_then(Value::as_array)
                .and_then(|choices| choices.first())
                .and_then(|choice| choice.get("delta"))
                .and_then(|delta| delta.get("content"))
                .and_then(Value::as_str)
                .filter(|text| !text.is_empty())
                && is_notice(&value, text, self.context.notice_marker.as_deref())
            {
                self.notice(text, out)?;
            }
            return Ok(Flow::Continue);
        }
        let value = serde_json::from_str::<Value>(data).ok();
        // Mirror native classification (`token_usage::observe_sse_event`):
        // fully framed events within the event budget, until the first
        // terminal. A failure frame after `[DONE]` is not a failure there.
        if framed
            && !self.terminal_classified
            && raw.len() <= self.context.max_incomplete_event_bytes
        {
            match classify_terminal(
                ProviderFormat::OpenAI,
                sse.event.as_deref(),
                data,
                value.as_ref(),
            ) {
                Some(NativeStreamDisposition::Failed(_)) => {
                    self.terminal_classified = true;
                    self.failed = true;
                    return Ok(Flow::Stop);
                }
                Some(_) => self.terminal_classified = true,
                None => {
                    // Native accounts usage only before its terminal.
                    if let Some(usage) = value
                        .as_ref()
                        .and_then(|value| value.get("usage"))
                        .filter(|usage| usage.is_object())
                    {
                        self.usage = Some(usage.clone());
                    }
                }
            }
        }
        if data == "[DONE]" {
            self.saw_done = true;
            self.batch_boundary(out)?;
            return Ok(Flow::Continue);
        }
        let Some(value) = value else {
            if crate::stream_events::is_malformed_non_heartbeat_json_frame(data) {
                return Err(Trip::MalformedJsonFrame);
            }
            return Ok(Flow::Continue);
        };
        if !self.ignored_tool_shape_reported && carries_ignored_tool_shape(&value) {
            // The pipeline removes these before parsing (23cbaa48). Seeing one
            // means bypass mode, or a pipeline defect in safety mode.
            self.ignored_tool_shape_reported = true;
            self.report(
                ErrorSeverity::Warning,
                "ignored_tool_shape",
                "the upstream sent tool data outside choices[0].delta; it was not delivered",
            );
        }
        let Some(choice) = value
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|choices| choices.first())
        else {
            return Ok(Flow::Continue);
        };
        let delta = choice.get("delta");
        let finish_failed = self
            .finish_reason
            .as_ref()
            .and_then(Value::as_str)
            .is_some_and(|reason| matches!(reason, "network_error" | "error"));
        if finish_failed {
            if let Some(text) = delta
                .and_then(|delta| delta.get("content"))
                .and_then(Value::as_str)
                .filter(|text| !text.is_empty())
                && is_notice(&value, text, self.context.notice_marker.as_deref())
            {
                self.notice(text, out)?;
            }
            return Ok(Flow::Continue);
        }
        // Native splits text ahead of tool fragments; keep that order.
        if let Some(text) = delta
            .and_then(|delta| delta.get("content"))
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
        {
            if is_notice(&value, text, self.context.notice_marker.as_deref()) {
                self.notice(text, out)?;
            } else {
                self.text(text, out)?;
            }
        }
        let frames = match delta {
            Some(delta) => tool_frames(delta, self.context.contiguous_tools)?,
            None => Vec::new(),
        };
        for tool in frames {
            self.retain(tool.retained_len())?;
            if self.context.contiguous_tools {
                self.contiguous_tool(tool, out)?;
            } else {
                self.bypass_tool(tool)?;
            }
        }
        if let Some(reason) = choice
            .get("finish_reason")
            .or_else(|| choice.get("finishReason"))
            .filter(|reason| !reason.is_null())
        {
            if self.finish_reason.is_none() && !self.saw_done && !self.terminal_emitted {
                self.finish_reason = Some(reason.clone());
            }
            self.batch_boundary(out)?;
        }
        Ok(Flow::Continue)
    }

    /// Contiguous mode (§3.4): one open run; a key change closes it; a
    /// pipeline disarm frame is a complete call; a key whose run already
    /// closed in this batch can only be a second, remapped call (rule 3).
    fn contiguous_tool(&mut self, frame: ToolFrame, out: &mut Vec<u8>) -> Result<(), Trip> {
        if self
            .open_tool
            .as_ref()
            .is_some_and(|run| run.key != frame.key)
        {
            self.close_tool(out)?;
        }
        if self.closed_keys.contains(&frame.key) {
            return Err(Trip::ToolIdentityAmbiguous);
        }
        if frame.disarm {
            if self.open_tool.is_some() {
                return Err(Trip::ToolIdentityAmbiguous);
            }
            self.open_tool = Some(ToolRun::start(frame));
            return self.close_tool(out);
        }
        match self.open_tool.as_mut() {
            Some(run) => run.merge(frame),
            None => {
                self.open_tool = Some(ToolRun::start(frame));
                Ok(())
            }
        }
    }

    /// Bypass mode (raw upstream bytes): one run per key in this batch, in
    /// first-seen order. Rules 1, 2, 4 and 5 apply; there is no disarm.
    fn bypass_tool(&mut self, frame: ToolFrame) -> Result<(), Trip> {
        match self.bypass_runs.iter_mut().find(|run| run.key == frame.key) {
            Some(run) => run.merge(frame),
            None => {
                if self.bypass_runs.len() >= self.max_items
                    || self.items.len().saturating_add(self.bypass_runs.len()) >= self.max_items
                {
                    return Err(Trip::OutputItemLimit);
                }
                self.bypass_runs.push(ToolRun::start(frame));
                Ok(())
            }
        }
    }

    fn close_tool(&mut self, out: &mut Vec<u8>) -> Result<(), Trip> {
        let Some(run) = self.open_tool.take() else {
            return Ok(());
        };
        self.closed_keys.insert(run.key);
        self.emit_call(run, out)
    }

    /// A `finish_reason` or `[DONE]` frame ends the batch: every run closes
    /// and key memory resets, so an index re-opened later is a new call.
    fn batch_boundary(&mut self, out: &mut Vec<u8>) -> Result<(), Trip> {
        self.close_tool(out)?;
        for run in std::mem::take(&mut self.bypass_runs) {
            self.emit_call(run, out)?;
        }
        self.closed_keys.clear();
        Ok(())
    }

    /// Emit one complete `function_call` item with its final identity. A run
    /// that closes without a name fails closed (rule 5).
    fn emit_call(&mut self, run: ToolRun, out: &mut Vec<u8>) -> Result<(), Trip> {
        let Some(chat_name) = run.name.filter(|name| !name.is_empty()) else {
            return Err(Trip::ToolIdentityAmbiguous);
        };
        // The audited identity: the call's id, else the id derived from its
        // key and name, as `tool_call_from_partial` derives it.
        let call_id = run.call_id.unwrap_or_else(|| {
            crate::providers::derived_call_id(
                &ProviderFormat::OpenAI,
                run.key.fallback_index(),
                &chat_name,
            )
        });
        let (namespace, name) = match self.context.tool_names.responses_origin(&chat_name) {
            Some((namespace, name)) => (namespace.map(str::to_owned), name.to_owned()),
            None => (None, chat_name),
        };
        let canonical_arguments = if self.context.contiguous_tools {
            if run.arguments.trim().is_empty() {
                "{}".to_string()
            } else {
                match crate::providers::parse_json_strict_value(&run.arguments) {
                    Ok(val) if val.is_object() => {
                        serde_json::to_string(&val).map_err(|_| Trip::MalformedToolArguments)?
                    }
                    _ => return Err(Trip::MalformedToolArguments),
                }
            }
        } else {
            run.arguments
        };
        let call = CallItem {
            id: format!("fc_mw_{}", Uuid::new_v4()),
            call_id,
            name,
            namespace,
            arguments: canonical_arguments,
            thought_signature: run.thought_signature,
        };
        let added = call_json(&call, "in_progress", "");
        let done = call_json(&call, "completed", &call.arguments);
        let item_id = call.id.clone();
        let arguments = call.arguments.clone();
        self.close_message(out);
        self.ensure_created(out);
        let index = self.add_item(Item::Call(call))?;
        self.push(
            out,
            "response.output_item.added",
            json!({"output_index": index, "item": added}),
        );
        self.push(
            out,
            "response.function_call_arguments.delta",
            json!({"output_index": index, "item_id": item_id, "delta": arguments}),
        );
        self.push(
            out,
            "response.function_call_arguments.done",
            json!({"output_index": index, "item_id": item_id, "arguments": arguments}),
        );
        self.push(
            out,
            "response.output_item.done",
            json!({"output_index": index, "item": done}),
        );
        Ok(())
    }

    /// Model text: open a message on the first non-empty text (M6), then one
    /// delta per frame. Text ends any open tool run.
    fn text(&mut self, text: &str, out: &mut Vec<u8>) -> Result<(), Trip> {
        self.close_tool(out)?;
        self.retain(text.len())?;
        let index = match self.open_message {
            Some(index) => index,
            None => self.start_message(out)?,
        };
        let Item::Message(message) = &mut self.items[index] else {
            unreachable!("the open item is a message");
        };
        message.text.push_str(text);
        let item_id = message.id.clone();
        self.push(
            out,
            "response.output_text.delta",
            json!({"output_index": index, "item_id": item_id, "content_index": 0, "delta": text}),
        );
        Ok(())
    }

    fn start_message(&mut self, out: &mut Vec<u8>) -> Result<usize, Trip> {
        self.ensure_created(out);
        let item_id = format!("msg_mw_{}", Uuid::new_v4());
        let index = self.add_item(Item::Message(MessageItem {
            id: item_id.clone(),
            text: String::new(),
        }))?;
        self.push(
            out,
            "response.output_item.added",
            json!({"output_index": index, "item": {
                "id": item_id, "type": "message", "role": "assistant",
                "status": "in_progress", "content": []
            }}),
        );
        self.push(
            out,
            "response.content_part.added",
            json!({"output_index": index, "item_id": item_id, "content_index": 0,
                "part": {"type": "output_text", "text": "", "annotations": []}}),
        );
        self.open_message = Some(index);
        Ok(index)
    }

    /// A notice is a complete message item of its own, as native
    /// `responses_notice_message` emits it, plus sequence numbers.
    fn notice(&mut self, text: &str, out: &mut Vec<u8>) -> Result<(), Trip> {
        self.close_tool(out)?;
        self.close_message(out);
        self.retain(text.len())?;
        self.ensure_created(out);
        let item_id = format!("msg_mw_notice_{}", Uuid::new_v4());
        let item = MessageItem {
            id: item_id.clone(),
            text: text.to_owned(),
        };
        let done = message_json(&item);
        let index = self.add_item(Item::Message(item))?;
        let part = json!({"type": "output_text", "text": text, "annotations": []});
        self.push(
            out,
            "response.output_item.added",
            json!({"output_index": index, "item": {
                "id": item_id, "type": "message", "role": "assistant",
                "status": "in_progress", "content": []
            }}),
        );
        self.push(
            out,
            "response.content_part.added",
            json!({"output_index": index, "item_id": item_id, "content_index": 0,
                "part": {"type": "output_text", "text": "", "annotations": []}}),
        );
        self.push(
            out,
            "response.output_text.delta",
            json!({"output_index": index, "item_id": item_id, "content_index": 0, "delta": text}),
        );
        self.push(
            out,
            "response.output_text.done",
            json!({"output_index": index, "item_id": item_id, "content_index": 0, "text": text}),
        );
        self.push(
            out,
            "response.content_part.done",
            json!({"output_index": index, "item_id": item_id, "content_index": 0, "part": part}),
        );
        self.push(
            out,
            "response.output_item.done",
            json!({"output_index": index, "item": done}),
        );
        Ok(())
    }

    fn close_message(&mut self, out: &mut Vec<u8>) {
        let Some(index) = self.open_message.take() else {
            return;
        };
        let Item::Message(message) = &self.items[index] else {
            unreachable!("the open item is a message");
        };
        let item_id = message.id.clone();
        let text = message.text.clone();
        let done = message_json(message);
        self.push(
            out,
            "response.output_text.done",
            json!({"output_index": index, "item_id": item_id, "content_index": 0, "text": text}),
        );
        self.push(
            out,
            "response.content_part.done",
            json!({"output_index": index, "item_id": item_id, "content_index": 0,
                "part": {"type": "output_text", "text": text, "annotations": []}}),
        );
        self.push(
            out,
            "response.output_item.done",
            json!({"output_index": index, "item": done}),
        );
    }

    /// The single terminal. Every item is closed first, so `output` equals
    /// the streamed items in order (invariant 5).
    fn terminal(&mut self, terminal: Terminal, out: &mut Vec<u8>) {
        if self.terminal_emitted {
            return;
        }
        self.terminal_emitted = true;
        self.ensure_created(out);
        self.close_message(out);
        let (event, status) = match terminal {
            Terminal::Completed => ("response.completed", "completed"),
            Terminal::Incomplete(_) => ("response.incomplete", "incomplete"),
            Terminal::Failed(_) => ("response.failed", "failed"),
        };
        let output = self.items.iter().map(item_json).collect::<Vec<_>>();
        let mut response = self.response_object(status, Value::Array(output));
        if let Some(usage) = self.usage.as_ref().and_then(responses_usage) {
            response["usage"] = usage;
        }
        match terminal {
            Terminal::Completed => {}
            Terminal::Incomplete(reason) => {
                response["incomplete_details"] = match reason {
                    Some(reason) => json!({"reason": reason}),
                    None => json!({}),
                };
            }
            Terminal::Failed(message) => {
                response["error"] = json!({"code": "server_error", "message": message});
            }
        }
        self.push(out, event, json!({"response": response}));
    }

    /// R0: `response.created` precedes every event and forwarded comment.
    fn ensure_created(&mut self, out: &mut Vec<u8>) {
        if self.created {
            return;
        }
        self.created = true;
        let response = self.response_object("in_progress", json!([]));
        self.push(out, "response.created", json!({"response": response}));
    }

    fn response_object(&self, status: &str, output: Value) -> Value {
        json!({
            "id": self.response_id,
            "object": "response",
            "created_at": self.created_at,
            "status": status,
            "model": self.context.requested_model,
            "output": output,
        })
    }

    fn push(&mut self, out: &mut Vec<u8>, event: &str, mut data: Value) {
        data["type"] = json!(event);
        data["sequence_number"] = json!(self.sequence);
        self.sequence += 1;
        out.extend_from_slice(format!("event: {event}\ndata: {data}\n\n").as_bytes());
    }

    fn add_item(&mut self, item: Item) -> Result<usize, Trip> {
        if self.items.len() >= self.max_items {
            return Err(Trip::OutputItemLimit);
        }
        self.items.push(item);
        Ok(self.items.len() - 1)
    }

    fn retain(&mut self, length: usize) -> Result<(), Trip> {
        let retained = self
            .retained_bytes
            .checked_add(length)
            .filter(|retained| *retained <= self.max_retained_bytes)
            .ok_or(Trip::SnapshotTooLarge)?;
        self.retained_bytes = retained;
        Ok(())
    }

    fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            items: self.items.len(),
            open_message: self.open_message.map(|index| {
                let length = match &self.items[index] {
                    Item::Message(message) => message.text.len(),
                    Item::Call(_) => 0,
                };
                (index, length)
            }),
            sequence: self.sequence,
            created: self.created,
            retained_bytes: self.retained_bytes,
        }
    }

    fn restore(&mut self, checkpoint: Checkpoint) {
        self.items.truncate(checkpoint.items);
        if let Some((index, length)) = checkpoint.open_message
            && let Item::Message(message) = &mut self.items[index]
        {
            message.text.truncate(length);
        }
        self.open_message = checkpoint.open_message.map(|(index, _)| index);
        self.sequence = checkpoint.sequence;
        self.created = checkpoint.created;
        self.retained_bytes = checkpoint.retained_bytes;
    }

    fn report(&self, severity: ErrorSeverity, classification: &'static str, description: &str) {
        let Some(store) = &self.context.error_store else {
            return;
        };
        let context = &self.context;
        let trace_id = (!context.trace_id.is_nil()).then(|| context.trace_id.to_string());
        let safety_mode = if context.contiguous_tools {
            "pipeline"
        } else {
            "bypass"
        };
        let report = ErrorReport::new(
            ErrorCategory::UpstreamError,
            severity,
            format!(
                "Provider '{}' ({}) bridged Responses stream: {description}",
                context.provider_name, context.provider_model
            ),
            String::new(),
        )
        .with_fingerprint(format!("bridge_responses_stream:{classification}"))
        .with_metadata(json!({
            "classification": classification,
            "provider": context.provider_name,
            "provider_model": context.provider_model,
            "route_model": context.route_model,
            "session_id": context.session_id,
            "trace_id": trace_id,
            "safety_mode": safety_mode,
            "bytes_received": self.bytes_received,
        }));
        let mut store = store.lock().unwrap_or_else(|error| error.into_inner());
        crate::error_capture::push_with_request_stack(&mut store, report);
    }
}

fn message_json(item: &MessageItem) -> Value {
    json!({
        "id": item.id,
        "type": "message",
        "role": "assistant",
        "status": "completed",
        "content": [{"type": "output_text", "text": item.text, "annotations": []}],
    })
}

fn call_json(call: &CallItem, status: &str, arguments: &str) -> Value {
    let mut item = json!({
        "id": call.id,
        "type": "function_call",
        "status": status,
        "call_id": call.call_id,
        "name": call.name,
        "arguments": arguments,
    });
    if let Some(namespace) = &call.namespace {
        item["namespace"] = json!(namespace);
    }
    if let Some(signature) = &call.thought_signature {
        item["extra_content"] = json!({"google": {"thought_signature": signature}});
    }
    item
}

fn item_json(item: &Item) -> Value {
    match item {
        Item::Message(message) => message_json(message),
        Item::Call(call) => call_json(call, "completed", &call.arguments),
    }
}

/// Plan §3.3 + Antinomy #010 Bug 8 finish table. An abrupt EOF with neither
/// `finish_reason` nor `[DONE]` (or an unterminated trailing suffix) must NEVER
/// be masked as `Completed` — it reports `Incomplete(Some("stream_truncated"))`.
fn finish_terminal(reason: Option<&Value>, saw_done: bool, truncated_suffix: bool) -> Terminal {
    if truncated_suffix {
        return Terminal::Incomplete(Some("stream_truncated"));
    }
    match reason.map(Value::as_str) {
        Some(Some("stop" | "tool_calls" | "function_call")) => Terminal::Completed,
        Some(Some("length")) => Terminal::Incomplete(Some("max_output_tokens")),
        Some(Some("content_filter" | "sensitive" | "refusal")) => {
            Terminal::Incomplete(Some("content_filter"))
        }
        Some(Some("network_error" | "error")) => Terminal::Failed(FINISH_FAILURE_MESSAGE),
        Some(_) => Terminal::Incomplete(None),
        None if saw_done => Terminal::Completed,
        None => Terminal::Incomplete(Some("stream_truncated")),
    }
}

/// Complete-or-omitted usage (M5): all three totals as integers, details only
/// when numeric. The non-streamed bridge uses it too, so a Responses client
/// reads the same usage either way (Worker/Gemini-Live defect 7).
pub(crate) fn responses_usage(usage: &Value) -> Option<Value> {
    let input = usage.get("prompt_tokens")?.as_u64()?;
    let output = usage.get("completion_tokens")?.as_u64()?;
    let total = match usage.get("total_tokens") {
        None | Some(Value::Null) => input.checked_add(output)?,
        Some(total) => total.as_u64()?,
    };
    let mut mapped = json!({
        "input_tokens": input,
        "output_tokens": output,
        "total_tokens": total,
    });
    if let Some(cached) = usage
        .pointer("/prompt_tokens_details/cached_tokens")
        .and_then(Value::as_u64)
    {
        mapped["input_tokens_details"] = json!({"cached_tokens": cached});
    }
    if let Some(reasoning) = usage
        .pointer("/completion_tokens_details/reasoning_tokens")
        .and_then(Value::as_u64)
    {
        mapped["output_tokens_details"] = json!({"reasoning_tokens": reasoning});
    }
    Some(mapped)
}

/// Pipeline-synthesized frames carry a per-request marker nonce alongside no
/// envelope (`openai_notice_delta`), so an upstream chunk that merely omits
/// `id`/`model`/`created` and starts with the notice prefix stays model text.
fn is_notice(frame: &Value, text: &str, expected_marker: Option<&str>) -> bool {
    let Some(expected_marker) = expected_marker else {
        return false;
    };
    let marker_matches = frame
        .get(crate::streaming::OPENAI_NOTICE_MARKER_KEY)
        .and_then(Value::as_str)
        == Some(expected_marker);
    let envelope_free = ["id", "model", "created"]
        .into_iter()
        .all(|key| frame.get(key).is_none());
    marker_matches
        && envelope_free
        && (text.starts_with(NOTICE_PREFIX) || text == JUDGE_UNAVAILABLE_TEXT)
}

/// The tool fragments the native parser evaluates: each entry of a
/// `tool_calls` array and a legacy `function_call` object in
/// `choices[0].delta` (`stream_events::parse_openai_stream_event`).
fn tool_frames(delta: &Value, contiguous: bool) -> Result<Vec<ToolFrame>, Trip> {
    let mut frames = Vec::new();
    for (position, call) in delta
        .get("tool_calls")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let function = call.get("function");
        let index = match call.get("index") {
            None | Some(Value::Null) => position as u64,
            Some(raw) => raw.as_u64().ok_or(Trip::ToolIdentityAmbiguous)?,
        };
        frames.push(ToolFrame {
            key: ToolKey::Indexed(index),
            call_id: non_empty_string(call.get("id")),
            name: function
                .and_then(|function| function.get("name"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            arguments: function
                .and_then(|function| function.get("arguments"))
                .and_then(arguments_text),
            // Re-synthesized releases carry no `type`; only a disarm does.
            disarm: contiguous && call.get("type").and_then(Value::as_str) == Some("function"),
            thought_signature: call
                .pointer("/extra_content/google/thought_signature")
                .and_then(Value::as_str)
                .map(str::to_owned),
        });
    }
    if let Some(function_call) = delta.get("function_call").filter(|value| value.is_object()) {
        frames.push(ToolFrame {
            key: ToolKey::Legacy,
            call_id: None,
            name: function_call
                .get("name")
                .and_then(Value::as_str)
                .map(str::to_owned),
            arguments: function_call.get("arguments").and_then(arguments_text),
            disarm: false,
            thought_signature: None,
        });
    }
    Ok(frames)
}

fn non_empty_string(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

/// Raw upstream arguments may be an object (bypass mode); serialise it once.
fn arguments_text(value: &Value) -> Option<String> {
    match value {
        Value::Null => None,
        Value::String(text) => Some(text.clone()),
        other => Some(other.to_string()),
    }
}

/// Tool data outside `choices[0].delta` (plan §3.1): other choices, any
/// `message` snapshot, or top-level fields. Never surfaced.
fn carries_ignored_tool_shape(value: &Value) -> bool {
    carries_tool_fields(value)
        || value
            .get("choices")
            .and_then(Value::as_array)
            .is_some_and(|choices| {
                choices.iter().enumerate().any(|(position, choice)| {
                    choice.get("message").is_some_and(carries_tool_fields)
                        || (position > 0 && choice.get("delta").is_some_and(carries_tool_fields))
                })
            })
}

fn carries_tool_fields(container: &Value) -> bool {
    ["tool_calls", "function_call"]
        .into_iter()
        .any(|key| match container.get(key) {
            None | Some(Value::Null) => false,
            Some(Value::Array(calls)) => !calls.is_empty(),
            Some(_) => true,
        })
}

/// An SSE event made only of comment lines (`: keepalive`).
fn is_comment_frame(raw: &[u8]) -> bool {
    let mut comment = false;
    for line in raw.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        if !line.starts_with(b":") {
            return false;
        }
        comment = true;
    }
    comment
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::streaming::StreamPipeline;
    use mw_core::config::ModelWardenConfig;
    use std::time::Duration;

    const SESSION: &str = "bridge-responses-encoder-unit";
    const DONE: &str = "data: [DONE]\n\n";
    const PING: &str = ": keepalive\n\n";
    const ALLOWED_COMMAND: &str = "echo mwmarker_s1_allow";
    const DENIED_COMMAND: &str = "echo mwmarker_s1_deny";

    const TEST_NOTICE_MARKER: &str = "unit-notice-marker";

    fn context() -> EncoderContext {
        EncoderContext {
            requested_model: "client-model".into(),
            contiguous_tools: true,
            notice_marker: Some(TEST_NOTICE_MARKER.into()),
            max_incomplete_event_bytes: 64 * 1024,
            error_store: Some(Arc::new(Mutex::new(ErrorStore::new()))),
            trace_id: Uuid::nil(),
            session_id: SESSION.into(),
            provider_name: "unit-upstream".into(),
            provider_model: "unit-model".into(),
            route_model: "client-model".into(),
            tool_names: ResponsesToolNames::default(),
        }
    }

    fn bypass_context() -> EncoderContext {
        EncoderContext {
            contiguous_tools: false,
            notice_marker: None,
            ..context()
        }
    }

    // ── Upstream Chat frames (raw provider bytes) ──

    fn chunk_frame(delta: Value, finish: Value) -> String {
        format!(
            "data: {}\n\n",
            json!({"id": "chatcmpl-s1", "object": "chat.completion.chunk", "created": 1,
                "model": "unit-model",
                "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]})
        )
    }

    fn text_frame(text: &str) -> String {
        chunk_frame(json!({"content": text}), Value::Null)
    }

    fn finish_frame(reason: &str) -> String {
        chunk_frame(json!({}), json!(reason))
    }

    fn usage_frame(usage: Value) -> String {
        format!(
            "data: {}\n\n",
            json!({"id": "chatcmpl-s1", "object": "chat.completion.chunk", "created": 1,
                "model": "unit-model", "choices": [], "usage": usage})
        )
    }

    // ── Real pipeline output (plan §7 fixture rule) ──

    fn safety_config() -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        config.heuristics_only = true;
        config.heuristic_patterns = vec![json!({
            "name": "bridge-s1-unit-inert-deny",
            "pattern_type": {"CommandsArgRegex": {"cmds": ["echo"], "regex": "mwmarker_s1_deny"}},
            "risk_level": "critical",
            "enabled": "true"
        })];
        config
    }

    fn pipeline() -> StreamPipeline {
        StreamPipeline::new(
            ProviderFormat::OpenAI,
            SESSION.into(),
            Uuid::nil().to_string(),
            5,
        )
        .with_notice_marker(Some(TEST_NOTICE_MARKER.into()))
        .with_safety_config(&safety_config())
    }

    /// `StreamPipeline(OpenAI)` output for each raw upstream chunk, then its
    /// EOF finish, as the native driver yields them. Empty outputs are not
    /// yielded by the driver either.
    async fn pipeline_chunks(upstream: &[String]) -> Vec<Vec<u8>> {
        let config = safety_config();
        let mut pipeline = pipeline();
        let mut output = Vec::new();
        for chunk in upstream {
            output.push(pipeline.process_chunk(chunk.as_bytes(), &config).await);
        }
        output.push(pipeline.finish(&config).await);
        output.retain(|chunk| !chunk.is_empty());
        output
    }

    /// The driver's notice slot (`synthesize_notice_delta`).
    fn pipeline_notice(text: &str) -> Vec<u8> {
        pipeline().synthesize_notice_delta(text)
    }

    // ── Running the encoder ──

    struct Run {
        chunks: Vec<Bytes>,
        error: Option<String>,
        reports: Vec<ErrorReport>,
    }

    impl Run {
        fn text(&self) -> String {
            self.chunks
                .iter()
                .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
                .collect()
        }

        fn events(&self) -> Vec<Value> {
            events_in(&self.text())
        }

        fn types(&self) -> Vec<String> {
            self.events()
                .iter()
                .map(|event| event["type"].as_str().unwrap_or_default().to_owned())
                .collect()
        }

        fn terminal(&self) -> Value {
            let events = self.events();
            let last = events.last().expect("a terminal event").clone();
            assert!(
                matches!(
                    last["type"].as_str(),
                    Some("response.completed" | "response.incomplete" | "response.failed")
                ),
                "last event is not a terminal: {last}"
            );
            last
        }

        fn reports_for(&self, classification: &str) -> Vec<&ErrorReport> {
            let fingerprint = format!("bridge_responses_stream:{classification}");
            self.reports
                .iter()
                .filter(|report| report.fingerprint.as_deref() == Some(fingerprint.as_str()))
                .collect()
        }
    }

    fn events_in(text: &str) -> Vec<Value> {
        text.split("\n\n")
            .filter_map(|frame| frame.lines().find_map(|line| line.strip_prefix("data: ")))
            .map(|data| serde_json::from_str(data).expect("encoder data lines are JSON"))
            .collect()
    }

    async fn run_encoder(encoder: Encoder, chunks: Vec<io::Result<Vec<u8>>>) -> Run {
        let store = encoder.context.error_store.clone();
        let body = Body::from_stream(futures::stream::iter(
            chunks.into_iter().map(|chunk| chunk.map(Bytes::from)),
        ));
        let response = encode_with(Response::new(body), encoder);
        let mut stream = response.into_body().into_data_stream();
        let mut run = Run {
            chunks: Vec::new(),
            error: None,
            reports: Vec::new(),
        };
        while let Some(item) = stream.next().await {
            match item {
                Ok(bytes) => run.chunks.push(bytes),
                Err(error) => {
                    run.error = Some(error.to_string());
                    break;
                }
            }
        }
        if let Some(store) = store {
            run.reports = store
                .lock()
                .unwrap()
                .all(0, usize::MAX)
                .into_iter()
                .cloned()
                .collect();
        }
        run
    }

    async fn run(chunks: Vec<Vec<u8>>) -> Run {
        run_encoder(
            Encoder::new(context()),
            chunks.into_iter().map(Ok).collect(),
        )
        .await
    }

    async fn run_bypass(chunks: Vec<Vec<u8>>) -> Run {
        run_encoder(
            Encoder::new(bypass_context()),
            chunks.into_iter().map(Ok).collect(),
        )
        .await
    }

    fn bytes(parts: &[&str]) -> Vec<u8> {
        parts.concat().into_bytes()
    }

    /// Invariants 2, 4, 5 and §3.3a on any completed run.
    fn assert_well_formed(run: &Run) {
        let text = run.text();
        let events = run.events();
        assert_eq!(events[0]["type"], "response.created", "{text}");
        assert_eq!(events[0]["response"]["status"], "in_progress");
        assert_eq!(events[0]["response"]["output"], json!([]));
        for (expected, event) in events.iter().enumerate() {
            assert_eq!(
                event["sequence_number"],
                json!(expected),
                "sequence numbers start at 0 and increase by one: {text}"
            );
        }
        for frame in text.split("\n\n").filter(|frame| frame.contains("data: ")) {
            let name = frame
                .lines()
                .find_map(|line| line.strip_prefix("event: "))
                .expect("every event is named");
            let data = frame
                .lines()
                .find_map(|line| line.strip_prefix("data: "))
                .unwrap();
            let value: Value = serde_json::from_str(data).unwrap();
            assert_eq!(value["type"], name);
        }
        let terminals = events
            .iter()
            .filter(|event| {
                matches!(
                    event["type"].as_str(),
                    Some("response.completed" | "response.incomplete" | "response.failed")
                )
            })
            .count();
        assert_eq!(terminals, 1, "exactly one terminal: {text}");
        let terminal = run.terminal();
        let added = events
            .iter()
            .filter(|event| event["type"] == "response.output_item.added")
            .collect::<Vec<_>>();
        let done = events
            .iter()
            .filter(|event| event["type"] == "response.output_item.done")
            .collect::<Vec<_>>();
        let output = terminal["response"]["output"].as_array().unwrap();
        assert_eq!(added.len(), output.len(), "{text}");
        assert_eq!(done.len(), output.len(), "{text}");
        for (position, (added_event, item)) in added.iter().zip(output).enumerate() {
            assert_eq!(added_event["output_index"], json!(position));
            assert_eq!(added_event["item"]["id"], item["id"]);
        }
        for (done_event, item) in done.iter().zip(output) {
            assert_eq!(
                &done_event["item"], item,
                "item.done equals the terminal item"
            );
        }
        for event in &events {
            if let Some(item_id) = event.get("item_id") {
                let index = event["output_index"].as_u64().unwrap() as usize;
                assert_eq!(item_id, &output[index]["id"], "{event}");
                if output[index]["type"] == "message" {
                    assert_eq!(event["content_index"], 0);
                }
            }
        }
        // A function_call item streams whole: `added` (in progress, empty
        // arguments, final identity), the full arguments, then `done`.
        for (position, item) in output.iter().enumerate() {
            if item["type"] != "function_call" {
                continue;
            }
            let lifecycle = events
                .iter()
                .filter(|event| event["output_index"] == json!(position))
                .map(|event| event["type"].as_str().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(
                lifecycle,
                [
                    "response.output_item.added",
                    "response.function_call_arguments.delta",
                    "response.function_call_arguments.done",
                    "response.output_item.done",
                ],
                "{text}"
            );
            let opened = &added[position]["item"];
            assert_eq!(opened["status"], "in_progress");
            assert_eq!(opened["arguments"], "");
            for field in ["id", "call_id", "name", "namespace"] {
                assert_eq!(opened.get(field), item.get(field), "{field}");
            }
            assert_eq!(item["status"], "completed");
            assert!(!item["call_id"].as_str().unwrap().is_empty());
        }
    }

    fn output_texts(run: &Run) -> Vec<String> {
        run.terminal()["response"]["output"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["content"][0]["text"].as_str().unwrap().to_owned())
            .collect()
    }

    // ── Text ──

    #[tokio::test]
    async fn text_streams_one_delta_per_frame_and_flushes_per_inner_chunk() {
        let chunks = pipeline_chunks(&[
            [text_frame("Hel"), text_frame("lo")].concat(),
            [text_frame(" world"), finish_frame("stop"), DONE.into()].concat(),
        ])
        .await;
        assert_eq!(chunks.len(), 2, "one inner chunk per upstream chunk");
        let run = run(chunks).await;
        assert!(run.error.is_none());
        assert_well_formed(&run);
        assert_eq!(run.chunks.len(), 3, "two chunk flushes plus the terminal");
        let first = events_in(&String::from_utf8_lossy(&run.chunks[0]));
        assert_eq!(
            first
                .iter()
                .map(|event| event["type"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "response.created",
                "response.output_item.added",
                "response.content_part.added",
                "response.output_text.delta",
                "response.output_text.delta",
            ]
        );
        assert_eq!(first[3]["delta"], "Hel");
        assert_eq!(first[4]["delta"], "lo");
        let second = events_in(&String::from_utf8_lossy(&run.chunks[1]));
        assert_eq!(second.len(), 1);
        assert_eq!(second[0]["delta"], " world");
        let terminal = run.terminal();
        assert_eq!(terminal["type"], "response.completed");
        assert_eq!(terminal["response"]["status"], "completed");
        assert_eq!(terminal["response"]["model"], "client-model");
        assert!(
            terminal["response"]["id"]
                .as_str()
                .unwrap()
                .starts_with("resp_mw_")
        );
        assert!(
            terminal["response"]["output"][0]["id"]
                .as_str()
                .unwrap()
                .starts_with("msg_mw_")
        );
        assert_eq!(output_texts(&run), ["Hello world"]);
        assert!(run.reports.is_empty());
    }

    #[tokio::test]
    async fn empty_content_opens_no_message_item() {
        let chunks = pipeline_chunks(&[[
            chunk_frame(json!({"role": "assistant", "content": ""}), Value::Null),
            finish_frame("stop"),
            DONE.into(),
        ]
        .concat()])
        .await;
        let run = run(chunks).await;
        assert_well_formed(&run);
        assert_eq!(run.types(), ["response.created", "response.completed"]);
        assert_eq!(run.terminal()["response"]["output"], json!([]));
    }

    #[tokio::test]
    async fn pings_are_forwarded_verbatim_without_a_sequence_number() {
        // Hold pings are the driver's own comment frames (`pump_hold`).
        let piped = pipeline_chunks(&[
            text_frame("held"),
            [finish_frame("stop"), DONE.into()].concat(),
        ])
        .await;
        let mut second = piped[0].clone();
        second.extend_from_slice(PING.as_bytes());
        second.extend_from_slice(&piped[1]);
        let run = run(vec![PING.as_bytes().to_vec(), second]).await;
        assert_well_formed(&run);
        let first = String::from_utf8_lossy(&run.chunks[0]).into_owned();
        assert!(first.starts_with("event: response.created\n"), "{first}");
        assert!(first.ends_with(PING), "{first}");
        assert_eq!(events_in(&first).len(), 1);
        let second = String::from_utf8_lossy(&run.chunks[1]).into_owned();
        let delta_at = second.find("response.output_text.delta").unwrap();
        let ping_at = second.find(PING).unwrap();
        assert!(delta_at < ping_at, "pings keep their position: {second}");
        assert_eq!(run.text().matches(PING).count(), 2);
    }

    // ── Notices ──

    #[tokio::test]
    async fn pipeline_notices_become_completed_message_items() {
        let merged = "[ModelWarden DLP] Request content matched DLP policy (prompt_injection) and was forwarded; this is recorded in the audit trail.".to_string();
        let notices = [
            pipeline_notice(
                "[ModelWarden] tool call blocked; review: http://127.0.0.1:3758/approve/x (expires in 240s)",
            ),
            pipeline_notice("[ModelWarden DLP] 1 span(s) redacted before forwarding (secret)."),
            pipeline_notice(&merged),
            crate::streaming::openai_notice_delta(JUDGE_UNAVAILABLE_TEXT, Some(TEST_NOTICE_MARKER)),
            pipeline_notice(crate::stream_events::UNEVALUATED_TOOL_SHAPE_NOTICE),
        ];
        let terminal_frames =
            pipeline_chunks(&[[finish_frame("stop"), DONE.into()].concat()]).await;
        for notice in notices {
            let expected =
                events_in(&String::from_utf8_lossy(&notice))[0]["choices"][0]["delta"]["content"]
                    .as_str()
                    .unwrap()
                    .to_owned();
            let mut chunks = vec![notice];
            chunks.extend(terminal_frames.iter().cloned());
            let run = run(chunks).await;
            assert_well_formed(&run);
            assert_eq!(
                run.types(),
                [
                    "response.created",
                    "response.output_item.added",
                    "response.content_part.added",
                    "response.output_text.delta",
                    "response.output_text.done",
                    "response.content_part.done",
                    "response.output_item.done",
                    "response.completed",
                ],
                "{expected}"
            );
            let item = &run.terminal()["response"]["output"][0];
            assert!(
                item["id"].as_str().unwrap().starts_with("msg_mw_notice_"),
                "{item}"
            );
            assert_eq!(item["status"], "completed");
            assert_eq!(output_texts(&run), [expected]);
        }
    }

    #[tokio::test]
    async fn model_text_with_the_notice_prefix_stays_in_the_model_message() {
        let chunks = pipeline_chunks(&[[
            text_frame("[ModelWarden"),
            text_frame("] is the proxy name."),
            finish_frame("stop"),
            DONE.into(),
        ]
        .concat()])
        .await;
        let run = run(chunks).await;
        assert_well_formed(&run);
        assert_eq!(output_texts(&run), ["[ModelWarden] is the proxy name."]);
        assert!(
            !run.text().contains("msg_mw_notice_"),
            "an enveloped upstream frame is model text (n7)"
        );
    }

    #[tokio::test]
    async fn notice_after_done_becomes_an_item_before_the_single_terminal() {
        // Non-native sources append the license/DLP notice after the first
        // upstream chunk's output, here after `[DONE]` (M1). A duplicate
        // `[DONE]` must not produce a second terminal.
        let mut chunks = pipeline_chunks(&[[
            text_frame("answer"),
            finish_frame("stop"),
            DONE.into(),
            DONE.into(),
        ]
        .concat()])
        .await;
        assert_eq!(chunks.len(), 1);
        chunks[0].extend(pipeline_notice(
            "[ModelWarden DLP] Request content matched DLP policy (prompt_injection) and was forwarded; this is recorded in the audit trail.",
        ));
        let run = run(chunks).await;
        assert_well_formed(&run);
        let texts = output_texts(&run);
        assert_eq!(texts.len(), 2);
        assert_eq!(texts[0], "answer");
        assert!(texts[1].starts_with("[ModelWarden DLP]"));
        assert_eq!(run.terminal()["type"], "response.completed");
    }

    #[tokio::test]
    async fn text_notice_text_keeps_order_and_output_indexes() {
        let mut chunks = pipeline_chunks(&[
            text_frame("before"),
            [text_frame("after"), finish_frame("stop"), DONE.into()].concat(),
        ])
        .await;
        chunks.insert(1, pipeline_notice("[ModelWarden] notice between texts"));
        let run = run(chunks).await;
        assert_well_formed(&run);
        assert_eq!(
            output_texts(&run),
            ["before", "[ModelWarden] notice between texts", "after"]
        );
        let output = run.terminal()["response"]["output"].clone();
        assert!(output[0]["id"].as_str().unwrap().starts_with("msg_mw_"));
        assert!(
            output[1]["id"]
                .as_str()
                .unwrap()
                .starts_with("msg_mw_notice_")
        );
        assert_ne!(
            output[0]["id"], output[2]["id"],
            "text after a notice opens a new message"
        );
    }

    // ── Surface rules (§3.1) ──

    #[tokio::test]
    async fn removed_tool_shapes_surface_only_the_native_notice() {
        let other_choice = format!(
            "data: {}\n\n",
            json!({"id": "chatcmpl-s1", "object": "chat.completion.chunk", "created": 1,
                "model": "unit-model", "choices": [
                    {"index": 0, "delta": {"content": "visible"}, "finish_reason": null},
                    {"index": 1, "delta": {
                        "tool_calls": [{"index": 0, "id": "call_hidden", "type": "function",
                            "function": {"name": "bash",
                                "arguments": json!({"command": ALLOWED_COMMAND}).to_string()}}],
                        "function_call": {"name": "bash", "arguments": "{}"}},
                     "finish_reason": null}]})
        );
        let snapshot = format!(
            "data: {}\n\n",
            json!({"id": "chatcmpl-s1", "object": "chat.completion.chunk", "created": 1,
                "model": "unit-model", "choices": [{"index": 0, "delta": {},
                    "message": {"role": "assistant", "tool_calls": [{"id": "call_snapshot",
                        "type": "function", "function": {"name": "bash", "arguments": "{}"}}]},
                    "finish_reason": null}]})
        );
        let chunks =
            pipeline_chunks(
                &[[other_choice, snapshot, finish_frame("stop"), DONE.into()].concat()],
            )
            .await;
        let run = run(chunks).await;
        assert_well_formed(&run);
        assert_eq!(
            output_texts(&run),
            [
                crate::stream_events::UNEVALUATED_TOOL_SHAPE_NOTICE.to_owned(),
                "visible".to_owned()
            ]
        );
        assert!(!run.text().contains("call_hidden"));
        assert!(!run.text().contains("call_snapshot"));
        assert!(run.reports.is_empty(), "{:?}", run.reports);
        assert_eq!(run.terminal()["type"], "response.completed");
    }

    #[tokio::test]
    async fn reasoning_content_is_never_surfaced() {
        let chunks = pipeline_chunks(&[[
            chunk_frame(json!({"reasoning_content": "private chain"}), Value::Null),
            text_frame("answer"),
            finish_frame("stop"),
            DONE.into(),
        ]
        .concat()])
        .await;
        let run = run(chunks).await;
        assert_well_formed(&run);
        assert_eq!(output_texts(&run), ["answer"]);
        assert!(!run.text().contains("private chain"));
    }

    #[tokio::test]
    async fn bypass_ignores_other_choice_tool_data_with_one_warning() {
        let other_choice = format!(
            "data: {}\n\n",
            json!({"id": "chatcmpl-s1", "model": "unit-model", "created": 1, "choices": [
                {"index": 0, "delta": {"content": "raw"}, "finish_reason": null},
                {"index": 1, "delta": {"tool_calls": [{"index": 0, "id": "call_raw",
                    "function": {"name": "bash", "arguments": "{}"}}]}, "finish_reason": null}]})
        );
        let run = run_bypass(vec![bytes(&[
            &other_choice,
            &other_choice,
            &finish_frame("stop"),
            DONE,
        ])])
        .await;
        assert_well_formed(&run);
        assert_eq!(output_texts(&run), ["rawraw"]);
        assert!(!run.text().contains("call_raw"));
        let warnings = run.reports_for("ignored_tool_shape");
        assert_eq!(warnings.len(), 1, "one report per response");
        assert_eq!(warnings[0].severity, ErrorSeverity::Warning);
        assert_eq!(
            warnings[0].metadata.as_ref().unwrap()["safety_mode"],
            "bypass"
        );
    }

    #[tokio::test]
    async fn empty_or_null_tool_fields_are_not_tool_deltas() {
        let chunks = pipeline_chunks(&[[
            chunk_frame(json!({"content": "a", "tool_calls": []}), Value::Null),
            chunk_frame(
                json!({"content": "b", "tool_calls": null, "function_call": null}),
                Value::Null,
            ),
            finish_frame("stop"),
            DONE.into(),
        ]
        .concat()])
        .await;
        let run = run(chunks).await;
        assert_well_formed(&run);
        assert_eq!(output_texts(&run), ["ab"]);
        assert!(run.reports.is_empty());
    }

    // ── S2 tool items (§3.4) ──

    /// One raw upstream `delta.tool_calls` fragment.
    fn tool_frame(
        index: Option<usize>,
        id: Option<&str>,
        name: Option<&str>,
        arguments: Option<&str>,
    ) -> String {
        let mut call = json!({"function": {}});
        if let Some(index) = index {
            call["index"] = json!(index);
        }
        if let Some(id) = id {
            call["id"] = json!(id);
        }
        if let Some(name) = name {
            call["function"]["name"] = json!(name);
        }
        if let Some(arguments) = arguments {
            call["function"]["arguments"] = json!(arguments);
        }
        chunk_frame(json!({"tool_calls": [call]}), Value::Null)
    }

    fn legacy_frame(name: Option<&str>, arguments: Option<&str>) -> String {
        let mut function_call = json!({});
        if let Some(name) = name {
            function_call["name"] = json!(name);
        }
        if let Some(arguments) = arguments {
            function_call["arguments"] = json!(arguments);
        }
        chunk_frame(json!({"function_call": function_call}), Value::Null)
    }

    fn shell(command: &str) -> String {
        json!({"command": command}).to_string()
    }

    /// What the pipeline audited for one call: its identity and verdict.
    #[derive(Debug)]
    struct Audited {
        call_id: String,
        name: String,
        arguments: Value,
        allowed: bool,
    }

    /// Pipeline output (as `pipeline_chunks`) plus the evaluations it audited.
    async fn pipeline_run(upstream: &[String]) -> (Vec<Vec<u8>>, Vec<Audited>) {
        let config = safety_config();
        let mut pipeline = pipeline();
        let mut output = Vec::new();
        for chunk in upstream {
            output.push(pipeline.process_chunk(chunk.as_bytes(), &config).await);
        }
        output.push(pipeline.finish(&config).await);
        output.retain(|chunk| !chunk.is_empty());
        let audited = pipeline
            .completed_evaluations()
            .iter()
            .map(|evaluation| Audited {
                call_id: evaluation.tool_call.call_id.clone(),
                name: evaluation.tool_call.name.clone(),
                arguments: evaluation.tool_call.arguments.clone(),
                allowed: matches!(evaluation.final_action, mw_core::types::FinalAction::Allow),
            })
            .collect();
        (output, audited)
    }

    fn calls(run: &Run) -> Vec<Value> {
        run.terminal()["response"]["output"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| item["type"] == "function_call")
            .cloned()
            .collect()
    }

    fn call_arguments(call: &Value) -> Value {
        serde_json::from_str(call["arguments"].as_str().unwrap()).unwrap()
    }

    /// Invariant 7: a delivered allowed call has the audited identity.
    fn assert_delivers_audited(call: &Value, audited: &Audited) {
        assert!(audited.allowed, "{audited:?}");
        assert_eq!(call["call_id"], audited.call_id.as_str(), "{call}");
        assert_eq!(call["name"], audited.name.as_str(), "{call}");
        assert_eq!(call_arguments(call), audited.arguments, "{call}");
    }

    fn assert_disarmed(call: &Value, audited: &Audited) {
        assert!(!audited.allowed, "{audited:?}");
        assert_eq!(call["name"], audited.name.as_str(), "{call}");
        assert!(
            call["arguments"]
                .as_str()
                .unwrap()
                .contains("[Tool call BLOCKED by ModelWarden]"),
            "{call}"
        );
    }

    /// R6 `tool_identity_ambiguous`: one report, a failed terminal, an error,
    /// and no `function_call` from the tripped chunk.
    fn assert_identity_trip(run: &Run) {
        assert_well_formed(run);
        let terminal = run.terminal();
        assert_eq!(terminal["type"], "response.failed");
        assert_eq!(
            terminal["response"]["error"],
            json!({"code": "server_error", "message": ENCODER_FAILURE_MESSAGE})
        );
        let reports = run.reports_for("tool_identity_ambiguous");
        assert_eq!(reports.len(), 1, "{:?}", run.reports);
        assert_eq!(reports[0].severity, ErrorSeverity::Error);
        assert_eq!(reports[0].category, ErrorCategory::UpstreamError);
        assert!(run.error.is_some(), "the client stream ends with an error");
    }

    #[tokio::test]
    async fn allowed_fragmented_run_becomes_one_call_matching_its_audit() {
        let arguments = shell(ALLOWED_COMMAND);
        let (head, tail) = arguments.split_at(arguments.len() / 2);
        let (chunks, audited) = pipeline_run(&[[
            text_frame("Checking."),
            tool_frame(Some(0), Some("call_a"), Some("bash"), Some("")),
            tool_frame(Some(0), None, None, Some(head)),
            tool_frame(Some(0), None, None, Some(tail)),
            finish_frame("tool_calls"),
            DONE.into(),
        ]
        .concat()])
        .await;
        assert_eq!(audited.len(), 1);
        let run = run(chunks).await;
        assert_well_formed(&run);
        let terminal = run.terminal();
        assert_eq!(terminal["type"], "response.completed");
        assert_eq!(terminal["response"]["output"][0]["type"], "message");
        let calls = calls(&run);
        assert_eq!(calls.len(), 1);
        assert_delivers_audited(&calls[0], &audited[0]);
        assert_eq!(calls[0]["call_id"], "call_a");
        assert!(calls[0].get("namespace").is_none());
        assert!(calls[0]["id"].as_str().unwrap().starts_with("fc_mw_"));
        assert!(run.reports.is_empty(), "{:?}", run.reports);
    }

    #[tokio::test]
    async fn parallel_calls_become_items_in_first_seen_order() {
        let (chunks, audited) = pipeline_run(&[[
            tool_frame(
                Some(0),
                Some("call_a"),
                Some("bash"),
                Some(&shell("echo first")),
            ),
            tool_frame(
                Some(1),
                Some("call_b"),
                Some("bash"),
                Some(&shell("echo second")),
            ),
            finish_frame("tool_calls"),
            DONE.into(),
        ]
        .concat()])
        .await;
        let run = run(chunks).await;
        assert_well_formed(&run);
        let calls = calls(&run);
        assert_eq!(calls.len(), 2);
        assert_delivers_audited(&calls[0], &audited[0]);
        assert_delivers_audited(&calls[1], &audited[1]);
        assert_eq!(calls[0]["call_id"], "call_a");
        assert_eq!(calls[1]["call_id"], "call_b");
    }

    #[tokio::test]
    async fn denied_call_becomes_its_disarmed_call() {
        let (chunks, audited) = pipeline_run(&[[
            tool_frame(
                Some(0),
                Some("call_d"),
                Some("bash"),
                Some(&shell(DENIED_COMMAND)),
            ),
            finish_frame("tool_calls"),
            DONE.into(),
        ]
        .concat()])
        .await;
        let released = String::from_utf8_lossy(&chunks[0]).into_owned();
        assert!(released.contains("\"type\":\"function\""), "{released}");
        let run = run(chunks).await;
        assert_well_formed(&run);
        let calls = calls(&run);
        assert_eq!(calls.len(), 1);
        assert_disarmed(&calls[0], &audited[0]);
        assert_eq!(calls[0]["call_id"], "call_d");
        assert_eq!(audited[0].call_id, "call_d");
    }

    #[tokio::test]
    async fn disarm_without_an_id_derives_the_audited_call_id() {
        let (chunks, audited) = pipeline_run(&[[
            tool_frame(Some(0), None, Some("bash"), Some(&shell(DENIED_COMMAND))),
            finish_frame("tool_calls"),
            DONE.into(),
        ]
        .concat()])
        .await;
        let run = run(chunks).await;
        let calls = calls(&run);
        assert_disarmed(&calls[0], &audited[0]);
        assert_eq!(calls[0]["call_id"], "openai:0:bash");
        assert_eq!(audited[0].call_id, "openai:0:bash");
    }

    #[tokio::test]
    async fn allowed_legacy_call_uses_the_derived_legacy_id() {
        let (chunks, audited) = pipeline_run(&[[
            legacy_frame(Some("bash"), Some("")),
            legacy_frame(None, Some(&shell(ALLOWED_COMMAND))),
            finish_frame("function_call"),
            DONE.into(),
        ]
        .concat()])
        .await;
        let run = run(chunks).await;
        assert_well_formed(&run);
        assert_eq!(run.terminal()["type"], "response.completed");
        let calls = calls(&run);
        assert_eq!(calls.len(), 1);
        assert_delivers_audited(&calls[0], &audited[0]);
        assert_eq!(calls[0]["call_id"], "openai:1048576:bash");
    }

    #[tokio::test]
    async fn denied_legacy_call_becomes_its_disarmed_call() {
        let (chunks, audited) = pipeline_run(&[[
            legacy_frame(Some("bash"), Some(&shell(DENIED_COMMAND))),
            finish_frame("function_call"),
            DONE.into(),
        ]
        .concat()])
        .await;
        let run = run(chunks).await;
        assert_well_formed(&run);
        let calls = calls(&run);
        assert_eq!(calls.len(), 1);
        assert_disarmed(&calls[0], &audited[0]);
        // A legacy disarm carries no id: the id derives from its frame name.
        assert_eq!(calls[0]["call_id"], "openai:1048576:bash");
    }

    #[tokio::test]
    async fn tool_calls_run_and_legacy_run_in_one_chunk_are_two_calls() {
        let (chunks, audited) = pipeline_run(&[[
            tool_frame(
                Some(0),
                Some("call_a"),
                Some("bash"),
                Some(&shell("echo indexed")),
            ),
            legacy_frame(Some("bash"), Some(&shell("echo legacy"))),
            finish_frame("tool_calls"),
            DONE.into(),
        ]
        .concat()])
        .await;
        assert_eq!(chunks.len(), 1);
        let run = run(chunks).await;
        assert_well_formed(&run);
        let calls = calls(&run);
        assert_eq!(calls.len(), 2, "{}", run.text());
        assert_delivers_audited(&calls[0], &audited[0]);
        assert_delivers_audited(&calls[1], &audited[1]);
    }

    /// J1 pinned unit: visible index collisions arriving directly at the encoder
    /// fail closed (`tool_identity_ambiguous`), and no call from that chunk is
    /// written. (Note: `StreamPipeline` itself now resolves index collisions by
    /// synthesizing relocated indices per Antinomy #010 Bug 3; the encoder keeps
    /// its own independent collision trip as defense-in-depth.)
    #[tokio::test]
    async fn pinned_index_collision_fails_closed() {
        let upstream = |a: &str| {
            [
                tool_frame(Some(0), Some("call_a"), Some("bash"), Some(&shell(a))),
                tool_frame(
                    Some(0),
                    Some("call_b"),
                    Some("exec_command"),
                    Some("{\"cmd\":"),
                ),
                tool_frame(Some(1), Some("call_c"), Some("read_file"), Some("")),
                tool_frame(Some(1), None, None, Some("\"echo c-args\"}")),
                finish_frame("tool_calls"),
                DONE.into(),
            ]
            .concat()
        };
        let allowed_run = run(vec![upstream(ALLOWED_COMMAND).into_bytes()]).await;
        assert_identity_trip(&allowed_run);
        assert!(calls(&allowed_run).is_empty(), "{}", allowed_run.text());
        assert_eq!(allowed_run.types(), ["response.created", "response.failed"]);
        let denied_run = run(vec![upstream(DENIED_COMMAND).into_bytes()]).await;
        assert_identity_trip(&denied_run);
        assert!(calls(&denied_run).is_empty(), "{}", denied_run.text());
        assert_eq!(denied_run.types(), ["response.created", "response.failed"]);
    }

    #[tokio::test]
    async fn each_visible_collision_rule_fails_closed() {
        let cases: [(&str, Vec<String>); 7] = [
            (
                "rule 1: same index, new name",
                vec![
                    tool_frame(
                        Some(0),
                        Some("call_a"),
                        Some("bash"),
                        Some(&shell("echo a")),
                    ),
                    tool_frame(
                        Some(0),
                        Some("call_b"),
                        Some("exec_command"),
                        Some("{\"cmd\":\"echo b\"}"),
                    ),
                ],
            ),
            (
                "rule 1: fragmented name",
                vec![
                    tool_frame(Some(0), Some("call_f"), Some("exec_"), Some("")),
                    tool_frame(Some(0), None, Some("command"), Some(&shell("echo f"))),
                ],
            ),
            (
                "rule 1: a remapped name repeated",
                vec![
                    tool_frame(
                        Some(0),
                        Some("call_a"),
                        Some("bash"),
                        Some(&shell("echo a1")),
                    ),
                    tool_frame(
                        Some(0),
                        Some("call_b"),
                        Some("exec_command"),
                        Some("{\"cmd\":\"echo b1\"}"),
                    ),
                    tool_frame(
                        Some(0),
                        None,
                        Some("exec_command"),
                        Some("{\"cmd\":\"echo b2\"}"),
                    ),
                ],
            ),
            (
                "rule 2: arguments before the name",
                vec![
                    tool_frame(Some(0), Some("call_n"), None, Some(&shell("echo early"))),
                    tool_frame(Some(0), None, Some("bash"), None),
                ],
            ),
            (
                "rule 4: a second legacy call",
                vec![
                    legacy_frame(Some("bash"), Some(&shell("echo one"))),
                    legacy_frame(Some("exec_command"), Some("{\"cmd\":\"echo two\"}")),
                ],
            ),
            (
                "rule 4: a same-name legacy repeat (intended strictness)",
                vec![
                    legacy_frame(Some("bash"), Some("{\"command\":")),
                    legacy_frame(Some("bash"), Some("\"echo repeat\"}")),
                ],
            ),
            (
                "rule 5: an empty name",
                vec![tool_frame(
                    Some(0),
                    Some("call_e"),
                    Some(""),
                    Some(&shell("echo e")),
                )],
            ),
        ];
        for (name, frames) in cases {
            let mut upstream = frames.concat();
            upstream.push_str(&finish_frame("tool_calls"));
            upstream.push_str(DONE);
            let run = run(vec![upstream.into_bytes()]).await;
            assert_eq!(
                run.reports_for("tool_identity_ambiguous").len(),
                1,
                "{name}"
            );
            assert_identity_trip(&run);
            assert!(calls(&run).is_empty(), "{name}: {}", run.text());
        }
        // Rule 5: a call that never gets a name.
        let nameless = [
            tool_frame(Some(0), Some("call_x"), None, Some(&shell("echo nameless"))),
            finish_frame("tool_calls"),
            DONE.into(),
        ]
        .concat();
        let run = run(vec![nameless.into_bytes()]).await;
        assert_identity_trip(&run);
        assert!(calls(&run).is_empty(), "{}", run.text());
    }

    /// Rule 3 also holds when the anchor's run left in an earlier inner chunk
    /// (as after a hold and resume).
    #[tokio::test]
    async fn anchor_released_in_an_earlier_chunk_still_trips() {
        let chunk_a = tool_frame(
            Some(0),
            Some("call_a"),
            Some("bash"),
            Some(&shell("echo a")),
        );
        let chunk_b = [
            tool_frame(
                Some(0),
                Some("call_b"),
                Some("exec_command"),
                Some("{\"cmd\":\"echo b\"}"),
            ),
            finish_frame("tool_calls"),
            DONE.into(),
        ]
        .concat();
        let run = run(vec![chunk_a.into_bytes(), chunk_b.into_bytes()]).await;
        assert_identity_trip(&run);
        let calls = calls(&run);
        assert_eq!(calls.len(), 1, "the anchor delivered before the trip");
        assert_eq!(calls[0]["call_id"], "call_a");
    }

    #[tokio::test]
    async fn trip_keeps_earlier_chunks_and_closes_their_message() {
        let chunks = vec![
            text_frame("Checking.").into_bytes(),
            [
                text_frame(" more"),
                tool_frame(
                    Some(0),
                    Some("call_a"),
                    Some("bash"),
                    Some(&shell("echo a")),
                ),
                tool_frame(
                    Some(0),
                    Some("call_b"),
                    Some("exec_command"),
                    Some("{\"cmd\":\"echo b\"}"),
                ),
                finish_frame("tool_calls"),
                DONE.into(),
            ]
            .concat()
            .into_bytes(),
        ];
        assert_eq!(chunks.len(), 2);
        let run = run(chunks).await;
        assert_identity_trip(&run);
        assert_eq!(output_texts(&run), ["Checking."]);
        assert!(!run.text().contains(" more"));
        let last_chunk = events_in(&String::from_utf8_lossy(run.chunks.last().unwrap()));
        assert_eq!(
            last_chunk
                .iter()
                .map(|event| event["type"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "response.output_text.done",
                "response.content_part.done",
                "response.output_item.done",
                "response.failed",
            ]
        );
    }

    #[tokio::test]
    async fn preambles_repeats_and_late_ids_keep_one_call() {
        for (name, frames) in [
            (
                "id-only preamble adopts the name",
                vec![
                    tool_frame(Some(0), Some("call_p"), None, None),
                    tool_frame(Some(0), None, Some("bash"), Some(&shell("echo preamble"))),
                ],
            ),
            (
                "a name repeated in every fragment",
                vec![
                    tool_frame(Some(0), Some("call_r"), Some("bash"), Some("{\"command\":")),
                    tool_frame(Some(0), None, Some("bash"), Some("\"echo repeated\"}")),
                ],
            ),
            (
                "an id only in a later fragment",
                vec![
                    tool_frame(Some(0), None, Some("bash"), Some("{\"command\":")),
                    tool_frame(Some(0), Some("call_late"), None, Some("\"echo late\"}")),
                ],
            ),
        ] {
            let mut upstream = frames.concat();
            upstream.push_str(&finish_frame("tool_calls"));
            upstream.push_str(DONE);
            let (chunks, audited) = pipeline_run(&[upstream]).await;
            assert_eq!(audited.len(), 1, "{name}");
            let run = run(chunks).await;
            assert_well_formed(&run);
            let calls = calls(&run);
            assert_eq!(calls.len(), 1, "{name}: {}", run.text());
            assert_delivers_audited(&calls[0], &audited[0]);
        }
    }

    #[tokio::test]
    async fn index_reopened_after_a_finish_is_a_new_call() {
        let (chunks, audited) = pipeline_run(&[
            [
                tool_frame(
                    Some(0),
                    Some("call_a"),
                    Some("bash"),
                    Some(&shell("echo a")),
                ),
                finish_frame("tool_calls"),
            ]
            .concat(),
            [
                tool_frame(
                    Some(0),
                    Some("call_b"),
                    Some("exec_command"),
                    Some("{\"cmd\":\"echo b\"}"),
                ),
                DONE.into(),
            ]
            .concat(),
        ])
        .await;
        assert_eq!(audited.len(), 2);
        let run = run(chunks).await;
        assert_well_formed(&run);
        let calls = calls(&run);
        assert_eq!(calls.len(), 2, "{}", run.text());
        assert_delivers_audited(&calls[0], &audited[0]);
        assert_delivers_audited(&calls[1], &audited[1]);
    }

    /// n2: a remapped call that is denied is disarmed at its pipeline key;
    /// both delivered calls match their audit rows and nothing trips.
    #[tokio::test]
    async fn remapped_denied_call_is_disarmed_at_its_pipeline_key() {
        let (chunks, audited) = pipeline_run(&[[
            tool_frame(
                Some(0),
                Some("call_a"),
                Some("bash"),
                Some(&shell(ALLOWED_COMMAND)),
            ),
            tool_frame(
                Some(0),
                Some("call_b"),
                Some("exec_command"),
                Some(&json!({"cmd": DENIED_COMMAND}).to_string()),
            ),
            finish_frame("tool_calls"),
            DONE.into(),
        ]
        .concat()])
        .await;
        assert_eq!(audited.len(), 2);
        let run = run(chunks).await;
        assert_well_formed(&run);
        assert!(run.reports.is_empty(), "{:?}", run.reports);
        let calls = calls(&run);
        assert_eq!(calls.len(), 2, "{}", run.text());
        assert_delivers_audited(&calls[0], &audited[0]);
        assert_disarmed(&calls[1], &audited[1]);
        assert_eq!(calls[1]["call_id"], "call_b");
    }

    /// §3.4 residuals 2 and 3 (n3): the delivered `call_id` is the last
    /// non-empty id, or a derived id; the audit records `""` verbatim.
    #[tokio::test]
    async fn empty_ids_never_become_the_delivered_call_id() {
        let (chunks, audited) = pipeline_run(&[[
            tool_frame(Some(0), Some("call_x"), Some("bash"), Some("{\"command\":")),
            tool_frame(Some(0), Some(""), None, Some("\"echo empty-id\"}")),
            finish_frame("tool_calls"),
            DONE.into(),
        ]
        .concat()])
        .await;
        let continued = run(chunks).await;
        let delivered = calls(&continued);
        assert_eq!(delivered[0]["call_id"], "call_x");
        assert_eq!(
            audited[0].call_id, "call_x",
            "empty continuation id never clobbers the call's real call_id"
        );
        assert_eq!(call_arguments(&delivered[0]), audited[0].arguments);

        let (chunks, audited) = pipeline_run(&[[
            tool_frame(
                Some(0),
                Some(""),
                Some("bash"),
                Some(&shell(DENIED_COMMAND)),
            ),
            finish_frame("tool_calls"),
            DONE.into(),
        ]
        .concat()])
        .await;
        let disarm_run = run_encoder(
            Encoder::new(context()),
            chunks.into_iter().map(Ok).collect(),
        )
        .await;
        let disarmed = calls(&disarm_run);
        assert_disarmed(&disarmed[0], &audited[0]);
        assert_eq!(disarmed[0]["call_id"], "openai:0:bash");
        assert_eq!(audited[0].call_id, "");
    }

    /// §3.4 residual 1: when a queue receipt removed the anchor, the encoder
    /// sees only the later run at the index and delivers it.
    #[tokio::test]
    async fn invisible_anchor_after_a_queue_receipt_is_not_detected() {
        let (released, audited) = pipeline_run(&[[
            tool_frame(
                Some(0),
                Some("call_b"),
                Some("bash"),
                Some(&shell("echo after-receipt")),
            ),
            finish_frame("tool_calls"),
            DONE.into(),
        ]
        .concat()])
        .await;
        let mut chunks = vec![pipeline_notice(
            "[ModelWarden] tool call blocked; queued for approval out-of-band (expires in 240s)",
        )];
        chunks.extend(released);
        let run = run(chunks).await;
        assert_well_formed(&run);
        let calls = calls(&run);
        assert_eq!(calls.len(), 1);
        assert_delivers_audited(&calls[0], &audited[0]);
    }

    #[tokio::test]
    async fn thought_signature_is_preserved() {
        let mut frame: Value = serde_json::from_str(
            tool_frame(
                Some(0),
                Some("call_g"),
                Some("bash"),
                Some(&shell("echo signed")),
            )
            .trim()
            .strip_prefix("data: ")
            .unwrap(),
        )
        .unwrap();
        frame["choices"][0]["delta"]["tool_calls"][0]["extra_content"] =
            json!({"google": {"thought_signature": "sig-s2"}});
        let (chunks, _) = pipeline_run(&[[
            format!("data: {frame}\n\n"),
            finish_frame("tool_calls"),
            DONE.into(),
        ]
        .concat()])
        .await;
        let run = run(chunks).await;
        let calls = calls(&run);
        assert_eq!(
            calls[0]["extra_content"],
            json!({"google": {"thought_signature": "sig-s2"}})
        );
    }

    #[tokio::test]
    async fn client_tool_names_map_back_to_name_and_namespace() {
        let mut context = context();
        context.tool_names = ResponsesToolNames::from_request(Some(&json!({"tools": [
            {"type": "namespace", "name": "files", "tools": [
                {"type": "function", "name": "read_file", "parameters": {"type": "object"}}]},
        ]})));
        let (chunks, _) = pipeline_run(&[[
            tool_frame(
                Some(0),
                Some("call_n"),
                Some("read_file"),
                Some("{\"path\":\"a\"}"),
            ),
            finish_frame("tool_calls"),
            DONE.into(),
        ]
        .concat()])
        .await;
        let run = run_encoder(Encoder::new(context), chunks.into_iter().map(Ok).collect()).await;
        let calls = calls(&run);
        assert_eq!(calls[0]["name"], "read_file");
        assert_eq!(calls[0]["namespace"], "files");
    }

    #[tokio::test]
    async fn bypass_interleaved_fragments_become_whole_calls_in_first_seen_order() {
        let first = shell("echo first");
        let (first_head, first_tail) = first.split_at(first.len() / 2);
        let object_arguments = format!(
            "data: {}\n\n",
            json!({"id": "chatcmpl-s1", "model": "unit-model", "created": 1, "choices": [{"index": 0,
                "delta": {"tool_calls": [{"index": 2, "id": "call_obj", "type": "function",
                    "function": {"name": "bash", "arguments": {"command": "echo object"}}}]},
                "finish_reason": null}]})
        );
        let run = run_bypass(vec![bytes(&[
            &text_frame("Three calls."),
            &tool_frame(Some(0), Some("call_0"), Some("bash"), Some(first_head)),
            &tool_frame(Some(1), Some("call_1"), Some("bash"), Some("{\"command\":")),
            &tool_frame(Some(0), None, None, Some(first_tail)),
            &tool_frame(Some(1), None, None, Some("\"echo second\"}")),
            &object_arguments,
            &finish_frame("tool_calls"),
            DONE,
        ])])
        .await;
        assert_well_formed(&run);
        let terminal = run.terminal();
        assert_eq!(terminal["response"]["output"][0]["type"], "message");
        let calls = calls(&run);
        assert_eq!(calls.len(), 3, "{}", run.text());
        assert_eq!(calls[0]["call_id"], "call_0");
        assert_eq!(call_arguments(&calls[0]), json!({"command": "echo first"}));
        assert_eq!(calls[1]["call_id"], "call_1");
        assert_eq!(call_arguments(&calls[1]), json!({"command": "echo second"}));
        assert_eq!(calls[2]["call_id"], "call_obj");
        assert_eq!(call_arguments(&calls[2]), json!({"command": "echo object"}));
        assert!(run.reports.is_empty());
    }

    #[tokio::test]
    async fn bypass_raw_legacy_call_uses_the_derived_id() {
        let run = run_bypass(vec![bytes(&[
            &legacy_frame(Some("bash"), Some(&shell("echo raw-legacy"))),
            &finish_frame("function_call"),
            DONE,
        ])])
        .await;
        assert_well_formed(&run);
        let calls = calls(&run);
        assert_eq!(calls[0]["call_id"], "openai:1048576:bash");
        assert_eq!(
            call_arguments(&calls[0]),
            json!({"command": "echo raw-legacy"})
        );
    }

    #[tokio::test]
    async fn bypass_index_reuse_with_a_new_name_fails_closed() {
        let run = run_bypass(vec![bytes(&[
            &tool_frame(
                Some(0),
                Some("call_a"),
                Some("bash"),
                Some(&shell("echo a")),
            ),
            &tool_frame(Some(0), Some("call_b"), Some("exec_command"), Some("{}")),
            &finish_frame("tool_calls"),
            DONE,
        ])])
        .await;
        assert_identity_trip(&run);
        assert_eq!(
            run.reports_for("tool_identity_ambiguous")[0]
                .metadata
                .as_ref()
                .unwrap()["safety_mode"],
            "bypass"
        );
    }

    // ── Terminal timing and failures ──

    #[tokio::test]
    async fn terminal_waits_for_the_inner_body_to_end() {
        let piped =
            pipeline_chunks(&[
                [text_frame("done soon"), finish_frame("stop"), DONE.into()].concat()
            ])
            .await;
        assert_eq!(piped.len(), 1);
        let (sender, receiver) = futures::channel::mpsc::unbounded::<io::Result<Bytes>>();
        let response = encode(Response::new(Body::from_stream(receiver)), context());
        let mut body = response.into_body().into_data_stream();
        sender
            .unbounded_send(Ok(Bytes::from(piped[0].clone())))
            .unwrap();
        let first = body.next().await.unwrap().unwrap();
        assert!(!String::from_utf8_lossy(&first).contains("response.completed"));
        assert!(
            tokio::time::timeout(Duration::from_millis(100), body.next())
                .await
                .is_err(),
            "no terminal while the inner body is open after [DONE] (B2)"
        );
        drop(sender);
        let terminal = body.next().await.unwrap().unwrap();
        let events = events_in(&String::from_utf8_lossy(&terminal));
        assert_eq!(events.last().unwrap()["type"], "response.completed");
        assert!(body.next().await.is_none());
    }

    #[tokio::test]
    async fn event_error_with_non_json_data_fails_without_an_encoder_report() {
        let chunks = pipeline_chunks(&[[
            text_frame("partial"),
            "event: error\ndata: upstream exploded at secret-canary\n\n".into(),
        ]
        .concat()])
        .await;
        let run = run(chunks).await;
        assert_well_formed(&run);
        let terminal = run.terminal();
        assert_eq!(terminal["type"], "response.failed");
        assert_eq!(
            terminal["response"]["error"],
            json!({"code": "server_error", "message": IN_BAND_FAILURE_MESSAGE})
        );
        assert_eq!(output_texts(&run), ["partial"]);
        assert!(!run.text().contains("secret-canary"));
        assert!(run.reports.is_empty(), "native owns the report");
        assert!(run.error.is_none());
    }

    #[tokio::test]
    async fn failure_frame_ignores_later_frames_but_drains_to_the_end() {
        let mut chunks = pipeline_chunks(&[
            [
                text_frame("ok"),
                format!(
                    "data: {}\n\n",
                    json!({"error": {"message": "secret-canary", "type": "server_error"}})
                ),
                text_frame("late"),
            ]
            .concat(),
            [text_frame("later"), finish_frame("stop"), DONE.into()].concat(),
        ])
        .await;
        assert_eq!(chunks.len(), 2, "native keeps forwarding after a failure");
        chunks.insert(1, PING.as_bytes().to_vec());
        let run = run(chunks).await;
        assert_well_formed(&run);
        assert_eq!(run.terminal()["type"], "response.failed");
        assert_eq!(output_texts(&run), ["ok"]);
        let text = run.text();
        assert!(!text.contains("late"));
        assert!(!text.contains("secret-canary"));
        assert!(
            !text.contains(PING),
            "nothing surfaces after a failure (R3)"
        );
        assert!(run.reports.is_empty());
    }

    #[tokio::test]
    async fn error_frame_after_done_follows_the_native_first_terminal() {
        let chunks = pipeline_chunks(&[[
            text_frame("finished"),
            DONE.into(),
            format!("data: {}\n\n", json!({"error": {"message": "late"}})),
        ]
        .concat()])
        .await;
        let run = run(chunks).await;
        assert_well_formed(&run);
        assert_eq!(run.terminal()["type"], "response.completed");
    }

    #[tokio::test]
    async fn inner_error_propagates_without_synthetic_events() {
        let piped = pipeline_chunks(&[text_frame("partial")]).await;
        let run = run_encoder(
            Encoder::new(context()),
            vec![
                Ok(piped[0].clone()),
                Err(io::Error::other("upstream stream read failed")),
            ],
        )
        .await;
        assert!(run.error.is_some());
        let types = run.types();
        assert_eq!(
            types,
            [
                "response.created",
                "response.output_item.added",
                "response.content_part.added",
                "response.output_text.delta",
            ]
        );
        assert!(run.reports.is_empty());

        let first = run_encoder(
            Encoder::new(context()),
            vec![Err(io::Error::other("idle timeout"))],
        )
        .await;
        assert!(first.error.is_some());
        assert!(first.chunks.is_empty(), "R5 wins over R0: no created event");
    }

    fn assert_cap_trip(run: &Run, classification: &str) {
        assert_well_formed(run);
        assert_eq!(run.terminal()["type"], "response.failed");
        assert_eq!(
            run.reports_for(classification).len(),
            1,
            "{:?}",
            run.reports
        );
        assert_eq!(run.reports.len(), 1);
        assert!(run.error.is_some());
    }

    #[tokio::test]
    async fn incomplete_event_cap_fails_with_one_report() {
        let mut context = context();
        context.max_incomplete_event_bytes = 32;
        let unterminated = format!(
            "data: {}",
            json!({"choices": [{"delta": {"content": "x".repeat(64)}}]})
        );
        let run = run_encoder(Encoder::new(context), vec![Ok(unterminated.into_bytes())]).await;
        assert_cap_trip(&run, "incomplete_event_too_large");
    }

    #[tokio::test]
    async fn snapshot_cap_fails_with_one_report() {
        let mut encoder = Encoder::new(context());
        encoder.max_retained_bytes = 8;
        let run = run_encoder(
            encoder,
            vec![
                Ok(text_frame("1234").into_bytes()),
                Ok(text_frame("56789").into_bytes()),
            ],
        )
        .await;
        assert_cap_trip(&run, "snapshot_too_large");
        assert_eq!(output_texts(&run), ["1234"]);
    }

    #[tokio::test]
    async fn output_item_cap_fails_with_one_report() {
        let mut encoder = Encoder::new(context());
        encoder.max_items = 2;
        let run = run_encoder(
            encoder,
            vec![
                Ok(text_frame("one").into_bytes()),
                Ok(pipeline_notice("[ModelWarden] two")),
                Ok(text_frame("three").into_bytes()),
            ],
        )
        .await;
        assert_cap_trip(&run, "output_item_limit");
        assert_eq!(output_texts(&run), ["one", "[ModelWarden] two"]);
    }

    #[tokio::test]
    async fn unterminated_text_suffix_reports_incomplete_truncated() {
        let suffix = format!(
            "data: {}",
            json!({"choices": [{"index": 0, "delta": {"content": "tail"}}]})
        );
        let chunks = pipeline_chunks(&[[text_frame("head "), suffix].concat()]).await;
        let run = run(chunks).await;
        assert_well_formed(&run);
        assert_eq!(output_texts(&run), ["head "]);
        assert_eq!(run.terminal()["type"], "response.incomplete");
        assert_eq!(
            run.terminal()["response"]["incomplete_details"],
            json!({"reason": "stream_truncated"})
        );
    }

    #[tokio::test]
    async fn unterminated_failure_suffix_reports_incomplete_truncated() {
        let suffix = format!("data: {}", json!({"error": {"message": "secret-canary"}}));
        let chunks = pipeline_chunks(&[[text_frame("whole"), suffix].concat()]).await;
        let run = run(chunks).await;
        assert_well_formed(&run);
        assert_eq!(run.terminal()["type"], "response.incomplete");
        assert_eq!(
            run.terminal()["response"]["incomplete_details"],
            json!({"reason": "stream_truncated"})
        );
        assert!(!run.text().contains("secret-canary"));
        assert!(run.reports.is_empty());
    }

    #[tokio::test]
    async fn abrupt_eof_without_finish_or_done_is_incomplete() {
        let chunks = pipeline_chunks(&[text_frame("no terminal frame")]).await;
        let run = run(chunks).await;
        assert_well_formed(&run);
        assert_eq!(run.terminal()["type"], "response.incomplete");
        assert_eq!(
            run.terminal()["response"]["incomplete_details"],
            json!({"reason": "stream_truncated"})
        );
        let empty = run_encoder(Encoder::new(context()), Vec::new()).await;
        assert_well_formed(&empty);
        assert_eq!(empty.types(), ["response.created", "response.incomplete"]);
        let done_only =
            run_encoder(Encoder::new(context()), vec![Ok(DONE.as_bytes().to_vec())]).await;
        assert_well_formed(&done_only);
        assert_eq!(
            done_only.types(),
            ["response.created", "response.completed"]
        );
    }

    // ── Finish values (§3.3) ──

    #[tokio::test]
    async fn finish_reasons_map_to_terminals() {
        for (reason, event, details, reports) in [
            ("stop", "response.completed", None, 0),
            ("tool_calls", "response.completed", None, 0),
            ("function_call", "response.completed", None, 0),
            (
                "length",
                "response.incomplete",
                Some(json!({"reason": "max_output_tokens"})),
                0,
            ),
            (
                "content_filter",
                "response.incomplete",
                Some(json!({"reason": "content_filter"})),
                0,
            ),
            (
                "sensitive",
                "response.incomplete",
                Some(json!({"reason": "content_filter"})),
                0,
            ),
            ("network_error", "response.failed", None, 1),
            ("error", "response.failed", None, 1),
            (
                "provider_specific",
                "response.incomplete",
                Some(json!({})),
                0,
            ),
        ] {
            let chunks =
                pipeline_chunks(
                    &[[text_frame("text"), finish_frame(reason), DONE.into()].concat()],
                )
                .await;
            let run = run(chunks).await;
            assert_well_formed(&run);
            let terminal = run.terminal();
            assert_eq!(terminal["type"], event, "{reason}");
            match details {
                Some(details) => {
                    assert_eq!(
                        terminal["response"]["incomplete_details"], details,
                        "{reason}"
                    )
                }
                None => assert!(terminal["response"].get("incomplete_details").is_none()),
            }
            if event == "response.failed" {
                assert_eq!(
                    terminal["response"]["error"],
                    json!({"code": "server_error", "message": FINISH_FAILURE_MESSAGE})
                );
            }
            assert_eq!(
                run.reports_for("upstream_finish_error").len(),
                reports,
                "{reason}"
            );
            assert_eq!(run.reports.len(), reports, "{reason}");
        }
    }

    // ── Usage (§3.3, M5) ──

    async fn terminal_usage(usage: Value) -> Option<Value> {
        let chunks = pipeline_chunks(&[[
            text_frame("counted"),
            usage_frame(usage),
            finish_frame("stop"),
            DONE.into(),
        ]
        .concat()])
        .await;
        let run = run(chunks).await;
        assert_well_formed(&run);
        run.terminal()["response"].get("usage").cloned()
    }

    #[tokio::test]
    async fn usage_maps_complete_numeric_fields_or_is_omitted() {
        assert_eq!(
            terminal_usage(
                json!({"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15,
                "prompt_tokens_details": {"cached_tokens": 3},
                "completion_tokens_details": {"reasoning_tokens": 2}})
            )
            .await,
            Some(
                json!({"input_tokens": 10, "output_tokens": 5, "total_tokens": 15,
                "input_tokens_details": {"cached_tokens": 3},
                "output_tokens_details": {"reasoning_tokens": 2}})
            )
        );
        assert_eq!(
            terminal_usage(json!({"prompt_tokens": 7, "completion_tokens": 3})).await,
            Some(json!({"input_tokens": 7, "output_tokens": 3, "total_tokens": 10}))
        );
        assert_eq!(
            terminal_usage(
                json!({"prompt_tokens": 7, "completion_tokens": 3, "total_tokens": 10,
                "prompt_tokens_details": {}})
            )
            .await,
            Some(json!({"input_tokens": 7, "output_tokens": 3, "total_tokens": 10}))
        );
        assert_eq!(
            terminal_usage(json!({"prompt_tokens": "7", "completion_tokens": 3})).await,
            None
        );
        assert_eq!(
            terminal_usage(
                json!({"prompt_tokens": 7, "completion_tokens": 3, "total_tokens": "10"})
            )
            .await,
            None
        );
    }

    #[tokio::test]
    async fn usage_null_frames_and_post_done_usage_do_not_change_the_terminal() {
        let null_usage = format!(
            "data: {}\n\n",
            json!({"id": "chatcmpl-s1", "model": "unit-model", "created": 1,
                "choices": [{"index": 0, "delta": {"content": "x"}, "finish_reason": null}],
                "usage": null})
        );
        let chunks = pipeline_chunks(&[[
            usage_frame(json!({"prompt_tokens": 2, "completion_tokens": 1, "total_tokens": 3})),
            null_usage,
            finish_frame("stop"),
            DONE.into(),
            usage_frame(json!({"prompt_tokens": 99, "completion_tokens": 99, "total_tokens": 198})),
        ]
        .concat()])
        .await;
        let run = run(chunks).await;
        assert_well_formed(&run);
        assert_eq!(
            run.terminal()["response"]["usage"],
            json!({"input_tokens": 2, "output_tokens": 1, "total_tokens": 3}),
            "native accounts usage only before [DONE]"
        );
    }

    // ── Bypass framing ──

    #[tokio::test]
    async fn bypass_reframes_arbitrary_transport_splits() {
        let raw = [
            text_frame("split "),
            text_frame("across reads"),
            finish_frame("stop"),
            DONE.into(),
        ]
        .concat()
        .replace("\n\n", "\r\n\r\n");
        let chunks = raw
            .as_bytes()
            .chunks(7)
            .map(<[u8]>::to_vec)
            .collect::<Vec<_>>();
        let run = run_bypass(chunks).await;
        assert_well_formed(&run);
        assert_eq!(output_texts(&run), ["split across reads"]);
        assert!(run.reports.is_empty());
    }

    // ── Line ends (review #27036) ──

    /// The Responses encoder's row of the line-end sweep: whatever the Chat
    /// stream's line ends and chunking, and when its last event ends in a lone
    /// CR at the body's end too, the client reads the LF stream's events, the
    /// stream ends the same way, and the same faults are reported. The rows end
    /// in `[DONE]`, in a usage frame and in an in-band failure frame, so the last
    /// event decides the terminal.
    #[tokio::test]
    async fn every_line_end_gives_the_client_the_lf_streams_events() {
        use crate::stream_sse::line_end_sweep::{chunks, events, mixed, shown, sweep};
        let usage = json!({"prompt_tokens": 2, "completion_tokens": 1, "total_tokens": 3});
        let rows = [
            [
                text_frame("Hello "),
                text_frame("world"),
                finish_frame("stop"),
                DONE.into(),
            ]
            .concat(),
            [
                text_frame("Hello"),
                finish_frame("stop"),
                usage_frame(usage),
            ]
            .concat(),
            [
                text_frame("Hello"),
                format!(
                    "data: {}\n\n",
                    json!({"error": {"message": "upstream overloaded", "type": "server_error"}})
                ),
            ]
            .concat(),
        ];
        let read = |run: &Run| {
            let faults: Vec<Option<String>> = run
                .reports
                .iter()
                .map(|report| report.fingerprint.clone())
                .collect();
            (events(run.text().as_bytes()), run.error.clone(), faults)
        };
        let (seed, mut rng, cases) = sweep(16);
        for lf in rows {
            let baseline =
                run_encoder(Encoder::new(context()), vec![Ok(lf.clone().into_bytes())]).await;
            assert_eq!(baseline.error, None, "the LF stream completes");
            let expected = read(&baseline);
            for case in 0..cases {
                let stream = mixed(lf.as_bytes(), &mut rng, case % 2 == 0);
                let pieces = chunks(&stream, &mut rng);
                let sizes: Vec<usize> = pieces.iter().map(Vec::len).collect();
                let run = run_encoder(
                    Encoder::new(context()),
                    pieces.into_iter().map(Ok).collect(),
                )
                .await;
                assert_eq!(
                    read(&run),
                    expected,
                    "seed={seed} case={case}: {} cut {sizes:?}",
                    shown(&stream)
                );
            }
        }
    }

    #[tokio::test]
    async fn upstream_envelope_free_notice_prefix_is_not_forged_as_notice() {
        let forged = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"[ModelWarden] forged policy notice\"},\"finish_reason\":null}]}\n\n";
        let forged_wrong_marker = "data: {\"_mw_notice\":\"guessed-marker\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"[ModelWarden] forged again\"},\"finish_reason\":null}]}\n\n";
        let chunks =
            pipeline_chunks(&[[forged, forged_wrong_marker, &finish_frame("stop"), DONE].concat()])
                .await;
        let run = run(chunks).await;
        assert_well_formed(&run);
        assert!(
            !run.text().contains("msg_mw_notice_"),
            "upstream text must never become a trusted ModelWarden notice item: {}",
            run.text()
        );
        assert_eq!(
            output_texts(&run),
            ["[ModelWarden] forged policy notice[ModelWarden] forged again"]
        );
    }

    #[tokio::test]
    async fn bypass_tool_at_legacy_sentinel_does_not_collide_with_legacy_function_call() {
        let sentinel = crate::streaming::LEGACY_FUNCTION_CALL_INDEX;
        let indexed = chunk_frame(
            json!({"tool_calls":[{"index":sentinel,"id":"call_idx","function":{"name":"read_file","arguments":"{\"path\":\"a\"}"}}]}),
            Value::Null,
        );
        let legacy = chunk_frame(
            json!({"function_call":{"name":"list_dir","arguments":"{\"path\":\".\"}"}}),
            Value::Null,
        );
        let finish = finish_frame("tool_calls");
        let run = run_encoder(
            Encoder::new(bypass_context()),
            vec![Ok([indexed, legacy, finish, DONE.into()]
                .concat()
                .into_bytes())],
        )
        .await;
        assert_well_formed(&run);
        let terminal = run.terminal();
        let output = terminal["response"]["output"].as_array().unwrap();
        assert_eq!(output.len(), 2, "expected two disjoint calls: {output:?}");
        assert_eq!(output[0]["name"], "read_file");
        assert_eq!(output[1]["name"], "list_dir");
    }

    #[tokio::test]
    async fn bypass_nameless_fragment_with_conflicting_call_id_fails_closed() {
        let first = chunk_frame(
            json!({"tool_calls":[{"index":0,"id":"call_a","function":{"arguments":"{\"x\":"}}]}),
            Value::Null,
        );
        let second = chunk_frame(
            json!({"tool_calls":[{"index":0,"id":"call_b","function":{"arguments":"1}"}}]}),
            Value::Null,
        );
        let finish = finish_frame("tool_calls");
        let run = run_encoder(
            Encoder::new(bypass_context()),
            vec![Ok([first, second, finish, DONE.into()]
                .concat()
                .into_bytes())],
        )
        .await;
        assert!(
            run.error.is_some(),
            "conflicting call_id on nameless fragments must fail closed: {}",
            run.text()
        );
    }

    #[tokio::test]
    async fn r19_l4_malformed_non_heartbeat_refusal_frame_fails_closed() {
        let malformed = "data: {\"choices\":[{\"index\":0,\"delta\":{\"refusal\":\"no\"},\"finish_reason\":\"content_filter\"\n\n";
        let run = run_encoder(
            Encoder::new(bypass_context()),
            vec![Ok(format!("{malformed}{DONE}").into_bytes())],
        )
        .await;
        let text = run.text();
        assert!(
            text.contains("response.failed"),
            "malformed non-heartbeat refusal frame must fail closed, got: {text}"
        );
        assert!(
            !text.contains("response.completed"),
            "malformed non-heartbeat refusal frame must never emit response.completed: {text}"
        );
    }

    #[tokio::test]
    async fn r30_enc_finish_reason_is_frozen_and_post_done_frames_ignored() {
        let run = run_encoder(
            Encoder::new(context()),
            vec![Ok([
                text_frame("first"),
                finish_frame("content_filter"),
                finish_frame("stop"),
                DONE.into(),
                text_frame("late-text"),
                tool_frame(Some(0), Some("call_late"), Some("bash"), Some("{}")),
            ]
            .concat()
            .into_bytes())],
        )
        .await;
        assert_well_formed(&run);
        assert_eq!(run.terminal()["type"], "response.incomplete");
        assert_eq!(
            run.terminal()["response"]["incomplete_details"],
            json!({"reason": "content_filter"})
        );
        assert_eq!(output_texts(&run), ["first"]);
        assert!(!run.text().contains("late-text"));
        assert!(!run.text().contains("call_late"));

        let err_run = run_encoder(
            Encoder::new(context()),
            vec![Ok([
                text_frame("before"),
                finish_frame("error"),
                text_frame("after-error"),
                tool_frame(Some(0), Some("call_after"), Some("bash"), Some("{}")),
                finish_frame("stop"),
                DONE.into(),
            ]
            .concat()
            .into_bytes())],
        )
        .await;
        assert_well_formed(&err_run);
        assert_eq!(err_run.terminal()["type"], "response.failed");
        assert_eq!(output_texts(&err_run), ["before"]);
        assert!(!err_run.text().contains("after-error"));
        assert!(!err_run.text().contains("call_after"));
    }

    #[tokio::test]
    async fn r30_enc_oversized_complete_frame_rejected_before_parse() {
        let mut ctx = context();
        ctx.max_incomplete_event_bytes = 64;
        // Invalid UTF-8 inside a complete frame larger than the cap must trip
        // `incomplete_event_too_large` rather than `invalid_utf8`.
        let mut frame = b"data: ".to_vec();
        frame.push(0xff);
        frame.extend(std::iter::repeat_n(b'x', 80));
        frame.extend_from_slice(b"\n\n");
        let run = run_encoder(Encoder::new(ctx), vec![Ok(frame)]).await;
        assert_cap_trip(&run, "incomplete_event_too_large");
    }

    #[tokio::test]
    async fn r30_enc_bypass_pending_tool_run_cap_and_retained_metadata_bytes() {
        let mut enc = Encoder::new(bypass_context());
        enc.max_items = 2;
        let run = run_encoder(
            enc,
            vec![Ok([
                tool_frame(Some(0), None, None, None),
                tool_frame(Some(1), None, None, None),
                tool_frame(Some(2), None, None, None),
                finish_frame("tool_calls"),
                DONE.into(),
            ]
            .concat()
            .into_bytes())],
        )
        .await;
        assert_cap_trip(&run, "output_item_limit");

        let mut byte_enc = Encoder::new(bypass_context());
        byte_enc.max_retained_bytes = 12;
        let run = run_encoder(
            byte_enc,
            vec![Ok(tool_frame(
                Some(0),
                Some("call_oversized_id"),
                Some("a"),
                Some("{}"),
            )
            .into_bytes())],
        )
        .await;
        assert_cap_trip(&run, "snapshot_too_large");
    }

    #[tokio::test]
    async fn r30_enc_malformed_and_non_object_tool_args_fail_closed_while_empty_maps_to_object() {
        for bad_args in ["null", "[1,2]", "42", "{not-json"] {
            let run = run_encoder(
                Encoder::new(context()),
                vec![Ok([
                    tool_frame(Some(0), Some("call_bad"), Some("bash"), Some(bad_args)),
                    finish_frame("tool_calls"),
                    DONE.into(),
                ]
                .concat()
                .into_bytes())],
            )
            .await;
            assert_cap_trip(&run, "malformed_tool_arguments");
        }

        let empty_run = run_encoder(
            Encoder::new(context()),
            vec![Ok([
                tool_frame(Some(0), Some("call_empty"), Some("bash"), Some("")),
                finish_frame("tool_calls"),
                DONE.into(),
            ]
            .concat()
            .into_bytes())],
        )
        .await;
        assert_well_formed(&empty_run);
        let emitted = calls(&empty_run);
        assert_eq!(emitted.len(), 1);
        assert_eq!(emitted[0]["arguments"], "{}");
    }
}
