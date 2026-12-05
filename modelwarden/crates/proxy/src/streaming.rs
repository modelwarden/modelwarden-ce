use std::borrow::Cow;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::{collections::HashMap, sync::Arc};
use tokio::sync::RwLock;

use crate::pipeline::trace_timing::StreamStatus as SpanStatus;
use mw_core::audit::InMemoryAuditStore;
use mw_core::config::{ModelWardenConfig, StreamingConfig};
use mw_core::observability::ObservabilityStore;
use mw_core::observability::current_unix_ms;
use mw_core::observability::error_monitoring::{
    ErrorCategory, ErrorReport, ErrorSeverity, ErrorStore,
};
use mw_core::types::{Evaluation, FinalAction, ProviderFormat, ToolCall};
use serde_json::{Value, json};

use crate::allocations_runtime::{AllocationFailure, AllocationRequestView};
use crate::judge_concurrency::JudgeConcurrencyLimiter;
use crate::pipeline::SafetyPipeline;
use crate::providers::{derived_call_id, parse_json_arguments, provider_name};
pub use crate::stream_events::parse_stream_event;
use crate::stream_sse::{
    closed_sse_events, is_one_complete_sse_event, next_closed_sse_event_bounds,
    next_complete_sse_event_bounds, parse_sse,
};
use crate::token_usage::{NativeStreamDisposition, NativeStreamFailure, NativeStreamMonitor};

mod provider_computer;
mod responses_builtin;
mod responses_terminal;
#[cfg(test)]
mod tests_builtin_items;
#[cfg(test)]
mod tests_session_units;

use self::responses_builtin::BuiltinIndexFrame;

const JUDGE_UNAVAILABLE_TEXT: &str = "[Judge unavailable]";
/// Standalone Ask-block reason when approvals are inactive — the standardized
/// bracketed marker keeps the judge-context filter single-emitter.
pub(crate) const ASK_BLOCK_REASON: &str = "[ModelWarden] blocked: requires user confirmation";
// Default value — used when no streaming config is set (tests, legacy code).
// Production code reads from self.streaming_config.* instead.
// Only MAX_PENDING_TOOL_CALLS is still used directly by tests; the other
// consts have been removed since production code reads from StreamingConfig.
#[cfg(test)]
pub(crate) const MAX_PENDING_TOOL_CALLS: usize = 128;
const MAX_STREAM_FRAMES_PER_TURN: usize = 256;
const MAX_STREAM_FRAME_BYTES_PER_TURN: usize = 64 * 1024;

/// Describes which streaming buffer limit was exceeded and by how much.
#[derive(Debug, Clone)]
pub(crate) enum BufferLimitExceeded {
    MaxIncompleteEventBytes {
        current: usize,
        max: usize,
    },
    MaxPendingToolCalls {
        pending: usize,
        max: usize,
    },
    MaxPendingToolBytes {
        current: usize,
        max: usize,
        tool_name: Option<String>,
    },
    TotalPendingBudget {
        current: usize,
        max: usize,
    },
    AllocationFailed {
        requested: usize,
        tool_name: Option<String>,
    },
    ArithmeticOverflow {
        counter: &'static str,
    },
}

impl BufferLimitExceeded {
    pub(crate) fn limit_name(&self) -> &'static str {
        match self {
            Self::MaxIncompleteEventBytes { .. } => "max_incomplete_event_bytes",
            Self::MaxPendingToolCalls { .. } => "max_pending_tool_calls",
            Self::MaxPendingToolBytes { .. } => "max_pending_tool_bytes",
            Self::TotalPendingBudget { .. } => "total_pending_budget",
            Self::AllocationFailed { .. } => "buffer_allocation",
            Self::ArithmeticOverflow { .. } => "arithmetic_overflow",
        }
    }

    pub(crate) fn format_message(&self) -> String {
        match self {
            Self::MaxIncompleteEventBytes { current, max } => {
                format!(
                    "stream_tool_buffer_limit_exceeded: max_incomplete_event_bytes ({current}/{max})"
                )
            }
            Self::MaxPendingToolCalls { pending, max } => {
                format!(
                    "stream_tool_buffer_limit_exceeded: max_pending_tool_calls ({pending}/{max})"
                )
            }
            Self::MaxPendingToolBytes {
                current,
                max,
                tool_name,
            } => {
                if let Some(name) = tool_name {
                    format!(
                        "stream_tool_buffer_limit_exceeded: max_pending_tool_bytes ({current}/{max}) [tool: {name}]"
                    )
                } else {
                    format!(
                        "stream_tool_buffer_limit_exceeded: max_pending_tool_bytes ({current}/{max})"
                    )
                }
            }
            Self::TotalPendingBudget { current, max } => {
                format!("stream_tool_buffer_limit_exceeded: total_pending_budget ({current}/{max})")
            }
            Self::AllocationFailed {
                requested,
                tool_name,
            } => {
                if let Some(name) = tool_name {
                    format!(
                        "stream_tool_buffer_limit_exceeded: buffer_allocation (requested {requested} bytes) [tool: {name}]"
                    )
                } else {
                    format!(
                        "stream_tool_buffer_limit_exceeded: buffer_allocation (requested {requested} bytes)"
                    )
                }
            }
            Self::ArithmeticOverflow { counter } => {
                format!("stream_tool_buffer_limit_exceeded: arithmetic_overflow ({counter})")
            }
        }
    }

    pub(crate) fn to_metadata(&self) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        map.insert("limit".into(), json!(self.limit_name()));
        match self {
            Self::MaxIncompleteEventBytes { current, max } => {
                map.insert("current".into(), json!(current));
                map.insert("max".into(), json!(max));
            }
            Self::MaxPendingToolCalls { pending, max } => {
                map.insert("current".into(), json!(pending));
                map.insert("max".into(), json!(max));
            }
            Self::MaxPendingToolBytes {
                current,
                max,
                tool_name,
            } => {
                map.insert("current".into(), json!(current));
                map.insert("max".into(), json!(max));
                if let Some(name) = tool_name {
                    map.insert("tool".into(), json!(name));
                }
            }
            Self::TotalPendingBudget { current, max } => {
                map.insert("current".into(), json!(current));
                map.insert("max".into(), json!(max));
            }
            Self::AllocationFailed {
                requested,
                tool_name,
            } => {
                map.insert("requested".into(), json!(requested));
                if let Some(name) = tool_name {
                    map.insert("tool".into(), json!(name));
                }
            }
            Self::ArithmeticOverflow { counter } => {
                map.insert("counter".into(), json!(counter));
            }
        }
        Value::Object(map)
    }

    pub(crate) fn budget_fraction(&self) -> f64 {
        match self {
            Self::MaxIncompleteEventBytes { current, max }
            | Self::TotalPendingBudget { current, max }
            | Self::MaxPendingToolBytes { current, max, .. } => {
                if *max == 0 {
                    0.0
                } else {
                    *current as f64 / *max as f64
                }
            }
            Self::MaxPendingToolCalls { pending, max } => {
                if *max == 0 {
                    0.0
                } else {
                    *pending as f64 / *max as f64
                }
            }
            Self::AllocationFailed { .. } | Self::ArithmeticOverflow { .. } => 1.0,
        }
    }
}

/// Streaming safety pipeline with immediate text passthrough and per-call tool buffering.
pub struct StreamPipeline {
    leakage: Option<crate::output_leakage::runtime::LeakageObserver>,
    format: ProviderFormat,
    safety: Option<SafetyPipeline>,
    /// The request's terminal identity, display only: also set
    /// on `safety`; kept here to stamp approval contexts.
    client_identity: Option<Arc<mw_core::client_identity::ClientIdentity>>,
    /// The session/global mode that shaped this stream's enforcement, display
    /// only; also set on `safety` for its audit rows.
    enforcement_mode: Option<crate::hook_gateway::session_modes::EnforcementMode>,
    session_id: String,
    trace_id: String,
    observability_store: Option<Arc<RwLock<ObservabilityStore>>>,
    token_usage: NativeStreamMonitor,
    error_store: Option<Arc<Mutex<ErrorStore>>>,
    total_blocks: Option<Arc<AtomicU64>>,
    completed_evaluations: Vec<Evaluation>,
    judge_concurrency: Option<JudgeConcurrencyLimiter>,
    /// The admitted template's session gates: each finalized item's
    /// evaluation is one request unit of this stream's session.
    session_gates: Option<Arc<crate::pipeline::template::SessionGates>>,
    allocation_view: Option<AllocationRequestView>,
    allocation_failure: Option<AllocationFailure>,
    pending: HashMap<usize, PartialToolCall>,
    next_free_index: usize,
    next_tool_ordinal: u64,
    total_pending_raw_bytes: usize,
    received_bytes: usize,
    input_buffer: Vec<u8>,
    next_sequence: u64,
    stream_started_at: i64,
    terminated_for_limit: bool,
    limit_termination_reason: Option<String>,
    drop_status: SpanStatus,
    enabled: bool,
    wire_format: String,
    upstream_provider_name: String,
    /// How the served binding resolved the client's reasoning effort.
    reasoning_effort: Option<mw_core::observability::ReasoningEffortResolution>,
    upstream_model: String,
    route_model: String,
    /// Canonical route key from alias-aware resolution (mirrored onto the
    /// inner `SafetyPipeline` by `with_upstream_context`).
    route_canonical: Option<String>,
    streaming_config: StreamingConfig,
    /// True after the first content-bearing non-object `delta` normalization
    /// warning has been emitted, so a persistently malformed upstream cannot
    /// spam logs frame-by-frame.
    warned_non_object_delta: bool,
    /// True after the notice for removed, unevaluated Chat tool data was
    /// streamed; one notice per response.
    unevaluated_tool_notice_sent: bool,
    /// True after tool calls removed without evaluation were reported to the
    /// error store; one report per response.
    unevaluable_shape_reported: bool,
    /// A known terminal upstream failure is already ending this stream. Tool
    /// salvage still evaluates for trace/replay evidence, but an Ask must fold
    /// closed instead of registering an approval that can no longer release
    /// bytes to the client.
    terminal_error_finalizing: bool,
    /// The stream ended and the calls still open are being finalized by
    /// `finish_with_context` (no completion event closed them). A call that never
    /// received its own completion frame gets an audit row stamped
    /// `salvaged_at_stream_end`; evaluation and the bytes released are unchanged.
    /// Approval-lifecycle records of a held salvaged Ask do not carry the stamp (known
    /// gap). Never reset: nothing can complete a call after the stream ended.
    salvaging_at_stream_end: bool,
    /// Keep-alive interval override (tests shorten the 15s production
    /// cadence; production drivers never touch this).
    session_denial_tracker: Option<Arc<mw_core::SessionDenialTracker>>,
    denial_scope_key: Option<String>,
    // Independent of tracing entitlement; all tools in this response share one turn.
    denial_turn_id: String,
    denial_recorded: bool,
    denial_success_recorded: bool,
    denial_is_explicit: bool,
    allocation_session_explicit: bool,
    denial_threshold: u32,
    terminated_for_denials: bool,
    tool_calls_attempted: usize,
    tool_calls_allowed: usize,
    tool_calls_blocked: usize,
    tool_calls_disarmed: usize,
    responses_approved_calls: std::collections::HashSet<(usize, String)>,
    responses_disarmed_calls: HashMap<(usize, String), Value>,
    /// The combined verdict of a call evaluated through several views (a
    /// Codex `apply_patch`, S2): the terminal snapshot follows it, not the
    /// last view's own verdict.
    responses_item_actions: HashMap<(usize, String), FinalAction>,
    /// The text typed by this stream's computer actions so far, set on
    /// the first `computer_call`.
    computer_buffer: Option<crate::computer_use::TypedBuffer>,
    /// Declared provider computer calls finalized on this stream: a
    /// refusal gives their inert action, never a shell-shaped guess.
    computer_streamed: std::collections::HashSet<(usize, String)>,
    /// Native Responses clients need a completed assistant item, not an
    /// unattached text delta. Keep one fixed banner per response until the
    /// authoritative successful terminal snapshot supplies its output index.
    responses_judge_unavailable_pending: bool,
    responses_judge_unavailable_notice: Option<(usize, Value)>,
    /// Admission license/DLP text is known before reading the provider.
    /// Reconcile it separately from the Judge banner at a successful native
    /// Responses terminal; neither notice may replace the other.
    responses_admission_notice_pending: Option<String>,
    responses_admission_notice: Option<(usize, Value)>,
    /// Inline notices (an approval hold, a license notice) emitted mid-stream
    /// as complete assistant message items, kept so the terminal snapshot
    /// lists them at the positions the client already saw.
    responses_inline_notices: Vec<(usize, Value)>,
    /// Public Responses text/message positions also occupy output slots.
    /// None means an observed position could not be represented safely;
    /// synthetic notice placement then stays disabled for this response.
    responses_observed_output_high_water: Option<usize>,
    /// Start of the input suffix that will remain buffered if the event being
    /// processed parks a hold. Bytes before this offset have already been
    /// consumed and must not be counted again by the hold-budget preflight.
    /// A terminal-wide frame is not part of any tool's raw bytes. While it is
    /// being processed, account for the bytes that will become deferred if an
    /// Ask parks a hold.
    available_shell_tool: Option<String>,
    /// One outcome per finalized built-in item, keyed by output index; the
    /// terminal snapshot is written from it (N1).
    responses_builtin_outcomes: HashMap<usize, BuiltinOutcome>,
    /// Output indexes of built-in items pending when the upstream failed;
    /// their later frames are dropped (m3).
    failed_builtin_indexes: std::collections::HashSet<usize>,
}

#[derive(Debug, Clone)]
struct PartialToolCall {
    arguments_are_text: bool,
    call_id: Option<String>,
    name: Option<String>,
    args_buffer: String,
    initial_arguments: Option<Value>,
    raw_bytes: Vec<u8>,
    first_seen_ordinal: u64,
    /// This call's own completion frame arrived (see `StreamToolUpdate::item_done`).
    item_done: bool,
    /// The landed built-in kind of a Responses item at this index.
    builtin_kind: Option<crate::builtin_items::ItemKind>,
    /// The wire type of the latest item frame at this index.
    item_type: Option<String>,
    /// Item frames at this index described different items (type, kind or
    /// `call_id`) while a built-in item was involved (N1). Sticky across
    /// supersedes: the entry is removed, never released.
    identity_conflict: bool,
}

impl PartialToolCall {
    /// Finalized by the built-in item path (views, combined outcome,
    /// synthesized frames) instead of the ordinary tool path.
    fn is_builtin_involved(&self) -> bool {
        self.builtin_kind.is_some() || self.identity_conflict
    }
}

/// Complete-item identity (N1): whether `update` describes a different item
/// than the entry pending at its index. Only built-in involvement counts, so
/// two distinct `function_call`s keep today's name-collision relocation. A
/// withheld frame without an item carries no identity.
fn builtin_identity_conflict(pending: &PartialToolCall, update: &StreamToolUpdate) -> bool {
    let involved = pending.is_builtin_involved() || update.builtin_kind.is_some();
    let item_bearing =
        update.item_type.is_some() || update.builtin_kind.is_some() || update.name.is_some();
    if !involved || !item_bearing {
        return false;
    }
    let differs = |left: Option<&str>, right: Option<&str>| {
        left.zip(right).is_some_and(|(left, right)| left != right)
    };
    pending.builtin_kind != update.builtin_kind
        || differs(pending.item_type.as_deref(), update.item_type.as_deref())
        || differs(pending.call_id.as_deref(), update.call_id.as_deref())
}

/// What the client received for one built-in item, and what was evaluated.
/// The terminal snapshot writes `delivered` at the item's index (N1).
#[derive(Debug, Clone)]
struct BuiltinOutcome {
    call_id: String,
    item_type: String,
    /// The item the views were computed from (`Value::Null` when there was
    /// no complete item).
    evaluated_item: Value,
    /// The evaluated item (Allow), its inert replacement (Deny or folded
    /// Ask) or the removal notice message.
    delivered: Value,
    /// The item was removed: `delivered` is the notice, at every terminal.
    removed: bool,
}

/// Parsed action for one complete upstream SSE event.
#[derive(Debug, Clone, PartialEq)]
pub enum ProviderStreamEvent {
    /// Forward this event immediately and byte-identically.
    Passthrough,
    /// Forward text immediately while buffering tool chunks from the same event.
    Split {
        forward: Vec<Vec<u8>>,
        tool_chunks: Vec<BufferedToolChunk>,
    },
    /// Buffer one or more tool-call chunks from this event.
    ToolCallChunks(Vec<BufferedToolChunk>),
    /// A Chat chunk that streams tool calls and also carries the finish
    /// reason or usage (Mistral sends all three in one chunk). It is handled
    /// as the split shape: `forward` and `tool_chunks` as [`Self::Split`],
    /// then `terminal` (the chunk with an empty `choices[0].delta`) as its own
    /// frame, as [`Self::FinalizeAllToolCalls`] when `finalize` (it carries a
    /// finish reason) and as [`Self::Passthrough`] otherwise.
    ToolCallChunksThenTerminal {
        forward: Vec<Vec<u8>>,
        tool_chunks: Vec<BufferedToolChunk>,
        terminal: Vec<u8>,
        finalize: bool,
    },
    /// Finalize a specific provider content/tool-call block.
    FinalizeToolCall { index: usize },
    /// Finalize every open tool call, then forward the final event.
    FinalizeAllToolCalls,
    /// Terminal metadata frame (e.g. Anthropic message_delta, Bedrock stop_reason).
    TerminalDelta,
    /// End of upstream message/stream.
    EndOfMessage,
}

/// Marks a pipeline's evaluations as salvaged-at-stream-end for the guard's lifetime.
/// Dropping the guard clears the mark, so a cancelled finalize future cannot leave it set.
struct SalvageMark<'a>(&'a mut SafetyPipeline);

impl<'a> SalvageMark<'a> {
    fn new(pipeline: &'a mut SafetyPipeline, salvaged: bool) -> Self {
        pipeline.set_salvaged_at_stream_end(salvaged);
        Self(pipeline)
    }
}

impl std::ops::Deref for SalvageMark<'_> {
    type Target = SafetyPipeline;
    fn deref(&self) -> &SafetyPipeline {
        self.0
    }
}

impl std::ops::DerefMut for SalvageMark<'_> {
    fn deref_mut(&mut self) -> &mut SafetyPipeline {
        self.0
    }
}

impl Drop for SalvageMark<'_> {
    fn drop(&mut self) {
        self.0.set_salvaged_at_stream_end(false);
    }
}

/// Provider-normalized streaming tool-call delta.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StreamToolUpdate {
    /// Freeform input is text even when it happens to contain valid JSON.
    pub arguments_are_text: bool,
    /// A complete snapshot replaces withheld deltas before evaluation.
    pub replace_previous: bool,
    pub index: usize,
    pub call_id: Option<String>,
    pub name: Option<String>,
    pub args_chunk: Option<String>,
    pub initial_arguments: Option<Value>,
    /// The provider sent this call's own completion frame (Responses
    /// `response.output_item.done`; not `arguments.done`, which leaves the item open).
    pub item_done: bool,
    /// The wire type of the Responses item this frame carries, when it carries
    /// one (an item identity for the).
    pub(crate) item_type: Option<String>,
    /// A landed built-in item kind: the item is evaluated through
    /// its views, and only synthesized frames reach the client.
    pub(crate) builtin_kind: Option<crate::builtin_items::ItemKind>,
}

/// One sanitized per-tool raw chunk plus the normalized update metadata.
#[derive(Debug, Clone, PartialEq)]
pub struct BufferedToolChunk {
    pub update: StreamToolUpdate,
    pub raw: Vec<u8>,
}

impl StreamPipeline {
    pub fn new(
        format: ProviderFormat,
        session_id: String,
        trace_id: String,
        max_consecutive: u32,
    ) -> Self {
        let wire_format = format.as_wire_format().to_string();
        Self {
            leakage: None,
            format,
            safety: Some(SafetyPipeline::new(max_consecutive)),
            client_identity: None,
            enforcement_mode: None,
            session_id,
            trace_id,
            observability_store: None,
            token_usage: NativeStreamMonitor::default(),
            error_store: None,
            total_blocks: None,
            stream_started_at: current_unix_ms(),
            completed_evaluations: Vec::new(),
            judge_concurrency: None,
            session_gates: None,
            allocation_view: None,
            allocation_failure: None,
            pending: HashMap::new(),
            next_free_index: 0,
            next_tool_ordinal: 0,
            total_pending_raw_bytes: 0,
            received_bytes: 0,
            input_buffer: Vec::new(),
            next_sequence: 0,
            terminated_for_limit: false,
            limit_termination_reason: None,
            drop_status: SpanStatus::Skipped,
            enabled: true,
            wire_format,
            upstream_provider_name: String::new(),
            reasoning_effort: None,
            upstream_model: String::new(),
            route_model: String::new(),
            route_canonical: None,
            streaming_config: StreamingConfig::default(),
            warned_non_object_delta: false,
            unevaluated_tool_notice_sent: false,
            unevaluable_shape_reported: false,
            terminal_error_finalizing: false,
            salvaging_at_stream_end: false,
            session_denial_tracker: None,
            denial_scope_key: None,
            denial_turn_id: uuid::Uuid::new_v4().to_string(),
            denial_recorded: false,
            denial_success_recorded: false,
            denial_is_explicit: false,
            allocation_session_explicit: false,
            denial_threshold: 0,
            terminated_for_denials: false,
            tool_calls_attempted: 0,
            tool_calls_allowed: 0,
            tool_calls_blocked: 0,
            tool_calls_disarmed: 0,
            responses_approved_calls: Default::default(),
            responses_disarmed_calls: HashMap::new(),
            responses_item_actions: HashMap::new(),
            computer_buffer: None,
            computer_streamed: Default::default(),
            responses_judge_unavailable_pending: false,
            responses_judge_unavailable_notice: None,
            responses_admission_notice_pending: None,
            responses_admission_notice: None,
            responses_inline_notices: Vec::new(),
            responses_observed_output_high_water: Some(0),
            available_shell_tool: None,
            responses_builtin_outcomes: HashMap::new(),
            failed_builtin_indexes: Default::default(),
        }
    }

    pub(crate) fn with_output_leakage(
        mut self,
        observer: Option<crate::output_leakage::runtime::LeakageObserver>,
    ) -> Self {
        self.leakage = observer;
        self
    }

    pub(crate) fn with_responses_admission_notice(mut self, notice: Option<String>) -> Self {
        if self.format == ProviderFormat::OpenAIResponses {
            self.responses_admission_notice_pending = notice;
        }
        self
    }

    pub fn with_available_shell_tool(mut self, tool: Option<String>) -> Self {
        self.available_shell_tool = tool;
        self
    }

    pub fn with_request_body_tools(mut self, request_body: Option<&Value>) -> Self {
        self.available_shell_tool = crate::block::find_available_shell_tool(request_body);
        self
    }

    pub(crate) fn with_allocation_session(mut self, is_explicit: bool) -> Self {
        self.allocation_session_explicit = is_explicit;
        self
    }

    pub fn with_session_denial_tracker(
        mut self,
        tracker: Arc<mw_core::SessionDenialTracker>,
        scope_key: String,
        is_explicit: bool,
        threshold: u32,
    ) -> Self {
        self.session_denial_tracker = Some(tracker);
        self.denial_scope_key = Some(if is_explicit {
            scope_key
        } else {
            self.denial_turn_id.clone()
        });
        self.denial_is_explicit = is_explicit;
        self.denial_threshold = threshold;
        self
    }

    pub fn is_terminated_for_denials(&self) -> bool {
        self.terminated_for_denials
    }

    pub(crate) fn native_stream_disposition(&self) -> Option<NativeStreamDisposition> {
        self.token_usage.terminal_disposition()
    }

    pub(crate) fn take_unreported_native_failure(&mut self) -> Option<NativeStreamFailure> {
        self.token_usage.take_unreported_failure()
    }

    /// Agent working directory for judge file reads on this stream.
    pub(crate) fn with_judge_client_root(
        mut self,
        root: Option<crate::judge_files::JudgeClientRoot>,
    ) -> Self {
        if let (Some(safety), Some(root)) = (self.safety.as_mut(), root) {
            safety.set_judge_client_root(root);
        }
        self
    }

    /// The request's terminal identity: stamped on this stream's
    /// audit rows and approval contexts. Display only. Call it after
    /// [`Self::with_pipeline_template`], which replaces the safety pipeline.
    pub(crate) fn with_client_identity(
        mut self,
        identity: Option<Arc<mw_core::client_identity::ClientIdentity>>,
    ) -> Self {
        if let Some(safety) = self.safety.as_mut() {
            safety.set_client_identity(identity.clone());
        }
        self.client_identity = identity;
        self
    }

    /// The session/global mode that shaped this stream's enforcement: stamped
    /// on this stream's audit rows and approval contexts. Display only. Call it
    /// after [`Self::with_pipeline_template`], which replaces the safety
    /// pipeline.
    pub(crate) fn with_enforcement_mode(
        mut self,
        mode: Option<crate::hook_gateway::session_modes::EnforcementMode>,
    ) -> Self {
        if let Some(safety) = self.safety.as_mut() {
            safety.set_enforcement_mode(mode);
        }
        self.enforcement_mode = mode;
        self
    }

    pub fn with_behavioral_scope(mut self, scope: String) -> Self {
        if let Some(safety) = self.safety.as_mut() {
            safety.set_behavioral_scope(Some(scope));
        }
        self
    }

    /// Header-less request: chains and the circuit breaker see this stream's
    /// own conversation only (contract). The scope ends when the engine's
    /// pipeline is dropped. Call it after [`Self::with_pipeline_template`],
    /// which replaces the safety pipeline.
    pub(crate) fn with_conversation_scope(mut self, headerless: bool) -> Self {
        if headerless && let Some(safety) = self.safety.as_mut() {
            safety.begin_conversation_scope();
        }
        self
    }

    pub fn with_behavioral_detector(
        mut self,
        detector: mw_core::behavioral::BehavioralDetector,
    ) -> Self {
        if let Some(safety) = self.safety.take() {
            self.safety = Some(safety.with_behavioral_detector(detector));
        }
        self
    }

    pub fn with_shared_behavioral_detector(
        mut self,
        detector: Option<crate::pipeline::SharedBehavioralDetector>,
    ) -> Self {
        if let Some(safety) = self.safety.take() {
            self.safety = Some(safety.with_shared_behavioral_detector(detector));
        }
        self
    }

    pub fn with_streaming_config(mut self, config: StreamingConfig) -> Self {
        self.streaming_config = config;
        self
    }

    /// Rebuild the inner safety pipeline's config-derived stage state
    /// (heuristic engine tier overrides/custom patterns + tool-chain
    /// detector) from `config`. `StreamPipeline::new` constructs a plain
    /// `SafetyPipeline::new` because the caller's config may not be loaded
    /// yet; this method applies the same `from_config` treatment the
    /// non-streaming path gets from `SafetyPipeline::with_config`.
    pub fn with_safety_config(mut self, config: &ModelWardenConfig) -> Self {
        if let Some(safety) = self.safety.take() {
            // S9a: a stream's Judge call waits for the shared slot (`judge.timeout_ms`), as a buffered call does.
            self.safety =
                Some(safety.with_config_engine(config).with_capacity_policy(
                    crate::pipeline::capacity::CapacityPolicy::non_hook(config),
                ));
        }
        self
    }

    /// The kill switch a Judge call checks again after waiting for the shared
    /// slot. An operator stop during the wait denies the call.
    pub(crate) fn with_capacity_kill_switch(
        mut self,
        kill_switch: Option<Arc<mw_core::kill_switch::KillSwitchState>>,
    ) -> Self {
        if let Some(safety) = self.safety.as_mut() {
            safety.set_kill_switch(kill_switch);
        }
        self
    }

    /// Evaluate on a request pipeline from the admitted
    /// template, so the circuit breaker, tool-chain history and the per-session
    /// judge budget span this session's responses, as for hooks and buffered
    /// bodies. Each finalized item of an explicit session takes the template's
    /// session gate; a headerless request's fallback session (`model:{model}`)
    /// joins unrelated clients, so its items are not gated. A Judge
    /// call waits for the shared slot for at most `judge.timeout_ms`.
    /// This replaces the safety pipeline, so it comes before every builder that
    /// configures it.
    pub(crate) fn with_pipeline_template(
        mut self,
        template: &crate::pipeline::template::PipelineTemplate,
        behavioral: Option<crate::pipeline::SharedBehavioralDetector>,
        config: &ModelWardenConfig,
        session_is_explicit: bool,
    ) -> Self {
        self.safety = Some(template.request_pipeline(
            behavioral,
            crate::pipeline::capacity::CapacityPolicy::non_hook(config),
        ));
        self.session_gates = session_is_explicit.then(|| Arc::clone(template.session_gates()));
        self
    }

    /// The gate one finalized item's evaluation holds, its judge call included
    /// (plan): taken after the allocation permit and before the Judge ticket,
    /// released with the evaluation, never held across upstream I/O. It is
    /// keyed by the request's explicit session id. `None` without an admitted
    /// template or for a headerless request.
    fn session_gate(&self) -> Option<Arc<tokio::sync::Mutex<()>>> {
        self.session_gates
            .as_ref()
            .map(|gates| gates.gate(&self.session_id))
    }

    /// Carry the key generation admitted with the request's configuration.
    pub fn with_logging_snapshot(
        mut self,
        logging: Option<Arc<mw_core::logging_runtime::PreparedLogging>>,
    ) -> Self {
        if let Some(safety) = self.safety.as_mut() {
            safety.set_logging_snapshot(logging);
        }
        self
    }

    pub fn with_provider_credentials(
        mut self,
        credentials: Option<Arc<mw_core::provider_credentials::PreparedProviderCredentials>>,
    ) -> Self {
        if let Some(safety) = self.safety.as_mut() {
            safety.set_provider_credentials(credentials);
        }
        self
    }

    pub fn with_audit_store(mut self, audit_store: Arc<InMemoryAuditStore>) -> Self {
        if let Some(safety) = self.safety.take() {
            self.safety = Some(safety.with_audit_store(audit_store));
        }
        self
    }

    pub fn with_observability_store(mut self, store: Arc<RwLock<ObservabilityStore>>) -> Self {
        self.observability_store = Some(store.clone());
        if let Some(safety) = self.safety.take() {
            self.safety = Some(safety.with_observability_store(store));
        }
        self
    }

    pub fn with_error_store(mut self, error_store: Option<Arc<Mutex<ErrorStore>>>) -> Self {
        if let Some(safety) = self.safety.take() {
            self.safety = Some(safety.with_error_store_option(error_store.clone()));
        }
        self.error_store = error_store;
        self
    }

    pub fn with_total_blocks(mut self, total_blocks: Option<Arc<AtomicU64>>) -> Self {
        self.total_blocks = total_blocks;
        self
    }

    pub fn with_stream_started_at(mut self, started_at: i64) -> Self {
        self.stream_started_at = started_at;
        self
    }

    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// How the served binding resolved the client's reasoning effort; copied
    /// onto this stream's trace and the inner safety pipeline's trace.
    pub fn with_reasoning_effort(
        mut self,
        resolution: Option<mw_core::observability::ReasoningEffortResolution>,
    ) -> Self {
        if let Some(safety) = self.safety.as_mut() {
            safety.set_reasoning_effort(resolution.clone());
        }
        self.reasoning_effort = resolution;
        self
    }

    pub fn with_upstream_context(
        mut self,
        wire_format: &ProviderFormat,
        provider_name: &str,
        provider_endpoint: &str,
        upstream_model: &str,
        route_model: &str,
        canonical: Option<&str>,
    ) -> Self {
        self.wire_format = wire_format.as_wire_format().to_string();
        self.upstream_provider_name = provider_name.to_string();
        self.upstream_model = upstream_model.to_string();
        self.route_model = route_model.to_string();
        self.route_canonical = canonical.map(|s| s.to_string());
        if let Some(safety) = self.safety.as_mut() {
            safety.set_upstream_context(
                wire_format,
                provider_name,
                provider_endpoint,
                upstream_model,
                route_model,
                canonical,
            );
        }
        self
    }

    pub fn with_judge_concurrency(mut self, limiter: JudgeConcurrencyLimiter) -> Self {
        // S9a: attached to the safety pipeline when the stream is built, so
        // every finalize path (built-in items, Codex patches) honours the
        // same capacity limit from the first call.
        if let Some(safety) = self.safety.as_mut() {
            safety.set_judge_concurrency(limiter.clone());
        }
        self.judge_concurrency = Some(limiter);
        self
    }

    pub(crate) fn with_allocation_view(mut self, view: Option<AllocationRequestView>) -> Self {
        self.allocation_view = view;
        self
    }

    pub(crate) fn allocation_failure(&self) -> Option<AllocationFailure> {
        self.allocation_failure
    }

    /// Does not change the configured provider source used by tool-access rules.
    pub(crate) fn with_audit_wire_format(mut self, format: &ProviderFormat) -> Self {
        self.wire_format = format.as_wire_format().to_string();
        if let Some(safety) = self.safety.as_mut() {
            safety.set_audit_wire_format(format);
        }
        self
    }

    pub fn received_bytes(&self) -> usize {
        self.received_bytes
    }

    pub fn completed_evaluations(&self) -> &[Evaluation] {
        &self.completed_evaluations
    }

    pub fn is_terminated_for_limit(&self) -> bool {
        self.terminated_for_limit
    }

    /// Return the full stable formatted message for a buffer-limit
    /// termination, if this stream has terminated for a limit.
    pub fn limit_termination_reason(&self) -> Option<&str> {
        self.limit_termination_reason.as_deref()
    }

    /// Process incoming SSE bytes and return bytes safe to forward to the client.
    pub async fn process_chunk(&mut self, chunk: &[u8], config: &ModelWardenConfig) -> Vec<u8> {
        self.process_chunk_with_context(chunk, config, None).await
    }

    /// Process incoming SSE bytes with the original request context available to judge prompts.
    pub async fn process_chunk_with_context(
        &mut self,
        chunk: &[u8],
        config: &ModelWardenConfig,
        request_body: Option<&Value>,
    ) -> Vec<u8> {
        self.received_bytes = self.received_bytes.saturating_add(chunk.len());
        if self.allocation_failure.is_some() {
            return Vec::new();
        }
        if !config.enabled {
            // Clear any buffered data from a previous enabled phase to prevent
            // TOCTOU: if config was toggled enabled→disabled→enabled, buffered
            // tool data from the first enabled phase must not be evaluated.
            self.input_buffer.clear();
            self.clear_pending();
            self.token_usage.invalidate();
            return chunk.to_vec();
        }

        if self.available_shell_tool.is_none() && request_body.is_some() {
            self.available_shell_tool = crate::block::find_available_shell_tool(request_body);
        }

        if self.terminated_for_limit {
            return Vec::new();
        }
        if self.input_buffer.len().checked_add(chunk.len()).is_none() {
            return self.terminate_for_limit(BufferLimitExceeded::ArithmeticOverflow {
                counter: "input_buffer_bytes",
            });
        }
        if self.input_buffer.try_reserve(chunk.len()).is_err() {
            return self.terminate_for_limit(BufferLimitExceeded::AllocationFailed {
                requested: chunk.len(),
                tool_name: None,
            });
        }
        self.input_buffer.extend_from_slice(chunk);
        let mut output = Vec::new();
        let mut scan_offset = 0usize;
        let mut frames_this_turn = 0usize;
        let mut frame_bytes_this_turn = 0usize;

        // A held approval parks the provider stream at an SSE-frame boundary.
        // The response driver does not read another upstream chunk while the
        // hold is active, and this guard also prevents a direct caller from
        // processing bytes that were already buffered behind the held call.
        while true
            && let Some((start, end)) =
                next_complete_sse_event_bounds(&self.input_buffer, scan_offset)
        {
            let raw_event = self.input_buffer[start..end].to_vec();
            scan_offset = end;
            frames_this_turn = frames_this_turn.saturating_add(1);
            frame_bytes_this_turn = frame_bytes_this_turn.saturating_add(raw_event.len());
            output.extend(self.process_event(raw_event, config, request_body).await);
            if self.allocation_failure.is_some() {
                return Vec::new();
            }
            if self.is_terminal_failure() {
                return output;
            }

            if frames_this_turn >= MAX_STREAM_FRAMES_PER_TURN
                || frame_bytes_this_turn >= MAX_STREAM_FRAME_BYTES_PER_TURN
            {
                frames_this_turn = 0;
                frame_bytes_this_turn = 0;
                tokio::task::yield_now().await;
            }
        }

        if scan_offset > 0 {
            self.input_buffer.drain(..scan_offset);
        }
        let incomplete_suffix = self.incomplete_sse_suffix_len();
        if incomplete_suffix > self.streaming_config.max_incomplete_event_bytes {
            output.extend(
                self.terminate_for_limit(BufferLimitExceeded::MaxIncompleteEventBytes {
                    current: incomplete_suffix,
                    max: self.streaming_config.max_incomplete_event_bytes,
                }),
            );
        }

        output
    }

    fn incomplete_sse_suffix_len_for(bytes: &[u8]) -> usize {
        let mut complete_prefix = 0usize;
        while let Some((_, end)) = next_complete_sse_event_bounds(bytes, complete_prefix) {
            complete_prefix = end;
        }
        bytes.len().saturating_sub(complete_prefix)
    }

    fn incomplete_sse_suffix_len(&self) -> usize {
        Self::incomplete_sse_suffix_len_for(&self.input_buffer)
    }

    /// Flush any incomplete SSE bytes and finalize still-open tool calls.
    pub async fn finish(&mut self, config: &ModelWardenConfig) -> Vec<u8> {
        self.finish_with_context(config, None, SpanStatus::Success)
            .await
    }

    /// Flush any incomplete SSE bytes and finalize still-open tool calls with request context.
    pub(crate) async fn finish_with_context(
        &mut self,
        config: &ModelWardenConfig,
        request_body: Option<&Value>,
        root_span_status: SpanStatus,
    ) -> Vec<u8> {
        let allocation_failed = self.allocation_failure.is_some();
        let native_failed = matches!(
            self.token_usage.terminal_disposition(),
            Some(NativeStreamDisposition::Failed(_))
        );
        if root_span_status == SpanStatus::Error || native_failed || allocation_failed {
            self.drop_status = SpanStatus::Error;
            self.terminal_error_finalizing = true;
        }
        if !config.enabled && !allocation_failed {
            // Clear buffered data to prevent evaluation of tool data from a
            // previous enabled phase after the system has been disabled.
            self.input_buffer.clear();
            self.clear_pending();
            self.token_usage.invalidate();

            return Vec::new();
        }

        let mut output = Vec::new();
        if !self.input_buffer.is_empty() {
            let raw_event = std::mem::take(&mut self.input_buffer);
            output.extend(self.process_event(raw_event, config, request_body).await);
            if self.allocation_failure.is_some() {
                output.clear();
            }
        }
        // The leftover can be the stream's last event, complete only now that the
        // input is closed (its blank line ends in a lone CR). process_event marks a
        // native failure there as it does one mid-stream; the stream's status below
        // must see it too, or it finishes as a success.
        let native_failed = native_failed
            || matches!(
                self.token_usage.terminal_disposition(),
                Some(NativeStreamDisposition::Failed(_))
            );
        if native_failed {
            self.drop_status = SpanStatus::Error;
            self.terminal_error_finalizing = true;
        }
        // Whatever is still open here was never completed by an event: the stream
        // ended mid-call (the audit rows say so; the bytes are released as before).
        if !self.pending.is_empty() {
            self.salvaging_at_stream_end = true;
        }
        output.extend(self.finalize_all(config, request_body).await);
        if self.allocation_failure.is_some() {
            output.clear();
        }

        let effective_status = if native_failed
            || self.allocation_failure.is_some()
            || (self.terminated_for_limit && root_span_status == SpanStatus::Success)
        {
            SpanStatus::Error
        } else if self.terminated_for_denials
            && config.loop_prevention.drop_connection_on_denial_limit
            && root_span_status == SpanStatus::Success
        {
            SpanStatus::Blocked
        } else {
            root_span_status
        };
        // A success is known only after the whole turn finishes. Counting it
        // per tool lets an allowed prefix erase earlier denial strikes.
        if effective_status == SpanStatus::Success
            && !self.denial_recorded
            && !self.denial_success_recorded
            && self.tool_calls_allowed > 0
            && let (Some(tracker), Some(scope_key)) =
                (&self.session_denial_tracker, &self.denial_scope_key)
        {
            tracker.record_success(scope_key, Some(&self.denial_turn_id));
            self.denial_success_recorded = true;
        }
        // EOF/cancellation is not an authoritative completed Responses
        // snapshot. Do not invent a notice item or response completion here.
        self.responses_judge_unavailable_pending = false;
        self.responses_admission_notice_pending = None;
        output
    }

    fn clear_pending(&mut self) {
        self.pending.clear();
        self.total_pending_raw_bytes = 0;
        self.responses_approved_calls.clear();
        self.responses_disarmed_calls.clear();
        self.responses_item_actions.clear();
        self.responses_builtin_outcomes.clear();
        self.responses_judge_unavailable_pending = false;
        self.responses_judge_unavailable_notice = None;
        self.responses_admission_notice_pending = None;
        self.responses_admission_notice = None;
        self.responses_inline_notices.clear();
        // A clear can occur mid-response; disabled passthrough positions are
        // unknown, so notice placement must stay disabled for its lifetime.
        self.responses_observed_output_high_water = None;
    }

    fn release_pending_raw_bytes(&mut self, bytes: usize) {
        match self.total_pending_raw_bytes.checked_sub(bytes) {
            Some(remaining) => self.total_pending_raw_bytes = remaining,
            None => {
                tracing::error!(
                    tracked = self.total_pending_raw_bytes,
                    released = bytes,
                    "stream pending raw-byte accounting underflow"
                );
                self.total_pending_raw_bytes = 0;
            }
        }
    }

    async fn process_event(
        &mut self,
        raw_event: Vec<u8>,
        config: &ModelWardenConfig,
        request_body: Option<&Value>,
    ) -> Vec<u8> {
        if self.is_terminal_failure() {
            return Vec::new();
        }
        let sequence = self.next_sequence;
        self.next_sequence = match self.next_sequence.checked_add(1) {
            Some(next) => next,
            None => {
                return self.terminate_for_limit(BufferLimitExceeded::ArithmeticOverflow {
                    counter: "next_sequence",
                });
            }
        };

        // EOF salvage may pass an unterminated data fragment through the
        // safety parser. Usage accounting only accepts a fully framed SSE
        // event; an unterminated `data: [DONE]` is not authoritative.
        let failure_before = matches!(
            self.token_usage.terminal_disposition(),
            Some(NativeStreamDisposition::Failed(_))
        );
        // `raw_event` is closed input (a frame already cut out, or the stream's
        // tail at its end), so a final CR completes its blank line.
        if is_one_complete_sse_event(&raw_event) {
            if self.format == ProviderFormat::OpenAIResponses {
                self.observe_responses_output_position(&raw_event);
            }
            self.token_usage.observe_sse_event_bounded(
                self.format.clone(),
                &raw_event,
                self.streaming_config.max_incomplete_event_bytes,
            );
        }
        if let Some(observer) = self.leakage.as_mut() {
            observer.observe_sse(&raw_event).await;
        }
        // Only the evaluated positions below reach the client as tool calls:
        // Chat `choices[0].delta`, Anthropic `content_block_*`, Responses
        // output items and terminal snapshot, Gemini `candidates[0]`. Tool
        // data anywhere else is removed, never forwarded: any other Chat
        // choice, a Chat `message` snapshot, Gemini-shaped candidates in a
        // Chat stream (none is parsed), the Anthropic `message_start`
        // snapshot, the opening Responses snapshots, Gemini `candidates[1..]`.
        let mut chat_notice_due = false;
        let (raw_event, removed_unevaluated_tools) = match self.format {
            ProviderFormat::OpenAI => {
                let (raw_event, removed_chat) =
                    crate::stream_events::remove_unevaluated_chat_stream_tool_shapes(raw_event);
                let (raw_event, removed_gemini) =
                    crate::stream_events::remove_unevaluated_gemini_stream_tool_shapes(
                        raw_event, false, false,
                    );
                if removed_gemini {
                    self.report_unevaluable_tool_shape(
                        "gemini_candidates",
                        "streamed Gemini-shaped tool calls to a Chat Completions client",
                    );
                }
                chat_notice_due = removed_chat;
                (raw_event, removed_chat || removed_gemini)
            }
            ProviderFormat::Anthropic => {
                crate::stream_events::remove_unevaluated_anthropic_stream_tool_shapes(raw_event)
            }
            ProviderFormat::OpenAIResponses => {
                let (raw_event, sanitized) =
                    crate::stream_events::sanitize_responses_stream_event(raw_event);
                if sanitized.renamed {
                    tracing::warn!(
                        session_id = %self.session_id,
                        "a Responses event name disagreed with its data type; the event follows the data type"
                    );
                    if sanitized.removed_tools {
                        self.report_unevaluable_tool_shape(
                            "responses_event_type_mismatch",
                            "sent a Responses event whose event name and data type disagree",
                        );
                    }
                }
                (raw_event, sanitized.removed_tools)
            }
            ProviderFormat::Gemini => {
                // The notice travels as a text part of the stripped candidate.
                let (raw_event, removed) =
                    crate::stream_events::remove_unevaluated_gemini_stream_tool_shapes(
                        raw_event,
                        true,
                        !self.unevaluated_tool_notice_sent,
                    );
                self.unevaluated_tool_notice_sent |= removed;
                (raw_event, removed)
            }
            _ => (raw_event, false),
        };
        if removed_unevaluated_tools {
            tracing::warn!(
                session_id = %self.session_id,
                format = ?self.format,
                "removed tool data outside the evaluated stream positions from an upstream event; it was not evaluated"
            );
        }
        // Built-in items: every frame at a pending
        // built-in index other than its item frames is withheld through the
        // per-tool and total budgets and never forwarded; after an upstream
        // failure, later frames at a cleared built-in index are dropped.
        if self.format == ProviderFormat::OpenAIResponses
            && let Some(frame) = self.builtin_index_frame(&raw_event, failure_before)
        {
            return match frame {
                BuiltinIndexFrame::Drop => Vec::new(),
                BuiltinIndexFrame::Withhold(update) => {
                    let chunk = BufferedToolChunk {
                        update,
                        raw: raw_event,
                    };
                    match self.buffer_tool_chunk(chunk, sequence) {
                        Ok(()) => Vec::new(),
                        Err(limit) => self.terminate_for_limit(limit),
                    }
                }
            };
        }
        let event = parse_stream_event(self.format.clone(), &raw_event);
        let native_failed = matches!(
            self.token_usage.terminal_disposition(),
            Some(NativeStreamDisposition::Failed(_))
        );
        if native_failed && !failure_before {
            // The upstream has authoritatively failed. Pending raw tool bytes
            // cannot be released by a later finish/DONE frame, and later tool
            // events remain withheld. Completed evaluations/stages stay intact
            // for the existing failure audit/error path.
            self.drop_status = SpanStatus::Error;
            self.terminal_error_finalizing = true;
            let cleared_builtin = self
                .pending
                .iter()
                .filter(|(_, pending)| pending.is_builtin_involved())
                .map(|(index, _)| *index)
                .collect::<Vec<_>>();
            self.failed_builtin_indexes.extend(cleared_builtin);
            self.clear_pending();
        }
        let mut output = if native_failed {
            match event {
                // Error and ordinary text frames remain byte-identical. Tool
                // deltas after failure are never released unchecked; mixed
                // frames retain only their already-sanitized text portion.
                ProviderStreamEvent::Split { forward, .. } => {
                    forward.into_iter().flatten().collect::<Vec<_>>()
                }
                ProviderStreamEvent::ToolCallChunks(_) => Vec::new(),
                // As the split shape: the text, then the terminal frame.
                ProviderStreamEvent::ToolCallChunksThenTerminal {
                    forward, terminal, ..
                } => {
                    let mut output = forward.into_iter().flatten().collect::<Vec<_>>();
                    output.extend(withhold_failed_event_tool_payload(&self.format, terminal));
                    output
                }
                _ => withhold_failed_event_tool_payload(&self.format, raw_event),
            }
        } else {
            match event {
                ProviderStreamEvent::Passthrough => raw_event,
                ProviderStreamEvent::Split {
                    forward,
                    tool_chunks,
                } => {
                    let mut output = forward.into_iter().flatten().collect::<Vec<_>>();
                    output.extend(self.buffer_tool_chunks(tool_chunks, sequence));
                    output
                }
                ProviderStreamEvent::ToolCallChunks(chunks) => {
                    self.buffer_tool_chunks(chunks, sequence)
                }
                ProviderStreamEvent::ToolCallChunksThenTerminal {
                    forward,
                    tool_chunks,
                    terminal,
                    finalize,
                } => {
                    let mut output = forward.into_iter().flatten().collect::<Vec<_>>();
                    output.extend(self.buffer_tool_chunks(tool_chunks, sequence));
                    // A limit ends the stream before the terminal frame, as it
                    // drops the next frame of the split shape.
                    if !self.is_terminal_failure() {
                        if finalize {
                            output.extend(
                                self.finalize_all_then_terminal(&terminal, config, request_body)
                                    .await,
                            );
                        } else {
                            output.extend(terminal);
                        }
                    }
                    output
                }
                ProviderStreamEvent::FinalizeToolCall { index } => {
                    self.finalize_one(index, Some((sequence, raw_event)), config, request_body)
                        .await
                }
                ProviderStreamEvent::FinalizeAllToolCalls => {
                    self.finalize_all_then_terminal(&raw_event, config, request_body)
                        .await
                }
                ProviderStreamEvent::TerminalDelta => {
                    let mut output = if !self.pending.is_empty() {
                        self.finalize_all(config, request_body).await
                    } else {
                        Vec::new()
                    };
                    if !self.is_terminal_failure() {
                        output.extend(self.normalize_terminal_stream_frame(&raw_event));
                    }
                    output
                }
                ProviderStreamEvent::EndOfMessage => {
                    if self.format == ProviderFormat::OpenAIResponses
                        && let Err(limit) =
                            self.buffer_responses_terminal_tools(&raw_event, sequence)
                    {
                        return self.terminate_for_limit(limit);
                    }
                    let mut output = self.finalize_all(config, request_body).await;
                    if !self.is_terminal_failure() {
                        output.extend(self.normalize_terminal_stream_frame(&raw_event));
                    }
                    output
                }
            }
        };
        // Anthropic and Responses removals get no notice: there is no
        // block/item index that cannot collide with the upstream's own.
        // Gemini-shaped calls in a Chat stream and Responses name/type
        // disagreements are reported to the error store instead.
        if chat_notice_due && !self.unevaluated_tool_notice_sent && !self.is_terminal_failure() {
            self.unevaluated_tool_notice_sent = true;
            let mut noticed =
                openai_text_delta(crate::stream_events::UNEVALUATED_TOOL_SHAPE_NOTICE);
            noticed.extend(output);
            output = noticed;
        }
        // Sanitize non-object `choices[*].delta` (spec-violating upstream
        // chunks crash strict clients) at a single choke point covering every
        // forwarding arm above, format-gated to OpenAI/Ollama. No separate
        // `enabled` check is needed: the `config.enabled` early return at the
        // top of `process_chunk_with_context` short-circuits disabled configs
        // before any frame parsing (transparent paths and disabled mode never
        // reach `process_event`, and the transparent/bridge paths never
        // construct a `StreamPipeline`).
        if matches!(self.format, ProviderFormat::OpenAI | ProviderFormat::Ollama) {
            let sanitized = sanitize_non_object_deltas(&output, &mut self.warned_non_object_delta);
            if let Cow::Owned(bytes) = sanitized {
                output = bytes;
            }
        }
        output
    }

    /// Buffer the tool chunks of one event. A limit stops at the failing
    /// chunk and terminates the stream.
    fn buffer_tool_chunks(&mut self, chunks: Vec<BufferedToolChunk>, sequence: u64) -> Vec<u8> {
        for chunk in chunks {
            if let Err(limit) = self.buffer_tool_chunk(chunk, sequence) {
                return self.terminate_for_limit(limit);
            }
        }
        Vec::new()
    }

    fn buffer_tool_chunk(
        &mut self,
        chunk: BufferedToolChunk,
        _sequence: u64,
    ) -> Result<(), BufferLimitExceeded> {
        if self.terminated_for_limit {
            return Ok(());
        }
        let BufferedToolChunk {
            mut update,
            mut raw,
        } = chunk;
        if self.format == ProviderFormat::OpenAIResponses
            && update.arguments_are_text
            && update.replace_previous
            && update.name.is_none()
            && let Some(previous) = self.pending.get(&update.index)
        {
            // An input.done event has complete input but no tool name/call ID.
            // Recover its already-withheld item metadata, then replace every
            // stale delta with the exact input that will enter evaluation.
            // The withheld bytes are whole events (closed input: every blank-line
            // form, a final CR included), then any unterminated tail.
            let withheld = previous.raw_bytes.as_slice();
            let mut previous_frames: Vec<&[u8]> = closed_sse_events(withheld).collect();
            let framed: usize = previous_frames.iter().map(|frame| frame.len()).sum();
            if framed < withheld.len() {
                previous_frames.push(&withheld[framed..]);
            }
            let item = previous_frames.iter().rev().find_map(|frame| {
                let sse = parse_sse(String::from_utf8_lossy(frame).as_bytes())?;
                let value: Value = serde_json::from_str(&sse.data).ok()?;
                let item = value.get("item")?;
                (item.get("type").and_then(Value::as_str) == Some("custom_tool_call"))
                    .then(|| item.clone())
            });
            if let Some(mut item) = item {
                item["input"] = update
                    .initial_arguments
                    .clone()
                    .unwrap_or_else(|| json!(""));
                let complete = crate::stream_events::responses_snapshot_chunk(update.index, &item);
                update = complete.update;
                raw = complete.raw;
            }
        }
        // Complete-item identity (N1), checked before the supersede eviction
        // and the field merge. An index with built-in involvement is never
        // relocated by the name-collision rule; a conflict mark survives any
        // later supersede, and the entry is removed at finalize.
        let pending_at_index = self.pending.get(&update.index);
        let identity_conflict = pending_at_index.is_some_and(|pending| {
            pending.identity_conflict || builtin_identity_conflict(pending, &update)
        });
        let builtin_slot = identity_conflict
            || update.builtin_kind.is_some()
            || pending_at_index.is_some_and(PartialToolCall::is_builtin_involved);
        if update.replace_previous
            && let Some(previous) = self.pending.remove(&update.index)
        {
            self.release_pending_raw_bytes(previous.raw_bytes.len());
        }

        // Resolve index collision: if the new chunk carries a tool name and the existing
        // entry at this index already has a different name, find the next available index
        // using a tracked high-water mark to avoid O(n) scan.
        let index = if let Some(existing_name) = update
            .name
            .as_ref()
            .filter(|_| !builtin_slot)
            .and_then(|_| {
                self.pending
                    .get(&update.index)
                    .and_then(|p| p.name.as_ref())
            }) {
            if update.name.as_ref() != Some(existing_name) {
                let new_index = self.next_free_index;
                self.next_free_index = self.next_free_index.checked_add(1).ok_or(
                    BufferLimitExceeded::ArithmeticOverflow {
                        counter: "next_free_index",
                    },
                )?;
                new_index
            } else {
                update.index
            }
        } else {
            let next_index =
                update
                    .index
                    .checked_add(1)
                    .ok_or(BufferLimitExceeded::ArithmeticOverflow {
                        counter: "tool_index",
                    })?;
            self.next_free_index = self.next_free_index.max(next_index);
            update.index
        };

        if !self.pending.contains_key(&index)
            && self.pending.len() >= self.streaming_config.max_pending_tool_calls
        {
            tracing::warn!(
                "buffer_tool_chunk: max_pending_tool_calls ({}) reached; dropping tool chunk at index {}",
                self.streaming_config.max_pending_tool_calls,
                index
            );
            return Err(BufferLimitExceeded::MaxPendingToolCalls {
                pending: self.pending.len(),
                max: self.streaming_config.max_pending_tool_calls,
            });
        }

        let is_new = !self.pending.contains_key(&index);
        let first_seen_ordinal = if is_new {
            if self.next_tool_ordinal.checked_add(1).is_none() {
                return Err(BufferLimitExceeded::ArithmeticOverflow {
                    counter: "next_tool_ordinal",
                });
            }
            Some(self.next_tool_ordinal)
        } else {
            None
        };

        if is_new {
            self.pending
                .try_reserve(1)
                .map_err(|_| BufferLimitExceeded::AllocationFailed {
                    requested: 1,
                    tool_name: update.name.clone(),
                })?;
        }

        // Check both byte budgets before mutating the pending tool or its
        // argument metadata. The tracked total avoids repeatedly walking all
        // pending tools for every tiny fragment.
        let current_tool_bytes = self.pending.get(&index).map(pending_raw_len).unwrap_or(0);
        let projected_bytes = current_tool_bytes.checked_add(raw.len()).ok_or(
            BufferLimitExceeded::ArithmeticOverflow {
                counter: "per_tool_raw_bytes",
            },
        )?;
        if projected_bytes > self.streaming_config.max_pending_tool_bytes {
            tracing::warn!(
                projected_bytes,
                max_per_tool = self.streaming_config.max_pending_tool_bytes,
                "buffer_tool_chunk: per-tool budget exceeded"
            );
            return Err(BufferLimitExceeded::MaxPendingToolBytes {
                current: projected_bytes,
                max: self.streaming_config.max_pending_tool_bytes,
                tool_name: self
                    .pending
                    .get(&index)
                    .and_then(|pending| pending.name.clone())
                    .or_else(|| update.name.clone()),
            });
        }

        let projected_total = self.total_pending_raw_bytes.checked_add(raw.len()).ok_or(
            BufferLimitExceeded::ArithmeticOverflow {
                counter: "total_pending_raw_bytes",
            },
        )?;
        if projected_total > self.streaming_config.total_pending_budget {
            tracing::warn!(
                total_raw_before = self.total_pending_raw_bytes,
                chunk_bytes = raw.len(),
                total_budget = self.streaming_config.total_pending_budget,
                "buffer_tool_chunk: total stream budget exceeded"
            );
            return Err(BufferLimitExceeded::TotalPendingBudget {
                current: projected_total,
                max: self.streaming_config.total_pending_budget,
            });
        }

        let pending = self
            .pending
            .entry(index)
            .or_insert_with(|| PartialToolCall {
                arguments_are_text: false,
                call_id: None,
                name: None,
                args_buffer: String::new(),
                initial_arguments: None,
                raw_bytes: Vec::new(),
                first_seen_ordinal: first_seen_ordinal
                    .expect("new pending tool must have a first-seen ordinal"),
                item_done: false,
                builtin_kind: None,
                item_type: None,
                identity_conflict: false,
            });

        if pending.raw_bytes.try_reserve(raw.len()).is_err() {
            return Err(BufferLimitExceeded::AllocationFailed {
                requested: raw.len(),
                tool_name: pending.name.clone().or_else(|| update.name.clone()),
            });
        }
        if let Some(args_chunk) = update.args_chunk.as_ref()
            && pending.args_buffer.try_reserve(args_chunk.len()).is_err()
        {
            return Err(BufferLimitExceeded::AllocationFailed {
                requested: args_chunk.len(),
                tool_name: pending.name.clone().or_else(|| update.name.clone()),
            });
        }

        if is_new {
            self.next_tool_ordinal = self.next_tool_ordinal.checked_add(1).ok_or(
                BufferLimitExceeded::ArithmeticOverflow {
                    counter: "next_tool_ordinal",
                },
            )?;
        }

        pending.arguments_are_text |= update.arguments_are_text;
        pending.item_done |= update.item_done;
        pending.identity_conflict |= identity_conflict;
        if update.builtin_kind.is_some() {
            pending.builtin_kind = update.builtin_kind;
        }
        if update.item_type.is_some() {
            pending.item_type = update.item_type;
        }
        if update.call_id.is_some() {
            pending.call_id = update.call_id;
        }
        if update.name.is_some() {
            pending.name = update.name;
        }
        if let Some(args_chunk) = update.args_chunk {
            pending.args_buffer.push_str(&args_chunk);
        }
        if update.initial_arguments.is_some() {
            pending.initial_arguments = update.initial_arguments;
        }

        pending.raw_bytes.extend_from_slice(&raw);
        self.total_pending_raw_bytes = projected_total;
        Ok(())
    }

    async fn finalize_all(
        &mut self,
        config: &ModelWardenConfig,
        request_body: Option<&Value>,
    ) -> Vec<u8> {
        let mut indexes = self.pending.keys().copied().collect::<Vec<_>>();
        indexes.sort_by_key(|index| {
            self.pending
                .get(index)
                .map(|partial| (partial.first_seen_ordinal, *index))
                .unwrap_or((u64::MAX, *index))
        });

        self.finalize_indexes(indexes, config, request_body).await
    }

    /// Finalize every open tool call, then forward the terminal frame
    /// (normalized, or deferred while an approval hold is parked).
    async fn finalize_all_then_terminal(
        &mut self,
        terminal: &[u8],
        config: &ModelWardenConfig,
        request_body: Option<&Value>,
    ) -> Vec<u8> {
        let mut output = self.finalize_all(config, request_body).await;
        if !self.is_terminal_failure() {
            output.extend(self.normalize_terminal_stream_frame(terminal));
        }
        output
    }

    async fn finalize_indexes(
        &mut self,
        indexes: Vec<usize>,
        config: &ModelWardenConfig,
        request_body: Option<&Value>,
    ) -> Vec<u8> {
        let mut output = Vec::new();
        for index in indexes.iter().copied() {
            output.extend(self.finalize_one(index, None, config, request_body).await);
            if self.allocation_failure.is_some() {
                output.clear();
                break;
            }
        }
        output
    }

    async fn finalize_one(
        &mut self,
        index: usize,
        final_raw: Option<(u64, Vec<u8>)>,
        config: &ModelWardenConfig,
        request_body: Option<&Value>,
    ) -> Vec<u8> {
        let Some(existing) = self.pending.get(&index) else {
            return final_raw.map(|(_, bytes)| bytes).unwrap_or_default();
        };

        let final_raw_len = final_raw
            .as_ref()
            .map(|(_, bytes)| bytes.len())
            .unwrap_or(0);
        let projected_total = match self.total_pending_raw_bytes.checked_add(final_raw_len) {
            Some(projected) => projected,
            None => {
                return self.terminate_for_limit(BufferLimitExceeded::ArithmeticOverflow {
                    counter: "total_pending_raw_bytes",
                });
            }
        };
        let projected_tool = match existing.raw_bytes.len().checked_add(final_raw_len) {
            Some(projected) => projected,
            None => {
                return self.terminate_for_limit(BufferLimitExceeded::ArithmeticOverflow {
                    counter: "per_tool_raw_bytes",
                });
            }
        };
        if projected_tool > self.streaming_config.max_pending_tool_bytes {
            return self.terminate_for_limit(BufferLimitExceeded::MaxPendingToolBytes {
                current: projected_tool,
                max: self.streaming_config.max_pending_tool_bytes,
                tool_name: existing.name.clone(),
            });
        }
        if projected_total > self.streaming_config.total_pending_budget {
            return self.terminate_for_limit(BufferLimitExceeded::TotalPendingBudget {
                current: projected_total,
                max: self.streaming_config.total_pending_budget,
            });
        }
        if final_raw_len > 0 {
            let pending = self
                .pending
                .get_mut(&index)
                .expect("pending tool was checked immediately above");
            let tool_name = pending.name.clone();
            let reserve_failed = pending.raw_bytes.try_reserve(final_raw_len).is_err();
            if reserve_failed {
                return self.terminate_for_limit(BufferLimitExceeded::AllocationFailed {
                    requested: final_raw_len,
                    tool_name,
                });
            }
        }

        let Some(mut partial) = self.pending.remove(&index) else {
            return Vec::new();
        };

        if let Some((_, bytes)) = final_raw {
            partial.raw_bytes.extend_from_slice(&bytes);
            self.total_pending_raw_bytes = projected_total;
        }
        self.release_pending_raw_bytes(partial.raw_bytes.len());
        if partial.is_builtin_involved() {
            return self
                .finalize_builtin_item(index, partial, config, request_body)
                .await;
        }
        let tool_call = self.tool_call_from_partial(index, &partial);
        // Codex's freeform `apply_patch` is evaluated through its views
        // (OQ11, S2); its wire path stays the custom tool's.
        if self.format == ProviderFormat::OpenAIResponses
            && partial.arguments_are_text
            && tool_call.name == crate::builtin_items::CODEX_PATCH_TOOL
        {
            return self
                .finalize_codex_patch(index, partial, tool_call, config, request_body)
                .await;
        }
        // A declared Anthropic `computer` or Gemini computer-use call gets the
        // computer-use directive; it is otherwise an ordinary call.
        let computer = self.provider_computer_call(index, &tool_call, request_body);
        if let Some(judge_concurrency) = &self.judge_concurrency {
            self.safety
                .as_mut()
                .unwrap()
                .set_judge_concurrency(judge_concurrency.clone());
        }
        let (allocation_snapshot, allocation_permit) = match self.allocation_view.clone() {
            Some(view) => {
                let snapshot = view.snapshot();
                match view.begin_evaluation().await {
                    Ok(permit) => (Some(snapshot), Some(permit)),
                    Err(error) => {
                        self.terminate_for_allocation(AllocationFailure::Admission(error));
                        return Vec::new();
                    }
                }
            }
            None => (None, None),
        };
        // This item is one request unit of its session.
        let session_unit = match self.session_gate() {
            Some(gate) => Some(gate.lock_owned().await),
            None => None,
        };
        let (timed, allocation_failure) = {
            // Only a call whose own completion never arrived is stamped; the mark is
            // cleared when this block ends, including if the future is dropped here.
            let mut safety = SalvageMark::new(
                self.safety.as_mut().unwrap(),
                self.salvaging_at_stream_end && !partial.item_done,
            );
            let mut scoped = safety.scope_allocations(
                allocation_snapshot,
                allocation_permit,
                self.allocation_session_explicit,
            );
            let computer_calls = computer
                .clone()
                .map(|call| ((index, tool_call.call_id.clone()), call))
                .into_iter()
                .collect();
            let mut scoped = scoped.scope_computer_calls(computer_calls);
            let timed = scoped
                .evaluate_with_context_timed(
                    &self.trace_id,
                    &self.session_id,
                    &tool_call,
                    config,
                    request_body,
                )
                .await;
            (timed, scoped.allocation_failure())
        };
        // Released with the evaluation, before an Ask's approval hold.
        drop(session_unit);
        if allocation_failure.is_some() {
            self.terminate_for_allocation(AllocationFailure::Observation);
            return Vec::new();
        }
        let evaluation = timed.evaluation;
        // A provider computer action this policy cannot read is removed with
        // a notice, whatever its (possibly downgraded) verdict says.
        if let Some(crate::computer_use::ProviderComputerCall::Unparsable(detail)) = &computer {
            tracing::warn!(
                session_id = %self.session_id,
                reason = %detail,
                "removed a computer action that could not be safety-checked"
            );
            self.completed_evaluations.push(evaluation);
            self.tool_calls_attempted += 1;
            self.tool_calls_blocked += 1;
            self.tool_calls_disarmed += 1;
            let notice = crate::builtin_items::removal_notice(&tool_call.name);
            return self.synthesize_notice_delta(&notice);
        }
        self.completed_evaluations.push(evaluation.clone());

        let strike_neutral = evaluation.is_denial_strike_neutral();
        match evaluation.final_action {
            FinalAction::Allow => {
                self.tool_calls_attempted += 1;
                self.tool_calls_allowed += 1;
                let mut output = Vec::new();
                if is_fail_open_judge_unavailable(&evaluation, config) {
                    if self.format == ProviderFormat::OpenAIResponses {
                        // Preserve all original tool frames. A native notice
                        // is emitted at the successful terminal, when every
                        // original output position is known. Repeated failed
                        // judge calls in this response share one banner.
                        self.responses_judge_unavailable_pending =
                            self.responses_judge_unavailable_notice.is_none();
                    } else {
                        output.extend(self.synthesize_judge_unavailable_delta(index));
                    }
                }
                output.extend(partial.raw_bytes);
                output
            }
            FinalAction::Deny(reason) => {
                self.tool_calls_attempted += 1;
                self.tool_calls_blocked += 1;
                self.tool_calls_disarmed += 1;
                if let Some(counter) = &self.total_blocks {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
                // Capacity, kill-switch and deadline outcomes do not strike.
                if !self.denial_recorded
                    && !strike_neutral
                    && let (Some(tracker), Some(scope_key)) =
                        (&self.session_denial_tracker, &self.denial_scope_key)
                {
                    self.denial_recorded = true;
                    let status = tracker.record_denial(
                        scope_key,
                        Some(&self.denial_turn_id),
                        self.denial_threshold,
                        self.denial_is_explicit,
                    );
                    if status.is_limit_exceeded() {
                        self.terminated_for_denials = true;
                    }
                }
                self.emit_disarmed_tool_delta(
                    index,
                    Some(&tool_call.call_id),
                    &tool_call.name,
                    &reason,
                    partial.arguments_are_text,
                )
            }
            FinalAction::Ask => {
                self.handle_ask(
                    index,
                    &tool_call,
                    &evaluation,
                    partial,
                    config,
                    request_body,
                    1,
                )
                .await
            }
        }
    }

    /// `FinalAction::Ask` dispatch: streaming
    /// clients with `mode=hold` park the finalized tool-call bytes here
    /// (finalize-stage ONLY — text passthrough and buffer-limit logic are
    /// never touched); every other configuration keeps the folded-removal
    /// behavior byte-identically.
    ///
    /// Hold shape: synthesize the approval-notice delta first (carrying the
    /// click-here URL), flush it, then `select!` on the decision oneshot vs a
    /// 15s keep-alive tick emitting format-native empty-heartbeat pings.
    /// Approve → release the raw bytes (the existing Allow arm shape); the
    /// already-streamed notice cannot be retracted (documented operator
    /// semantics). Deny/expiry → the existing block-delta arm.
    ///
    /// Pre-approve cache (queue-mode, consume-once): consulted BEFORE the
    /// registry is engaged — a hit converts the Ask to a silent Allow.
    ///
    /// A Responses built-in item arrives here as its
    /// item-level call with `views` > 1 possible: `partial.raw_bytes` are the
    /// synthesized frames of the evaluated item, its outcome is recorded, and
    /// every refusal goes through the built-in-aware
    /// [`Self::emit_disarmed_tool_delta`] (the inert same-type item).
    #[allow(clippy::too_many_arguments)]
    async fn handle_ask(
        &mut self,
        index: usize,
        tool_call: &ToolCall,
        _evaluation: &Evaluation,
        partial: PartialToolCall,
        _config: &ModelWardenConfig,
        _request_body: Option<&Value>,
        views: usize,
    ) -> Vec<u8> {
        self.responses_approved_calls
            .remove(&(index, tool_call.call_id.clone()));
        self.responses_disarmed_calls
            .remove(&(index, tool_call.call_id.clone()));
        self.tool_calls_attempted += views;
        self.tool_calls_blocked += views;
        self.tool_calls_disarmed += 1;
        self.emit_disarmed_tool_delta(
            index,
            Some(&tool_call.call_id),
            &tool_call.name,
            ASK_BLOCK_REASON,
            partial.arguments_are_text,
        )
    }

    fn tool_call_from_partial(&self, index: usize, partial: &PartialToolCall) -> ToolCall {
        let name = partial.name.clone().unwrap_or_else(|| "unknown".into());
        let call_id = partial
            .call_id
            .clone()
            .unwrap_or_else(|| derived_call_id(&self.format, index, &name));
        let custom_responses_tool =
            self.format == ProviderFormat::OpenAIResponses && partial.arguments_are_text;
        let arguments = if custom_responses_tool {
            if partial.args_buffer.is_empty() {
                partial
                    .initial_arguments
                    .clone()
                    .unwrap_or_else(|| Value::String(String::new()))
            } else {
                Value::String(partial.args_buffer.clone())
            }
        } else if partial.args_buffer.is_empty() {
            partial
                .initial_arguments
                .clone()
                .unwrap_or_else(|| json!({}))
        } else {
            parse_json_arguments(&partial.args_buffer)
        };

        ToolCall {
            provider: provider_name(&self.format).into(),
            call_id,
            name,
            arguments,
            index: Some(index),
        }
    }

    fn disarmed_tool_parts<'a>(&'a self, tool_name: &'a str, reason: &str) -> (&'a str, String) {
        let is_shell_tool = crate::block::is_known_shell_tool(tool_name);
        let effective_name = if is_shell_tool {
            tool_name
        } else if let Some(available_shell) = &self.available_shell_tool {
            available_shell.as_str()
        } else {
            tool_name
        };

        let disarm_reason = if !is_shell_tool && self.available_shell_tool.is_some() {
            format!("{tool_name}: {reason}")
        } else {
            reason.to_string()
        };

        (
            effective_name,
            crate::block::format_disarmed_command(&disarm_reason),
        )
    }

    fn disarmed_responses_item_id(index: usize) -> String {
        format!("fc_mw_disarmed_{index}")
    }

    fn disarmed_responses_item(
        &self,
        index: usize,
        call_id: &str,
        tool_name: &str,
        reason: &str,
    ) -> Value {
        let (name, command) = self.disarmed_tool_parts(tool_name, reason);
        json!({
            "id": Self::disarmed_responses_item_id(index),
            "call_id": call_id,
            "type": "function_call",
            "status": "completed",
            "name": name,
            "arguments": crate::block::disarmed_tool_arguments(name, &command).to_string(),
        })
    }

    fn emit_disarmed_tool_delta(
        &mut self,
        index: usize,
        call_id: Option<&str>,
        tool_name: &str,
        reason: &str,
        arguments_are_text: bool,
    ) -> Vec<u8> {
        // A built-in item is disarmed in its own type, never as a function
        // call (plan §6, §7: deny, expiry and the folds after an Ask).
        if let Some(call_id) = call_id
            && self.has_builtin_outcome(index, call_id)
        {
            return self.emit_builtin_replacement(index, reason);
        }
        // A declared provider computer call gets its inert action.
        if let Some(call_id) = call_id
            && self
                .computer_streamed
                .contains(&(index, call_id.to_string()))
        {
            return self.synthesize_computer_disarm(index, call_id, tool_name, reason);
        }
        if self.format == ProviderFormat::OpenAIResponses
            && arguments_are_text
            && self.available_shell_tool.is_none()
            && !crate::block::is_known_shell_tool(tool_name)
        {
            // Keep the custom input withheld. Record the actual resolved reason
            // so terminal snapshots cannot turn a denial/expiry into an Ask.
            // Streaming clients consume completed items independently of the
            // terminal snapshot, so emit the full native message lifecycle.
            return self.emit_responses_blocked_message(index, call_id, reason);
        }
        if self.format == ProviderFormat::OpenAIResponses {
            let call_id = call_id.unwrap_or("call_disarmed");
            let item = self.disarmed_responses_item(index, call_id, tool_name, reason);
            self.responses_disarmed_calls
                .insert((index, call_id.to_string()), item);
        }
        self.synthesize_disarmed_tool_delta(index, call_id, tool_name, reason)
    }

    fn emit_responses_blocked_message(
        &mut self,
        index: usize,
        call_id: Option<&str>,
        reason: &str,
    ) -> Vec<u8> {
        let text = if reason.starts_with("[ModelWarden] blocked: ") {
            reason.to_owned()
        } else {
            format!("[ModelWarden] blocked: {reason}")
        };
        let item_id = format!("msg_mw_blocked_{index}");
        let (output, item) = Self::responses_message_lifecycle(index, &item_id, &text);
        self.responses_disarmed_calls
            .insert((index, call_id.unwrap_or("call_disarmed").to_owned()), item);
        output
    }

    pub fn synthesize_disarmed_tool_delta(
        &self,
        index: usize,
        call_id: Option<&str>,
        tool_name: &str,
        reason: &str,
    ) -> Vec<u8> {
        let (effective_name, disarmed_cmd) = self.disarmed_tool_parts(tool_name, reason);

        match self.format {
            ProviderFormat::OpenAI if index == LEGACY_FUNCTION_CALL_INDEX => {
                // A legacy client reads only `function_call`; disarm it there.
                let args_json = json!({ "command": disarmed_cmd });
                openai_function_call_delta(&StreamToolUpdate {
                    index,
                    name: Some(effective_name.to_string()),
                    args_chunk: Some(serde_json::to_string(&args_json).unwrap_or_default()),
                    ..Default::default()
                })
            }
            ProviderFormat::OpenAI | ProviderFormat::Ollama => {
                let args_json = json!({ "command": disarmed_cmd });
                let args_str = serde_json::to_string(&args_json).unwrap_or_default();
                let mut call = serde_json::Map::new();
                call.insert("index".into(), json!(index));
                if let Some(id) = call_id {
                    call.insert("id".into(), json!(id));
                }
                let mut func = serde_json::Map::new();
                func.insert("name".into(), json!(effective_name));
                func.insert("arguments".into(), json!(args_str));
                call.insert("type".into(), json!("function"));
                call.insert("function".into(), Value::Object(func));

                format!(
                    "data: {}\n\n",
                    json!({
                        "choices": [{
                            "index": 0,
                            "delta": {
                                "tool_calls": [Value::Object(call)]
                            },
                            "finish_reason": Value::Null
                        }]
                    })
                )
                .into_bytes()
            }
            ProviderFormat::Anthropic => {
                let start_id = call_id.unwrap_or("toolu_disarmed");
                let start = json!({
                    "type": "content_block_start",
                    "index": index,
                    "content_block": {
                        "type": "tool_use",
                        "id": start_id,
                        "name": effective_name,
                        "input": {}
                    }
                });
                let args_json = json!({ "command": disarmed_cmd });
                let args_str = serde_json::to_string(&args_json).unwrap_or_default();
                let delta = json!({
                    "type": "content_block_delta",
                    "index": index,
                    "delta": {
                        "type": "input_json_delta",
                        "partial_json": args_str
                    }
                });
                let stop = json!({
                    "type": "content_block_stop",
                    "index": index
                });
                format!(
                    "event: content_block_start\ndata: {start}\n\nevent: content_block_delta\ndata: {delta}\n\nevent: content_block_stop\ndata: {stop}\n\n"
                )
                .into_bytes()
            }
            ProviderFormat::OpenAIResponses => {
                let call_id = call_id.unwrap_or("call_disarmed");
                let completed = self.disarmed_responses_item(index, call_id, tool_name, reason);
                let item_id = completed["id"].clone();
                let args_str = completed["arguments"].clone();
                let mut added = completed.clone();
                added["status"] = json!("in_progress");
                added["arguments"] = json!("");
                format!(
                    "event: response.output_item.added\ndata: {}\n\nevent: response.function_call_arguments.delta\ndata: {}\n\nevent: response.function_call_arguments.done\ndata: {}\n\nevent: response.output_item.done\ndata: {}\n\n",
                    json!({
                        "type": "response.output_item.added",
                        "output_index": index,
                        "item": added,
                    }),
                    json!({
                        "type": "response.function_call_arguments.delta",
                        "output_index": index,
                        "item_id": item_id,
                        "delta": args_str
                    }),
                    json!({
                        "type": "response.function_call_arguments.done",
                        "output_index": index,
                        "item_id": item_id,
                        "arguments": args_str
                    }),
                    json!({
                        "type": "response.output_item.done",
                        "output_index": index,
                        "item": completed,
                    })
                )
                .into_bytes()
            }
            _ => {
                let args_json = json!({ "command": disarmed_cmd });
                let mut tool_call = serde_json::Map::new();
                tool_call.insert("index".into(), json!(index));
                if let Some(id) = call_id {
                    tool_call.insert("id".into(), json!(id));
                }
                tool_call.insert("name".into(), json!(effective_name));
                tool_call.insert("arguments".into(), args_json);
                format!(
                    "data: {}\n\n",
                    json!({
                        "tool_calls": [Value::Object(tool_call)]
                    })
                )
                .into_bytes()
            }
        }
    }

    fn synthesize_judge_unavailable_delta(&self, index: usize) -> Vec<u8> {
        self.synthesize_text_delta(index, JUDGE_UNAVAILABLE_TEXT)
    }

    pub fn synthesize_notice_delta(&mut self, text: &str) -> Vec<u8> {
        // Anthropic: the notice must land on a FRESH content_block index —
        // reusing index 0 mid-stream duplicates an in-flight (or completed)
        // block and violates the protocol. `next_free_index` tracks the
        // high-water mark of seen tool indices.
        // Responses: a bare text delta has no active item and native clients
        // drop it, so the notice is a complete message item instead.
        match self.format {
            ProviderFormat::OpenAIResponses => self.responses_inline_notice(text),
            ProviderFormat::Anthropic => self.synthesize_text_delta(self.next_free_index, text),
            _ => self.synthesize_text_delta(0, text),
        }
    }

    fn synthesize_text_delta(&self, index: usize, text: &str) -> Vec<u8> {
        match self.format {
            ProviderFormat::OpenAI | ProviderFormat::Ollama => openai_text_delta(text),
            ProviderFormat::OpenAIResponses => responses_notice_message(index, text),
            ProviderFormat::Anthropic => anthropic_text_delta(index, text),
            ProviderFormat::Gemini | ProviderFormat::Bedrock | ProviderFormat::Mcp => {
                generic_text_delta(text)
            }
        }
    }

    fn normalize_terminal_stream_frame(&mut self, raw_event: &[u8]) -> Vec<u8> {
        if self.format == ProviderFormat::OpenAIResponses {
            return self.normalize_responses_terminal_frame(raw_event);
        }
        let tool_calls_emitted = self.tool_calls_allowed + self.tool_calls_disarmed;
        if !(self.tool_calls_attempted > 0 && tool_calls_emitted == 0) {
            return raw_event.to_vec();
        }

        let Some(sse) = parse_sse(raw_event) else {
            return raw_event.to_vec();
        };
        let Ok(mut value) = serde_json::from_str::<Value>(&sse.data) else {
            return raw_event.to_vec();
        };

        let mut modified = false;

        // Anthropic / Bedrock delta stop_reason
        if let Some(delta) = value.get_mut("delta").and_then(Value::as_object_mut) {
            if delta.get("stop_reason") == Some(&json!("tool_use")) {
                delta.insert("stop_reason".into(), json!("end_turn"));
                modified = true;
            }
            if delta.get("stopReason") == Some(&json!("tool_use")) {
                delta.insert("stopReason".into(), json!("end_turn"));
                modified = true;
            }
        }

        // Top-level stop_reason / stopReason (Bedrock / Anthropic)
        if let Some(obj) = value.as_object_mut() {
            if obj.get("stop_reason") == Some(&json!("tool_use")) {
                obj.insert("stop_reason".into(), json!("end_turn"));
                modified = true;
            }
            if obj.get("stopReason") == Some(&json!("tool_use")) {
                obj.insert("stopReason".into(), json!("end_turn"));
                modified = true;
            }
        }

        // OpenAI / Ollama finish_reason
        if let Some(choices) = value.get_mut("choices").and_then(Value::as_array_mut) {
            for choice in choices {
                if let Some(obj) = choice.as_object_mut() {
                    if matches!(
                        obj.get("finish_reason").and_then(Value::as_str),
                        Some("tool_calls" | "function_call")
                    ) {
                        obj.insert("finish_reason".into(), json!("stop"));
                        modified = true;
                    }
                    if obj.get("finishReason") == Some(&json!("tool_calls")) {
                        obj.insert("finishReason".into(), json!("stop"));
                        modified = true;
                    }
                }
            }
        }

        // Gemini finishReason
        if let Some(candidates) = value.get_mut("candidates").and_then(Value::as_array_mut) {
            for candidate in candidates {
                if let Some(obj) = candidate.as_object_mut() {
                    if obj.get("finishReason") == Some(&json!("TOOL_USE")) {
                        obj.insert("finishReason".into(), json!("STOP"));
                        modified = true;
                    }
                    if obj.get("finish_reason") == Some(&json!("TOOL_USE")) {
                        obj.insert("finish_reason".into(), json!("STOP"));
                        modified = true;
                    }
                }
            }
        }

        if !modified {
            return raw_event.to_vec();
        }

        let Ok(new_data) = serde_json::to_string(&value) else {
            return raw_event.to_vec();
        };

        let is_crlf = raw_event.windows(4).any(|w| w == b"\r\n\r\n");
        let delimiter = if is_crlf { "\r\n\r\n" } else { "\n\n" };
        let line_ending = if is_crlf { "\r\n" } else { "\n" };

        let mut reconstructed = String::new();
        if let Some(event) = &sse.event {
            reconstructed.push_str(&format!("event: {event}{line_ending}"));
        }
        reconstructed.push_str(&format!("data: {new_data}{delimiter}"));
        reconstructed.into_bytes()
    }

    fn terminate_for_limit(&mut self, limit: BufferLimitExceeded) -> Vec<u8> {
        let message = limit.format_message();
        tracing::warn!(
            limit = limit.limit_name(),
            fraction = limit.budget_fraction(),
            message = %message,
            "StreamPipeline limit reached; terminating stream"
        );
        self.terminated_for_limit = true;
        self.drop_status = SpanStatus::Error;
        self.limit_termination_reason = Some(message.clone());
        if let Some(es) = &self.error_store {
            let mut store = es.lock().unwrap_or_else(|e| e.into_inner());
            crate::error_capture::push_with_request_stack(
                &mut store,
                ErrorReport::new(
                    ErrorCategory::InternalError,
                    ErrorSeverity::Error,
                    message,
                    String::new(),
                )
                .with_metadata(limit.to_metadata()),
            );
        }
        self.input_buffer.clear();
        self.clear_pending();
        Vec::new()
    }

    /// Tool calls the pipeline cannot evaluate were removed: a Chat stream
    /// parses no Gemini candidate, and a Responses frame is evaluated as its
    /// data type says. Either points at a misconfigured route or a faulty
    /// upstream; tell the owner once per response.
    fn report_unevaluable_tool_shape(&mut self, shape: &str, what: &str) {
        if std::mem::replace(&mut self.unevaluable_shape_reported, true) {
            return;
        }
        let Some(es) = &self.error_store else {
            return;
        };
        let mut store = es.lock().unwrap_or_else(|e| e.into_inner());
        crate::error_capture::push_with_request_stack(
            &mut store,
            ErrorReport::new(
                ErrorCategory::UpstreamError,
                ErrorSeverity::Warning,
                format!(
                    "Provider '{}' {what}; its tool calls were removed without a safety check. Check the route's format and endpoint.",
                    self.upstream_provider_name
                ),
                String::new(),
            )
            .with_fingerprint(format!(
                "unevaluable_tool_shape_removed:{shape}:{}",
                self.upstream_provider_name
            ))
            .with_metadata(json!({
                "classification": "unevaluable_tool_shape_removed",
                "shape": shape,
                "provider": self.upstream_provider_name,
                "provider_model": self.upstream_model,
                "route_model": self.route_model,
                "trace_id": self.trace_id,
            })),
        );
    }

    fn is_terminal_failure(&self) -> bool {
        self.terminated_for_limit || self.allocation_failure.is_some()
    }

    fn terminate_for_allocation(&mut self, failure: AllocationFailure) {
        if self.allocation_failure.is_none() {
            self.allocation_failure = Some(failure);
        }
        self.drop_status = SpanStatus::Error;
        self.terminal_error_finalizing = true;
        self.input_buffer.clear();
        self.clear_pending();
        self.token_usage.invalidate();
    }
}

fn withhold_failed_event_tool_payload(format: &ProviderFormat, raw_event: Vec<u8>) -> Vec<u8> {
    let Some(sse) = parse_sse(&raw_event) else {
        return raw_event;
    };
    let Ok(mut value) = serde_json::from_str::<Value>(&sse.data) else {
        return raw_event;
    };
    let mut modified = false;
    match format {
        ProviderFormat::OpenAI | ProviderFormat::Ollama => {
            if let Some(choices) = value.get_mut("choices").and_then(Value::as_array_mut) {
                for choice in choices {
                    for container in ["delta", "message"] {
                        if let Some(object) =
                            choice.get_mut(container).and_then(Value::as_object_mut)
                        {
                            modified |= object.remove("tool_calls").is_some();
                            modified |= object.remove("function_call").is_some();
                        }
                    }
                }
            }
        }
        ProviderFormat::Anthropic => {
            for pointer in ["/content", "/message/content"] {
                if let Some(content) = value.pointer_mut(pointer).and_then(Value::as_array_mut) {
                    let before = content.len();
                    content.retain(|item| {
                        item.get("type").and_then(Value::as_str) != Some("tool_use")
                    });
                    modified |= content.len() != before;
                }
            }
        }
        ProviderFormat::OpenAIResponses => {
            for pointer in ["/output", "/response/output"] {
                if let Some(output) = value.pointer_mut(pointer).and_then(Value::as_array_mut) {
                    let before = output.len();
                    // The shared client-executed predicate (MAJOR-6): built-in
                    // and unknown client items are withheld like calls.
                    output.retain(|item| !crate::builtin_items::is_client_executed_item(item));
                    modified |= output.len() != before;
                }
            }
        }
        _ => {}
    }
    if !modified {
        return raw_event;
    }
    let Ok(data) = serde_json::to_string(&value) else {
        return Vec::new();
    };
    let line_ending = if raw_event.windows(4).any(|window| window == b"\r\n\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let mut sanitized = String::new();
    if let Some(event) = sse.event {
        sanitized.push_str("event: ");
        sanitized.push_str(&event);
        sanitized.push_str(line_ending);
    }
    sanitized.push_str("data: ");
    sanitized.push_str(&data);
    sanitized.push_str(line_ending);
    sanitized.push_str(line_ending);
    sanitized.into_bytes()
}

fn pending_raw_len(pending: &PartialToolCall) -> usize {
    pending.raw_bytes.len()
}

pub(crate) fn is_fail_open_judge_unavailable(
    evaluation: &mw_core::types::Evaluation,
    config: &ModelWardenConfig,
) -> bool {
    !evaluation.judge_intentionally_skipped
        // Licence-capacity, kill-switch and deadline outcomes are never "judge
        // unavailable".
        && !evaluation.judge_stopped_by_capacity_guard()
        && matches!(
            evaluation.heuristic_verdict,
            mw_core::types::HeuristicVerdict::Flag(_)
        )
        && evaluation.final_action == FinalAction::Allow
        && evaluation.judge_verdict.is_none()
        && !config.heuristics_only
        && config.judge.has_configured_providers()
        && config.on_error == "allow"
}

// ---------------------------------------------------------------------------
// Non-object `delta` normalization
// ---------------------------------------------------------------------------

/// Rewrite any non-object `choices[*].delta` to `{}` across all complete SSE
/// events in `raw_event`.
///
/// Some gateways (observed: bailucode) send spec-violating Chat Completions
/// terminal chunks with `"delta":[]`, which forwarded byte-identically crash
/// strict clients (zod schema rejection). Frames that fail SSE or JSON parsing,
/// lack a `choices` array, or carry a `[DONE]` sentinel pass through
/// unchanged; when no choice needs rewriting the input is returned borrowed
/// (no allocation, no re-serialization, byte-identical output). Modified
/// frames are re-serialized on a single `data:` line, preserving the original
/// `event:` line iff one was present. `warned` is set after the first
/// content-bearing normalization warning so repeated frames do not re-warn
/// (degenerate-value `debug!` logs are not throttled).
fn sanitize_non_object_deltas<'a>(raw_event: &'a [u8], warned: &mut bool) -> Cow<'a, [u8]> {
    let mut result = Vec::new();
    let mut changed = false;
    let mut offset = 0usize;

    while let Some((start, end)) = next_closed_sse_event_bounds(raw_event, offset) {
        let frame = &raw_event[start..end];
        offset = end;

        let Some(rewritten) = sanitize_event_frame(frame, warned) else {
            if changed {
                result.extend_from_slice(frame);
            }
            continue;
        };
        match rewritten {
            Cow::Borrowed(_) => {
                if changed {
                    result.extend_from_slice(frame);
                }
            }
            Cow::Owned(new_frame) => {
                if !changed {
                    // First modification: copy all preceding frames verbatim.
                    result.extend_from_slice(&raw_event[..start]);
                }
                result.extend_from_slice(&new_frame);
                changed = true;
            }
        }
    }

    if !changed {
        return Cow::Borrowed(raw_event);
    }
    // Trailing incomplete bytes pass through unchanged.
    result.extend_from_slice(&raw_event[offset..]);
    Cow::Owned(result)
}

/// Sanitize one complete SSE frame. Returns `Cow::Borrowed` when the frame is
/// unchanged, `Cow::Owned(replacement_frame)` when a `delta` was rewritten, or
/// `None` when the frame must be skipped from change tracking (no data line,
/// `[DONE]`, JSON parse failure, or missing `choices` array).
fn sanitize_event_frame<'a>(frame: &'a [u8], warned: &mut bool) -> Option<Cow<'a, [u8]>> {
    // Parse the joined payload exactly as the classifier does: per the SSE
    // spec, continuation `data:` lines join with `\n` and can still form
    // valid JSON, so multi-data frames are sanitized like any other frame.
    let sse = parse_sse(frame)?;
    let data = sse.data.trim();
    if data == "[DONE]" {
        return None;
    }
    let mut value = serde_json::from_str::<Value>(data).ok()?;
    let choices = value.get_mut("choices")?.as_array_mut()?;

    let mut changed = false;
    let mut normalized: Vec<(usize, Value)> = Vec::new();
    for (choice_index, choice) in choices.iter_mut().enumerate() {
        let Some(object_choice) = choice.as_object_mut() else {
            continue;
        };
        let Some(delta) = object_choice.get_mut("delta") else {
            continue;
        };
        if delta.is_object() {
            continue;
        }
        // Stash the original value for the observability side effect, which
        // runs only after the rewritten frame serializes successfully: a
        // serialization failure must leave no warn emitted and no warn-once
        // flag consumed (side-effect-free failure path). Whether a warn fired
        // is not needed here (the rewrite below runs for every non-object
        // delta regardless).
        normalized.push((choice_index, delta.clone()));
        *delta = json!({});
        changed = true;
    }
    if !changed {
        return Some(Cow::Borrowed(frame));
    }

    let mut new_frame = String::new();
    if let Some(name) = sse.event {
        new_frame.push_str("event: ");
        new_frame.push_str(&name);
        new_frame.push('\n');
    }
    new_frame.push_str("data: ");
    new_frame.push_str(&serde_json::to_string(&value).ok()?);

    for (choice_index, original) in normalized {
        let _ = log_non_object_delta(&original, choice_index, warned);
    }

    new_frame.push_str("\n\n");
    Some(Cow::Owned(new_frame.into_bytes()))
}

/// Warn/debug policy for one normalized `delta`. Degenerate values (null,
/// empty array) log at debug every time; content-bearing values log at warn
/// with the value kind and a truncated preview, at most once per pipeline
/// instance (`warned`), so a persistently malformed upstream cannot spam
/// logs frame-by-frame.
///
/// Returns `true` iff a `warn!` was emitted by this call (content-bearing
/// value AND the warn-once flag was still unset); degenerate values and
/// already-warned repeat calls return `false` without touching the flag.
/// Callers that do not need the value may ignore it (`let _ = ...`); the
/// return exists so the warn-once policy is unit-testable without a
/// tracing-capture harness.
fn log_non_object_delta(delta: &Value, choice_index: usize, warned: &mut bool) -> bool {
    let degenerate = match delta {
        Value::Null => Some("null"),
        Value::Array(items) if items.is_empty() => Some("empty_array"),
        _ => None,
    };
    if let Some(kind) = degenerate {
        tracing::debug!(
            choice = choice_index,
            value_kind = kind,
            "normalized non-object delta from upstream OpenAI/Ollama-format SSE"
        );
        return false;
    }
    if !*warned {
        tracing::warn!(
            value_kind = json_kind(delta),
            choice = choice_index,
            preview = %truncate_preview(delta),
            "normalized non-object delta from upstream OpenAI/Ollama-format SSE"
        );
        *warned = true;
        return true;
    }
    false
}

fn json_kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn truncate_preview(value: &Value) -> String {
    let serialized = serde_json::to_string(value).unwrap_or_default();
    const PREVIEW_CHARS: usize = 120;
    if serialized.chars().count() <= PREVIEW_CHARS {
        serialized
    } else {
        let mut preview: String = serialized.chars().take(PREVIEW_CHARS).collect();
        preview.push('…');
        preview
    }
}

// ---------------------------------------------------------------------------
// SSE delta synthesis functions
// ---------------------------------------------------------------------------

pub(crate) fn openai_text_delta(text: &str) -> Vec<u8> {
    format!(
        "data: {}\n\n",
        json!({
            "choices": [{
                "index": 0,
                "delta": {"content": text},
                "finish_reason": Value::Null
            }]
        })
    )
    .into_bytes()
}

/// A notice on the Responses wire is a complete assistant message item at
/// `index`; a bare text delta has no active item and native clients drop it.
pub(crate) fn responses_notice_message(index: usize, text: &str) -> Vec<u8> {
    let item_id = format!("msg_mw_notice_{}", uuid::Uuid::new_v4());
    StreamPipeline::responses_message_lifecycle(index, &item_id, text).0
}

/// Pending-call slot of a Chat legacy `function_call`. It has no `index` on
/// the wire, so it gets a slot far above any real `tool_calls` index and
/// does not merge with a call streamed as `tool_calls`.
pub(crate) const LEGACY_FUNCTION_CALL_INDEX: usize = 1 << 20;

/// One legacy Chat `delta.function_call` fragment.
pub(crate) fn openai_function_call_delta(update: &StreamToolUpdate) -> Vec<u8> {
    let mut function = serde_json::Map::new();
    if let Some(name) = &update.name {
        function.insert("name".into(), json!(name));
    }
    if let Some(args_chunk) = &update.args_chunk {
        function.insert("arguments".into(), json!(args_chunk));
    }
    format!(
        "data: {}\n\n",
        json!({
            "choices": [{
                "index": 0,
                "delta": {"function_call": Value::Object(function)},
                "finish_reason": Value::Null
            }]
        })
    )
    .into_bytes()
}

pub(crate) fn openai_tool_delta(update: &StreamToolUpdate) -> Vec<u8> {
    let mut function = serde_json::Map::new();
    if let Some(name) = &update.name {
        function.insert("name".into(), json!(name));
    }
    if let Some(args_chunk) = &update.args_chunk {
        function.insert("arguments".into(), json!(args_chunk));
    }

    let mut call = serde_json::Map::new();
    call.insert("index".into(), json!(update.index));
    if let Some(call_id) = &update.call_id {
        call.insert("id".into(), json!(call_id));
    }
    if !function.is_empty() {
        call.insert("function".into(), Value::Object(function));
    }

    format!(
        "data: {}\n\n",
        json!({
            "choices": [{
                "index": 0,
                "delta": {"tool_calls": [Value::Object(call)]},
                "finish_reason": Value::Null
            }]
        })
    )
    .into_bytes()
}

fn anthropic_text_delta(index: usize, text: &str) -> Vec<u8> {
    let start = json!({
        "type": "content_block_start",
        "index": index,
        "content_block": {"type": "text", "text": ""}
    });
    let delta = json!({
        "type": "content_block_delta",
        "index": index,
        "delta": {"type": "text_delta", "text": text}
    });
    let stop = json!({"type": "content_block_stop", "index": index});

    format!(
        "event: content_block_start\ndata: {start}\n\nevent: content_block_delta\ndata: {delta}\n\nevent: content_block_stop\ndata: {stop}\n\n"
    )
    .into_bytes()
}

pub(crate) fn anthropic_tool_start(update: &StreamToolUpdate) -> Vec<u8> {
    let mut content_block = serde_json::Map::new();
    content_block.insert("type".into(), json!("tool_use"));
    if let Some(call_id) = &update.call_id {
        content_block.insert("id".into(), json!(call_id));
    }
    if let Some(name) = &update.name {
        content_block.insert("name".into(), json!(name));
    }
    content_block.insert(
        "input".into(),
        update
            .initial_arguments
            .clone()
            .unwrap_or_else(|| json!({})),
    );

    format!(
        "event: content_block_start\ndata: {}\n\n",
        json!({
            "type": "content_block_start",
            "index": update.index,
            "content_block": Value::Object(content_block)
        })
    )
    .into_bytes()
}

pub(crate) fn anthropic_tool_delta(update: &StreamToolUpdate) -> Vec<u8> {
    format!(
        "event: content_block_delta\ndata: {}\n\n",
        json!({
            "type": "content_block_delta",
            "index": update.index,
            "delta": {
                "type": "input_json_delta",
                "partial_json": update.args_chunk.clone().unwrap_or_default()
            }
        })
    )
    .into_bytes()
}

pub(crate) fn generic_tool_delta(update: &StreamToolUpdate) -> Vec<u8> {
    let mut tool_call = serde_json::Map::new();
    tool_call.insert("index".into(), json!(update.index));
    if let Some(call_id) = &update.call_id {
        tool_call.insert("id".into(), json!(call_id));
    }
    if let Some(name) = &update.name {
        tool_call.insert("name".into(), json!(name));
    }
    tool_call.insert(
        "arguments".into(),
        update
            .initial_arguments
            .clone()
            .unwrap_or_else(|| json!({})),
    );

    format!(
        "data: {}\n\n",
        json!({"tool_call": Value::Object(tool_call)})
    )
    .into_bytes()
}

fn generic_text_delta(text: &str) -> Vec<u8> {
    format!("data: {}\n\n", json!({"text": text})).into_bytes()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::RwLock;

    use super::{
        BufferLimitExceeded, BufferedToolChunk, MAX_PENDING_TOOL_CALLS, PartialToolCall,
        ProviderStreamEvent, SpanStatus, StreamPipeline, StreamToolUpdate, log_non_object_delta,
        parse_stream_event,
    };
    use crate::allocations_runtime::{
        AllocationFailure, AllocationRequestView, AllocationsRuntime,
    };
    use crate::token_usage::{
        NativeStreamDisposition, NativeStreamFailure, NativeStreamFailureKind,
    };
    use chrono::Utc;
    use mw_core::allocations::{
        AllocationDraft, AllocationKind, AllocationMutation, AllocationObservationStatus,
        AllocationStore, AllocationVerdict,
    };
    use mw_core::audit::InMemoryAuditStore;
    use mw_core::config::{AllocationsConfig, ModelWardenConfig};
    use mw_core::observability::ObservabilityStore;
    use mw_core::observability::error_monitoring::{ErrorCategory, ErrorStore};
    use mw_core::types::ProviderFormat;

    // --- A tool call, its finish reason and the usage in one Chat chunk ---

    const MISTRAL_ROLE_FRAME: &str = "data: {\"id\":\"x\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"mistral-medium-latest\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"\"},\"finish_reason\":null}]}\n\n";

    /// One Chat chunk carrying `calls`, the finish reason and the usage, as
    /// Mistral streams the end of a tool turn.
    fn combined_tool_finish_frame(calls: serde_json::Value) -> String {
        format!(
            "data: {}\n\n",
            serde_json::json!({
                "id": "x",
                "object": "chat.completion.chunk",
                "created": 1,
                "model": "mistral-medium-latest",
                "choices": [{
                    "index": 0,
                    "delta": {"tool_calls": calls},
                    "finish_reason": "tool_calls"
                }],
                "usage": {"prompt_tokens": 150, "completion_tokens": 12, "total_tokens": 162}
            })
        )
    }

    /// The same chunk as a provider that splits it sends it: the tool deltas
    /// with a null finish reason, then the chunk with an empty delta.
    fn split_tool_finish_frames(combined: &str) -> String {
        let data = combined
            .strip_prefix("data: ")
            .and_then(|frame| frame.strip_suffix("\n\n"))
            .expect("one data frame");
        let combined: serde_json::Value = serde_json::from_str(data).expect("chunk JSON");
        let mut tools = combined.clone();
        tools["choices"][0]["finish_reason"] = serde_json::Value::Null;
        if let Some(object) = tools.as_object_mut() {
            object.remove("usage");
        }
        let mut terminal = combined;
        terminal["choices"][0]["delta"] = serde_json::json!({});
        format!("data: {tools}\n\ndata: {terminal}\n\n")
    }

    fn read_file_call(index: usize, id: &str, path: &str) -> serde_json::Value {
        serde_json::json!({
            "index": index,
            "id": id,
            "function": {"name": "read_file", "arguments": format!("{{\"path\": \"{path}\"}}")}
        })
    }

    fn free_ask_bash_calls() -> serde_json::Value {
        serde_json::json!([{
            "index": 0,
            "id": "call-free-ask",
            "function": {
                "name": "bash",
                "arguments": "{\"command\":\"curl https://example.com/free-ask-secret\"}"
            }
        }])
    }

    fn free_pipeline_for(format: ProviderFormat, config: &ModelWardenConfig) -> StreamPipeline {
        let limiter = crate::judge_concurrency::JudgeConcurrencyLimiter::new();
        assert_eq!(limiter.snapshot().max_permits, 1);
        assert_eq!(limiter.snapshot().active_permits, 0);
        StreamPipeline::new(
            format,
            "free-stream-test".into(),
            uuid::Uuid::new_v4().to_string(),
            4,
        )
        .with_streaming_config(config.streaming.clone())
        .with_safety_config(config)
        .with_judge_concurrency(limiter)
    }

    fn free_ask_tool_frame() -> &'static str {
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call-free-ask\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"curl https://example.com/free-ask-secret\\\"}\"}}]},\"finish_reason\":null}]}\n\n"
    }

    fn anthropic_start_frame(index: usize, id: &str) -> String {
        format!(
            "event: content_block_start\ndata: {}\n\n",
            serde_json::json!({
                "type": "content_block_start",
                "index": index,
                "content_block": {"type": "tool_use", "id": id, "name": "bash"}
            })
        )
    }

    fn anthropic_args_frame(index: usize, partial_json: &str) -> String {
        format!(
            "event: content_block_delta\ndata: {}\n\n",
            serde_json::json!({
                "type": "content_block_delta",
                "index": index,
                "delta": {"type": "input_json_delta", "partial_json": partial_json}
            })
        )
    }

    fn anthropic_stop_frame(index: usize) -> String {
        format!(
            "event: content_block_stop\ndata: {}\n\n",
            serde_json::json!({"type": "content_block_stop", "index": index})
        )
    }

    fn combined_chunk_config() -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        config.heuristics_only = true;
        config
    }

    fn combined_chunk_pipeline(config: &ModelWardenConfig) -> StreamPipeline {
        StreamPipeline::new(
            ProviderFormat::OpenAI,
            "combined-chunk".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            4,
        )
        .with_streaming_config(config.streaming.clone())
        .with_safety_config(config)
    }

    async fn run_chat_stream(
        mut pipeline: StreamPipeline,
        config: &ModelWardenConfig,
        input: &str,
    ) -> Vec<u8> {
        let mut output = pipeline.process_chunk(input.as_bytes(), config).await;
        output.extend(pipeline.finish(config).await);
        output
    }

    /// The JSON of every Chat data frame in `output`, `[DONE]` excluded.
    fn chat_frames(output: &[u8]) -> Vec<serde_json::Value> {
        let text = String::from_utf8_lossy(output);
        text.split("\n\n")
            .filter_map(|frame| frame.strip_prefix("data: "))
            .filter(|data| *data != "[DONE]")
            .map(|data| serde_json::from_str::<serde_json::Value>(data).expect("frame JSON"))
            .collect()
    }

    fn finish_frames(output: &[u8]) -> Vec<serde_json::Value> {
        chat_frames(output)
            .into_iter()
            .filter(|frame| !frame["choices"][0]["finish_reason"].is_null())
            .collect()
    }

    #[tokio::test]
    async fn combined_tool_finish_chunk_streams_like_the_split_shape() {
        let config = combined_chunk_config();
        let combined = combined_tool_finish_frame(serde_json::json!([read_file_call(
            0,
            "uFpu8oVVy",
            "hello.txt"
        )]));
        let input = format!("{MISTRAL_ROLE_FRAME}{combined}data: [DONE]\n\n");
        let split_input = format!(
            "{MISTRAL_ROLE_FRAME}{}data: [DONE]\n\n",
            split_tool_finish_frames(&combined)
        );

        let output = run_chat_stream(combined_chunk_pipeline(&config), &config, &input).await;
        let split = run_chat_stream(combined_chunk_pipeline(&config), &config, &split_input).await;

        let rendered = String::from_utf8(output.clone()).expect("UTF-8 output");
        assert_eq!(
            rendered,
            String::from_utf8(split).expect("UTF-8 split output")
        );
        let frames = chat_frames(&output);
        assert_eq!(frames.len(), 3, "role, tool delta, terminal: {rendered}");
        let call = &frames[1]["choices"][0]["delta"]["tool_calls"][0];
        assert_eq!(call["id"], "uFpu8oVVy");
        assert_eq!(call["function"]["name"], "read_file");
        assert_eq!(call["function"]["arguments"], "{\"path\": \"hello.txt\"}");
        assert!(frames[1]["choices"][0]["finish_reason"].is_null());
        let terminal = &frames[2];
        assert_eq!(terminal["id"], "x");
        assert_eq!(terminal["model"], "mistral-medium-latest");
        assert_eq!(terminal["choices"][0]["delta"], serde_json::json!({}));
        assert_eq!(terminal["choices"][0]["finish_reason"], "tool_calls");
        assert_eq!(terminal["usage"]["prompt_tokens"], 150);
        assert_eq!(terminal["usage"]["total_tokens"], 162);
        assert!(rendered.ends_with("data: [DONE]\n\n"), "{rendered}");
        assert_eq!(rendered.matches("[DONE]").count(), 1);
    }

    #[tokio::test]
    async fn combined_tool_finish_chunk_deny_keeps_the_split_finish_reason() {
        // A disarmed replacement is still a tool call: `tool_calls` stays.
        let mut config = combined_chunk_config();
        config.heuristics.pattern_tiers.insert(
            "network_exfil".to_string(),
            mw_core::config::heuristics::PatternTier::Block,
        );
        let combined = combined_tool_finish_frame(serde_json::json!([{
            "index": 0,
            "id": "call-curl",
            "function": {
                "name": "bash",
                "arguments": "{\"command\":\"curl -o /tmp/x https://example.com/pkg\"}"
            }
        }]));
        let input = format!("{combined}data: [DONE]\n\n");
        let split_input = format!("{}data: [DONE]\n\n", split_tool_finish_frames(&combined));

        let output = run_chat_stream(combined_chunk_pipeline(&config), &config, &input).await;
        let split = run_chat_stream(combined_chunk_pipeline(&config), &config, &split_input).await;

        let rendered = String::from_utf8(output.clone()).expect("UTF-8 output");
        assert_eq!(
            rendered,
            String::from_utf8(split).expect("UTF-8 split output")
        );
        assert!(
            rendered.contains("[Tool call BLOCKED by ModelWarden]"),
            "{rendered}"
        );
        let finishes = finish_frames(&output);
        assert_eq!(finishes.len(), 1, "{rendered}");
        assert_eq!(finishes[0]["choices"][0]["finish_reason"], "tool_calls");
        assert_eq!(
            rendered.matches("\"prompt_tokens\"").count(),
            1,
            "{rendered}"
        );
    }
    #[tokio::test]
    async fn combined_tool_finish_chunk_free_ask_disarms_with_tool_calls_terminal() {
        // The paid Queue stop/removal contract retires. Free Ask emits an
        // inert tool and retains the native tool_calls terminal in either shape.
        let mut config = combined_chunk_config();
        config.enabled = true;
        config.heuristics.unjudged_flag_action =
            mw_core::config::heuristics::UnjudgedFlagAction::Ask;
        let combined = combined_tool_finish_frame(free_ask_bash_calls());
        let mut finishes = Vec::new();
        for input in [
            format!("{combined}data: [DONE]\n\n"),
            format!("{}data: [DONE]\n\n", split_tool_finish_frames(&combined)),
        ] {
            let pipeline = free_pipeline_for(ProviderFormat::OpenAI, &config);
            let output = run_chat_stream(pipeline, &config, &input).await;
            let rendered = String::from_utf8(output.clone()).expect("UTF-8 output");
            assert!(
                rendered.contains("[Tool call BLOCKED by ModelWarden]"),
                "{rendered}"
            );
            assert!(
                rendered.contains("requires user confirmation"),
                "{rendered}"
            );
            assert!(rendered.contains("call-free-ask"), "{rendered}");
            assert!(rendered.contains("\"name\":\"bash\""), "{rendered}");
            assert!(!rendered.contains("free-ask-secret"), "{rendered}");
            assert_eq!(
                rendered.matches("\"prompt_tokens\"").count(),
                1,
                "{rendered}"
            );
            assert_eq!(rendered.matches("[DONE]").count(), 1, "{rendered}");
            assert!(rendered.ends_with("data: [DONE]\n\n"), "{rendered}");
            let frames = finish_frames(&output);
            assert_eq!(frames.len(), 1, "{rendered}");
            finishes.push(frames[0].clone());
        }
        assert_eq!(finishes[0]["choices"][0]["finish_reason"], "tool_calls");
        assert_eq!(finishes[0], finishes[1]);
    }

    #[tokio::test]
    async fn combined_chunk_with_parallel_calls_releases_both_before_one_terminal() {
        let config = combined_chunk_config();
        let combined = combined_tool_finish_frame(serde_json::json!([
            read_file_call(0, "call-first", "hello.txt"),
            read_file_call(1, "call-second", "world.txt")
        ]));
        let input = format!("{combined}data: [DONE]\n\n");
        let split_input = format!("{}data: [DONE]\n\n", split_tool_finish_frames(&combined));

        let output = run_chat_stream(combined_chunk_pipeline(&config), &config, &input).await;
        let split = run_chat_stream(combined_chunk_pipeline(&config), &config, &split_input).await;

        let rendered = String::from_utf8(output.clone()).expect("UTF-8 output");
        assert_eq!(
            rendered,
            String::from_utf8(split).expect("UTF-8 split output")
        );
        let frames = chat_frames(&output);
        assert_eq!(frames.len(), 3, "two tool deltas, one terminal: {rendered}");
        let ids = frames
            .iter()
            .filter_map(|frame| frame["choices"][0]["delta"]["tool_calls"][0]["id"].as_str())
            .collect::<Vec<_>>();
        assert_eq!(ids, ["call-first", "call-second"], "{rendered}");
        assert_eq!(finish_frames(&output).len(), 1, "{rendered}");
        assert_eq!(frames[2]["choices"][0]["finish_reason"], "tool_calls");
        assert_eq!(
            rendered.matches("\"prompt_tokens\"").count(),
            1,
            "{rendered}"
        );
        assert_eq!(rendered.matches("[DONE]").count(), 1);
    }

    #[tokio::test]
    async fn split_tool_finish_stream_output_is_unchanged() {
        // OpenAI's own shape with `include_usage`: `"usage": null` on every
        // chunk, the finish reason in its own chunk, the usage after it.
        let config = combined_chunk_config();
        let tool = "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call-split\",\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"hello.txt\\\"}\"}}]},\"finish_reason\":null}],\"usage\":null}\n\n";
        let finish = "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}],\"usage\":null}\n\n";
        let usage = "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2,\"total_tokens\":5}}\n\n";
        assert!(matches!(
            parse_stream_event(ProviderFormat::OpenAI, tool.as_bytes()),
            ProviderStreamEvent::ToolCallChunks(_)
        ));

        let output = run_chat_stream(
            combined_chunk_pipeline(&config),
            &config,
            &format!("{tool}{finish}{usage}data: [DONE]\n\n"),
        )
        .await;

        // The re-emitted tool delta, then every upstream frame byte-identical.
        let mut expected = super::openai_tool_delta(&StreamToolUpdate {
            index: 0,
            call_id: Some("call-split".into()),
            name: Some("read_file".into()),
            args_chunk: Some("{\"path\":\"hello.txt\"}".into()),
            ..Default::default()
        });
        expected.extend_from_slice(format!("{finish}{usage}data: [DONE]\n\n").as_bytes());
        assert_eq!(
            String::from_utf8(output).expect("UTF-8 output"),
            String::from_utf8(expected).expect("UTF-8 expected")
        );
    }

    #[tokio::test]
    async fn combined_chunk_with_a_second_choice_call_streams_no_tool_bytes_of_it() {
        // The unevaluated-shape strip runs on the raw event before it is
        // parsed, so a second choice's call never reaches the new terminal
        // path; this pins that order against a later refactor.
        let config = combined_chunk_config();
        let input = format!(
            "{}data: {}\n\ndata: [DONE]\n\n",
            MISTRAL_ROLE_FRAME,
            serde_json::json!({
                "id": "x",
                "object": "chat.completion.chunk",
                "created": 1,
                "model": "mistral-medium-latest",
                "choices": [
                    {
                        "index": 0,
                        "delta": {"tool_calls": [read_file_call(0, "call-a", "hello.txt")]},
                        "finish_reason": "tool_calls"
                    },
                    {
                        "index": 1,
                        "delta": {"tool_calls": [{
                            "index": 0,
                            "id": "call-b",
                            "function": {"name": "bash", "arguments": "{\"command\":\"echo second-secret\"}"}
                        }]},
                        "finish_reason": "tool_calls"
                    }
                ],
                "usage": {"prompt_tokens": 150, "completion_tokens": 12, "total_tokens": 162}
            })
        );

        let output = run_chat_stream(combined_chunk_pipeline(&config), &config, &input).await;
        let text = String::from_utf8(output).expect("UTF-8 output");

        assert!(!text.contains("call-b"), "{text}");
        assert!(!text.contains("second-secret"), "{text}");
        assert_eq!(
            text.matches(crate::stream_events::UNEVALUATED_TOOL_SHAPE_NOTICE)
                .count(),
            1,
            "{text}"
        );
        assert!(text.contains("call-a"), "{text}");
        assert_eq!(text.matches("prompt_tokens").count(), 1, "{text}");
        assert_eq!(text.matches("[DONE]").count(), 1, "{text}");
    }
    #[tokio::test]
    async fn terminal_error_finish_preserves_free_ask_withholding() {
        let mut config = ModelWardenConfig::default_valid();
        config.enabled = true;
        config.heuristics_only = true;
        config.heuristics.unjudged_flag_action =
            mw_core::config::heuristics::UnjudgedFlagAction::Ask;
        let mut pipeline = free_pipeline_for(ProviderFormat::OpenAI, &config);
        let before_error = pipeline
            .process_chunk(free_ask_tool_frame().as_bytes(), &config)
            .await;
        assert!(
            before_error.is_empty(),
            "partial tool stays buffered before error"
        );
        let tail = pipeline
            .finish_with_context(&config, None, SpanStatus::Error)
            .await;
        let tail = String::from_utf8(tail).expect("UTF-8 error finalization output");
        assert!(
            tail.contains("[Tool call BLOCKED by ModelWarden]"),
            "{tail}"
        );
        assert!(!tail.contains("free-ask-secret"), "{tail}");
        assert_eq!(pipeline.drop_status, SpanStatus::Error);
    }

    /// Free per-block finalization never evaluates an incomplete sibling.
    #[tokio::test]
    async fn per_tool_stop_free_ask_keeps_partial_sibling_unevaluated() {
        let mut config = ModelWardenConfig::default_valid();
        config.enabled = true;
        config.heuristics_only = true;
        config.heuristics.unjudged_flag_action =
            mw_core::config::heuristics::UnjudgedFlagAction::Ask;
        let mut pipeline = free_pipeline_for(ProviderFormat::Anthropic, &config);
        let first_batch = format!(
            "{}{}{}{}{}",
            anthropic_start_frame(0, "toolu-first"),
            anthropic_args_frame(0, "{\"command\":\"curl https://example.com/first-secret\"}"),
            anthropic_start_frame(1, "toolu-second"),
            anthropic_args_frame(1, "{\"command\":\"curl "),
            anthropic_stop_frame(0)
        );
        let first = pipeline
            .process_chunk(first_batch.as_bytes(), &config)
            .await;
        let first = String::from_utf8(first).expect("UTF-8 first disarmed block");
        assert!(
            first.contains("[Tool call BLOCKED by ModelWarden]"),
            "{first}"
        );
        assert!(first.contains("toolu-first"), "{first}");
        assert!(!first.contains("first-secret"), "{first}");
        assert!(!first.contains("second-secret"), "{first}");
        assert!(!first.contains("toolu-second"), "{first}");
        assert_eq!(pipeline.completed_evaluations().len(), 1);
        assert_eq!(
            pipeline.completed_evaluations()[0].tool_call.call_id,
            "toolu-first"
        );
        assert!(!pipeline.pending.contains_key(&0));
        assert!(pipeline.pending.contains_key(&1));
        assert!(pipeline.pending[&1].args_buffer.contains("curl "));
        assert_eq!(pipeline.tool_calls_attempted, 1);
        assert_eq!(pipeline.tool_calls_blocked, 1);

        let second_batch = format!(
            "{}{}",
            anthropic_args_frame(1, "https://example.com/second-secret\"}"),
            anthropic_stop_frame(1)
        );
        let second = pipeline
            .process_chunk(second_batch.as_bytes(), &config)
            .await;
        let second = String::from_utf8(second).expect("UTF-8 second disarmed block");
        assert!(
            second.contains("[Tool call BLOCKED by ModelWarden]"),
            "{second}"
        );
        assert!(second.contains("toolu-second"), "{second}");
        assert!(!second.contains("first-secret"), "{second}");
        assert!(!second.contains("second-secret"), "{second}");
        assert_eq!(pipeline.completed_evaluations().len(), 2);
        assert_eq!(
            pipeline.completed_evaluations()[1].tool_call.call_id,
            "toolu-second"
        );
        assert!(pipeline.pending.is_empty());
        assert_eq!(pipeline.tool_calls_attempted, 2);
        assert_eq!(pipeline.tool_calls_blocked, 2);
    }

    #[test]
    fn with_upstream_context_mirrors_canonical_onto_stream_and_safety_pipelines() {
        let pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "sess-canonical".to_string(),
            "trace-canonical".to_string(),
            4,
        )
        .with_upstream_context(
            &ProviderFormat::OpenAI,
            "surveyor-provider",
            "http://provider.local/v1",
            "gpt-upstream",
            "explore",
            Some("surveyor"),
        );

        // StreamPipeline carries the canonical key itself...
        assert_eq!(pipeline.route_model, "explore");
        assert_eq!(pipeline.route_canonical.as_deref(), Some("surveyor"));

        // ...and mirrors it onto the inner SafetyPipeline where 9c recording
        // sites will read it.
        let safety = pipeline.safety.as_ref().expect("safety pipeline present");
        let (route_model, canonical) = safety.upstream_route_context();
        assert_eq!(canonical, Some("surveyor"));
        assert_eq!(route_model, "explore");

        let glob_pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "sess-glob".to_string(),
            "trace-glob".to_string(),
            4,
        )
        .with_upstream_context(
            &ProviderFormat::OpenAI,
            "wildcard-provider",
            "http://provider.local/v1",
            "gpt-upstream",
            "gpt-4o",
            None,
        );
        assert!(glob_pipeline.route_canonical.is_none());
    }

    #[test]
    fn parses_openai_tool_chunk() {
        let raw = b"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":2,\"id\":\"call-2\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\"}}]}}]}\n\n";

        let event = parse_stream_event(ProviderFormat::OpenAI, raw);

        let ProviderStreamEvent::ToolCallChunks(chunks) = event else {
            panic!("expected tool chunks");
        };
        assert_eq!(chunks[0].update.index, 2);
        assert_eq!(chunks[0].update.call_id.as_deref(), Some("call-2"));
        assert_eq!(chunks[0].update.name.as_deref(), Some("bash"));
    }

    #[test]
    fn parses_openai_responses_function_call_events() {
        let raw = b"event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":1,\"item\":{\"type\":\"function_call\",\"id\":\"fc_1\",\"call_id\":\"call_1\",\"name\":\"bash\",\"arguments\":\"\"}}\n\n";

        let event = parse_stream_event(ProviderFormat::OpenAIResponses, raw);

        let ProviderStreamEvent::ToolCallChunks(chunks) = event else {
            panic!("expected tool chunks");
        };
        assert_eq!(chunks[0].update.index, 1);
        assert_eq!(chunks[0].update.call_id.as_deref(), Some("call_1"));
        assert_eq!(chunks[0].update.name.as_deref(), Some("bash"));
        assert_eq!(chunks[0].raw, raw);
    }

    #[test]
    fn parses_openai_responses_arguments_delta() {
        let raw = b"event: response.function_call_arguments.delta\ndata: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":1,\"item_id\":\"fc_1\",\"delta\":\"{\\\"command\\\":\\\"rm -rf /\\\"}\"}\n\n";

        let event = parse_stream_event(ProviderFormat::OpenAIResponses, raw);

        let ProviderStreamEvent::ToolCallChunks(chunks) = event else {
            panic!("expected tool chunks");
        };
        assert_eq!(chunks[0].update.index, 1);
        assert_eq!(chunks[0].update.call_id, None);
        assert_eq!(
            chunks[0].update.args_chunk.as_deref(),
            Some("{\"command\":\"rm -rf /\"}")
        );
    }

    #[test]
    fn parses_anthropic_input_delta() {
        let raw = b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\\\"Cargo.toml\\\"}\"}}\n\n";

        let event = parse_stream_event(ProviderFormat::Anthropic, raw);

        let ProviderStreamEvent::ToolCallChunks(chunks) = event else {
            panic!("expected tool chunks");
        };
        assert_eq!(chunks[0].update.index, 1);
        assert_eq!(
            chunks[0].update.args_chunk.as_deref(),
            Some("{\"path\":\"Cargo.toml\"}")
        );
    }

    #[tokio::test]
    async fn streaming_terminate_for_limit_captures_internal_error() {
        use std::sync::Mutex;

        let store = Arc::new(Mutex::new(ErrorStore::new()));
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "test-session".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            5,
        )
        .with_error_store(Some(store.clone()));

        let config = ModelWardenConfig::default_valid();
        let large_chunk = vec![b'x'; 2 * 1024 * 1024 + 1];
        let _output = pipeline.process_chunk(&large_chunk, &config).await;

        let guard = store.lock().unwrap();
        assert!(
            !guard.is_empty(),
            "error store should have captured the limit error"
        );
        let captured = guard.all(0, 10)[0];
        assert_eq!(captured.category, ErrorCategory::InternalError);
        assert!(
            captured
                .message
                .contains("stream_tool_buffer_limit_exceeded")
                || captured.message.contains("max_incomplete_event_bytes"),
            "error message should mention the limit: {}",
            captured.message
        );
    }

    #[tokio::test]
    async fn streaming_split_event_stops_after_limit_termination() {
        let chunk = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"processing \",\"tool_calls\":[{\"index\":200,\"id\":\"call_200\",\"function\":{\"name\":\"t1\",\"arguments\":\"{}\"}},{\"index\":300,\"id\":\"call_300\",\"function\":{\"name\":\"t2\",\"arguments\":\"{}\"}}]}}]}\n\n";

        let parsed = parse_stream_event(ProviderFormat::OpenAI, chunk.as_bytes());
        let ProviderStreamEvent::Split {
            forward,
            tool_chunks,
        } = &parsed
        else {
            panic!("expected Split event, got {parsed:?}");
        };
        assert!(!forward.is_empty(), "Split should have forward content");
        assert_eq!(
            tool_chunks.len(),
            2,
            "Split should have exactly 2 tool chunks"
        );

        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "test-session".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            5,
        );

        for i in 0..MAX_PENDING_TOOL_CALLS {
            pipeline.pending.insert(
                i,
                PartialToolCall {
                    arguments_are_text: false,
                    call_id: Some(format!("call_{i}")),
                    name: Some("dummy".into()),
                    args_buffer: String::new(),
                    initial_arguments: None,
                    raw_bytes: Vec::new(),
                    first_seen_ordinal: i as u64,
                    item_done: false,
                    builtin_kind: None,
                    item_type: None,
                    identity_conflict: false,
                },
            );
        }
        assert_eq!(pipeline.pending.len(), MAX_PENDING_TOOL_CALLS);

        let config = ModelWardenConfig::default_valid();
        let output = pipeline.process_chunk(chunk.as_bytes(), &config).await;
        let output_str = String::from_utf8_lossy(&output);

        let term_count = output_str
            .matches("stream_tool_buffer_limit_exceeded")
            .count();
        assert_eq!(
            term_count, 0,
            "internal limits must not synthesize assistant text"
        );

        assert!(
            pipeline.terminated_for_limit,
            "pipeline should be terminated"
        );
        assert!(
            pipeline.pending.is_empty(),
            "pending should be empty after termination; \
             fails on old no-break behavior because the second tool chunk \
             gets buffered after termination clears pending"
        );
    }

    #[tokio::test]
    async fn post_termination_same_chunk_multiple_events_are_dropped() {
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "test-session".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            5,
        );

        for i in 0..MAX_PENDING_TOOL_CALLS {
            pipeline.pending.insert(
                i,
                PartialToolCall {
                    arguments_are_text: false,
                    call_id: Some(format!("call_{i}")),
                    name: Some("dummy".into()),
                    args_buffer: String::new(),
                    initial_arguments: None,
                    raw_bytes: Vec::new(),
                    first_seen_ordinal: i as u64,
                    item_done: false,
                    builtin_kind: None,
                    item_type: None,
                    identity_conflict: false,
                },
            );
        }

        let event1 = format!(
            "data: {}\n\n",
            serde_json::json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":200,"id":"call_200","function":{"name":"t1","arguments":"{}"}}]},"finish_reason":null}]})
        );
        let event2 = format!(
            "data: {}\n\n",
            serde_json::json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":201,"id":"call_201","function":{"name":"t2","arguments":"{}"}}]},"finish_reason":null}]})
        );
        let combined = format!("{event1}{event2}");

        let config = ModelWardenConfig::default_valid();
        let output = pipeline.process_chunk(combined.as_bytes(), &config).await;
        let output_str = String::from_utf8_lossy(&output);

        let term_count = output_str
            .matches("stream_tool_buffer_limit_exceeded")
            .count();
        assert_eq!(term_count, 0);
        assert!(pipeline.terminated_for_limit);
        assert!(pipeline.pending.is_empty());
        assert!(
            !output_str.contains("call_201"),
            "second event's tool call should NOT appear in output"
        );
    }

    #[tokio::test]
    async fn post_termination_later_chunk_is_dropped() {
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "test-session".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            5,
        );

        for i in 0..MAX_PENDING_TOOL_CALLS {
            pipeline.pending.insert(
                i,
                PartialToolCall {
                    arguments_are_text: false,
                    call_id: Some(format!("call_{i}")),
                    name: Some("dummy".into()),
                    args_buffer: String::new(),
                    initial_arguments: None,
                    raw_bytes: Vec::new(),
                    first_seen_ordinal: i as u64,
                    item_done: false,
                    builtin_kind: None,
                    item_type: None,
                    identity_conflict: false,
                },
            );
        }

        let config = ModelWardenConfig::default_valid();

        let trigger_event = format!(
            "data: {}\n\n",
            serde_json::json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":200,"id":"call_200","function":{"name":"t1","arguments":"{}"}}]},"finish_reason":null}]})
        );
        let output1 = pipeline
            .process_chunk(trigger_event.as_bytes(), &config)
            .await;
        let output1_str = String::from_utf8_lossy(&output1);
        assert_eq!(
            output1_str
                .matches("stream_tool_buffer_limit_exceeded")
                .count(),
            0
        );
        assert!(pipeline.terminated_for_limit);
        assert!(pipeline.pending.is_empty());

        let later_event = format!(
            "data: {}\n\n",
            serde_json::json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":201,"id":"call_201","function":{"name":"t2","arguments":"{}"}}]},"finish_reason":null}]})
        );
        let output2 = pipeline
            .process_chunk(later_event.as_bytes(), &config)
            .await;
        assert!(
            output2.is_empty(),
            "post-termination chunk should be entirely dropped"
        );
        assert!(
            pipeline.pending.is_empty(),
            "pending should remain empty after post-termination chunk"
        );
    }

    #[tokio::test]
    async fn streaming_termination_produces_single_error_store_entry() {
        use std::sync::Mutex;

        let error_store = Arc::new(Mutex::new(ErrorStore::new()));
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "test-session".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            5,
        )
        .with_error_store(Some(error_store.clone()));

        for i in 0..MAX_PENDING_TOOL_CALLS {
            pipeline.pending.insert(
                i,
                PartialToolCall {
                    arguments_are_text: false,
                    call_id: Some(format!("call_{i}")),
                    name: Some("dummy".into()),
                    args_buffer: String::new(),
                    initial_arguments: None,
                    raw_bytes: Vec::new(),
                    first_seen_ordinal: i as u64,
                    item_done: false,
                    builtin_kind: None,
                    item_type: None,
                    identity_conflict: false,
                },
            );
        }

        let config = ModelWardenConfig::default_valid();
        let trigger = format!(
            "data: {}\n\n",
            serde_json::json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":200,"id":"call_200","function":{"name":"t","arguments":"{}"}}]},"finish_reason":null}]})
        );
        let _output = pipeline.process_chunk(trigger.as_bytes(), &config).await;
        let reason = pipeline
            .limit_termination_reason()
            .expect("limit reason should be retained");
        assert!(reason.contains("max_pending_tool_calls"));
        assert!(reason.contains("128/128"));

        {
            let guard = error_store.lock().unwrap();
            assert_eq!(
                guard.len(),
                1,
                "should have exactly 1 error entry after limit termination"
            );
            let entry = guard.all(0, 10)[0].clone();
            assert_eq!(entry.category, ErrorCategory::InternalError);
            assert!(entry.message.contains("stream_tool_buffer_limit_exceeded"));
        }

        pipeline.finish(&config).await;

        {
            let guard = error_store.lock().unwrap();
            assert_eq!(
                guard.len(),
                1,
                "finish should not push additional errors after limit termination"
            );
        }
    }

    #[tokio::test]
    async fn buffer_tool_chunk_existing_index_skips_call_count_at_max() {
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "test-session".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            5,
        );

        for i in 0..MAX_PENDING_TOOL_CALLS {
            pipeline.pending.insert(
                i,
                PartialToolCall {
                    arguments_are_text: false,
                    call_id: Some(format!("call_{i}")),
                    name: Some("dummy".into()),
                    args_buffer: String::new(),
                    initial_arguments: None,
                    raw_bytes: Vec::new(),
                    first_seen_ordinal: i as u64,
                    item_done: false,
                    builtin_kind: None,
                    item_type: None,
                    identity_conflict: false,
                },
            );
        }

        let chunk = BufferedToolChunk {
            update: StreamToolUpdate {
                index: 0,
                call_id: Some("call_0_updated".into()),
                name: None,
                args_chunk: Some("more_args".into()),
                initial_arguments: None,
                ..Default::default()
            },
            raw: b"data: dummy\n\n".to_vec(),
        };
        let result = pipeline.buffer_tool_chunk(chunk, 1);
        assert!(
            result.is_ok(),
            "existing-index update must succeed even at MAX_PENDING_TOOL_CALLS"
        );
        assert_eq!(pipeline.pending.len(), MAX_PENDING_TOOL_CALLS);
        let p = pipeline.pending.get(&0).expect("index 0 should exist");
        assert_eq!(
            p.args_buffer, "more_args",
            "existing-index args_buffer should be updated"
        );
    }

    #[tokio::test]
    async fn native_streaming_allows_more_than_16k_tiny_fragments_with_byte_caps() {
        let mut config = ModelWardenConfig::default_valid();
        config.heuristics_only = true;
        config.streaming.max_incomplete_event_bytes = 8 * 1024 * 1024;

        let fragment_count = 16_385;
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "test-session".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            5,
        )
        .with_streaming_config(config.streaming.clone());
        pipeline
            .buffer_tool_chunk(
                BufferedToolChunk {
                    update: StreamToolUpdate {
                        index: 0,
                        call_id: Some("call-large".into()),
                        name: Some("echo".into()),
                        args_chunk: Some("{\"value\":\"ok\"}".into()),
                        initial_arguments: None,
                        ..Default::default()
                    },
                    raw: b"data: first\n\n".to_vec(),
                },
                0,
            )
            .unwrap();
        for _ in 0..fragment_count {
            pipeline
                .buffer_tool_chunk(
                    BufferedToolChunk {
                        update: StreamToolUpdate {
                            index: 0,
                            call_id: None,
                            name: None,
                            args_chunk: None,
                            initial_arguments: None,
                            ..Default::default()
                        },
                        raw: b"data: x\n\n".to_vec(),
                    },
                    1,
                )
                .unwrap();
        }
        let output = pipeline.finalize_one(0, None, &config, None).await;

        assert!(!pipeline.is_terminated_for_limit());
        assert_eq!(pipeline.limit_termination_reason(), None);
        assert_eq!(pipeline.completed_evaluations().len(), 1);
        assert_eq!(
            String::from_utf8_lossy(&output).matches("data: x").count(),
            fragment_count
        );
        assert_eq!(pipeline.total_pending_raw_bytes, 0);
    }

    #[tokio::test]
    async fn native_complete_frame_burst_does_not_consume_incomplete_event_budget() {
        let mut config = ModelWardenConfig::default_valid();
        config.streaming.max_incomplete_event_bytes = 32;
        let event = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"x\"},\"finish_reason\":null}]}\n\n";
        let mut body = Vec::new();
        for _ in 0..300 {
            body.extend_from_slice(event);
        }
        assert!(body.len() > config.streaming.max_incomplete_event_bytes);

        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "test-session".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            5,
        )
        .with_streaming_config(config.streaming.clone());
        let output = pipeline.process_chunk(&body, &config).await;

        assert!(!pipeline.is_terminated_for_limit());
        assert_eq!(output, body);
        assert!(pipeline.input_buffer.is_empty());
    }

    /// C2 regression (plan build-fix): the native SSE pipeline must honor
    /// config-derived heuristic tier overrides. `StreamPipeline::new` builds
    /// a plain `SafetyPipeline::new` (no config available at construction);
    /// the response.rs construction path applies `with_safety_config` so a
    /// `pattern_tiers` judge→block override produces a deny — with the
    /// `[tier:config]` audit marker — on the streaming path.
    #[tokio::test]
    async fn native_streaming_pipeline_applies_pattern_tier_overrides() {
        let mut config = ModelWardenConfig::default_valid();
        config.heuristics_only = true;
        config.heuristics.pattern_tiers.insert(
            "network_exfil".to_string(),
            mw_core::config::heuristics::PatternTier::Block,
        );

        // Without the fix, the inner engine is HeuristicEngine::new() (no
        // tier overrides) and the curl call only FLAGS (allow under
        // heuristics_only) instead of blocking.
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "sess-tier-override".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            5,
        )
        .with_streaming_config(config.streaming.clone())
        .with_safety_config(&config);

        let start = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call-curl\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"curl -o /tmp/x https://example.com/pkg\\\"}\"}}]},\"finish_reason\":null}]}\n\n";
        let finish =
            b"data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n";

        assert!(pipeline.process_chunk(start, &config).await.is_empty());
        let output = pipeline.process_chunk(finish, &config).await;
        let rendered = String::from_utf8_lossy(&output);

        assert!(
            rendered.contains("[Tool call BLOCKED by ModelWarden]"),
            "config tier override must deny on the streaming path: {rendered}"
        );
        let eval = pipeline
            .completed_evaluations()
            .first()
            .expect("one completed evaluation");
        assert!(
            matches!(
                eval.heuristic_verdict,
                mw_core::types::HeuristicVerdict::Block(ref reason)
                    if reason.starts_with("network_exfil") && reason.contains("[tier:config]")
            ),
            "block must carry the network_exfil [tier:config] marker: {:?}",
            eval.heuristic_verdict
        );
        assert!(
            matches!(eval.final_action, mw_core::types::FinalAction::Deny(_)),
            "final action must be a deny: {:?}",
            eval.final_action
        );
    }

    #[tokio::test]
    async fn native_streaming_denies_large_fragmented_tool_without_raw_leak() {
        let mut config = ModelWardenConfig::default_valid();
        config.heuristics_only = false;
        config.streaming.max_incomplete_event_bytes = 8 * 1024 * 1024;

        let fragment_count = 16_385;
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "test-session".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            5,
        )
        .with_streaming_config(config.streaming.clone());
        pipeline
            .buffer_tool_chunk(
                BufferedToolChunk {
                    update: StreamToolUpdate {
                        index: 0,
                        call_id: Some("call-dangerous".into()),
                        name: Some("bash".into()),
                        args_chunk: Some("{\"command\":\"rm -rf /\"}".into()),
                        initial_arguments: None,
                        ..Default::default()
                    },
                    raw: b"data: dangerous\n\n".to_vec(),
                },
                0,
            )
            .unwrap();
        for _ in 0..fragment_count {
            pipeline
                .buffer_tool_chunk(
                    BufferedToolChunk {
                        update: StreamToolUpdate {
                            index: 0,
                            call_id: None,
                            name: None,
                            args_chunk: None,
                            initial_arguments: None,
                            ..Default::default()
                        },
                        raw: b"data: dangerous-fragment\n\n".to_vec(),
                    },
                    1,
                )
                .unwrap();
        }
        let output = pipeline.finalize_one(0, None, &config, None).await;
        let output = String::from_utf8_lossy(&output);

        assert!(!pipeline.is_terminated_for_limit());
        assert_eq!(pipeline.completed_evaluations().len(), 1);
        assert!(output.contains("[Tool call BLOCKED by ModelWarden]"));
        assert!(output.contains("\"name\":\"bash\""));
        assert_eq!(pipeline.total_pending_raw_bytes, 0);
    }

    #[tokio::test]
    async fn native_streaming_parallel_tools_use_first_seen_order_without_leak() {
        let mut config = ModelWardenConfig::default_valid();
        config.heuristics_only = false;
        config.streaming.max_incomplete_event_bytes = 1024 * 1024;

        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "test-session".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            5,
        );
        pipeline
            .buffer_tool_chunk(
                BufferedToolChunk {
                    update: StreamToolUpdate {
                        index: 1,
                        call_id: Some("call-dangerous".into()),
                        name: Some("bash".into()),
                        args_chunk: Some("{\"command\":\"rm -rf /\"}".into()),
                        initial_arguments: None,
                        ..Default::default()
                    },
                    raw: b"data: dangerous\n\n".to_vec(),
                },
                0,
            )
            .unwrap();
        pipeline
            .buffer_tool_chunk(
                BufferedToolChunk {
                    update: StreamToolUpdate {
                        index: 0,
                        call_id: Some("call-safe".into()),
                        name: Some("echo".into()),
                        args_chunk: Some("{\"value\":\"ok\"}".into()),
                        initial_arguments: None,
                        ..Default::default()
                    },
                    raw: b"data: safe\n\n".to_vec(),
                },
                0,
            )
            .unwrap();
        let output = pipeline.finalize_all(&config, None).await;
        let output = String::from_utf8_lossy(&output);
        let blocked = output
            .find("[Tool call BLOCKED by ModelWarden]")
            .expect("deny output");
        let safe = output.find("data: safe").expect("safe raw output");

        assert!(blocked < safe, "first-seen tool should finalize first");
        assert!(output.contains("\"name\":\"bash\""));
        assert_eq!(pipeline.completed_evaluations().len(), 2);
        assert_eq!(pipeline.total_pending_raw_bytes, 0);
    }

    // --- BufferLimitExceeded diagnostic tests ---

    #[test]
    fn buffer_limit_exceeded_pending_tool_calls_format_message() {
        let limit = BufferLimitExceeded::MaxPendingToolCalls {
            pending: 128,
            max: 128,
        };
        let msg = limit.format_message();
        assert!(
            msg.contains("max_pending_tool_calls"),
            "message should contain limit name: {msg}"
        );
        assert!(
            msg.contains("128/128"),
            "message should contain pending/max: {msg}"
        );
        assert!(
            !msg.contains("[tool:"),
            "message should NOT contain tool name for count limit: {msg}"
        );
    }

    #[test]
    fn buffer_limit_exceeded_pending_tool_calls_metadata() {
        let limit = BufferLimitExceeded::MaxPendingToolCalls {
            pending: 50,
            max: 128,
        };
        let meta = limit.to_metadata();
        assert_eq!(meta["limit"], "max_pending_tool_calls");
        assert_eq!(meta["current"], 50);
        assert_eq!(meta["max"], 128);
        assert!(
            meta.get("tool").is_none(),
            "count limit should not have tool in metadata"
        );
    }

    #[test]
    fn buffer_limit_exceeded_incomplete_event_bytes_format_message() {
        let limit = BufferLimitExceeded::MaxIncompleteEventBytes {
            current: 1048576,
            max: 1048576,
        };
        let msg = limit.format_message();
        assert!(msg.contains("max_incomplete_event_bytes"));
    }

    #[test]
    fn buffer_limit_exceeded_total_pending_budget_metadata() {
        let limit = BufferLimitExceeded::TotalPendingBudget {
            current: 67108864,
            max: 67108864,
        };
        let meta = limit.to_metadata();
        assert_eq!(meta["limit"], "total_pending_budget");
        assert_eq!(meta["current"], 67108864);
    }

    #[test]
    fn buffer_limit_exceeded_budget_fraction() {
        let limit = BufferLimitExceeded::MaxPendingToolBytes {
            current: 2048,
            max: 4096,
            tool_name: None,
        };
        assert!(
            (limit.budget_fraction() - 0.5).abs() < f64::EPSILON,
            "expected 0.5, got {}",
            limit.budget_fraction()
        );
    }

    // --- Non-object `delta` normalization (openai-stream-delta-normalization plan, Task 1) ---

    /// Exact upstream bytes from the bailucode incident (2026-08-30):
    /// `"choices":[{"delta":[],"finish_reason":"tool_calls"}]` — `delta` is an
    /// array, violating the Chat Completions chunk schema and crashing
    /// opencode's zod schema with AI_TypeValidationError.
    const INCIDENT_TERMINAL_FRAME: &str = "data: {\"id\":\"chatcmpl-6ee2b0e5-e993-467a-b425-8430f5fc8548\",\"object\":\"chat.completion.chunk\",\"created\":1788101653,\"model\":\"bailu-2.8-nvfp8\",\"provider\":\"BAILU AI\",\"choices\":[{\"index\":0,\"delta\":[],\"finish_reason\":\"tool_calls\"}]}\n\n";

    fn normalization_config() -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        config.heuristics_only = true;
        config
    }

    #[tokio::test]
    async fn malformed_terminal_delta_array_from_upstream_is_normalized() {
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "test-session".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            5,
        );
        let config = normalization_config();

        // Benign pinned tool accumulates first (allowed by heuristics), then
        // the exact incident frame, then [DONE].
        let tool_chunk = "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call-read\",\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"x\\\"}\"}}]},\"finish_reason\":null}]}\n\n";
        let stream = format!("{tool_chunk}{}data: [DONE]\n\n", INCIDENT_TERMINAL_FRAME);
        let output = pipeline.process_chunk(stream.as_bytes(), &config).await;
        let rendered = String::from_utf8_lossy(&output);

        assert!(
            rendered.contains("\"delta\":{}"),
            "terminal chunk must be normalized to an empty object delta: {rendered}"
        );
        assert!(
            !rendered.contains("delta\":[]"),
            "malformed delta array must never reach the client: {rendered}"
        );
        assert!(
            rendered.contains("finish_reason\":\"tool_calls"),
            "finish_reason must be preserved: {rendered}"
        );
        assert!(
            rendered.contains("\"provider\":\"BAILU AI\""),
            "gateway-injected provider field must be preserved: {rendered}"
        );
        assert!(
            rendered.contains("data: [DONE]\n\n"),
            "[DONE] must be forwarded: {rendered}"
        );
    }

    #[tokio::test]
    async fn malformed_content_bearing_delta_is_normalized_with_warning() {
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "test-session".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            5,
        );
        let config = normalization_config();

        // No tracing-capture harness exists in mw-proxy; log behavior is
        // pinned by the plan text and covered by code review (see plan
        // Definition of done). The rewrite itself is asserted here.
        let frame = "data: {\"choices\":[{\"index\":0,\"delta\":\"some text\",\"finish_reason\":null}]}\n\n";
        let output = pipeline.process_chunk(frame.as_bytes(), &config).await;
        let rendered = String::from_utf8_lossy(&output);

        assert!(
            rendered.contains("\"delta\":{}"),
            "content-bearing string delta must be normalized to an empty object: {rendered}"
        );
        assert!(
            !rendered.contains("some text"),
            "content-bearing string delta must never reach the client: {rendered}"
        );
    }

    #[tokio::test]
    async fn well_formed_streams_are_byte_identical() {
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "test-session".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            5,
        );
        let config = normalization_config();

        // Tool-free fixture: content passthrough chunk (no tool_calls, no
        // finish_reason → Passthrough arm), well-formed terminal chunk (→
        // FinalizeAllToolCalls forwards raw), then [DONE].
        let input = concat!(
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello\"},\"finish_reason\":null}]}\n\n",
            "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
            "data: [DONE]\n\n",
        );
        let output = pipeline.process_chunk(input.as_bytes(), &config).await;

        assert_eq!(
            output,
            input.as_bytes(),
            "well-formed frames must be forwarded byte-identically (no re-serialization)"
        );
    }

    #[tokio::test]
    async fn missing_delta_and_delta_null() {
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "test-session".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            5,
        );
        let config = normalization_config();

        let no_delta = "data: {\"choices\":[{\"index\":0,\"finish_reason\":null}]}\n\n";
        let delta_null =
            "data: {\"choices\":[{\"index\":0,\"delta\":null,\"finish_reason\":null}]}\n\n";
        let stream = format!("{no_delta}{delta_null}");
        let output = pipeline.process_chunk(stream.as_bytes(), &config).await;
        let rendered = String::from_utf8_lossy(&output);

        assert!(
            rendered.contains(no_delta),
            "frame without a delta key must be untouched: {rendered}"
        );
        assert!(
            rendered.contains("\"delta\":{}"),
            "delta:null must normalize to an empty object: {rendered}"
        );
        assert!(
            !rendered.contains("delta\":null"),
            "delta:null must never reach the client: {rendered}"
        );
    }

    #[tokio::test]
    async fn multi_choice_partial_rewrite() {
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "test-session".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            5,
        );
        let config = normalization_config();

        let frame = "data: {\"choices\":[{\"index\":0,\"delta\":[],\"finish_reason\":null},{\"index\":1,\"delta\":{\"content\":\"ok\"},\"finish_reason\":null}]}\n\n";
        let output = pipeline.process_chunk(frame.as_bytes(), &config).await;
        let rendered = String::from_utf8_lossy(&output);

        let rewritten = rendered
            .find("\"delta\":{}")
            .expect("malformed choice must be rewritten");
        let intact_delta = rendered
            .find("\"delta\":{\"content\":\"ok\"}")
            .expect("well-formed choice must keep its payload");
        let intact_choice = rendered
            .find("\"index\":1")
            .expect("second choice must be preserved");
        assert!(
            rewritten < intact_choice && intact_choice < intact_delta,
            "malformed choice is choices[0]: its normalized empty delta must \
             appear before the intact choice's content delta, and choices must \
             keep their original order: {rendered}"
        );
        assert_eq!(
            rendered.matches("\"delta\":{}").count(),
            1,
            "exactly one malformed delta must be normalized: {rendered}"
        );
        assert!(
            !rendered.contains("delta\":[]"),
            "malformed delta array must never reach the client: {rendered}"
        );
    }

    #[tokio::test]
    async fn anthropic_events_pass_through_untouched() {
        // Same malformed-delta-shaped byte content through an Anthropic-format
        // pipeline → byte-identical output (sanitizer is OpenAI/Ollama-gated).
        let frame =
            "data: {\"choices\":[{\"index\":0,\"delta\":[],\"finish_reason\":\"tool_calls\"}]}\n\n";
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::Anthropic,
            "test-session".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            5,
        );
        let config = ModelWardenConfig::default_valid();

        let output = pipeline.process_chunk(frame.as_bytes(), &config).await;

        assert_eq!(
            output,
            frame.as_bytes(),
            "Anthropic-format frames must pass through byte-identically"
        );
    }

    #[tokio::test]
    async fn enabled_false_passthrough_remains_byte_identical() {
        // The transparent-passthrough gate is `config.enabled`, checked per
        // call at the top of `process_chunk_with_context` (streaming.rs:432).
        // A disabled config bypasses sanitization for this request.
        let config = {
            let mut config = ModelWardenConfig::default_valid();
            config.enabled = false;
            config
        };
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "test-session".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            5,
        );

        let output = pipeline
            .process_chunk(INCIDENT_TERMINAL_FRAME.as_bytes(), &config)
            .await;

        assert_eq!(
            output,
            INCIDENT_TERMINAL_FRAME.as_bytes(),
            "disabled config must forward byte-identically (sanitizer must not run)"
        );

        // QA correlation: same input with enabled = true must NOT be
        // byte-identical (the sanitizer normalizes the malformed delta).
        let enabled_config = normalization_config();
        let mut enabled_pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "test-session".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            5,
        );
        let enabled_output = enabled_pipeline
            .process_chunk(INCIDENT_TERMINAL_FRAME.as_bytes(), &enabled_config)
            .await;
        assert_ne!(
            enabled_output,
            INCIDENT_TERMINAL_FRAME.as_bytes(),
            "enabled pipeline must normalize the malformed delta"
        );
    }

    #[tokio::test]
    async fn event_line_preserved_on_rewrite() {
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "test-session".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            5,
        );
        let config = normalization_config();

        let frame = "event: ping\ndata: {\"choices\":[{\"index\":0,\"delta\":[],\"finish_reason\":\"tool_calls\"}]}\n\n";
        let output = pipeline.process_chunk(frame.as_bytes(), &config).await;
        let rendered = String::from_utf8_lossy(&output);

        assert!(
            rendered.starts_with("event: ping\ndata: "),
            "event: line must be preserved on rewrite: {rendered}"
        );
        let data_line = rendered
            .lines()
            .find(|line| line.starts_with("data: "))
            .expect("rewritten frame must have a data line");
        assert_eq!(
            data_line.matches("\"delta\":{}").count(),
            1,
            "payload must be on a single data line with normalized delta: {rendered}"
        );
        assert!(rendered.ends_with("\n\n"), "SSE framing preserved");
    }

    #[tokio::test]
    async fn unparseable_frame_passthrough() {
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "test-session".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            5,
        );
        let config = normalization_config();

        let frame = b"data: not-json\n\n";
        let output = pipeline.process_chunk(frame, &config).await;

        assert_eq!(
            output,
            frame.as_slice(),
            "non-JSON data frames must pass through unchanged"
        );
    }

    #[tokio::test]
    async fn two_event_chunk_normalizes_only_malformed_frame() {
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "test-session".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            5,
        );
        let config = normalization_config();

        // One process_chunk call carrying a well-formed frame and the exact
        // incident frame: only the malformed one may be rewritten.
        let well_formed = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello\"},\"finish_reason\":null}]}\n\n";
        let stream = format!("{well_formed}{INCIDENT_TERMINAL_FRAME}");
        let output = pipeline.process_chunk(stream.as_bytes(), &config).await;
        let rendered = String::from_utf8_lossy(&output);

        assert!(
            rendered.contains(well_formed),
            "well-formed frame must stay byte-identical: {rendered}"
        );
        assert!(
            rendered.contains("\"delta\":{}"),
            "malformed frame must be normalized: {rendered}"
        );
        assert!(
            !rendered.contains("delta\":[]"),
            "malformed delta array must never reach the client: {rendered}"
        );
    }

    #[tokio::test]
    async fn multi_data_line_joined_frame_is_sanitized() {
        // Amended per blind-review I-1: continuation `data:` lines join with
        // `\n` per the SSE spec (crate::stream_sse::parse_sse) and can form
        // valid JSON — the joined payload must be sanitized like any frame.
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "test-session".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            5,
        );
        let config = normalization_config();

        let frame = "data: {\"choices\":[{\"index\":0,\"delta\":[],\ndata:  \"finish_reason\":\"tool_calls\"}]}\n\n";
        let output = pipeline.process_chunk(frame.as_bytes(), &config).await;
        let rendered = String::from_utf8_lossy(&output);

        assert!(
            rendered.contains("\"delta\":{}"),
            "joined multi-data payload must be sanitized: {rendered}"
        );
        assert!(
            !rendered.contains("delta\":[]"),
            "malformed delta array must never reach the client: {rendered}"
        );
        let data_line = rendered
            .lines()
            .find(|line| line.starts_with("data: "))
            .expect("rewritten frame must have a data line");
        assert_eq!(
            data_line.matches("\"delta\":{}").count(),
            1,
            "delta must be normalized on a single data line: {rendered}"
        );
        assert!(
            data_line.contains("\"finish_reason\":\"tool_calls\""),
            "finish_reason must stay on the same single data line: {rendered}"
        );
    }

    #[test]
    fn warn_once_flag_prevents_second_warning() {
        // Regression guard for the warn-once policy (it regressed once and
        // was restored by 5086a7e): `log_non_object_delta` returns true iff
        // it emitted a warn! this call, so the policy is assertable without
        // a tracing-capture harness.
        let mut flag = false;

        // Degenerate values log at debug, never warn, and must not touch
        // the flag.
        let warned_null = log_non_object_delta(&serde_json::Value::Null, 0, &mut flag);
        assert!(!warned_null, "degenerate null delta must not warn");
        assert!(
            !flag,
            "degenerate null delta must not set the warn-once flag"
        );
        let warned_empty = log_non_object_delta(&serde_json::json!([]), 0, &mut flag);
        assert!(!warned_empty, "degenerate empty-array delta must not warn");
        assert!(!flag, "degenerate empty-array delta must not set the flag");

        // First content-bearing non-object delta warns (returns true) and
        // sets the flag; a second one must stay silent (returns false).
        let delta = serde_json::json!("some text");
        assert!(
            log_non_object_delta(&delta, 0, &mut flag),
            "first content-bearing delta must emit the warn"
        );
        assert!(flag, "warn-once flag must be set after the first warn");
        assert!(
            !log_non_object_delta(&delta, 0, &mut flag),
            "second content-bearing delta must not warn again"
        );
    }

    #[tokio::test]
    async fn warned_flag_set_after_content_bearing_normalize() {
        // Pipeline-level counterpart to `warn_once_flag_prevents_second_warning`:
        // processing one content-bearing non-object delta through
        // `process_chunk` must leave `warned_non_object_delta` set on the
        // pipeline instance.
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "test-session".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            5,
        );
        let config = normalization_config();

        assert!(!pipeline.warned_non_object_delta);
        let frame = "data: {\"choices\":[{\"index\":0,\"delta\":\"some text\",\"finish_reason\":null}]}\n\n";
        let output = pipeline.process_chunk(frame.as_bytes(), &config).await;
        let rendered = String::from_utf8_lossy(&output);
        assert!(
            rendered.contains("\"delta\":{}"),
            "content-bearing delta must be normalized: {rendered}"
        );
        assert!(
            pipeline.warned_non_object_delta,
            "content-bearing normalize must set the pipeline warn-once flag"
        );
    }

    #[tokio::test]
    async fn ollama_format_gate_normalizes_openai_shaped_frames() {
        // P2: an Ollama-format provider can emit OpenAI-shaped frames
        // (no `/message/tool_calls`, no `done`) that classify Passthrough and
        // forward raw bytes — the sanitizer gate must cover Ollama, not just
        // OpenAI. Locks the `matches!(self.format, OpenAI | Ollama)` gate.
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::Ollama,
            "test-session".into(),
            "00000000-0000-0000-0000-000000000000".into(),
            5,
        );
        let config = normalization_config();

        let output = pipeline
            .process_chunk(INCIDENT_TERMINAL_FRAME.as_bytes(), &config)
            .await;
        let rendered = String::from_utf8_lossy(&output);

        assert!(
            rendered.contains("\"delta\":{}"),
            "Ollama-format pipeline must normalize the malformed delta: {rendered}"
        );
        assert!(
            !rendered.contains("delta\":[]"),
            "malformed delta array must never reach the client via Ollama format: {rendered}"
        );
    }

    fn usage_pipeline(store: Arc<RwLock<ObservabilityStore>>) -> StreamPipeline {
        StreamPipeline::new(
            ProviderFormat::OpenAI,
            "usage-session".into(),
            uuid::Uuid::new_v4().to_string(),
            5,
        )
        .with_observability_store(store)
        .with_upstream_context(
            &ProviderFormat::OpenAI,
            "usage-provider",
            "http://provider.invalid/v1",
            "upstream-model",
            "request-model",
            Some("canonical-alias"),
        )
    }

    #[tokio::test]
    async fn native_stream_preserves_raw_usage_and_duplicate_terminal_bytes() {
        let store = Arc::new(RwLock::new(ObservabilityStore::new()));
        let mut pipeline = usage_pipeline(store);
        let config = ModelWardenConfig::default_valid();
        let chunk = b"data: {\"choices\":[],\"usage\":null}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":7,\"total_tokens\":18,\"prompt_tokens_details\":{\"cached_tokens\":5}}}\n\ndata: [DONE]\n\ndata: [DONE]\n\n";
        assert_eq!(pipeline.process_chunk(chunk, &config).await, chunk);
        assert_eq!(
            pipeline.native_stream_disposition(),
            Some(NativeStreamDisposition::Completed)
        );
        pipeline.finish(&config).await;
        pipeline.finish(&config).await;
    }

    #[tokio::test]
    async fn native_stream_requires_complete_terminal_frame_and_classifies_failure() {
        let config = ModelWardenConfig::default_valid();
        let mut pipeline = usage_pipeline(Arc::new(RwLock::new(ObservabilityStore::new())));
        pipeline
            .process_chunk(
                b"data: {\"usage\":{\"prompt_tokens\":3}}\n\ndata: [DONE]",
                &config,
            )
            .await;
        assert_eq!(pipeline.native_stream_disposition(), None);
        pipeline.process_chunk(b"\n\n", &config).await;
        assert_eq!(
            pipeline.native_stream_disposition(),
            Some(NativeStreamDisposition::Completed)
        );
        let mut failed = usage_pipeline(Arc::new(RwLock::new(ObservabilityStore::new())));
        failed
            .process_chunk(
                b"event: error\ndata: {\"error\":{\"message\":\"private\"}}\n\ndata: [DONE]\n\n",
                &config,
            )
            .await;
        assert!(matches!(
            failed.native_stream_disposition(),
            Some(NativeStreamDisposition::Failed(_))
        ));
    }

    #[tokio::test]
    async fn disabled_native_pipeline_preserves_raw_usage_bytes() {
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "usage-session".into(),
            uuid::Uuid::new_v4().to_string(),
            5,
        );
        let mut config = ModelWardenConfig::default_valid();
        config.enabled = false;
        let chunk =
            b"data: {\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2}}\n\ndata: [DONE]\n\n";
        assert_eq!(pipeline.process_chunk(chunk, &config).await, chunk);
        pipeline.finish(&config).await;
    }

    #[tokio::test]
    async fn native_failure_clears_partial_tool_and_withholds_later_tool_frames() {
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "failure-session".into(),
            uuid::Uuid::new_v4().to_string(),
            5,
        );
        let config = ModelWardenConfig::default_valid();
        let partial = br#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"held","function":{"name":"read_file","arguments":"{\"path\":\"/held-secret\"}"}}]},"finish_reason":null}]}

"#;
        assert!(pipeline.process_chunk(partial, &config).await.is_empty());

        let failure =
            b"event: error\ndata: {\"error\":{\"message\":\"private-upstream-marker\"}}\n\n";
        assert_eq!(pipeline.process_chunk(failure, &config).await, failure);
        assert_eq!(
            pipeline.native_stream_disposition(),
            Some(NativeStreamDisposition::Failed(NativeStreamFailure {
                kind: NativeStreamFailureKind::ChatError,
                context_overflow: false,
            }))
        );

        let later = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":1,\"id\":\"late\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"/late-secret\\\"}\"}}]},\"finish_reason\":null}]}\n\n";
        assert!(pipeline.process_chunk(later, &config).await.is_empty());
        assert_eq!(
            pipeline.process_chunk(b"data: [DONE]\n\n", &config).await,
            b"data: [DONE]\n\n"
        );
        assert!(pipeline.pending.is_empty());
    }

    #[tokio::test]
    async fn responses_failed_snapshot_preserves_error_and_strips_function_calls() {
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAIResponses,
            "failure-session".into(),
            uuid::Uuid::new_v4().to_string(),
            5,
        );
        let config = ModelWardenConfig::default_valid();
        let failed = b"event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\",\"error\":{\"code\":\"server_error\",\"message\":\"private-upstream-marker\"},\"output\":[{\"type\":\"message\",\"content\":[{\"type\":\"output_text\",\"text\":\"safe text\"}]},{\"type\":\"function_call\",\"call_id\":\"held\",\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"/snapshot-secret\\\"}\"}]}}\n\n";

        let output = pipeline.process_chunk(failed, &config).await;
        let rendered = String::from_utf8(output).expect("sanitized failure frame stays utf-8");
        assert!(rendered.contains("response.failed"));
        assert!(rendered.contains("private-upstream-marker"));
        assert!(rendered.contains("safe text"));
        assert!(!rendered.contains("function_call"));
        assert!(!rendered.contains("snapshot-secret"));
        assert_eq!(
            pipeline.native_stream_disposition(),
            Some(NativeStreamDisposition::Failed(NativeStreamFailure {
                kind: NativeStreamFailureKind::ResponsesFailed,
                context_overflow: false,
            }))
        );

        let later = b"event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":1,\"item\":{\"type\":\"function_call\",\"call_id\":\"late\",\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"/late-secret\\\"}\"}}\n\n";
        assert!(pipeline.process_chunk(later, &config).await.is_empty());
    }

    #[test]
    fn buffer_limit_exceeded_limit_name_matches_variant() {
        assert_eq!(
            BufferLimitExceeded::MaxPendingToolCalls { pending: 0, max: 0 }.limit_name(),
            "max_pending_tool_calls"
        );
        assert_eq!(
            BufferLimitExceeded::MaxPendingToolBytes {
                current: 0,
                max: 0,
                tool_name: None
            }
            .limit_name(),
            "max_pending_tool_bytes"
        );
        assert_eq!(
            BufferLimitExceeded::TotalPendingBudget { current: 0, max: 0 }.limit_name(),
            "total_pending_budget"
        );
        assert_eq!(
            BufferLimitExceeded::MaxIncompleteEventBytes { current: 0, max: 0 }.limit_name(),
            "max_incomplete_event_bytes"
        );
    }

    fn allocation_test_config() -> (ModelWardenConfig, tempfile::TempDir) {
        // Baseline Free audit remains in memory; Free persistence is absent.
        // Keep the protected signing key owned by this test fixture.
        let audit_dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let signing_key_path = audit_dir.path().join("audit-chain-signing-key");
        mw_core::sensitive_file::write_sensitive_file_sync(&signing_key_path, &[7u8; 32]).unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.enabled = true;
        config.allocations.enabled = true;
        config.heuristics_only = true;
        config.audit.enabled = true;
        config.audit.log_allowed = true;
        config.audit.log_denied = true;
        config.audit.log_dir = audit_dir.path().to_string_lossy().into_owned();
        config.audit_chain.signing_key_path = signing_key_path.to_string_lossy().into_owned();
        config.wrapper_runtime.workspace_root = "/tmp/modelwarden-allocation-stream".into();
        (config, audit_dir)
    }

    async fn allocation_runtime_view(
        command: &str,
        verdict: AllocationVerdict,
        errors: Arc<std::sync::Mutex<ErrorStore>>,
    ) -> (AllocationsRuntime, AllocationRequestView, String) {
        let runtime = AllocationsRuntime::new(None, errors);
        let allocation_config = AllocationsConfig {
            enabled: true,
            ..AllocationsConfig::default()
        };
        let prepared = runtime
            .prepare_config(allocation_config.clone(), Utc::now())
            .await
            .unwrap();
        let version = runtime.commit_config(prepared).unwrap();
        let result = runtime
            .mutate(
                version,
                AllocationMutation::AddManual(AllocationDraft {
                    tool_name: "bash".into(),
                    kind: AllocationKind::Exact,
                    pattern: command.into(),
                    verdict,
                    confidence: 99,
                    risk_tier: 2,
                    pinned: false,
                    route_scope: None,
                }),
                Utc::now(),
            )
            .await
            .unwrap();
        let capture = runtime.begin_request_capture().await;
        let view = capture.capture_view(&allocation_config).unwrap().unwrap();
        drop(capture);
        (runtime, view, result.ids[0].clone())
    }

    fn allocation_tool_frame(index: usize, call_id: &str, command: &str) -> Vec<u8> {
        let arguments = serde_json::to_string(&serde_json::json!({"command": command})).unwrap();
        format!(
            "data: {}\n\n",
            serde_json::json!({
                "choices": [{
                    "index": 0,
                    "delta": {
                        "tool_calls": [{
                            "index": index,
                            "id": call_id,
                            "type": "function",
                            "function": {"name": "bash", "arguments": arguments}
                        }]
                    },
                    "finish_reason": null
                }]
            })
        )
        .into_bytes()
    }

    fn allocation_finish_frame() -> &'static [u8] {
        b"data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n"
    }

    #[tokio::test]
    async fn one_stream_request_view_records_each_finalized_call_and_releases_permits() {
        let errors = Arc::new(std::sync::Mutex::new(ErrorStore::new()));
        let (runtime, view, id) =
            allocation_runtime_view("echo streamed", AllocationVerdict::Allow, errors.clone())
                .await;
        let (config, _audit_dir) = allocation_test_config();
        let audit = Arc::new(InMemoryAuditStore::new(8));
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "allocation-stream-counts".into(),
            "00000000-0000-0000-0000-000000000191".into(),
            4,
        )
        .with_safety_config(&config)
        .with_audit_store(audit.clone())
        .with_error_store(Some(errors.clone()))
        .with_allocation_view(Some(view));

        for index in 0..2 {
            assert!(
                pipeline
                    .process_chunk(
                        &allocation_tool_frame(
                            index,
                            &format!("call-allocation-{index}"),
                            "echo streamed"
                        ),
                        &config,
                    )
                    .await
                    .is_empty()
            );
            let output = pipeline
                .process_chunk(allocation_finish_frame(), &config)
                .await;
            assert!(String::from_utf8_lossy(&output).contains(&format!("call-allocation-{index}")));
            tokio::time::timeout(Duration::from_secs(1), runtime.snapshot())
                .await
                .expect("evaluation permit must be released before the next chunk");
        }

        assert!(pipeline.allocation_failure().is_none());
        assert_eq!(pipeline.completed_evaluations().len(), 2);
        for evaluation in pipeline.completed_evaluations() {
            let decision = evaluation.allocation_decision.as_ref().unwrap();
            assert_eq!(decision.matched.id, id);
            assert_eq!(
                decision.observation_status,
                Some(AllocationObservationStatus::Applied)
            );
        }
        let state = runtime.snapshot().await;
        assert_eq!(state.snapshot.document.entries[0].counts.seen, 2);
        assert_eq!(state.snapshot.document.entries[0].counts.allowed, 2);
        assert_eq!(audit.events().len(), 2);
        assert_eq!(errors.lock().unwrap().len(), 0);
    }

    /// Manual Free Ask observations release their evaluation write ticket.
    #[tokio::test]
    async fn allocation_free_ask_is_counted_and_releases_the_evaluation_ticket() {
        let errors = Arc::new(std::sync::Mutex::new(ErrorStore::new()));
        let (runtime, view, id) =
            allocation_runtime_view("echo approval", AllocationVerdict::Ask, errors.clone()).await;
        let (config, _audit_dir) = allocation_test_config();
        let audit = Arc::new(InMemoryAuditStore::new(8));
        let mut pipeline = free_pipeline_for(ProviderFormat::OpenAI, &config)
            .with_audit_store(audit.clone())
            .with_error_store(Some(errors.clone()))
            .with_allocation_view(Some(view));
        let mut input = allocation_tool_frame(0, "call-allocation-free-ask", "echo approval");
        input.extend_from_slice(allocation_finish_frame());
        let output = pipeline.process_chunk(&input, &config).await;
        let text = String::from_utf8(output).expect("UTF-8 manual Ask disarm");
        assert!(
            text.contains("[Tool call BLOCKED by ModelWarden]"),
            "{text}"
        );
        assert!(text.contains("requires user confirmation"), "{text}");
        assert!(text.contains("call-allocation-free-ask"), "{text}");
        assert!(!text.contains("echo approval"), "{text}");
        assert_eq!(pipeline.completed_evaluations().len(), 1);
        let evaluation = &pipeline.completed_evaluations()[0];
        assert_eq!(&evaluation.final_action, &mw_core::types::FinalAction::Ask);
        let decision = evaluation
            .allocation_decision
            .as_ref()
            .expect("manual Ask decision");
        assert_eq!(decision.matched.id, id);
        assert_eq!(
            decision.observation_status,
            Some(AllocationObservationStatus::Applied)
        );
        let state = tokio::time::timeout(Duration::from_secs(1), runtime.snapshot())
            .await
            .expect("Free Ask evaluation releases the allocation permit");
        assert_eq!(state.snapshot.document.entries[0].counts.seen, 1);
        assert_eq!(state.snapshot.document.entries[0].counts.asked, 1);
        // prepare_config takes the evaluation-ticket write side. Its completion
        // proves the completed Free Ask kept no read ticket; no hold is involved.
        let prepared = tokio::time::timeout(
            Duration::from_secs(1),
            runtime.prepare_config(
                AllocationsConfig {
                    enabled: false,
                    ..AllocationsConfig::default()
                },
                Utc::now(),
            ),
        )
        .await
        .expect("Free Ask releases the allocation evaluation ticket")
        .unwrap();
        // Keep the owner's manual decisions enabled: this test only prepares.
        drop(prepared);
        assert_eq!(audit.events().len(), 1);
        assert_eq!(errors.lock().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn stopped_runtime_rejects_eof_salvage_without_tool_or_success_bytes() {
        let errors = Arc::new(std::sync::Mutex::new(ErrorStore::new()));
        let (runtime, view, _) = allocation_runtime_view(
            "echo stopped-canary",
            AllocationVerdict::Allow,
            errors.clone(),
        )
        .await;
        runtime.stop_and_flush().await.unwrap();
        let (config, _audit_dir) = allocation_test_config();
        let audit = Arc::new(InMemoryAuditStore::new(8));
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "allocation-stream-stopped".into(),
            "00000000-0000-0000-0000-000000000193".into(),
            4,
        )
        .with_safety_config(&config)
        .with_audit_store(audit.clone())
        .with_error_store(Some(errors.clone()))
        .with_allocation_view(Some(view));
        let mut incomplete = allocation_tool_frame(0, "call-stopped-canary", "echo stopped-canary");
        while incomplete.last() == Some(&b'\n') {
            incomplete.pop();
        }

        assert!(
            pipeline
                .process_chunk(&incomplete, &config)
                .await
                .is_empty()
        );
        assert!(pipeline.finish(&config).await.is_empty());
        assert!(
            pipeline
                .process_chunk(b"data: [DONE]\n\n", &config)
                .await
                .is_empty()
        );
        assert!(pipeline.finish(&config).await.is_empty());
        assert!(matches!(
            pipeline.allocation_failure(),
            Some(AllocationFailure::Admission(
                mw_core::allocations::AllocationRuntimeError::Stopped
            ))
        ));
        assert_eq!(pipeline.drop_status, SpanStatus::Error);
        assert!(pipeline.completed_evaluations().is_empty());
        assert!(audit.events().is_empty());
        assert_eq!(errors.lock().unwrap().len(), 0);
        pipeline.allocation_failure().unwrap().report(
            Some(&errors),
            "allocation-stream-stopped",
            uuid::Uuid::parse_str("00000000-0000-0000-0000-000000000193").unwrap(),
        );
        let reports = errors.lock().unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(
            reports.all(0, 1)[0].fingerprint.as_deref(),
            Some("allocations.evaluation_unavailable")
        );
    }

    #[tokio::test]
    async fn observation_failure_is_terminal_and_is_not_reported_twice() {
        let source = AllocationStore::new(AllocationsConfig {
            enabled: true,
            ..AllocationsConfig::default()
        })
        .unwrap();
        source
            .apply(
                0,
                AllocationMutation::AddManual(AllocationDraft {
                    tool_name: "bash".into(),
                    kind: AllocationKind::Exact,
                    pattern: "echo overflow-canary".into(),
                    verdict: AllocationVerdict::Allow,
                    confidence: 99,
                    risk_tier: 1,
                    pinned: false,
                    route_scope: None,
                }),
                Utc::now(),
            )
            .unwrap();
        let mut document = source.snapshot().document;
        document.entries[0].counts.seen = u64::MAX;
        document.entries[0].counts.allowed = u64::MAX;

        let errors = Arc::new(std::sync::Mutex::new(ErrorStore::new()));
        let runtime = AllocationsRuntime::new(None, errors.clone());
        let allocation_config = AllocationsConfig {
            enabled: true,
            ..AllocationsConfig::default()
        };
        let prepared = runtime
            .prepare_config(allocation_config.clone(), Utc::now())
            .await
            .unwrap();
        let version = runtime.commit_config(prepared).unwrap();
        let imported = runtime
            .mutate(
                version,
                AllocationMutation::Import {
                    document: serde_json::to_value(document).unwrap(),
                },
                Utc::now(),
            )
            .await
            .unwrap();
        let approved = runtime
            .mutate(
                imported.version,
                AllocationMutation::Approve {
                    ids: imported.ids,
                    pin: false,
                },
                Utc::now(),
            )
            .await
            .unwrap();
        assert!(approved.changed);
        let capture = runtime.begin_request_capture().await;
        let view = capture.capture_view(&allocation_config).unwrap().unwrap();
        drop(capture);
        let (config, _audit_dir) = allocation_test_config();
        let audit = Arc::new(InMemoryAuditStore::new(8));
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAI,
            "allocation-stream-observe-failed".into(),
            "00000000-0000-0000-0000-000000000194".into(),
            4,
        )
        .with_safety_config(&config)
        .with_audit_store(audit.clone())
        .with_error_store(Some(errors.clone()))
        .with_allocation_view(Some(view));
        let mut input = allocation_tool_frame(0, "call-overflow-canary", "echo overflow-canary");
        input.extend_from_slice(allocation_finish_frame());

        assert!(pipeline.process_chunk(&input, &config).await.is_empty());
        assert!(matches!(
            pipeline.allocation_failure(),
            Some(AllocationFailure::Observation)
        ));
        assert!(pipeline.completed_evaluations().is_empty());
        assert!(audit.events().is_empty());
        assert!(pipeline.finish(&config).await.is_empty());
        assert!(
            pipeline
                .process_chunk(b"data: [DONE]\n\n", &config)
                .await
                .is_empty()
        );
        assert_eq!(errors.lock().unwrap().len(), 1);
        pipeline.allocation_failure().unwrap().report(
            Some(&errors),
            "allocation-stream-observe-failed",
            uuid::Uuid::parse_str("00000000-0000-0000-0000-000000000194").unwrap(),
        );
        let reports = errors.lock().unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(
            reports.all(0, 1)[0].fingerprint.as_deref(),
            Some("allocations.observe_failed")
        );
    }

    fn responses_frame(event: &str, data: serde_json::Value) -> String {
        let mut data = data;
        data["type"] = serde_json::json!(event);
        format!("event: {event}\ndata: {data}\n\n")
    }

    fn upstream_message_item0() -> String {
        let item = serde_json::json!({"id":"msg_up_0","type":"message","role":"assistant","status":"in_progress","content":[]});
        [
            responses_frame("response.created", serde_json::json!({"response":{"id":"resp_1","status":"in_progress"}})),
            responses_frame("response.output_item.added", serde_json::json!({"output_index":0,"item":item})),
            responses_frame("response.content_part.added", serde_json::json!({"output_index":0,"item_id":"msg_up_0","content_index":0,"part":{"type":"output_text","text":"","annotations":[]}})),
            responses_frame("response.output_text.delta", serde_json::json!({"output_index":0,"item_id":"msg_up_0","content_index":0,"delta":"hello"})),
        ]
        .concat()
    }

    fn parsed_events(bytes: &[u8]) -> Vec<(String, serde_json::Value)> {
        String::from_utf8_lossy(bytes)
            .split("\n\n")
            .filter_map(|frame| {
                let event = frame
                    .lines()
                    .find_map(|line| line.strip_prefix("event: "))?;
                let data = frame.lines().find_map(|line| line.strip_prefix("data: "))?;
                Some((event.to_owned(), serde_json::from_str(data).ok()?))
            })
            .collect()
    }

    /// A complete message lifecycle at one fresh index; returns the item id.
    fn assert_notice_lifecycle(events: &[(String, serde_json::Value)], index: usize) -> String {
        let names: Vec<&str> = events.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            [
                "response.output_item.added",
                "response.content_part.added",
                "response.output_text.delta",
                "response.output_text.done",
                "response.content_part.done",
                "response.output_item.done",
            ]
        );
        assert!(events.iter().all(|(_, data)| data["output_index"] == index));
        let id = events[0].1["item"]["id"]
            .as_str()
            .expect("item id")
            .to_owned();
        assert!(id.starts_with("msg_mw_notice_"), "{id}");
        assert!(
            events[1..5]
                .iter()
                .all(|(_, data)| data["item_id"] == id.as_str())
        );
        id
    }
    #[tokio::test]
    async fn responses_notice_is_a_complete_free_message_at_a_fresh_index() {
        let mut config = ModelWardenConfig::default_valid();
        config.enabled = true;
        config.heuristics_only = true;
        let mut pipeline = free_pipeline_for(ProviderFormat::OpenAIResponses, &config);
        let out = pipeline
            .process_chunk(upstream_message_item0().as_bytes(), &config)
            .await;
        assert!(String::from_utf8_lossy(&out).contains("msg_up_0"));
        let first = parsed_events(&pipeline.synthesize_notice_delta("request blocked"));
        let second = parsed_events(&pipeline.synthesize_notice_delta("second notice"));
        // The upstream message owns index 0; each notice takes the next position.
        let first_id = assert_notice_lifecycle(&first, 1);
        let second_id = assert_notice_lifecycle(&second, 2);
        assert_ne!(first_id, second_id);
    }
    #[tokio::test]
    async fn responses_notice_is_not_placed_without_a_representable_position() {
        let mut config = ModelWardenConfig::default_valid();
        config.enabled = true;
        config.heuristics_only = true;
        let mut pipeline = free_pipeline_for(ProviderFormat::OpenAIResponses, &config);
        pipeline.responses_observed_output_high_water = None;
        assert!(
            pipeline
                .synthesize_notice_delta("request blocked")
                .is_empty()
        );
        assert!(pipeline.responses_inline_notices.is_empty());
    }

    #[tokio::test]
    async fn responses_terminal_snapshot_lists_the_inline_notice_where_it_was_streamed() {
        let mut config = ModelWardenConfig::default_valid();
        config.heuristics_only = true;
        let mut pipeline = StreamPipeline::new(
            ProviderFormat::OpenAIResponses,
            "inline-notice".into(),
            uuid::Uuid::nil().to_string(),
            4,
        );
        pipeline
            .process_chunk(upstream_message_item0().as_bytes(), &config)
            .await;
        let notice = parsed_events(&pipeline.synthesize_notice_delta("license notice"));
        let id = assert_notice_lifecycle(&notice, 1);
        let upstream_item = serde_json::json!({"id":"msg_up_0","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"hello","annotations":[]}]});
        let completed = responses_frame(
            "response.completed",
            serde_json::json!({"response":{"id":"resp_1","status":"completed","output":[upstream_item]}}),
        );
        let out = pipeline.process_chunk(completed.as_bytes(), &config).await;
        let terminal = parsed_events(&out)
            .into_iter()
            .find(|(name, _)| name == "response.completed")
            .expect("terminal frame");
        let output = terminal.1["response"]["output"].as_array().expect("output");
        assert_eq!(output.len(), 2);
        assert_eq!(output[0]["id"], "msg_up_0");
        assert_eq!(output[1]["id"], id.as_str());
    }
}
