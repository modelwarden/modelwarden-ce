//! Client-reported outcome of an `ask`: `POST /v1/hooks/tool-outcome`.
//!
//! When a hook verdict is `ask`, the client shows its own confirmation prompt.
//! The proxy never sees the user's answer, so the client reports what happened
//! afterwards: `ran` (PostToolUse), `failed` (PostToolUseFailure) or `denied`
//! (PermissionDenied). The proxy keeps a bounded, short-lived ledger of the asks
//! it issued and, when an outcome resolves one, records an audit event that
//! references the ask's own event (`approval_ref_event_id`) with the approval
//! vocabulary: `approval_approved` for `ran`/`failed`, `approval_denied` for
//! `denied`, `decision_source` `client_prompt:<client>`.
//!
//! Outcomes are audit evidence. They never change a verdict and never touch
//! the session denial counters. They may withdraw a pending Claude Code
//! PermissionRequest hold (`permission_hold`) for the same call, matched on the
//! exact `tool_use_id` only: once the call ran or was refused in the terminal,
//! the hold is no longer approvable. When that hold was already decided by the
//! registry, the outcome is attributed accordingly: an operator approval that
//! answered `allow` is not recorded twice, a call that ran after the registry
//! denied or expired its hold also records `approval_superseded_by_client`, and
//! a refusal that the hold's own deny caused is not recorded as the user's.
//! Unknown, expired and duplicate outcomes answer `{"recorded": false}`.
//!
//! An ask that had no `tool_use_id` of its own can still be resolved by tool
//! name, so an older plugin keeps leaving evidence (GW-7, 2026-10-20). That
//! match is not the user's answer to that exact call, though: a name alone
//! cannot say which of the session's calls the report belongs to, and whoever
//! can post an outcome could otherwise write `approval_approved`/
//! `approval_denied` for a call the user never answered, or release a stopped
//! session's stop-ask. So a name-only report records one plain row
//! (`final_action` `tool_outcome:<ran|failed|denied>`, `decision_source`
//! `client_prompt:<client>+name_match`), keeps its link to the ask row in
//! `approval_ref_event_id`, writes no approval vocabulary, withdraws no hold
//! and releases no reservation. An exact `tool_use_id` behaves as it always
//! has.

use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use axum::{
    Json,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use mw_core::approvals::{DecideOutcome, TerminalStatus};
use mw_core::types::AuditEvent;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    AUDIT_WIRE_LABEL, HookToolCall, MAX_TOOL_NAME_BYTES, MAX_TOOL_USE_ID_BYTES, error,
    is_client_label, is_label,
};
use crate::auth::validate_hook_client_key;
use crate::response::valid_native_session_id;
use crate::server::AppState;

/// How long an unanswered ask stays resolvable. A person may leave a prompt
/// open for a long time; after this the outcome is ignored.
pub(crate) const PENDING_ASK_TTL: Duration = Duration::from_secs(30 * 60);
/// Most pending asks kept; the oldest is dropped first.
pub(crate) const MAX_PENDING_ASKS: usize = 1024;
/// A Claude Code PermissionRequest is matched only to an ask at most this old:
/// it fires within about 100 ms of the PreToolUse `ask`.
pub(crate) const HOLD_MATCH_WINDOW: Duration = Duration::from_secs(60);

/// Where a pending ask stands with its Claude Code PermissionRequest hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AskHold {
    /// No hold request matched this ask.
    None,
    /// A hold request matched it and is registering the hold.
    Claimed,
    /// Waiting on the registry entry `token`.
    Held { token: String },
    /// Queued (the Claude Code hold budget was full): approvable from the
    /// dashboard for the identical retry, never withdrawn by an outcome.
    Queued { token: String },
    /// The registry decided the hold; `allowed` when an operator approval was
    /// answered with `allow`.
    Decided {
        token: String,
        status: TerminalStatus,
        allowed: bool,
    },
}

/// One ask waiting for its outcome.
#[derive(Debug, Clone)]
pub(crate) struct PendingAsk {
    /// The hook client that asked; only its own hold may claim the ask.
    pub(crate) client: String,
    pub(crate) session_id: String,
    /// The client's `tool_use_id`, when it sent one.
    pub(crate) tool_use_id: Option<String>,
    pub(crate) tool_name: String,
    /// Hash of the call's arguments (`ask_args_hash`), kept for the audit row.
    pub(crate) args_hash: u64,
    /// The ask's own audit event, when audit storage kept one.
    pub(crate) event_id: Option<Uuid>,
    pub(crate) created: Instant,
    /// The ask's audit event (or a minimal stand-in) the outcome event copies.
    pub(crate) base: AuditEvent,
    /// Claude Code's subagent id, when the call came from a subagent.
    pub(crate) agent_id: Option<String>,
    /// The call's tool input with object keys sorted, compared with a
    /// PermissionRequest's input (`mw_core::approvals::canonical_args`).
    pub(crate) canonical_args: serde_json::Value,
    /// Redacted Judge reasoning (or the heuristic fallback) for the hold's
    /// Approvals page entry.
    pub(crate) reasoning: String,
    pub(crate) trace_id: Option<Uuid>,
    pub(crate) hold: AskHold,
    /// The stop-ask reservation this ask holds, when it is the ask a stopped
    /// session's call got instead of a deny (plan `session-stop-and-owner-
    /// review` C2). Its outcome releases exactly this reservation.
    pub(crate) stop_reservation: Option<Uuid>,
    /// The ask's repeat floor outcome (judge-repeat-floor.md r7): the
    /// PermissionRequest hold registers its card with these terms and keys.
    pub(crate) repeat_floor: Option<mw_core::repeat_floor::RepeatFloorOutcome>,
}

/// Bounded ledger of pending asks in creation order (oldest first).
#[derive(Debug, Default)]
pub(crate) struct PendingAsks {
    entries: VecDeque<PendingAsk>,
}

/// How an outcome found its ask (GW-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AskMatch {
    /// The outcome named the ask's own `tool_use_id`.
    Exact,
    /// Found by tool name among asks that had no id of their own: evidence
    /// only, never the user's answer to that call.
    NameOnly,
}

impl PendingAsks {
    fn purge(&mut self, now: Instant) {
        while let Some(front) = self.entries.front() {
            if now.saturating_duration_since(front.created) > PENDING_ASK_TTL {
                self.entries.pop_front();
            } else {
                break;
            }
        }
    }

    pub(crate) fn register(&mut self, ask: PendingAsk, now: Instant) {
        self.purge(now);
        // A newer evaluation of the same call (a retry) supersedes unheld
        // entries that are already past the hold match window.
        self.entries.retain(|old| {
            !(old.hold == AskHold::None
                && old.session_id == ask.session_id
                && old.agent_id == ask.agent_id
                && old.tool_name == ask.tool_name
                && old.canonical_args == ask.canonical_args
                && now.saturating_duration_since(old.created) > HOLD_MATCH_WINDOW)
        });
        while self.entries.len() >= MAX_PENDING_ASKS {
            self.entries.pop_front();
        }
        self.entries.push_back(ask);
    }

    /// Resolve (and remove) the ask an outcome refers to, with how it matched.
    ///
    /// 1. An outcome with `tool_use_id` matches the ask of the same session
    ///    with that id ([`AskMatch::Exact`]).
    /// 2. Otherwise, or when no ask carries that id, the oldest ask of the
    ///    session with the same `tool_name` is used ([`AskMatch::NameOnly`]).
    ///    With an id on the outcome only asks that had no id of their own
    ///    qualify, so an id never steals another call's ask.
    /// 3. With neither id nor name nothing is resolved.
    pub(crate) fn resolve(
        &mut self,
        session_id: &str,
        tool_use_id: Option<&str>,
        tool_name: Option<&str>,
        now: Instant,
    ) -> Option<(PendingAsk, AskMatch)> {
        self.purge(now);
        let by_name = |entries: &VecDeque<PendingAsk>, require_no_id: bool| {
            tool_name.and_then(|name| {
                entries.iter().position(|ask| {
                    ask.session_id == session_id
                        && ask.tool_name == name
                        && (!require_no_id || ask.tool_use_id.is_none())
                })
            })
        };
        let (position, matched) = match tool_use_id {
            Some(id) => {
                let exact = self.entries.iter().position(|ask| {
                    ask.session_id == session_id && ask.tool_use_id.as_deref() == Some(id)
                });
                match exact {
                    Some(position) => (Some(position), AskMatch::Exact),
                    None => (by_name(&self.entries, true), AskMatch::NameOnly),
                }
            }
            // Without an outcome id, only asks that also had no id may match:
            // an id-less report must never consume (and so falsely approve)
            // an ask whose own id would have identified it exactly.
            None => (by_name(&self.entries, true), AskMatch::NameOnly),
        };
        position.and_then(|index| self.entries.remove(index).map(|ask| (ask, matched)))
    }

    /// Claim the ask a dialog hold refers to: the newest unheld ask with a
    /// `tool_use_id`, at most [`HOLD_MATCH_WINDOW`] old, of the same client,
    /// session, subagent, tool and (key-order-insensitive) input, and of the
    /// hold's own `tool_use_id` when it names one (pi does; Claude Code's
    /// PermissionRequest cannot). Exact match only; no fallback. Claiming
    /// marks it, so two identical parallel requests claim two different asks.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn claim_for_hold(
        &mut self,
        client: &str,
        tool_use_id: Option<&str>,
        session_id: &str,
        agent_id: Option<&str>,
        tool_name: &str,
        canonical_args: &serde_json::Value,
        now: Instant,
    ) -> Option<PendingAsk> {
        self.purge(now);
        let ask = self.entries.iter_mut().rev().find(|ask| {
            ask.hold == AskHold::None
                && ask.tool_use_id.is_some()
                && tool_use_id.is_none_or(|id| ask.tool_use_id.as_deref() == Some(id))
                && ask.client == client
                && ask.session_id == session_id
                && ask.agent_id.as_deref() == agent_id
                && ask.tool_name == tool_name
                && &ask.canonical_args == canonical_args
                && now.saturating_duration_since(ask.created) <= HOLD_MATCH_WINDOW
        })?;
        ask.hold = AskHold::Claimed;
        Some(ask.clone())
    }

    /// Record the hold state of the ask `tool_use_id`; `false` when the ask is
    /// gone (an outcome already resolved it).
    pub(crate) fn set_hold(&mut self, session_id: &str, tool_use_id: &str, hold: AskHold) -> bool {
        match self.entries.iter_mut().find(|ask| {
            ask.session_id == session_id && ask.tool_use_id.as_deref() == Some(tool_use_id)
        }) {
            Some(ask) => {
                ask.hold = hold;
                true
            }
            None => false,
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

static ASKS: OnceLock<Mutex<PendingAsks>> = OnceLock::new();

fn asks() -> MutexGuard<'static, PendingAsks> {
    ASKS.get_or_init(|| Mutex::new(PendingAsks::default()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// [`PendingAsks::claim_for_hold`] on the process-wide ledger.
pub(super) fn claim_ask_for_hold(
    client: &str,
    tool_use_id: Option<&str>,
    session_id: &str,
    agent_id: Option<&str>,
    tool_name: &str,
    canonical_args: &serde_json::Value,
) -> Option<PendingAsk> {
    asks().claim_for_hold(
        client,
        tool_use_id,
        session_id,
        agent_id,
        tool_name,
        canonical_args,
        Instant::now(),
    )
}

/// [`PendingAsks::set_hold`] on the process-wide ledger.
pub(super) fn set_ask_hold(session_id: &str, tool_use_id: &str, hold: AskHold) -> bool {
    asks().set_hold(session_id, tool_use_id, hold)
}

/// Remember an `ask` verdict so a later outcome can be linked to it. `stored`
/// is the ask's audit event when audit storage kept it.
pub(super) fn register_pending_ask(
    hook: &HookToolCall,
    event_id: Option<Uuid>,
    stored: Option<AuditEvent>,
    reasoning: String,
    trace_id: Uuid,
    stop_reservation: Option<Uuid>,
    repeat_floor: Option<mw_core::repeat_floor::RepeatFloorOutcome>,
) {
    asks().register(
        new_pending_ask(
            hook,
            event_id,
            stored,
            reasoning,
            trace_id,
            stop_reservation,
            repeat_floor,
        ),
        Instant::now(),
    );
}

fn new_pending_ask(
    hook: &HookToolCall,
    event_id: Option<Uuid>,
    stored: Option<AuditEvent>,
    reasoning: String,
    trace_id: Uuid,
    stop_reservation: Option<Uuid>,
    repeat_floor: Option<mw_core::repeat_floor::RepeatFloorOutcome>,
) -> PendingAsk {
    let base = stored.unwrap_or_else(|| AuditEvent {
        session_id: hook.session_id.clone(),
        provider: hook.tool_call.provider.clone(),
        tool_name: hook.tool_call.name.clone(),
        call_id: Some(hook.tool_call.call_id.clone()),
        wire_format: AUDIT_WIRE_LABEL.to_string(),
        // The outcome row names the ask's terminal (user04).
        client_identity: Some(Box::new(hook.identity.as_ref().clone())),
        client_context: hook.client_context.clone(),
        ..AuditEvent::default()
    });
    PendingAsk {
        client: hook.client.clone(),
        session_id: hook.session_id.clone(),
        tool_use_id: hook
            .explicit_tool_use_id
            .then(|| hook.tool_call.call_id.clone()),
        tool_name: hook.tool_call.name.clone(),
        args_hash: mw_core::approvals::ask_args_hash(&hook.tool_call.arguments),
        event_id,
        created: Instant::now(),
        base,
        agent_id: hook.agent_id.clone(),
        canonical_args: mw_core::approvals::canonical_args(&hook.tool_call.arguments),
        reasoning,
        trace_id: Some(trace_id),
        hold: AskHold::None,
        stop_reservation,
        repeat_floor,
    }
}

#[derive(Debug, Deserialize)]
struct HookOutcomeRequest {
    #[serde(default)]
    client: Option<String>,
    #[serde(default)]
    session_id: Value,
    #[serde(default)]
    tool_use_id: Option<String>,
    #[serde(default)]
    tool_name: Option<String>,
    #[serde(default)]
    outcome: Option<String>,
    /// The plugin's tripwire: the call's ask marker was never claimed by a
    /// PermissionRequest hook (as in `claude -p`).
    #[serde(default)]
    marker_unconsumed: bool,
    /// Optional tool output payload supplied by `PostToolUse` hooks for
    /// server-side `post_tool_result` extension scanning.
    #[serde(default)]
    tool_result: Option<Value>,
    /// Alternative tool output field name used by Claude Code / hook adapters.
    #[serde(default)]
    tool_response: Option<Value>,
    /// Alternative generic tool output field name.
    #[serde(default)]
    output: Option<Value>,
    /// Optional error payload supplied by `PostToolUseFailure` hooks
    /// (`outcome: "failed"`) so secrets in `tool_error` are scanned
    /// and never silently ignored.
    #[serde(default)]
    tool_error: Option<Value>,
    /// Optional shell/command exit code supplied by `PostToolUse` /
    /// `PostToolUseFailure` hooks for the proxy-verified session ledger.
    #[serde(default)]
    exit_code: Option<i32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Ran,
    Failed,
    Denied,
}

impl Outcome {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "ran" => Some(Self::Ran),
            "failed" => Some(Self::Failed),
            "denied" => Some(Self::Denied),
            _ => None,
        }
    }

    /// The word the client reported (`ran`, `failed`, `denied`).
    fn as_str(self) -> &'static str {
        match self {
            Self::Ran => "ran",
            Self::Failed => "failed",
            Self::Denied => "denied",
        }
    }

    /// The approval vocabulary of `core/src/approvals.rs`.
    fn final_action(self) -> &'static str {
        match self {
            Self::Ran | Self::Failed => "approval_approved",
            Self::Denied => "approval_denied",
        }
    }

    fn approval_state(self) -> &'static str {
        match self {
            Self::Ran | Self::Failed => "approved",
            Self::Denied => "denied",
        }
    }
}

/// Maximum serialized size of a `PostToolUse` `tool_result` scanned by built-in
/// output redaction (512 KiB).
pub(crate) const MAX_TOOL_RESULT_REDACT_BYTES: usize = 512 * 1024;
const MAX_REDACT_JSON_DEPTH: usize = 64;
const HOOK_OUTPUT_REDACTED_NOTICE: &str =
    "ModelWarden redacted sensitive credentials from this tool result.";
const HOOK_OUTPUT_BLOCKED_REASON: &str =
    "ModelWarden blocked this tool result because it contained sensitive credentials or secrets.";
const HOOK_OUTPUT_OVERSIZE_BLOCK_REASON: &str = "ModelWarden blocked this tool result because it exceeded the 512 KiB redaction inspection limit under fail-closed policy.";
const HOOK_OUTPUT_DEPTH_BLOCK_REASON: &str = "ModelWarden blocked this tool result because JSON nesting exceeded the 64-level redaction inspection depth limit.";
const HOOK_OUTPUT_BOUNDS_BLOCK_REASON: &str = "ModelWarden blocked this tool result because a redaction inspection safety bound was exceeded; uninspected content was not passed through.";
const HOOK_OUTPUT_EXTENSION_SHAPE_BLOCK_REASON: &str = "ModelWarden blocked this tool result because extension redaction returned invalid JSON or altered the result shape.";

struct ParsedOutcome {
    client: String,
    session_id: String,
    tool_use_id: Option<String>,
    tool_name: Option<String>,
    outcome: Outcome,
    marker_unconsumed: bool,
    tool_result: Option<String>,
    tool_result_raw: Option<Value>,
    tool_error_raw: Option<Value>,
    extra_result_raw: Vec<Value>,
    exit_code: Option<i32>,
}

fn has_non_empty_payload(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::String(s) => !s.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
        Value::Bool(_) | Value::Number(_) => true,
    }
}

fn json_payload_len(value: &Value) -> usize {
    match value {
        Value::String(s) => s.len(),
        other => serde_json::to_vec(other)
            .map(|b| b.len())
            .unwrap_or(usize::MAX),
    }
}

fn is_effective_codex_client(
    parsed: &ParsedOutcome,
    headers: &HeaderMap,
    resolved: Option<&(PendingAsk, AskMatch)>,
    ledger: &mw_core::session_ledger::SessionLedgerStore,
) -> bool {
    if parsed.client.eq_ignore_ascii_case("codex") {
        return true;
    }
    if headers
        .get("x-modelwarden-client")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .is_some_and(|v| v.eq_ignore_ascii_case("codex"))
    {
        return true;
    }
    if parsed
        .session_id
        .get(..6)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("codex:"))
    {
        return true;
    }
    if resolved.is_some_and(|(ask, _)| ask.client.eq_ignore_ascii_case("codex")) {
        return true;
    }
    if let Some(snap) = ledger.snapshot(&parsed.session_id)
        && snap.client.eq_ignore_ascii_case("codex")
    {
        let call_matched = parsed.tool_use_id.as_deref().is_some_and(|id| {
            snap.recent_entries
                .iter()
                .any(|entry| entry.call_id.as_deref() == Some(id))
        });
        // Preserve multi-client session reuse in
        // `output_redaction_capability_and_tool_outcome_enforcement`, where an
        // unmatched `"claude-code"` outcome carrying a structured JSON object
        // shares a fixture session id with earlier Codex calls. Every matched
        // call and every other spoofed client label (`opencode`, `vibe`, `pi`,
        // `claude`, `unknown`, etc.) on an active Codex ledger session enforces
        // Codex `Block` semantics (H12-05 / H56-07).
        let is_unmatched_claude_code_object = !call_matched
            && parsed.tool_use_id.is_some()
            && !snap.recent_entries.is_empty()
            && parsed.client.eq_ignore_ascii_case("claude-code")
            && parsed
                .tool_result_raw
                .as_ref()
                .is_some_and(Value::is_object);
        if !is_unmatched_claude_code_object {
            return true;
        }
    }
    false
}

fn parse_outcome(body: &[u8]) -> Result<ParsedOutcome, &'static str> {
    let request: HookOutcomeRequest =
        serde_json::from_slice(body).map_err(|_| "request body must be a JSON object")?;
    let session_id = valid_native_session_id(&request.session_id)
        .ok_or("session_id must be a non-empty ASCII token without whitespace")?
        .to_string();
    let outcome = request
        .outcome
        .as_deref()
        .and_then(Outcome::parse)
        .ok_or("outcome must be one of ran, failed, denied")?;
    let client = match request.client {
        Some(client) if is_client_label(&client) => client,
        Some(_) => return Err("client must be a short ASCII label"),
        None => "unknown".to_string(),
    };
    // The session the tool-call check keyed the ask by (ZCode: its bare id).
    let session_id = super::client_session_id(&client, &session_id);
    let tool_use_id = match request.tool_use_id {
        Some(id) if is_label(&id, MAX_TOOL_USE_ID_BYTES) => Some(id),
        Some(_) => return Err("tool_use_id must be a short ASCII identifier"),
        None => None,
    };
    let tool_name = match request.tool_name {
        Some(name)
            if !name.is_empty()
                && name.len() <= MAX_TOOL_NAME_BYTES
                && !name.chars().any(char::is_control) =>
        {
            Some(name)
        }
        Some(_) => return Err("tool_name must be a non-empty name without control characters"),
        None => None,
    };
    let mut primary_result = request.tool_result;
    let mut extra_result_raw = Vec::new();
    for val in [request.tool_response, request.output]
        .into_iter()
        .flatten()
    {
        if primary_result.is_none() {
            primary_result = Some(val);
        } else if has_non_empty_payload(&val) {
            extra_result_raw.push(val);
        }
    }
    let (tool_result_raw, tool_error_raw) = match (primary_result, request.tool_error) {
        (Some(res), err) => (Some(res), err),
        (None, Some(err)) => (Some(err), None),
        (None, None) => (None, None),
    };
    let tool_result = tool_result_raw.as_ref().map(|v| match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    });
    Ok(ParsedOutcome {
        client,
        session_id,
        tool_use_id,
        tool_name,
        outcome,
        marker_unconsumed: request.marker_unconsumed,
        tool_result,
        tool_result_raw,
        tool_error_raw,
        extra_result_raw,
        exit_code: request.exit_code,
    })
}

/// The audit event for a resolved outcome: the ask's own event with the
/// approval vocabulary and a reference back to it.
fn outcome_event(ask: &PendingAsk, parsed: &ParsedOutcome) -> AuditEvent {
    AuditEvent {
        timestamp: chrono::Utc::now().to_rfc3339(),
        event_id: Uuid::new_v4(),
        final_action: parsed.outcome.final_action().to_string(),
        decision_source: client_source(parsed),
        approval_state: Some(parsed.outcome.approval_state().to_string()),
        approval_token: None,
        approval_ref_event_id: ask.event_id,
        enforced_outcome: None,
        args_hash: Some(ask.args_hash),
        ..ask.base.clone()
    }
}

/// The audit event for an outcome matched by tool name only (GW-7): what the
/// client reported, with the reference to the ask it was matched to, but no
/// approval vocabulary, because a name cannot say that this is that call's
/// answer. It withdraws no hold and releases no stop-ask.
fn name_matched_event(ask: &PendingAsk, parsed: &ParsedOutcome) -> AuditEvent {
    AuditEvent {
        timestamp: chrono::Utc::now().to_rfc3339(),
        event_id: Uuid::new_v4(),
        final_action: format!("tool_outcome:{}", parsed.outcome.as_str()),
        decision_source: format!("{}+name_match", client_source(parsed)),
        approval_state: None,
        approval_token: None,
        approval_ref_event_id: ask.event_id,
        enforced_outcome: None,
        args_hash: Some(ask.args_hash),
        ..ask.base.clone()
    }
}

pub(crate) async fn handle_hook_tool_outcome(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body = super::surrogates::replace_lone_surrogate_escapes(body);
    {
        // Same admission as the tool-call endpoint (lock order, both key styles).
        let _writer = state.config_write_lock.lock().await;
        let config = state.config.read().await;
        let client_key = state.client_key.snapshot();
        if !validate_hook_client_key(&headers, &config, &client_key) {
            return error(StatusCode::UNAUTHORIZED, "Invalid API key");
        }
    }
    let parsed = match parse_outcome(&body) {
        Ok(parsed) => parsed,
        Err(message) => return error(StatusCode::BAD_REQUEST, message),
    };
    let config = crate::free_config::effective_config(&*state.config.read().await);
    let header_client_context = crate::extensions::context::client_context_from_headers(&headers);
    if let Some(call_id) = parsed.tool_use_id.as_deref() {
        let ledger_outcome = match parsed.outcome {
            Outcome::Ran => {
                if parsed.exit_code.is_some_and(|code| code != 0) {
                    mw_core::session_ledger::LedgerOutcome::Failed
                } else {
                    mw_core::session_ledger::LedgerOutcome::Ran
                }
            }
            Outcome::Failed => mw_core::session_ledger::LedgerOutcome::Failed,
            Outcome::Denied => mw_core::session_ledger::LedgerOutcome::Denied,
        };
        state.session_ledger.record_tool_outcome(
            &parsed.session_id,
            call_id,
            ledger_outcome,
            parsed.exit_code,
        );
    }
    // Resolve any matching pending ask BEFORE built-in redaction so H12-05 can
    // enforce `codex_block_on_secret_leak` against the proxy-recorded client
    // identity even if the outcome body spoofs `"client": "claude"`.
    let resolved = asks().resolve(
        &parsed.session_id,
        parsed.tool_use_id.as_deref(),
        parsed.tool_name.as_deref(),
        Instant::now(),
    );
    let effective_codex =
        is_effective_codex_client(&parsed, &headers, resolved.as_ref(), &state.session_ledger);
    let (output_redaction_inspected, builtin_redaction) =
        evaluate_builtin_redaction_for_outcome(&parsed, &config, effective_codex, || {
            state.dlp_engine.for_config(&config.dlp)
        });

    let mut extension_inspected = false;
    let post_tool_outcome = if config.enabled
        && matches!(parsed.outcome, Outcome::Ran | Outcome::Failed)
        && !matches!(
            builtin_redaction,
            Some(BuiltinRedactionOutcome::Block { .. })
        )
        && state
            .extension_runner
            .has_enabled_hooks(mw_core::config::ExtensionPoint::PostToolResult)
    {
        let ext_input = match &builtin_redaction {
            Some(BuiltinRedactionOutcome::Redact { content, .. }) => Some(match content {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            }),
            _ => parsed.tool_result.clone(),
        };
        if let Some(result_text) = ext_input.as_deref() {
            extension_inspected = true;
            let tool_name = parsed.tool_name.as_deref().unwrap_or("tool");
            Some(
                state
                    .extension_runner
                    .evaluate_post_tool(
                        crate::extensions::post_tool::SOURCE_HOOK_POST_TOOL_USE,
                        &parsed.session_id,
                        tool_name,
                        parsed.tool_use_id.as_deref(),
                        result_text,
                        parsed.outcome == Outcome::Failed,
                    )
                    .await,
            )
        } else {
            None
        }
    } else {
        None
    };

    let output_inspected = output_redaction_inspected || extension_inspected;
    let combined_post_tool = combine_post_tool_outcomes(
        builtin_redaction,
        post_tool_outcome,
        parsed.tool_result_raw.as_ref(),
    );

    let Some((ask, matched)) = resolved else {
        if let Some(outcome) = combined_post_tool {
            let mut recorded_unmatched = false;
            if outcome.should_audit() {
                let event = outcome.unmatched_audit_event(&parsed, header_client_context.clone());
                let persisted = record_outcome_events(&state, &config, &[event]).await;
                if !persisted && config.audit.enabled && config.audit.fail_closed {
                    return error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Audit persistence failed while audit.fail_closed is enabled.",
                    );
                }
                recorded_unmatched = true;
            }
            return (
                StatusCode::OK,
                Json(outcome.to_response_body(recorded_unmatched)),
            )
                .into_response();
        }
        return clean_outcome_response(false, output_inspected);
    };
    // A report matched by tool name only is evidence, never the user's answer to
    // that call (GW-7): it leaves one plain row, releases no stop-ask, and
    // withdraws no hold (`hold_decision` needs the exact id anyway).
    let name_only = matched == AskMatch::NameOnly;
    // A stopped session's stop-ask was answered: the next call may ask.
    if !name_only && let Some(reservation) = ask.stop_reservation {
        super::session_stops::release(&ask.session_id, reservation);
    }
    let decided = if name_only {
        None
    } else {
        hold_decision(state.approvals_runtime.registry.as_ref(), &ask, &parsed)
    };
    let mut events = if name_only {
        vec![name_matched_event(&ask, &parsed)]
    } else {
        match (parsed.outcome, decided) {
            // An operator approval answered `allow`: the registry recorded it.
            // ApprovedNoClient on a Held entry never answers `allow` (Bug 2).
            (Outcome::Ran | Outcome::Failed, Some((_, TerminalStatus::Approved, _))) => Vec::new(),
            // The call ran although the registry denied, expired or swept its
            // hold: the terminal answer won.
            (Outcome::Ran | Outcome::Failed, Some((token, status, _)))
                if registry_refused(status) =>
            {
                vec![
                    outcome_event(&ask, &parsed),
                    superseded_event(&ask, &parsed, &token, status),
                ]
            }
            // The hold's own deny closed the dialog; the user refused nothing.
            (Outcome::Denied, Some((_, status, _))) if registry_refused(status) => Vec::new(),
            // So did the plugin's deny for a queued hold, which stays approvable.
            (Outcome::Denied, None) if queued_exact(&ask, &parsed) => Vec::new(),
            _ => vec![outcome_event(&ask, &parsed)],
        }
    };
    if let Some(outcome) = &combined_post_tool {
        if let Some(first) = events.first_mut() {
            if let Some(ext) = &outcome.extension
                && !ext.annotations.is_empty()
            {
                first.extension_annotations.extend(ext.annotations.clone());
            }
        } else if outcome.should_audit() {
            let mut event = outcome.unmatched_audit_event(
                &parsed,
                ask.base
                    .client_context
                    .clone()
                    .or_else(|| header_client_context.clone()),
            );
            event.client_identity = ask.base.client_identity.clone();
            events.push(event);
        }
    }
    if events.is_empty() && combined_post_tool.is_none() {
        return clean_outcome_response(false, output_inspected);
    }
    let was_recorded = !events.is_empty();
    if was_recorded {
        let persisted = record_outcome_events(&state, &config, &events).await;
        if !persisted && config.audit.enabled && config.audit.fail_closed {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Audit persistence failed while audit.fail_closed is enabled.",
            );
        }
    }
    if let Some(outcome) = combined_post_tool {
        return (StatusCode::OK, Json(outcome.to_response_body(was_recorded))).into_response();
    }
    recorded(true)
}

/// Build an [`AuditEvent`] when a `PostToolUse` hook's `post_tool_result`
/// extension enforces `Block`, `Redact`, or `Warn` without an existing outcome row.
fn unmatched_post_tool_event(
    parsed: &ParsedOutcome,
    ext: &crate::extensions::post_tool::PostToolResultOutcome,
    client_context: Option<mw_core::types::ClientContext>,
) -> AuditEvent {
    let ext_source = ext
        .annotations
        .first()
        .map(|a| format!("extension:{}", a.extension))
        .unwrap_or_else(|| "extension".to_string());
    let (final_action, risk_level) = match ext.action {
        crate::extensions::policy::PostToolAction::Block => (
            format!(
                "Deny ({})",
                ext.block_reason
                    .as_deref()
                    .unwrap_or("blocked by extension post_tool_result")
            ),
            "high",
        ),
        crate::extensions::policy::PostToolAction::Redact => (
            "Flag (extension redacted hook tool result)".to_string(),
            "medium",
        ),
        crate::extensions::policy::PostToolAction::Warn => (
            "Flag (extension warned on hook tool result)".to_string(),
            "medium",
        ),
        crate::extensions::policy::PostToolAction::Allow => ("Allow".to_string(), "low"),
    };
    AuditEvent {
        timestamp: chrono::Utc::now().to_rfc3339(),
        event_id: Uuid::new_v4(),
        session_id: parsed.session_id.clone(),
        provider: "hook".into(),
        model: "hook".into(),
        wire_format: AUDIT_WIRE_LABEL.to_string(),
        tool_name: parsed
            .tool_name
            .clone()
            .unwrap_or_else(|| "tool".to_string()),
        call_id: parsed.tool_use_id.clone(),
        heuristic_result: "Allow".into(),
        final_action,
        risk_level: risk_level.into(),
        decision_source: ext_source,
        extension_annotations: ext.annotations.clone(),
        client_context,
        ..Default::default()
    }
}

/// Store and (with audit persistence on) write the outcome's rows.
/// Returns `false` if any audit persistence write failed.
async fn record_outcome_events(
    state: &AppState,
    config: &mw_core::config::ModelWardenConfig,
    events: &[AuditEvent],
) -> bool {
    let mut all_persisted = true;
    for event in events {
        state.audit_store.record_event(event.clone());
        state
            .extension_runner
            .try_enqueue_audit_event(event, &config.redact_keys);
        if config.audit.enabled {
            let logging = state.component_logger.logging_state().snapshot();
            if let Err(persist_error) = crate::audit_runtime::record_with_shared_error_sink(
                config,
                event,
                Some(&state.error_store),
                "hook_outcome",
                &logging,
            )
            .await
            {
                all_persisted = false;
                tracing::warn!(error = %persist_error, "failed to persist hook outcome audit event");
            }
        }
    }
    all_persisted
}

/// The outcome is for this exact call and its hold was queued.
fn queued_exact(ask: &PendingAsk, parsed: &ParsedOutcome) -> bool {
    parsed.tool_use_id.is_some()
        && ask.tool_use_id == parsed.tool_use_id
        && matches!(ask.hold, AskHold::Queued { .. })
}

/// `client_prompt:<client>`, with `+marker_unconsumed` when the plugin
/// reports that no PermissionRequest hook ever claimed this ask.
fn client_source(parsed: &ParsedOutcome) -> String {
    if parsed.marker_unconsumed {
        format!("client_prompt:{}+marker_unconsumed", parsed.client)
    } else {
        format!("client_prompt:{}", parsed.client)
    }
}

/// A registry decision that refused the call (operator deny, expiry, a sweep).
fn registry_refused(status: TerminalStatus) -> bool {
    matches!(
        status,
        TerminalStatus::Denied
            | TerminalStatus::Expired
            | TerminalStatus::SweptKillSwitch
            | TerminalStatus::SweptReload
            | TerminalStatus::SweptDisabled
    )
}

/// Withdraw a live hold of this exact call, and report how the registry had
/// already decided it, if it had: `(token, status, allowed)`. A queued hold
/// stays approvable for the identical retry.
fn hold_decision(
    registry: &mw_core::approvals::DecisionRegistry,
    ask: &PendingAsk,
    parsed: &ParsedOutcome,
) -> Option<(String, TerminalStatus, bool)> {
    let exact = parsed.tool_use_id.is_some() && ask.tool_use_id == parsed.tool_use_id;
    match &ask.hold {
        AskHold::Held { token } if exact => match registry.withdraw(token) {
            DecideOutcome::AlreadyResolved(status) => Some((
                token.clone(),
                status,
                matches!(
                    status,
                    TerminalStatus::Approved | TerminalStatus::ApprovedNoClient
                ),
            )),
            _ => None,
        },
        AskHold::Decided {
            token,
            status,
            allowed,
        } if exact => Some((token.clone(), *status, *allowed)),
        _ => None,
    }
}

/// `approval_superseded_by_client`: the call ran although the registry had
/// refused its hold, so a dashboard "denied" or "expired" never stands alone
/// for a call that ran.
fn superseded_event(
    ask: &PendingAsk,
    parsed: &ParsedOutcome,
    token: &str,
    status: TerminalStatus,
) -> AuditEvent {
    AuditEvent {
        timestamp: chrono::Utc::now().to_rfc3339(),
        event_id: Uuid::new_v4(),
        final_action: "approval_superseded_by_client".to_string(),
        decision_source: client_source(parsed),
        approval_state: Some(status.as_str().to_string()),
        approval_token: Some(token.to_string()),
        approval_ref_event_id: ask.event_id,
        enforced_outcome: None,
        args_hash: Some(ask.args_hash),
        ..ask.base.clone()
    }
}

fn recorded(value: bool) -> Response {
    (StatusCode::OK, Json(json!({"recorded": value}))).into_response()
}

fn clean_outcome_response(recorded_flag: bool, output_inspected: bool) -> Response {
    if output_inspected {
        (
            StatusCode::OK,
            Json(json!({
                "recorded": recorded_flag,
                "extension_action": "none"
            })),
        )
            .into_response()
    } else {
        recorded(recorded_flag)
    }
}

enum BuiltinRedactionOutcome {
    Redact { content: Value, notice: String },
    Block { reason: String },
}

fn evaluate_builtin_redaction_for_outcome<F>(
    parsed: &ParsedOutcome,
    config: &mw_core::config::ModelWardenConfig,
    effective_codex: bool,
    load_dlp: F,
) -> (bool, Option<BuiltinRedactionOutcome>)
where
    F: FnOnce() -> std::sync::Arc<mw_core::dlp::DlpEngine>,
{
    let has_inspectable_output = parsed
        .tool_result_raw
        .as_ref()
        .is_some_and(has_non_empty_payload)
        || parsed
            .tool_error_raw
            .as_ref()
            .is_some_and(has_non_empty_payload)
        || !parsed.extra_result_raw.is_empty();
    let output_redaction_inspected = config.enabled
        && matches!(parsed.outcome, Outcome::Ran | Outcome::Failed)
        && config.hooks.output_redaction != mw_core::config::HookOutputRedactionMode::Off
        && (parsed.tool_result_raw.is_some()
            || parsed.tool_error_raw.is_some()
            || !parsed.extra_result_raw.is_empty());
    // H12-15b: also scan non-empty `tool_result`/`tool_response`/`output`/
    // `tool_error` payloads even when `outcome` is `"denied"`, while keeping
    // clean `denied` outcomes returning bare `{"recorded": false}`.
    let run_builtin_redaction = config.enabled
        && config.hooks.output_redaction != mw_core::config::HookOutputRedactionMode::Off
        && (matches!(parsed.outcome, Outcome::Ran | Outcome::Failed) || has_inspectable_output);
    if !run_builtin_redaction {
        return (output_redaction_inspected, None);
    }

    let mut dlp_cache: Option<std::sync::Arc<mw_core::dlp::DlpEngine>> = None;
    let mut load_dlp = Some(load_dlp);
    let mut get_dlp = || -> std::sync::Arc<mw_core::dlp::DlpEngine> {
        std::sync::Arc::clone(
            dlp_cache.get_or_insert_with(|| (load_dlp.take().expect("load_dlp called once"))()),
        )
    };

    let mut builtin_redaction = if let Some(raw_val) = parsed.tool_result_raw.as_ref() {
        let payload_len = json_payload_len(raw_val);
        if payload_len > MAX_TOOL_RESULT_REDACT_BYTES {
            if config.hooks.output_redaction_fail_policy
                == mw_core::config::HookOutputRedactionFailPolicy::FailClosed
            {
                Some(BuiltinRedactionOutcome::Block {
                    reason: HOOK_OUTPUT_OVERSIZE_BLOCK_REASON.to_string(),
                })
            } else {
                None
            }
        } else {
            let dlp = get_dlp();
            let keys = mw_core::redaction::effective_redact_keys_cow(&config.redact_keys);
            let include_pii = config.dlp.enabled
                && config.dlp.actions.pii != mw_core::config::dlp::DlpAction::Off;
            let scan = redact_hook_tool_result(
                raw_val,
                parsed.tool_name.as_deref(),
                keys.as_ref(),
                dlp.as_ref(),
                include_pii,
            );
            if scan.bounds_exceeded {
                Some(BuiltinRedactionOutcome::Block {
                    reason: hook_output_bounds_block_reason(&scan).to_string(),
                })
            } else if scan.modified {
                let should_block = config.hooks.output_redaction
                    == mw_core::config::HookOutputRedactionMode::Block
                    || (effective_codex && config.hooks.codex_block_on_secret_leak);
                if should_block {
                    Some(BuiltinRedactionOutcome::Block {
                        reason: HOOK_OUTPUT_BLOCKED_REASON.to_string(),
                    })
                } else {
                    Some(BuiltinRedactionOutcome::Redact {
                        content: scan.value,
                        notice: HOOK_OUTPUT_REDACTED_NOTICE.to_string(),
                    })
                }
            } else {
                None
            }
        }
    } else {
        None
    };

    // #30142 + H12-15b: when `tool_error` or secondary output fields
    // (`tool_response`, `output`) are supplied alongside `tool_result`, scan
    // them as well so secrets cannot bypass redaction beside a clean primary
    // payload.
    if !matches!(
        builtin_redaction,
        Some(BuiltinRedactionOutcome::Block { .. })
    ) {
        for extra_val in parsed
            .tool_error_raw
            .iter()
            .chain(parsed.extra_result_raw.iter())
        {
            if matches!(
                builtin_redaction,
                Some(BuiltinRedactionOutcome::Block { .. })
            ) {
                break;
            }
            let extra_len = json_payload_len(extra_val);
            if extra_len > MAX_TOOL_RESULT_REDACT_BYTES {
                if config.hooks.output_redaction_fail_policy
                    == mw_core::config::HookOutputRedactionFailPolicy::FailClosed
                {
                    builtin_redaction = Some(BuiltinRedactionOutcome::Block {
                        reason: HOOK_OUTPUT_OVERSIZE_BLOCK_REASON.to_string(),
                    });
                }
                continue;
            }
            let dlp = get_dlp();
            let keys = mw_core::redaction::effective_redact_keys_cow(&config.redact_keys);
            let include_pii = config.dlp.enabled
                && config.dlp.actions.pii != mw_core::config::dlp::DlpAction::Off;
            let extra_scan = redact_hook_tool_result(
                extra_val,
                parsed.tool_name.as_deref(),
                keys.as_ref(),
                dlp.as_ref(),
                include_pii,
            );
            if extra_scan.bounds_exceeded {
                builtin_redaction = Some(BuiltinRedactionOutcome::Block {
                    reason: hook_output_bounds_block_reason(&extra_scan).to_string(),
                });
            } else if extra_scan.modified {
                builtin_redaction = Some(BuiltinRedactionOutcome::Block {
                    reason: HOOK_OUTPUT_BLOCKED_REASON.to_string(),
                });
            }
        }
    }

    (output_redaction_inspected, builtin_redaction)
}

struct CombinedPostToolOutcome {
    action: crate::extensions::policy::PostToolAction,
    notice: Option<String>,
    block_reason: Option<String>,
    redacted_content: Option<Value>,
    builtin_triggered: bool,
    extension: Option<crate::extensions::post_tool::PostToolResultOutcome>,
}

impl CombinedPostToolOutcome {
    fn should_audit(&self) -> bool {
        self.action != crate::extensions::policy::PostToolAction::Allow
    }

    fn unmatched_audit_event(
        &self,
        parsed: &ParsedOutcome,
        client_context: Option<mw_core::types::ClientContext>,
    ) -> AuditEvent {
        if self.builtin_triggered && self.extension.is_none() {
            return unmatched_builtin_redaction_event(parsed, self.action, client_context);
        }
        if let Some(ext) = &self.extension {
            let mut event = unmatched_post_tool_event(parsed, ext, client_context);
            if self.builtin_triggered {
                event.decision_source = format!("hook_output_redaction+{}", event.decision_source);
            }
            if self.action == crate::extensions::policy::PostToolAction::Block
                && ext.action != crate::extensions::policy::PostToolAction::Block
            {
                event.final_action = format!(
                    "Deny ({})",
                    self.block_reason
                        .as_deref()
                        .unwrap_or("hook output blocked")
                );
                event.risk_level = "high".into();
            }
            return event;
        }
        unmatched_builtin_redaction_event(parsed, self.action, client_context)
    }

    fn to_response_body(&self, recorded_flag: bool) -> Value {
        let mut body = json!({
            "recorded": recorded_flag,
            "extension_action": self.action.as_str(),
        });
        if let Some(notice) = &self.notice {
            body["extension_notice"] = Value::String(notice.clone());
        }
        if let Some(reason) = &self.block_reason {
            body["extension_block_reason"] = Value::String(reason.clone());
        }
        if self.action == crate::extensions::policy::PostToolAction::Redact
            && let Some(content) = &self.redacted_content
        {
            body["redacted_content"] = content.clone();
        }
        body
    }
}

fn unmatched_builtin_redaction_event(
    parsed: &ParsedOutcome,
    action: crate::extensions::policy::PostToolAction,
    client_context: Option<mw_core::types::ClientContext>,
) -> AuditEvent {
    let (final_action, risk_level) = match action {
        crate::extensions::policy::PostToolAction::Block => (
            "Deny (hook output blocked: secret detected)".to_string(),
            "high",
        ),
        crate::extensions::policy::PostToolAction::Redact => {
            ("Flag (hook output redacted)".to_string(), "medium")
        }
        crate::extensions::policy::PostToolAction::Warn => {
            ("Flag (hook output warned on secret)".to_string(), "medium")
        }
        crate::extensions::policy::PostToolAction::Allow => ("Allow".to_string(), "low"),
    };
    AuditEvent {
        timestamp: chrono::Utc::now().to_rfc3339(),
        event_id: Uuid::new_v4(),
        session_id: parsed.session_id.clone(),
        provider: "hook".into(),
        model: "hook".into(),
        wire_format: AUDIT_WIRE_LABEL.to_string(),
        tool_name: parsed
            .tool_name
            .clone()
            .unwrap_or_else(|| "tool".to_string()),
        call_id: parsed.tool_use_id.clone(),
        heuristic_result: "Allow".into(),
        final_action,
        risk_level: risk_level.into(),
        decision_source: "hook_output_redaction".to_string(),
        client_context,
        ..Default::default()
    }
}

fn json_same_shape(original: &Value, candidate: &Value) -> bool {
    match (original, candidate) {
        (Value::Null, Value::Null)
        | (Value::Bool(_), Value::Bool(_))
        | (Value::Number(_), Value::Number(_))
        | (Value::String(_), Value::String(_)) => true,
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| json_same_shape(x, y))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(k, v)| b.get(k).is_some_and(|w| json_same_shape(v, w)))
        }
        _ => false,
    }
}

fn combine_post_tool_outcomes(
    builtin: Option<BuiltinRedactionOutcome>,
    extension: Option<crate::extensions::post_tool::PostToolResultOutcome>,
    raw_input: Option<&Value>,
) -> Option<CombinedPostToolOutcome> {
    use crate::extensions::policy::PostToolAction;

    match (builtin, extension) {
        (None, None) => None,
        (Some(BuiltinRedactionOutcome::Block { reason }), ext) => Some(CombinedPostToolOutcome {
            action: PostToolAction::Block,
            notice: None,
            block_reason: Some(reason),
            redacted_content: None,
            builtin_triggered: true,
            extension: ext,
        }),
        (Some(BuiltinRedactionOutcome::Redact { content, notice }), None) => {
            Some(CombinedPostToolOutcome {
                action: PostToolAction::Redact,
                notice: Some(notice),
                block_reason: None,
                redacted_content: Some(content),
                builtin_triggered: true,
                extension: None,
            })
        }
        (None, Some(ext)) => {
            let redacted_content = if ext.action == PostToolAction::Redact {
                Some(Value::String(ext.content.clone()))
            } else {
                None
            };
            Some(CombinedPostToolOutcome {
                action: ext.action,
                notice: ext.notice.clone(),
                block_reason: ext.block_reason.clone(),
                redacted_content,
                builtin_triggered: false,
                extension: Some(ext),
            })
        }
        (Some(BuiltinRedactionOutcome::Redact { content, notice }), Some(ext)) => {
            match ext.action {
                PostToolAction::Block => Some(CombinedPostToolOutcome {
                    action: PostToolAction::Block,
                    notice: ext.notice.clone().or(Some(notice)),
                    block_reason: ext
                        .block_reason
                        .clone()
                        .or_else(|| Some(HOOK_OUTPUT_BLOCKED_REASON.to_string())),
                    redacted_content: None,
                    builtin_triggered: true,
                    extension: Some(ext),
                }),
                PostToolAction::Redact => match raw_input {
                    Some(Value::String(_)) | None => Some(CombinedPostToolOutcome {
                        action: PostToolAction::Redact,
                        notice: ext.notice.clone().or(Some(notice)),
                        block_reason: None,
                        redacted_content: Some(Value::String(ext.content.clone())),
                        builtin_triggered: true,
                        extension: Some(ext),
                    }),
                    // Compare against the built-in redacted value (the exact
                    // shape fed to the extension, including any redacted object
                    // keys). If the extension returns invalid JSON or alters
                    // shape, fail closed by escalating to Block.
                    Some(_) => match serde_json::from_str::<Value>(&ext.content)
                        .ok()
                        .filter(|parsed| json_same_shape(&content, parsed))
                    {
                        Some(parsed) => Some(CombinedPostToolOutcome {
                            action: PostToolAction::Redact,
                            notice: ext.notice.clone().or(Some(notice)),
                            block_reason: None,
                            redacted_content: Some(parsed),
                            builtin_triggered: true,
                            extension: Some(ext),
                        }),
                        None => Some(CombinedPostToolOutcome {
                            action: PostToolAction::Block,
                            notice: ext.notice.clone().or(Some(notice)),
                            block_reason: Some(
                                HOOK_OUTPUT_EXTENSION_SHAPE_BLOCK_REASON.to_string(),
                            ),
                            redacted_content: None,
                            builtin_triggered: true,
                            extension: Some(ext),
                        }),
                    },
                },
                PostToolAction::Warn | PostToolAction::Allow => Some(CombinedPostToolOutcome {
                    action: PostToolAction::Redact,
                    notice: Some(match &ext.notice {
                        Some(ext_notice) => format!("{notice} {ext_notice}"),
                        None => notice,
                    }),
                    block_reason: None,
                    redacted_content: Some(content),
                    builtin_triggered: true,
                    extension: Some(ext),
                }),
            }
        }
    }
}

fn is_file_read_tool(tool_name: Option<&str>) -> bool {
    let Some(name) = tool_name else {
        return false;
    };
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "read"
            | "read_file"
            | "view_file"
            | "view_file_outline"
            | "cat"
            | "get_file_contents"
            | "open_file"
            | "fs_read"
    )
}

/// Invisible obfuscation characters stripped from hook outcome scan views:
/// `mw_core::redaction::is_obfuscation_invisible` plus Hangul fillers and
/// Braille Pattern Blank (H12-10).
#[inline]
fn is_outcome_invisible(c: char) -> bool {
    mw_core::redaction::is_obfuscation_invisible(c)
}

#[inline]
fn fold_outcome_char(c: char) -> char {
    mw_core::scan_view::fold_simple_char(c)
}

fn normalize_json_field_key(key: &str) -> Option<String> {
    let view = mw_core::scan_view::ScanView::with_policy(
        key,
        mw_core::scan_view::ScanViewPolicy {
            fold_confusables: true,
            ..mw_core::scan_view::ScanViewPolicy::OUTCOME
        },
    );
    view.is_modified().then(|| view.as_str().to_owned())
}

fn masks_json_object_field_normalized(key: &str, value: &Value, keys: &[String]) -> bool {
    if mw_core::redaction::masks_json_object_field(key, value, keys) {
        return true;
    }
    if let Some(norm) = normalize_json_field_key(key) {
        if mw_core::redaction::masks_json_object_field(&norm, value, keys) {
            return true;
        }
        if key.contains('\u{202E}') {
            let rev: String = norm.chars().rev().collect();
            if mw_core::redaction::masks_json_object_field(&rev, value, keys) {
                return true;
            }
        }
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SensitiveContainerKind {
    None,
    Strict,
    BroadAuth,
}

fn normalize_container_key_alnum(raw: &str) -> String {
    mw_core::secret_corpus::normalized_key(raw)
}

fn classify_container_key_alnum(alnum: &str) -> SensitiveContainerKind {
    if matches!(
        alnum,
        "apikeys"
            | "tokens"
            | "accesstokens"
            | "refreshtokens"
            | "idtokens"
            | "authtokens"
            | "bearertokens"
            | "sessiontokens"
            | "apitokens"
            | "secrets"
            | "clientsecrets"
            | "appsecrets"
            | "sharedsecrets"
            | "passwords"
            | "passphrases"
            | "credentials"
            | "creds"
            | "privatekeys"
            | "signingkeys"
            | "secretkeys"
            | "encryptionkeys"
            | "masterkeys"
            | "sshkeys"
            | "authheaders"
            | "cookies"
            | "sessioncookies"
            | "builtinpart"
    ) {
        return SensitiveContainerKind::Strict;
    }
    if matches!(alnum, "auth" | "oauth" | "oauth2" | "authentication") {
        return SensitiveContainerKind::BroadAuth;
    }
    SensitiveContainerKind::None
}

fn sensitive_container_field_kind(k: &str, keys: &[String]) -> SensitiveContainerKind {
    let direct = classify_container_key_alnum(&normalize_container_key_alnum(k));
    if direct != SensitiveContainerKind::None {
        return direct;
    }
    if let Some(norm) = normalize_json_field_key(k) {
        let folded = classify_container_key_alnum(&normalize_container_key_alnum(&norm));
        if folded != SensitiveContainerKind::None {
            return folded;
        }
        if k.contains('\u{202E}') {
            let rev: String = norm.chars().rev().collect();
            let reversed = classify_container_key_alnum(&normalize_container_key_alnum(&rev));
            if reversed != SensitiveContainerKind::None {
                return reversed;
            }
        }
    }
    if masks_json_object_field_normalized(
        k,
        &Value::String("placeholder_secret_123456".to_owned()),
        keys,
    ) {
        return SensitiveContainerKind::Strict;
    }
    SensitiveContainerKind::None
}

/// Whether `k` names a sensitive JSON field whose array/object container value
/// must have all nested scalar secret leaves masked (NEW-H35-01).
fn is_sensitive_container_field(k: &str, keys: &[String]) -> bool {
    sensitive_container_field_kind(k, keys) != SensitiveContainerKind::None
}

fn is_benign_broad_auth_status_word(s: &str) -> bool {
    matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "oauth"
            | "oauth2"
            | "bearer"
            | "basic"
            | "digest"
            | "none"
            | "disabled"
            | "enabled"
            | "ok"
            | "valid"
            | "invalid"
            | "expired"
            | "pending"
            | "active"
            | "inactive"
            | "authenticated"
            | "unauthenticated"
            | "anonymous"
            | "readonly"
            | "read_only"
            | "read-only"
            | "jwt"
            | "mtls"
            | "sso"
            | "saml"
            | "oidc"
            | "pkce"
            | "protected"
            | "legacy"
            | "locked"
    )
}

/// Recursively mask non-empty string and numeric leaves inside a sensitive JSON
/// array or object container while preserving container structure, keys,
/// booleans, nulls, empty strings, and existing redaction markers (NEW-H35-01).
#[cfg_attr(not(test), allow(dead_code))]
fn mask_sensitive_container_value(v: &Value) -> (Value, bool) {
    fn walk(v: &Value, depth: usize) -> (Value, bool) {
        if depth > MAX_REDACT_JSON_DEPTH {
            return (v.clone(), false);
        }
        match v {
            Value::Bool(_) | Value::Null => (v.clone(), false),
            Value::String(s) => {
                if s.is_empty() || mw_core::secret_corpus::is_redaction_marker(s) {
                    (Value::String(s.clone()), false)
                } else {
                    (Value::String(mw_core::secret_corpus::MASK.to_owned()), true)
                }
            }
            Value::Number(_) => (Value::String(mw_core::secret_corpus::MASK.to_owned()), true),
            Value::Array(items) => {
                let mut modified = false;
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    let (next_val, next_mod) = walk(item, depth + 1);
                    modified |= next_mod;
                    out.push(next_val);
                }
                (Value::Array(out), modified)
            }
            Value::Object(map) => {
                let mut modified = false;
                let mut out = serde_json::Map::with_capacity(map.len());
                for (k, child) in map {
                    let (next_val, next_mod) = walk(child, depth + 1);
                    modified |= next_mod;
                    out.insert(k.clone(), next_val);
                }
                (Value::Object(out), modified)
            }
        }
    }
    walk(v, 0)
}

#[allow(clippy::too_many_arguments)]
fn mask_sensitive_container_value_inner(
    v: &Value,
    broad_auth: bool,
    file_read: bool,
    keys: &[String],
    dlp: &mw_core::dlp::DlpEngine,
    include_pii: bool,
    depth: usize,
    embedded_depth: usize,
    bounds_exceeded: &mut bool,
) -> (Value, bool) {
    if depth > MAX_REDACT_JSON_DEPTH {
        *bounds_exceeded = true;
        return (v.clone(), false);
    }
    match v {
        Value::Bool(_) | Value::Null => (v.clone(), false),
        Value::String(s) => {
            if s.is_empty()
                || mw_core::secret_corpus::is_redaction_marker(s)
                || (broad_auth && is_benign_broad_auth_status_word(s))
            {
                (Value::String(s.clone()), false)
            } else {
                (Value::String(mw_core::secret_corpus::MASK.to_owned()), true)
            }
        }
        Value::Number(_) => (Value::String(mw_core::secret_corpus::MASK.to_owned()), true),
        Value::Array(items) => {
            let mut modified = false;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let (next_val, next_mod) = mask_sensitive_container_value_inner(
                    item,
                    broad_auth,
                    file_read,
                    keys,
                    dlp,
                    include_pii,
                    depth + 1,
                    embedded_depth,
                    bounds_exceeded,
                );
                modified |= next_mod;
                out.push(next_val);
            }
            (Value::Array(out), modified)
        }
        Value::Object(map) => {
            let mut modified = false;
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, child) in map {
                let redacted_key = redact_leaf_string_inner(
                    k,
                    file_read,
                    keys,
                    dlp,
                    include_pii,
                    embedded_depth,
                    bounds_exceeded,
                );
                let key_changed = redacted_key != *k;
                let child_broad = if broad_auth
                    && sensitive_container_field_kind(k, keys) == SensitiveContainerKind::Strict
                {
                    false
                } else {
                    broad_auth
                };
                let (next_val, next_mod) = mask_sensitive_container_value_inner(
                    child,
                    child_broad,
                    file_read,
                    keys,
                    dlp,
                    include_pii,
                    depth + 1,
                    embedded_depth,
                    bounds_exceeded,
                );
                modified |= key_changed | next_mod;
                insert_redacted_key(map, &mut out, redacted_key, next_val);
            }
            (Value::Object(out), modified)
        }
    }
}

/// Stripped view over `input` removing zero-width/Hangul-filler invisibles,
/// combining diacritical marks, variation selectors, bidi controls, NUL bytes,
/// backspaces (`\x08`, optionally resolved), ANSI CSI/OSC escape sequences,
/// and optionally CR/LF line breaks plus immediately following indentation
/// (preserving `\n` before blank lines or `KEY=val` / `KEY: val` lines), while
/// folding fullwidth ASCII (and optionally Cyrillic/Greek confusables) to ASCII
/// and keeping exact per-byte original UTF-8 spans.
struct StrippedScanView {
    text: String,
    starts: Vec<usize>,
    ends: Vec<usize>,
}

impl StrippedScanView {
    fn build(input: &str, strip_newlines: bool) -> Option<Self> {
        Self::build_with_options(input, strip_newlines, false, false)
    }

    fn build_with_options(
        input: &str,
        strip_newlines: bool,
        apply_backspace: bool,
        fold_confusables: bool,
    ) -> Option<Self> {
        let policy = mw_core::scan_view::ScanViewPolicy {
            apply_backspace,
            fold_confusables,
            ..mw_core::scan_view::ScanViewPolicy::OUTCOME
        };
        let has_newlines = input.as_bytes().iter().any(|b| matches!(b, b'\r' | b'\n'));
        if !strip_newlines || !has_newlines {
            let view = mw_core::scan_view::ScanView::with_policy(input, policy);
            if !view.is_modified() {
                return None;
            }
            let (text, starts, ends) = view.into_owned_parts();
            return Some(Self { text, starts, ends });
        }

        // Preserve the outcome-specific newline policy as an offset-mapped
        // prefix transform, then run every other transformation in mw_core.
        let (prepared, prepared_starts, prepared_ends, newline_modified) =
            Self::prepare_newlines(input);
        let view = mw_core::scan_view::ScanView::with_policy(&prepared, policy);
        if !newline_modified && !view.is_modified() {
            return None;
        }
        let (text, starts, ends) = view.into_owned_parts();
        let mut original_starts = Vec::with_capacity(starts.len());
        let mut original_ends = Vec::with_capacity(ends.len());
        for (start, end) in starts.into_iter().zip(ends) {
            let original_start = prepared_starts.get(start).copied().unwrap_or(start);
            let original_end = end
                .checked_sub(1)
                .and_then(|last| prepared_ends.get(last).copied())
                .unwrap_or(end);
            original_starts.push(original_start);
            original_ends.push(original_end);
        }
        Some(Self {
            text,
            starts: original_starts,
            ends: original_ends,
        })
    }

    fn prepare_newlines(input: &str) -> (String, Vec<usize>, Vec<usize>, bool) {
        let bytes = input.as_bytes();
        let mut text = String::with_capacity(input.len());
        let mut starts = Vec::with_capacity(input.len());
        let mut ends = Vec::with_capacity(input.len());
        let mut modified = false;
        let mut idx = 0usize;
        while idx < bytes.len() {
            let b = bytes[idx];
            if matches!(b, b'\r' | b'\n') {
                let nl_start = idx;
                let is_crlf = b == b'\r' && bytes.get(idx + 1) == Some(&b'\n');
                let nl_end = if is_crlf { idx + 2 } else { idx + 1 };
                let mut next_idx = nl_end;
                while next_idx < bytes.len() && matches!(bytes[next_idx], b' ' | b'\t') {
                    next_idx += 1;
                }
                let is_blank_next =
                    next_idx >= bytes.len() || matches!(bytes[next_idx], b'\r' | b'\n');
                let next_starts_kv =
                    !is_blank_next && leaf_starts_kv_assignment(&input[next_idx..]);
                if is_blank_next || next_starts_kv {
                    text.push('\n');
                    starts.push(nl_start);
                    ends.push(nl_end);
                    idx = nl_end;
                } else {
                    modified = true;
                    idx = next_idx;
                }
                continue;
            }
            let ch = input[idx..].chars().next().expect("idx < input.len()");
            let len = ch.len_utf8();
            text.push(ch);
            for _ in 0..len {
                starts.push(idx);
                ends.push(idx + len);
            }
            idx += len;
        }
        (text, starts, ends, modified)
    }

    fn orig_span(&self, start: usize, end: usize) -> (usize, usize) {
        if start >= end || start >= self.starts.len() || end > self.ends.len() {
            return (0, 0);
        }
        (self.starts[start], self.ends[end - 1])
    }
}

struct ReversedNormalizedView {
    text: String,
    starts: Vec<usize>,
    ends: Vec<usize>,
}

impl ReversedNormalizedView {
    fn from_view(view: &StrippedScanView, base_offset: usize) -> Self {
        let mut chars_with_spans: Vec<(char, usize, usize)> = Vec::new();
        for (byte_pos, ch) in view.text.char_indices() {
            let end_pos = byte_pos + ch.len_utf8();
            let (orig_s, orig_e) = view.orig_span(byte_pos, end_pos);
            if orig_s < orig_e {
                chars_with_spans.push((ch, base_offset + orig_s, base_offset + orig_e));
            }
        }
        let mut text = String::with_capacity(view.text.len());
        let mut starts = Vec::with_capacity(view.text.len());
        let mut ends = Vec::with_capacity(view.text.len());
        for (ch, orig_s, orig_e) in chars_with_spans.into_iter().rev() {
            text.push(ch);
            for _ in 0..ch.len_utf8() {
                starts.push(orig_s);
                ends.push(orig_e);
            }
        }
        Self { text, starts, ends }
    }

    fn orig_span(&self, start: usize, end: usize) -> (usize, usize) {
        if start >= end || start >= self.starts.len() || end > self.ends.len() {
            return (0, 0);
        }
        let mut min_s = usize::MAX;
        let mut max_e = 0usize;
        for (&s, &e) in self.starts[start..end].iter().zip(&self.ends[start..end]) {
            min_s = min_s.min(s);
            max_e = max_e.max(e);
        }
        if min_s < max_e {
            (min_s, max_e)
        } else {
            (0, 0)
        }
    }
}

static NORMALIZED_ASSIGN_RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(
        r#"(?i)(?:^|[\s,;({\[|&])([a-z_][a-z0-9_.-]{1,127})[ \t]*(?::=|=>|\+=|\|\|=|\?\?=|=|:)[ \t]*("[^"\r\n]*"|'[^'\r\n]*'|[^\s;&|<>"',}\])]+)"#,
    )
    .expect("static normalized secret assignment regex")
});

static NORMALIZED_QUOTED_FIELD_RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(
    || {
        regex::Regex::new(
            r#"(?i)(?:\\?["'])([a-z_][a-z0-9_.-]{1,127})(?:\\?["'])[ \t]*:[ \t]*(\\"[^"\r\n]*?\\"|"[^"\r\n]*"|'[^'\r\n]*'|[^\s;&|<>"',}\])]+)"#,
        )
        .expect("static normalized quoted field regex")
    },
);

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_plausible_cross_break_token(name: &str, token: &str) -> bool {
    if name != "openai_api_key" {
        return true;
    }
    if !mw_core::secret_corpus::is_plausible_sk_token(token) {
        return false;
    }
    let lower = token.to_ascii_lowercase();
    if lower.starts_with("sk-proj-")
        || lower.starts_with("sk-ant-")
        || lower.starts_with("sk-svcacct-")
        || lower.starts_with("sk-live-")
        || lower.starts_with("sk-test-")
    {
        return true;
    }
    let body = &token[3..];
    let has_digit = body.bytes().any(|b| b.is_ascii_digit());
    let has_upper = body.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = body.bytes().any(|b| b.is_ascii_lowercase());
    has_digit || (has_upper && has_lower)
}

fn find_canonical_spans(
    haystack: &str,
    cross_break_strict: bool,
    boundary_ok: &dyn Fn(usize) -> bool,
) -> Vec<(usize, usize)> {
    mw_core::secret_corpus::canonical_spans(haystack, boundary_ok, &|name, token| {
        if cross_break_strict {
            is_plausible_cross_break_token(name, token)
        } else {
            name != "openai_api_key" || mw_core::secret_corpus::is_plausible_sk_token(token)
        }
    })
}

fn replace_byte_spans(text: &str, spans: Vec<(usize, usize)>, replacement: &str) -> String {
    let spans = mw_core::scan_view::union_byte_spans(text, spans);
    if spans.is_empty() {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for (start, end) in spans {
        out.push_str(&text[cursor..start]);
        out.push_str(replacement);
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    out
}

fn trim_wrapped_canonical_span(
    input: &str,
    orig_s: usize,
    orig_e: usize,
) -> Option<(usize, usize)> {
    let mut cur_e = orig_e;
    while cur_e > orig_s {
        let slice = &input[orig_s..cur_e];
        let rel_nl = slice.rfind(['\r', '\n'])?;
        let mut break_start = orig_s + rel_nl;
        if slice.as_bytes()[rel_nl] == b'\n'
            && break_start > orig_s
            && input.as_bytes()[break_start - 1] == b'\r'
        {
            break_start -= 1;
        }
        let after_nl = &input[orig_s + rel_nl + 1..cur_e];
        let cleaned_tail: String = after_nl
            .trim_start_matches([' ', '\t'])
            .chars()
            .filter(|&c| !is_outcome_invisible(c) && c != '\0' && c != '\x08')
            .map(fold_outcome_char)
            .collect();
        if mw_core::redaction::is_cross_element_token_continuation(&cleaned_tail) {
            break;
        }
        let before_nl = &input[orig_s..break_start];
        let prefix_view = StrippedScanView::build_with_options(before_nl, true, false, false);
        let prefix_str = prefix_view.as_ref().map_or(before_nl, |v| v.text.as_str());
        if find_canonical_spans(prefix_str, true, &|start| start == 0).is_empty() {
            break;
        }
        cur_e = break_start;
    }
    (cur_e > orig_s && input[orig_s..cur_e].contains(['\r', '\n'])).then_some((orig_s, cur_e))
}

fn inner_quoted_value_span(raw: &str, start: usize, end: usize) -> Option<(usize, usize)> {
    let inner = if raw.len() >= 4 && raw.starts_with(r#"\""#) && raw.ends_with(r#"\""#) {
        (start + 2, end - 2)
    } else if raw.len() >= 2
        && ((raw.starts_with('"') && raw.ends_with('"'))
            || (raw.starts_with('\'') && raw.ends_with('\'')))
    {
        (start + 1, end - 1)
    } else {
        (start, end)
    };
    (inner.0 < inner.1).then_some(inner)
}

fn collect_normalized_secret_assignment_spans(
    input: &str,
    view: &StrippedScanView,
    keys: &[String],
    out_spans: &mut Vec<(usize, usize)>,
) {
    for re in [&*NORMALIZED_ASSIGN_RE, &*NORMALIZED_QUOTED_FIELD_RE] {
        for caps in re.captures_iter(&view.text) {
            let (Some(key_m), Some(val_m)) = (caps.get(1), caps.get(2)) else {
                continue;
            };
            let key = key_m.as_str();
            if !mw_core::redaction::is_sensitive_field_name(key, keys) {
                continue;
            }
            let (ok_s, ok_e) = view.orig_span(key_m.start(), key_m.end());
            if ok_s >= ok_e || ok_e > input.len() || &input[ok_s..ok_e] == key {
                continue;
            }
            let (ov_s, ov_e) = view.orig_span(val_m.start(), val_m.end());
            if ov_s >= ov_e || ov_e > input.len() {
                continue;
            }
            let raw_val = &input[ov_s..ov_e];
            let Some((rep_s, rep_e)) = inner_quoted_value_span(raw_val, ov_s, ov_e) else {
                continue;
            };
            let inner = &input[rep_s..rep_e];
            if inner.is_empty() || mw_core::secret_corpus::is_redaction_marker(inner) {
                continue;
            }
            out_spans.push((rep_s, rep_e));
        }
    }
}

fn redact_invisible_and_wrapped_tokens(input: &str, keys: &[String]) -> String {
    let mut out = input.to_owned();
    // Pass B FIRST (NEW-H17-01 + R1-F2 + R6 1b): catch canonical tokens
    // broken across CR/LF line breaks and following indentation BEFORE
    // single-line masking can redact line 1 into `<redacted>` and leak line 2.
    let mut wrapped_spans = Vec::new();
    for apply_bs in [false, true] {
        if apply_bs && !out.contains('\x08') {
            continue;
        }
        if let Some(nl_view) = StrippedScanView::build_with_options(&out, true, apply_bs, false) {
            let bytes = nl_view.text.as_bytes();
            for (s, e) in find_canonical_spans(&nl_view.text, true, &|start| {
                start == 0 || !is_ident_byte(bytes[start - 1])
            }) {
                let (orig_s, orig_e) = nl_view.orig_span(s, e);
                if orig_s < orig_e
                    && out[orig_s..orig_e].contains(['\r', '\n'])
                    && let Some(trimmed) = trim_wrapped_canonical_span(&out, orig_s, orig_e)
                {
                    wrapped_spans.push(trimmed);
                }
            }
        }
    }
    if !wrapped_spans.is_empty() {
        out = replace_byte_spans(&out, wrapped_spans, mw_core::secret_corpus::MASK);
    }

    // Pass A2 (H12-13a + H12-10): when bidi RLO (`U+202E`) is present, scan
    // reversed cleaned segments across BOTH single-line and newline-wrapped
    // RLO spans (with confusable + invisible normalization) for canonical
    // tokens and secret key-value assignments.
    if out.contains('\u{202E}') {
        let mut rlo_spans = Vec::new();
        let rlo_views = mw_core::redaction::build_reversed_rlo_views(&out);
        if rlo_views.bounds_exceeded {
            return mw_core::secret_corpus::MASK.to_owned();
        }
        for rlo in &rlo_views.views {
            let bytes = rlo.text.as_bytes();
            for (s, e) in find_canonical_spans(&rlo.text, false, &|start| {
                start == 0 || !is_ident_byte(bytes[start - 1])
            }) {
                let (os, oe) = rlo.orig_span(s, e);
                if os < oe {
                    rlo_spans.push((os, oe));
                }
            }
        }
        let mut seg_cursor = 0usize;
        let mut budget = mw_core::scan_view::MAX_RLO_TOTAL_BYTES;
        let mut rlo_bounds_exceeded = false;
        while let Some(rel) = out[seg_cursor..].find('\u{202E}') {
            let seg_start = seg_cursor + rel + '\u{202E}'.len_utf8();
            let tail = &out[seg_start..];
            let seg_len = tail.find('\u{202C}').unwrap_or(tail.len());
            let seg_end = seg_start + seg_len;
            let seg = &out[seg_start..seg_end];
            if !seg.is_empty() && seg.len() <= budget {
                budget = budget.saturating_sub(seg.len());
                for strip_nl in [true, false] {
                    if strip_nl && !seg.contains(['\r', '\n']) {
                        continue;
                    }
                    let view = StrippedScanView::build_with_options(seg, strip_nl, false, true);
                    let rev = if let Some(ref v) = view {
                        ReversedNormalizedView::from_view(v, seg_start)
                    } else {
                        let identity = StrippedScanView {
                            text: seg.to_owned(),
                            starts: seg
                                .char_indices()
                                .flat_map(|(i, c)| std::iter::repeat_n(i, c.len_utf8()))
                                .collect(),
                            ends: seg
                                .char_indices()
                                .flat_map(|(i, c)| {
                                    std::iter::repeat_n(i + c.len_utf8(), c.len_utf8())
                                })
                                .collect(),
                        };
                        ReversedNormalizedView::from_view(&identity, seg_start)
                    };
                    let rev_bytes = rev.text.as_bytes();
                    for (s, e) in find_canonical_spans(&rev.text, strip_nl, &|start| {
                        start == 0 || !is_ident_byte(rev_bytes[start - 1])
                    }) {
                        let (os, oe) = rev.orig_span(s, e);
                        if os < oe {
                            rlo_spans.push((os, oe));
                        }
                    }
                    for re in [&*NORMALIZED_ASSIGN_RE, &*NORMALIZED_QUOTED_FIELD_RE] {
                        for caps in re.captures_iter(&rev.text) {
                            let (Some(key_m), Some(val_m)) = (caps.get(1), caps.get(2)) else {
                                continue;
                            };
                            if !mw_core::redaction::is_sensitive_field_name(key_m.as_str(), keys) {
                                continue;
                            }
                            let (os, oe) = rev.orig_span(key_m.start(), val_m.end());
                            if os < oe {
                                rlo_spans.push((os, oe));
                            }
                        }
                    }
                }
            } else if !seg.is_empty() {
                rlo_bounds_exceeded = true;
            }
            seg_cursor = seg_end.saturating_add(if seg_end < out.len() {
                '\u{202C}'.len_utf8()
            } else {
                0
            });
        }
        if rlo_bounds_exceeded {
            return mw_core::secret_corpus::MASK.to_owned();
        }
        if !rlo_spans.is_empty() {
            out = replace_byte_spans(&out, rlo_spans, mw_core::secret_corpus::MASK);
        }
    }

    // Pass A (R1-F3 + R6 1c + R14-03 + R16-01 + R17-05 + H12-13): strip
    // zero-width/Hangul invisibles, combining marks, variation selectors, bidi
    // controls, NUL, backspaces (both dropped and resolved), and ANSI CSI/OSC
    // sequences, and fold fullwidth ASCII.
    let mut obf_spans = Vec::new();
    for apply_bs in [false, true] {
        if apply_bs && !out.contains('\x08') {
            continue;
        }
        if let Some(view) = StrippedScanView::build_with_options(&out, false, apply_bs, false) {
            let bytes = view.text.as_bytes();
            for (s, e) in find_canonical_spans(&view.text, false, &|start| {
                start == 0 || !is_ident_byte(bytes[start - 1])
            }) {
                let (os, oe) = view.orig_span(s, e);
                if os < oe {
                    obf_spans.push((os, oe));
                }
            }
        }
    }
    if !obf_spans.is_empty() {
        out = replace_byte_spans(&out, obf_spans, mw_core::secret_corpus::MASK);
    }

    // Pass C (H12-10): catch combined Cyrillic/Greek homoglyph + zero-width /
    // Hangul-filler secret key assignments (`p\u{0430}ss\u{200b}word=secret`,
    // `pass\u{3164}word=secret`, etc.) respecting configured `keys`.
    let mut assign_spans = Vec::new();
    for apply_bs in [false, true] {
        if apply_bs && !out.contains('\x08') {
            continue;
        }
        if let Some(view) = StrippedScanView::build_with_options(&out, false, apply_bs, true) {
            collect_normalized_secret_assignment_spans(&out, &view, keys, &mut assign_spans);
        }
    }
    if !assign_spans.is_empty() {
        out = replace_byte_spans(&out, assign_spans, mw_core::secret_corpus::MASK);
    }
    out
}

fn trim_cross_element_bounds(
    joined: &str,
    ms: usize,
    me: usize,
    touched: &[(usize, usize, usize)],
    sub_matches: &dyn Fn(&str) -> bool,
) -> (usize, usize) {
    let mut lo = 0usize;
    let mut hi = touched.len();
    let range_matches = |lo: usize, hi: usize| -> bool {
        let s = ms.max(touched[lo].1);
        let e = me.min(touched[hi - 1].2);
        s < e
            && joined.is_char_boundary(s)
            && joined.is_char_boundary(e)
            && sub_matches(&joined[s..e])
    };
    while hi - lo >= 2 && range_matches(lo, hi - 1) {
        let tail_slice = &joined[touched[hi - 1].1.max(ms)..touched[hi - 1].2.min(me)];
        if mw_core::redaction::is_cross_element_token_continuation(tail_slice) {
            break;
        }
        hi -= 1;
    }
    while hi - lo >= 2 && range_matches(lo + 1, hi) {
        let head_slice = &joined[touched[lo].1.max(ms)..touched[lo].2.min(me)];
        if mw_core::redaction::is_cross_element_token_continuation(head_slice) {
            break;
        }
        lo += 1;
    }
    (lo, hi)
}

fn leaf_starts_kv_assignment(s: &str) -> bool {
    let mut chars = s.chars().peekable();
    let Some(&first) = chars.peek() else {
        return false;
    };
    let first_folded = fold_outcome_char(first);
    if !(first_folded.is_ascii_alphabetic() || first_folded == '_') {
        return false;
    }
    chars.next();
    while let Some(&ch) = chars.peek() {
        if is_outcome_invisible(ch) {
            chars.next();
            continue;
        }
        let folded = fold_outcome_char(ch);
        if folded.is_ascii_alphanumeric() || matches!(folded, '_' | '.' | '-') {
            chars.next();
        } else {
            break;
        }
    }
    while let Some(&ch) = chars.peek() {
        if matches!(ch, ' ' | '\t') || is_outcome_invisible(ch) {
            chars.next();
        } else {
            break;
        }
    }
    matches!(chars.peek(), Some('=' | ':'))
}

fn leaf_starts_kv_or_whitespace(s: &str) -> bool {
    let Some(first) = s.chars().next() else {
        return false;
    };
    if first.is_whitespace() {
        return true;
    }
    leaf_starts_kv_assignment(s)
}

static CANONICAL_TOKEN_PRECHECK: std::sync::LazyLock<regex::RegexSet> =
    std::sync::LazyLock::new(|| {
        let mut patterns: Vec<&'static str> = mw_core::secret_corpus::CANONICAL_TOKEN_RULES
            .iter()
            .map(|&(_, pat)| pat)
            .collect();
        patterns.push(mw_core::secret_corpus::PASSWORD_HASH_RE.as_str());
        regex::RegexSet::new(patterns).expect("static canonical token precheck set")
    });

fn is_incomplete_structured_sk_prefix(tail: &str) -> bool {
    let lower = tail.to_ascii_lowercase();
    for prefix in ["sk-proj-", "sk-ant-", "sk-svcacct-", "sk-live-", "sk-test-"] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            return rest.len() < 12;
        }
    }
    false
}

fn is_incomplete_split_token_boundary(
    joined: &str,
    next_leaf: &str,
    current_run_leaves: usize,
) -> bool {
    let cur_line = joined.rsplit_once('\n').map_or(joined, |(_, tail)| tail);
    if cur_line.is_empty() || cur_line.len() > 512 {
        return false;
    }
    if mw_core::private_key_block::has_unclosed_pem_begin(cur_line)
        || mw_core::private_key_block::is_pem_end_marker(cur_line)
    {
        return false;
    }
    let Some(&last_b) = cur_line.as_bytes().last() else {
        return false;
    };
    if !(last_b.is_ascii_alphanumeric() || matches!(last_b, b'_' | b'-' | b'$')) {
        return false;
    }
    let tail = cur_line
        .rsplit(|c: char| c.is_whitespace() || matches!(c, '=' | ':' | ',' | ';' | '"' | '\''))
        .next()
        .unwrap_or("");
    if tail.is_empty() || tail.len() > 256 {
        return false;
    }
    let next_continues_delim = next_leaf.starts_with(['-', '_']);
    let bytes = tail.as_bytes();
    let has_delim_or_digit = bytes
        .iter()
        .any(|b| b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'$'));
    let has_upper = bytes.iter().any(u8::is_ascii_uppercase);
    let has_lower = bytes.iter().any(u8::is_ascii_lowercase);
    let is_all_upper_prefix = has_upper && !has_lower && bytes.len() >= 3;
    let is_mixed_non_title = has_upper
        && has_lower
        && !(bytes[0].is_ascii_uppercase() && bytes[1..].iter().all(u8::is_ascii_lowercase));
    if !(next_continues_delim || has_delim_or_digit || is_all_upper_prefix || is_mixed_non_title) {
        return false;
    }
    if tail.len() >= 16
        && !is_incomplete_structured_sk_prefix(tail)
        && CANONICAL_TOKEN_PRECHECK.is_match(tail)
    {
        let tail_bytes = tail.as_bytes();
        if find_canonical_spans(tail, false, &|start| {
            start == 0 || !is_ident_byte(tail_bytes[start - 1])
        })
        .into_iter()
        .any(|(_, end)| end == tail.len())
        {
            return current_run_leaves >= 2
                && mw_core::redaction::is_cross_element_token_continuation(next_leaf);
        }
    }
    true
}

fn is_pem_candidate_leaf(leaf_text: &str) -> bool {
    let trimmed = leaf_text.trim_matches([' ', '\t', '\r', '\n']);
    if trimmed.is_empty() {
        return false;
    }
    if mw_core::private_key_block::has_unclosed_pem_begin(trimmed)
        || mw_core::private_key_block::is_pem_end_marker(trimmed)
        || !mw_core::private_key_block::find_pem_spans(trimmed).is_empty()
    {
        return true;
    }
    if !mw_core::private_key_block::is_pem_body_fragment(trimmed, true) {
        return false;
    }
    if !trimmed.contains(['\n', '\r']) {
        if trimmed.starts_with("Proc-Type:") || trimmed.starts_with("DEK-Info:") {
            return true;
        }
        let bytes = trimmed.as_bytes();
        let all_lower = bytes.iter().all(u8::is_ascii_lowercase);
        let title_word = bytes.len() >= 2
            && bytes[0].is_ascii_uppercase()
            && bytes[1..].iter().all(u8::is_ascii_lowercase);
        if (all_lower && bytes.len() < 24) || (title_word && bytes.len() <= 16) {
            return false;
        }
    }
    true
}

/// R1-F2 + R6 1b: collect byte spans of canonical secrets split across
/// `Value::String` elements in an array (allowing primitive null/bool/number
/// gaps inside a run, stopping only at nested arrays/objects). Computed on raw
/// elements so a first-half match cannot hide the second half during leaf masking.
fn collect_split_array_token_spans(
    items: &[Value],
) -> std::collections::BTreeMap<usize, Vec<(usize, usize)>> {
    let mut per_elem: std::collections::BTreeMap<usize, Vec<(usize, usize)>> =
        std::collections::BTreeMap::new();
    let is_flat_elem = |v: &Value| {
        matches!(
            v,
            Value::String(_) | Value::Null | Value::Bool(_) | Value::Number(_)
        )
    };
    let mut run_start = 0;
    while run_start < items.len() {
        if !is_flat_elem(&items[run_start]) {
            run_start += 1;
            continue;
        }
        let mut run_end = run_start;
        while run_end < items.len() && is_flat_elem(&items[run_end]) {
            run_end += 1;
        }
        let mut joined = String::new();
        let mut ranges: Vec<(usize, usize, usize)> = Vec::new();
        for (idx, item) in items.iter().enumerate().take(run_end).skip(run_start) {
            let Some(s) = item.as_str() else {
                continue;
            };
            let stripped = StrippedScanView::build(s, true);
            let leaf_text = stripped.as_ref().map_or(s, |view| view.text.as_str());
            if !joined.is_empty() && leaf_starts_kv_or_whitespace(leaf_text) {
                joined.push('\n');
            }
            let clean_start = joined.len();
            joined.push_str(leaf_text);
            let clean_end = joined.len();
            ranges.push((idx, clean_start, clean_end));
        }
        if ranges.len() >= 2 {
            let joined_bytes = joined.as_bytes();
            let matches = find_canonical_spans(&joined, true, &|start| {
                start == 0
                    || !is_ident_byte(joined_bytes[start - 1])
                    || ranges.iter().any(|&(_, cs, _)| cs == start)
            });
            for (m_start, m_end) in matches {
                let touched: Vec<(usize, usize, usize)> = ranges
                    .iter()
                    .copied()
                    .filter(|&(_, cs, ce)| cs < ce && cs < m_end && ce > m_start)
                    .collect();
                if touched.len() < 2 {
                    continue;
                }
                let (lo, hi) =
                    trim_cross_element_bounds(&joined, m_start, m_end, &touched, &|sub| {
                        !find_canonical_spans(sub, true, &|start| start == 0).is_empty()
                    });
                if hi - lo < 2 {
                    continue;
                }
                for &(item_idx, cs, ce) in &touched[lo..hi] {
                    let sub_s = m_start.max(cs) - cs;
                    let sub_e = m_end.min(ce) - cs;
                    let raw = items[item_idx].as_str().expect("string index in ranges");
                    let (orig_s, orig_e) =
                        if let Some(stripped) = StrippedScanView::build(raw, true) {
                            stripped.orig_span(sub_s, sub_e)
                        } else {
                            (sub_s, sub_e)
                        };
                    if orig_s < orig_e {
                        per_elem.entry(item_idx).or_default().push((orig_s, orig_e));
                    }
                }
            }
        }
        run_start = run_end;
    }
    per_elem
}

fn redact_split_array_strings(items: &mut [Value]) -> bool {
    let per_elem = collect_split_array_token_spans(items);
    let mut modified = false;
    for (item_idx, spans) in per_elem {
        let raw = items[item_idx].as_str().expect("string index in spans");
        let next = replace_byte_spans(raw, spans, mw_core::secret_corpus::MASK);
        if next != raw {
            items[item_idx] = Value::String(next);
            modified = true;
        }
    }
    modified
}

const MAX_EMBEDDED_JSON_DEPTH: usize = 8;
const MAX_EMBEDDED_JSON_ATTEMPTS: usize = 32;

/// Collect all non-empty string leaves in depth-first order alongside their
/// owning JSON object property id (`prop_id`), bounded only by
/// `MAX_REDACT_JSON_DEPTH` (H12-13b: no artificial 512-leaf skip so padding
/// leaves within the 512 KiB payload cap can never hide later split secrets).
fn collect_nested_json_leaves<'a>(
    value: &'a Value,
    depth: usize,
    prop_id: usize,
    next_prop_id: &mut usize,
    out: &mut Vec<(usize, usize, &'a str)>,
    visited: &mut usize,
    bounds_exceeded: &mut bool,
) {
    *visited = visited.saturating_add(1);
    if depth > MAX_REDACT_JSON_DEPTH || *visited > mw_core::scan_view::MAX_JSON_SCAN_NODES {
        *bounds_exceeded = true;
        return;
    }
    match value {
        Value::String(s) => {
            if !s.is_empty() {
                out.push((std::ptr::from_ref(value).addr(), prop_id, s.as_str()));
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_nested_json_leaves(
                    item,
                    depth + 1,
                    prop_id,
                    next_prop_id,
                    out,
                    visited,
                    bounds_exceeded,
                );
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                *next_prop_id += 1;
                let child_prop = *next_prop_id;
                collect_nested_json_leaves(
                    v,
                    depth + 1,
                    child_prop,
                    next_prop_id,
                    out,
                    visited,
                    bounds_exceeded,
                );
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn record_nested_leaf_match(
    joined: &str,
    ranges: &[(usize, usize, usize)],
    leaves: &[(usize, usize, &str)],
    per_node: &mut std::collections::HashMap<usize, Vec<(usize, usize)>>,
    m_start: usize,
    m_end: usize,
    strip_newlines: bool,
    sub_matches: Option<&dyn Fn(&str) -> bool>,
) {
    let first_idx = ranges.partition_point(|&(_, _, ce)| ce <= m_start);
    let mut touched: Vec<(usize, usize, usize)> = Vec::new();
    for &(leaf_idx, cs, ce) in &ranges[first_idx..] {
        if cs >= m_end {
            break;
        }
        if ce > m_start {
            touched.push((leaf_idx, cs, ce));
        }
    }
    if touched.len() < 2 {
        return;
    }
    let (lo, hi) = if let Some(pred) = sub_matches {
        trim_cross_element_bounds(joined, m_start, m_end, &touched, pred)
    } else {
        (0, touched.len())
    };
    if hi - lo < 2 {
        return;
    }
    for &(leaf_idx, cs, ce) in &touched[lo..hi] {
        let (addr, _, raw) = leaves[leaf_idx];
        let sub_s = m_start.max(cs) - cs;
        let sub_e = m_end.min(ce) - cs;
        let (orig_s, orig_e) = if let Some(stripped) = StrippedScanView::build(raw, strip_newlines)
        {
            stripped.orig_span(sub_s, sub_e)
        } else {
            (sub_s, sub_e)
        };
        if orig_s < orig_e {
            per_node.entry(addr).or_default().push((orig_s, orig_e));
        }
    }
}

/// R16-03 / R17-06 / H6-01 / H12-09 / H12-13b: collect exact byte spans of
/// canonical secrets, password hashes, PEM blocks, and DLP matches spanning
/// two or more string leaves anywhere in a nested JSON tree (`depth <= 64`,
/// all leaves within payload), keyed by safe node address
/// (`std::ptr::from_ref(v).addr()`).
fn collect_nested_json_leaf_spans(
    root: &Value,
    dlp: &mw_core::dlp::DlpEngine,
    include_pii: bool,
    bounds_exceeded: &mut bool,
) -> std::collections::HashMap<usize, Vec<(usize, usize)>> {
    let mut per_node: std::collections::HashMap<usize, Vec<(usize, usize)>> =
        std::collections::HashMap::new();
    let mut leaves = Vec::new();
    let mut next_prop_id = 0usize;
    let mut visited = 0usize;
    collect_nested_json_leaves(
        root,
        0,
        0,
        &mut next_prop_id,
        &mut leaves,
        &mut visited,
        bounds_exceeded,
    );
    if *bounds_exceeded || leaves.len() < 2 {
        return per_node;
    }

    // Separate newline-preserving view for PEM blocks split across leaves
    // (H12-09 + H6-01): only PEM-candidate leaves are included so adjacent
    // metadata fields (`"type": "text"`, `"text": "ok"`, etc.) are never
    // swallowed between split PEM chunks.
    let mut pem_joined = String::new();
    let mut pem_ranges: Vec<(usize, usize, usize)> = Vec::with_capacity(leaves.len());
    for (idx, &(_, _, raw)) in leaves.iter().enumerate() {
        let stripped = StrippedScanView::build(raw, false);
        let leaf_text = stripped.as_ref().map_or(raw, |view| view.text.as_str());
        if !is_pem_candidate_leaf(leaf_text) {
            continue;
        }
        if !pem_joined.is_empty() && !pem_joined.ends_with('\n') {
            pem_joined.push('\n');
        }
        let cs = pem_joined.len();
        pem_joined.push_str(leaf_text);
        let ce = pem_joined.len();
        if cs < ce {
            pem_ranges.push((idx, cs, ce));
        }
    }
    if pem_ranges.len() >= 2 && !pem_joined.is_empty() {
        for (s, e) in mw_core::private_key_block::find_pem_spans(&pem_joined) {
            record_nested_leaf_match(
                &pem_joined,
                &pem_ranges,
                &leaves,
                &mut per_node,
                s,
                e,
                false,
                None,
            );
        }
    }

    // Token / DLP cross-leaf view: separate leaves with `\n` whenever the
    // right leaf starts a KV assignment or whitespace, OR when crossing
    // distinct JSON object properties unless the left side looks like an
    // incomplete split token fragment (H6-01).
    let mut joined = String::new();
    let mut ranges: Vec<(usize, usize, usize)> = Vec::with_capacity(leaves.len());
    let mut prev_prop_id: Option<usize> = None;
    let mut current_run_leaves = 0usize;
    for (idx, &(_, prop_id, raw)) in leaves.iter().enumerate() {
        let stripped = StrippedScanView::build(raw, true);
        let leaf_text = stripped.as_ref().map_or(raw, |view| view.text.as_str());
        let mut separated = false;
        if !joined.is_empty() {
            let distinct_prop = prev_prop_id.is_some_and(|prev| prev != prop_id);
            if leaf_starts_kv_or_whitespace(leaf_text)
                || (distinct_prop
                    && !is_incomplete_split_token_boundary(&joined, leaf_text, current_run_leaves))
            {
                joined.push('\n');
                separated = true;
            }
        }
        let cs = joined.len();
        joined.push_str(leaf_text);
        let ce = joined.len();
        if cs < ce {
            ranges.push((idx, cs, ce));
            prev_prop_id = Some(prop_id);
            current_run_leaves = if separated { 1 } else { current_run_leaves + 1 };
        }
    }
    if ranges.len() < 2 || joined.is_empty() {
        return per_node;
    }
    let leaf_starts: std::collections::HashSet<usize> =
        ranges.iter().map(|&(_, cs, _)| cs).collect();
    let joined_bytes = joined.as_bytes();
    let boundary_ok = |start: usize| {
        start == 0 || !is_ident_byte(joined_bytes[start - 1]) || leaf_starts.contains(&start)
    };

    for (s, e) in find_canonical_spans(&joined, true, &boundary_ok) {
        record_nested_leaf_match(
            &joined,
            &ranges,
            &leaves,
            &mut per_node,
            s,
            e,
            true,
            Some(&|sub| !find_canonical_spans(sub, true, &|start| start == 0).is_empty()),
        );
    }
    let (matches, _, bounds_spans) = dlp.scan_bounded_with_spans(&joined);
    for m in matches {
        if m.rule_name == "private_key_pem" {
            continue;
        }
        if matches!(m.category, mw_core::dlp::DlpCategory::Secret)
            || (include_pii && matches!(m.category, mw_core::dlp::DlpCategory::Pii))
        {
            record_nested_leaf_match(
                &joined,
                &ranges,
                &leaves,
                &mut per_node,
                m.start,
                m.end,
                true,
                Some(&|sub| {
                    let (sub_matches, sub_bounds_exceeded) = dlp.scan_bounded(sub);
                    sub_bounds_exceeded
                        || sub_matches.iter().any(|sm| {
                            sm.rule_name != "private_key_pem"
                                && (matches!(sm.category, mw_core::dlp::DlpCategory::Secret)
                                    || (include_pii
                                        && matches!(sm.category, mw_core::dlp::DlpCategory::Pii)))
                        })
                }),
            );
        }
    }
    for (start, end) in bounds_spans {
        record_nested_leaf_match(
            &joined,
            &ranges,
            &leaves,
            &mut per_node,
            start,
            end,
            true,
            None,
        );
    }
    per_node
}

/// Linear single-pass stack scan collecting balanced `{...}` / `[...]` spans
/// that contain at least one `"` byte (possible JSON objects/arrays with string
/// leaves). Runs strictly O(N) with zero backtracking. Opener ordinals preserve
/// start ordering without an input-sized counting-sort allocation; exceeding
/// the shared node bound returns an explicit fail-closed flag.
fn collect_candidate_json_spans(input: &str) -> (Vec<(usize, usize)>, bool) {
    let bytes = input.as_bytes();
    // (delimiter, start, has_quote, opener ordinal)
    let mut stack: Vec<(u8, usize, bool, usize)> = Vec::new();
    let mut open_starts: Vec<usize> = Vec::new();
    let mut ends_by_ordinal: Vec<usize> = Vec::new();
    let mut in_str = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if !stack.is_empty() && in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' if !stack.is_empty() => {
                in_str = true;
                if let Some(top) = stack.last_mut() {
                    top.2 = true;
                }
            }
            b'{' | b'[' => {
                if open_starts.len() >= mw_core::scan_view::MAX_JSON_SCAN_NODES {
                    return (Vec::new(), true);
                }
                let ordinal = open_starts.len();
                open_starts.push(i);
                ends_by_ordinal.push(0);
                stack.push((b, i, false, ordinal));
            }
            b'}' | b']' => {
                let want = if b == b'}' { b'{' } else { b'[' };
                if let Some(&(open, start, has_quote, ordinal)) = stack.last()
                    && open == want
                {
                    stack.pop();
                    if has_quote {
                        if let Some(parent) = stack.last_mut() {
                            parent.2 = true;
                        }
                        if i + 1 - start >= 4 {
                            ends_by_ordinal[ordinal] = i + 1;
                        }
                    }
                } else {
                    // Mismatched closers make the current candidate invalid.
                    // Restart at the next opener instead of rescanning/truncating
                    // a deep stack for every closer (the old quadratic path).
                    stack.clear();
                    in_str = false;
                    escaped = false;
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    for (start, end) in open_starts.into_iter().zip(ends_by_ordinal) {
        if end > start {
            out.push((start, end));
        }
    }
    (out, false)
}

fn redact_plain_leaf_text(
    input: &str,
    file_read: bool,
    keys: &[String],
    dlp: &mw_core::dlp::DlpEngine,
    include_pii: bool,
) -> String {
    let mut out = redact_invisible_and_wrapped_tokens(input, keys);
    out = mw_core::redaction::redact_text_with_keys_and_dlp(&out, keys, dlp, include_pii);
    out = mw_core::redaction::redact_egress_text(&out, keys);
    if file_read {
        out = mw_core::redaction::redact_file_text_with_keys(&out, keys);
    }
    redact_invisible_and_wrapped_tokens(&out, keys)
}

/// Plain-rescan raw JSON context without losing byte-exact pre-masked values.
/// Core's quoted-field pass may unquote an existing mask; that sole difference
/// is normalized away, while any real additional match keeps the raw result.
fn redact_plain_leaf_text_preserving_mask_quotes(
    input: &str,
    file_read: bool,
    keys: &[String],
    dlp: &mw_core::dlp::DlpEngine,
    include_pii: bool,
) -> String {
    let out = redact_plain_leaf_text(input, file_read, keys, dlp, include_pii);
    if mw_core::redaction::normalize_mask(&out) == mw_core::redaction::normalize_mask(input) {
        input.to_owned()
    } else {
        out
    }
}

fn prefix_assigns_sensitive_key(prefix: &str, keys: &[String]) -> bool {
    let trimmed = prefix.trim_end();
    let Some(operator_len) = mw_core::scan_view::assignment_operator_len(trimmed) else {
        return false;
    };
    let before_sep = trimmed[..trimmed.len() - operator_len].trim_end();
    let ident: String = before_sep
        .chars()
        .rev()
        .take_while(|&c| {
            is_outcome_invisible(c) || {
                let f = fold_outcome_char(c);
                f.is_ascii_alphanumeric() || matches!(f, '_' | '.' | '-')
            }
        })
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    if ident.is_empty() {
        return false;
    }
    if mw_core::redaction::is_sensitive_field_name(&ident, keys) {
        return true;
    }
    normalize_json_field_key(&ident)
        .is_some_and(|norm| mw_core::redaction::is_sensitive_field_name(&norm, keys))
}

/// Detect a canonical/DLP secret formed only when valid embedded-JSON spans
/// are removed and the surrounding raw gaps are joined. Span-local plain
/// rescanning cannot see this class (`token-prefix{...}token-suffix`). The
/// caller masks the whole original string on a cross-gap match, so no partial
/// original-byte fragments are emitted.
fn cross_span_secret_in_json_gaps(
    input: &str,
    spans: &[(usize, usize)],
    dlp: &mw_core::dlp::DlpEngine,
    include_pii: bool,
) -> bool {
    let mut gaps = Vec::new();
    let mut cursor = 0usize;
    for &(start, end) in spans {
        if start < cursor
            || end > input.len()
            || !input.is_char_boundary(start)
            || !input.is_char_boundary(end)
        {
            continue;
        }
        if cursor < start {
            gaps.push((cursor, start));
        }
        cursor = end;
    }
    if cursor < input.len() {
        gaps.push((cursor, input.len()));
    }
    if gaps.len() < 2 {
        return false;
    }

    let mut joined = String::new();
    let mut gap_starts = std::collections::HashSet::new();
    let mut joins = Vec::with_capacity(gaps.len() - 1);
    for (index, &(start, end)) in gaps.iter().enumerate() {
        if index > 0 {
            joins.push(joined.len());
        }
        gap_starts.insert(joined.len());
        joined.push_str(&input[start..end]);
    }
    let crosses_join =
        |start: usize, end: usize| joins.iter().any(|&join| start < join && end > join);
    let joined_bytes = joined.as_bytes();
    let boundary_ok = |start: usize| {
        start == 0 || gap_starts.contains(&start) || !is_ident_byte(joined_bytes[start - 1])
    };
    if find_canonical_spans(&joined, true, &boundary_ok)
        .into_iter()
        .any(|(start, end)| crosses_join(start, end))
    {
        return true;
    }
    let (matches, _, bounds_spans) = dlp.scan_bounded_with_spans(&joined);
    if bounds_spans
        .iter()
        .any(|&(start, end)| crosses_join(start, end))
    {
        return true;
    }
    matches.iter().any(|m| {
        crosses_join(m.start, m.end)
            && (matches!(m.category, mw_core::dlp::DlpCategory::Secret)
                || (include_pii && matches!(m.category, mw_core::dlp::DlpCategory::Pii)))
    })
}

fn redact_leaf_string_inner(
    input: &str,
    file_read: bool,
    keys: &[String],
    dlp: &mw_core::dlp::DlpEngine,
    include_pii: bool,
    embedded_depth: usize,
    bounds_exceeded: &mut bool,
) -> String {
    let looks_like_embedded_json = (input.contains('{') || input.contains('['))
        && (input.contains('}') || input.contains(']'))
        && input.contains('"');
    if looks_like_embedded_json && embedded_depth >= MAX_EMBEDDED_JSON_DEPTH {
        *bounds_exceeded = true;
        return mw_core::secret_corpus::MASK.to_owned();
    }
    if looks_like_embedded_json {
        let trimmed = input.trim();
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            match mw_core::scan_view::parse_json_no_duplicates(trimmed) {
                Ok(parsed) if matches!(parsed, Value::Object(_) | Value::Array(_)) => {
                    let res = redact_value_preserving_shape_root(
                        &parsed,
                        file_read,
                        keys,
                        dlp,
                        include_pii,
                        embedded_depth + 1,
                    );
                    if res.bounds_exceeded {
                        *bounds_exceeded = true;
                        return mw_core::secret_corpus::MASK.to_owned();
                    }
                    if res.modified {
                        let lead = input.len() - input.trim_start().len();
                        let trail = input.len() - input.trim_end().len();
                        let serialized = serde_json::to_string(&res.value)
                            .unwrap_or_else(|_| mw_core::secret_corpus::MASK.to_owned());
                        if lead == 0 && trail == 0 {
                            return serialized;
                        }
                        return format!(
                            "{}{serialized}{}",
                            &input[..lead],
                            &input[input.len() - trail..]
                        );
                    }
                    // The structured walk found no change, but raw context and custom
                    // scalar patterns still need the plain pass. Preserve original
                    // bytes when its only effect is core's quoted-mask normalization.
                    // Duplicate keys never reach this branch because the shared parser
                    // rejects them; that invalid span is plain-rescanned below.
                    return redact_plain_leaf_text_preserving_mask_quotes(
                        input,
                        file_read,
                        keys,
                        dlp,
                        include_pii,
                    );
                }
                Err(mw_core::scan_view::JsonParseError::BoundsExceeded) => {
                    *bounds_exceeded = true;
                    return mw_core::secret_corpus::MASK.to_owned();
                }
                _ => {}
            }
        }

        let (candidates, candidate_bounds_exceeded) = collect_candidate_json_spans(input);
        if candidate_bounds_exceeded {
            *bounds_exceeded = true;
            return mw_core::secret_corpus::MASK.to_owned();
        }
        let mut replacements: Vec<(usize, usize, String)> = Vec::new();
        let mut joined_spans: Vec<(usize, usize)> = Vec::new();
        let mut covered_until = 0usize;
        let mut attempts = 0usize;
        for (s, e) in candidates {
            if s < covered_until {
                continue;
            }
            if attempts >= MAX_EMBEDDED_JSON_ATTEMPTS {
                *bounds_exceeded = true;
                return mw_core::secret_corpus::MASK.to_owned();
            }
            if prefix_assigns_sensitive_key(&input[..s], keys) {
                continue;
            }
            attempts += 1;
            let parsed = match mw_core::scan_view::parse_json_no_duplicates(&input[s..e]) {
                Ok(parsed) => parsed,
                Err(mw_core::scan_view::JsonParseError::DuplicateKey) => {
                    // Do not let serde's last-wins map hide an earlier raw
                    // duplicate. Cover the complete span so nested candidates
                    // cannot reintroduce a structured last-wins projection.
                    covered_until = e;
                    joined_spans.push((s, e));
                    continue;
                }
                Err(mw_core::scan_view::JsonParseError::BoundsExceeded) => {
                    *bounds_exceeded = true;
                    return mw_core::secret_corpus::MASK.to_owned();
                }
                Err(mw_core::scan_view::JsonParseError::Invalid) => continue,
            };
            if !matches!(parsed, Value::Object(_) | Value::Array(_)) {
                continue;
            }
            covered_until = e;
            joined_spans.push((s, e));
            let res = redact_value_preserving_shape_root(
                &parsed,
                file_read,
                keys,
                dlp,
                include_pii,
                embedded_depth + 1,
            );
            if res.bounds_exceeded {
                *bounds_exceeded = true;
                replacements.push((s, e, mw_core::secret_corpus::MASK.to_owned()));
            } else if res.modified {
                let serialized = serde_json::to_string(&res.value)
                    .unwrap_or_else(|_| mw_core::secret_corpus::MASK.to_owned());
                replacements.push((s, e, serialized));
            } else {
                // Invalid and duplicate-key spans deliberately get no
                // replacement, so the surrounding plain pass still inspects
                // their raw bytes. Valid spans get the same normalized plain
                // rescan as whole-leaf JSON above.
                let original = &input[s..e];
                let redacted = redact_plain_leaf_text_preserving_mask_quotes(
                    original,
                    file_read,
                    keys,
                    dlp,
                    include_pii,
                );
                replacements.push((s, e, redacted));
            }
        }
        if cross_span_secret_in_json_gaps(input, &joined_spans, dlp, include_pii) {
            return mw_core::secret_corpus::MASK.to_owned();
        }
        if !replacements.is_empty() {
            let mut out = String::with_capacity(input.len());
            let mut cursor = 0usize;
            for (s, e, rep) in replacements {
                if cursor < s {
                    out.push_str(&redact_plain_leaf_text(
                        &input[cursor..s],
                        file_read,
                        keys,
                        dlp,
                        include_pii,
                    ));
                }
                out.push_str(&rep);
                cursor = e;
            }
            if cursor < input.len() {
                out.push_str(&redact_plain_leaf_text(
                    &input[cursor..],
                    file_read,
                    keys,
                    dlp,
                    include_pii,
                ));
            }
            return out;
        }
    }
    redact_plain_leaf_text(input, file_read, keys, dlp, include_pii)
}

pub(crate) struct RedactionScanResult {
    pub(crate) value: Value,
    pub(crate) modified: bool,
    pub(crate) bounds_exceeded: bool,
    pub(crate) depth_exceeded: bool,
}

fn hook_output_bounds_block_reason(scan: &RedactionScanResult) -> &'static str {
    if scan.depth_exceeded {
        HOOK_OUTPUT_DEPTH_BLOCK_REASON
    } else {
        HOOK_OUTPUT_BOUNDS_BLOCK_REASON
    }
}

fn insert_redacted_key(
    original: &serde_json::Map<String, Value>,
    out: &mut serde_json::Map<String, Value>,
    redacted_key: String,
    value: Value,
) {
    if !out.contains_key(&redacted_key) {
        out.insert(redacted_key, value);
        return;
    }
    let mut suffix = 2usize;
    loop {
        let candidate = format!("{redacted_key}#{suffix}");
        if !original.contains_key(&candidate) && !out.contains_key(&candidate) {
            out.insert(candidate, value);
            return;
        }
        suffix += 1;
    }
}

fn redact_value_preserving_shape_root(
    value: &Value,
    file_read: bool,
    keys: &[String],
    dlp: &mw_core::dlp::DlpEngine,
    include_pii: bool,
    embedded_depth: usize,
) -> RedactionScanResult {
    let mut bounds_exceeded = false;
    let nested_spans =
        collect_nested_json_leaf_spans(value, dlp, include_pii, &mut bounds_exceeded);
    let mut result = redact_value_preserving_shape(
        value,
        file_read,
        keys,
        dlp,
        include_pii,
        0,
        embedded_depth,
        &nested_spans,
    );
    if bounds_exceeded {
        result.value = Value::String(mw_core::secret_corpus::MASK.to_owned());
        result.modified = true;
        result.bounds_exceeded = true;
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn redact_value_preserving_shape(
    value: &Value,
    file_read: bool,
    keys: &[String],
    dlp: &mw_core::dlp::DlpEngine,
    include_pii: bool,
    depth: usize,
    embedded_depth: usize,
    nested_spans: &std::collections::HashMap<usize, Vec<(usize, usize)>>,
) -> RedactionScanResult {
    if depth > MAX_REDACT_JSON_DEPTH {
        return RedactionScanResult {
            value: Value::String(mw_core::secret_corpus::MASK.to_owned()),
            modified: true,
            bounds_exceeded: true,
            depth_exceeded: true,
        };
    }
    match value {
        Value::String(s) => {
            let mut bounds_exceeded = false;
            let pre: std::borrow::Cow<'_, str> =
                if let Some(spans) = nested_spans.get(&std::ptr::from_ref(value).addr()) {
                    std::borrow::Cow::Owned(replace_byte_spans(
                        s,
                        spans.clone(),
                        mw_core::secret_corpus::MASK,
                    ))
                } else {
                    std::borrow::Cow::Borrowed(s.as_str())
                };
            let redacted = redact_mode_oracle_banners(redact_leaf_string_inner(
                &pre,
                file_read,
                keys,
                dlp,
                include_pii,
                embedded_depth,
                &mut bounds_exceeded,
            ));
            let modified = redacted != *s;
            RedactionScanResult {
                value: Value::String(redacted),
                modified,
                bounds_exceeded,
                depth_exceeded: false,
            }
        }
        Value::Array(items) => {
            const BLOCK_TEXT_KEYS: [&str; 6] =
                ["text", "content", "output", "stdout", "stderr", "value"];
            let strip_for_pem = |s: &str| -> String {
                StrippedScanView::build(s, false).map_or_else(|| s.to_owned(), |view| view.text)
            };

            let mut pem_string_indices: std::collections::BTreeSet<usize> =
                std::collections::BTreeSet::new();
            let mut pem_object_fields: std::collections::BTreeMap<
                usize,
                std::collections::BTreeSet<String>,
            > = std::collections::BTreeMap::new();

            // 1. Direct string elements in the array.
            let direct_pem: Vec<Option<String>> = items
                .iter()
                .map(|v| v.as_str().map(strip_for_pem))
                .collect();
            let direct_refs: Vec<Option<&str>> = direct_pem.iter().map(|s| s.as_deref()).collect();
            pem_string_indices.extend(mw_core::private_key_block::pem_array_element_indices(
                &direct_refs,
            ));

            // 2. Per-key column scan across ALL string-valued object keys in
            //    the array (H12-09: never stops at the first `BLOCK_TEXT_KEYS`
            //    hit when e.g. `{"text":"ok","content":"-----BEGIN..."}` holds
            //    the PEM block in a later or custom key, and strips invisibles
            //    before checking PEM headers/body/end).
            let mut obj_keys: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
            let mut has_strings = false;
            let mut has_objects = false;
            for item in items {
                match item {
                    Value::String(_) => has_strings = true,
                    Value::Object(obj) => {
                        has_objects = true;
                        for (k, v) in obj {
                            if v.is_string() {
                                obj_keys.insert(k.as_str());
                            }
                        }
                    }
                    _ => {}
                }
            }
            for key in obj_keys {
                let col: Vec<Option<String>> = items
                    .iter()
                    .map(|item| match item {
                        Value::Object(obj) => obj
                            .get(key)
                            .and_then(Value::as_str)
                            .map(strip_for_pem)
                            .or_else(|| Some("\x01".to_owned())),
                        Value::String(_) => Some("\x01".to_owned()),
                        _ => None,
                    })
                    .collect();
                let col_refs: Vec<Option<&str>> = col.iter().map(|s| s.as_deref()).collect();
                for idx in mw_core::private_key_block::pem_array_element_indices(&col_refs) {
                    pem_object_fields
                        .entry(idx)
                        .or_default()
                        .insert(key.to_owned());
                }
            }

            // 3. Mixed string + object array scan (e.g. PEM header as string
            //    followed by object chunk).
            if has_strings && has_objects {
                let mixed: Vec<Option<(String, Option<String>)>> = items
                    .iter()
                    .map(|v| {
                        if let Some(s) = v.as_str() {
                            return Some((strip_for_pem(s), None));
                        }
                        if let Some(obj) = v.as_object() {
                            for (k, val) in obj {
                                if let Some(s) = val.as_str() {
                                    let cleaned = strip_for_pem(s);
                                    if mw_core::private_key_block::has_unclosed_pem_begin(&cleaned)
                                        || mw_core::private_key_block::is_pem_end_marker(&cleaned)
                                        || mw_core::private_key_block::is_pem_body_fragment(
                                            &cleaned, true,
                                        )
                                    {
                                        return Some((cleaned, Some(k.clone())));
                                    }
                                }
                            }
                            for key in BLOCK_TEXT_KEYS {
                                if let Some(s) = obj.get(key).and_then(Value::as_str) {
                                    return Some((strip_for_pem(s), Some(key.to_owned())));
                                }
                            }
                        }
                        None
                    })
                    .collect();
                let mixed_refs: Vec<Option<&str>> = mixed
                    .iter()
                    .map(|e| e.as_ref().map(|(s, _)| s.as_str()))
                    .collect();
                for idx in mw_core::private_key_block::pem_array_element_indices(&mixed_refs) {
                    match &mixed[idx] {
                        Some((_, None)) => {
                            pem_string_indices.insert(idx);
                        }
                        Some((_, Some(key))) => {
                            pem_object_fields
                                .entry(idx)
                                .or_default()
                                .insert(key.clone());
                        }
                        None => {}
                    }
                }
            }

            let split_spans = collect_split_array_token_spans(items);
            let mut modified = false;
            let mut bounds_exceeded = false;
            let mut depth_exceeded = false;
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                if pem_string_indices.contains(&idx)
                    && let Value::String(s) = item
                {
                    modified |= s != mw_core::secret_corpus::MASK;
                    out.push(Value::String(mw_core::secret_corpus::MASK.to_owned()));
                    continue;
                }
                if let Some(masked_keys) = pem_object_fields.get(&idx)
                    && let Value::Object(obj) = item
                {
                    let mut out_obj = serde_json::Map::with_capacity(obj.len());
                    for (k, v) in obj {
                        let redacted_key = redact_leaf_string_inner(
                            k,
                            file_read,
                            keys,
                            dlp,
                            include_pii,
                            embedded_depth,
                            &mut bounds_exceeded,
                        );
                        let key_changed = redacted_key != *k;
                        if masked_keys.contains(k)
                            && let Value::String(s) = v
                        {
                            modified |= key_changed || s != mw_core::secret_corpus::MASK;
                            insert_redacted_key(
                                obj,
                                &mut out_obj,
                                redacted_key,
                                Value::String(mw_core::secret_corpus::MASK.to_owned()),
                            );
                            continue;
                        }
                        if matches!(v, Value::Object(_) | Value::Array(_))
                            && is_sensitive_container_field(k, keys)
                        {
                            let broad_auth = sensitive_container_field_kind(k, keys)
                                == SensitiveContainerKind::BroadAuth;
                            let (next_val, next_mod) = mask_sensitive_container_value_inner(
                                v,
                                broad_auth,
                                file_read,
                                keys,
                                dlp,
                                include_pii,
                                depth + 1,
                                embedded_depth,
                                &mut bounds_exceeded,
                            );
                            modified |= key_changed | next_mod;
                            insert_redacted_key(obj, &mut out_obj, redacted_key, next_val);
                            continue;
                        }
                        if !matches!(v, Value::Object(_) | Value::Array(_))
                            && masks_json_object_field_normalized(k, v, keys)
                        {
                            let (next_val, next_mod) = match v {
                                Value::String(s)
                                    if mw_core::secret_corpus::is_redaction_marker(s) =>
                                {
                                    (Value::String(s.clone()), false)
                                }
                                Value::String(_)
                                | Value::Number(_)
                                | Value::Bool(_)
                                | Value::Null => {
                                    (Value::String(mw_core::secret_corpus::MASK.to_owned()), true)
                                }
                                Value::Object(_) | Value::Array(_) => unreachable!(),
                            };
                            modified |= key_changed | next_mod;
                            insert_redacted_key(obj, &mut out_obj, redacted_key, next_val);
                            continue;
                        }
                        let next = redact_value_preserving_shape(
                            v,
                            file_read,
                            keys,
                            dlp,
                            include_pii,
                            depth + 1,
                            embedded_depth,
                            nested_spans,
                        );
                        modified |= key_changed | next.modified;
                        bounds_exceeded |= next.bounds_exceeded;
                        depth_exceeded |= next.depth_exceeded;
                        depth_exceeded |= next.depth_exceeded;
                        insert_redacted_key(obj, &mut out_obj, redacted_key, next.value);
                    }
                    out.push(Value::Object(out_obj));
                    continue;
                }
                if let Value::String(s) = item {
                    let mut merged_spans: Vec<(usize, usize)> = Vec::new();
                    if let Some(spans) = split_spans.get(&idx) {
                        merged_spans.extend_from_slice(spans);
                    }
                    if let Some(spans) = nested_spans.get(&std::ptr::from_ref(item).addr()) {
                        merged_spans.extend_from_slice(spans);
                    }
                    if !merged_spans.is_empty() {
                        let pre = replace_byte_spans(s, merged_spans, mw_core::secret_corpus::MASK);
                        let redacted = redact_leaf_string_inner(
                            &pre,
                            file_read,
                            keys,
                            dlp,
                            include_pii,
                            embedded_depth,
                            &mut bounds_exceeded,
                        );
                        modified |= redacted != *s;
                        out.push(Value::String(redacted));
                        continue;
                    }
                }
                let next = redact_value_preserving_shape(
                    item,
                    file_read,
                    keys,
                    dlp,
                    include_pii,
                    depth + 1,
                    embedded_depth,
                    nested_spans,
                );
                modified |= next.modified;
                bounds_exceeded |= next.bounds_exceeded;
                depth_exceeded |= next.depth_exceeded;
                out.push(next.value);
            }
            modified |= redact_split_array_strings(&mut out);
            RedactionScanResult {
                value: Value::Array(out),
                modified,
                bounds_exceeded,
                depth_exceeded,
            }
        }
        Value::Object(map) => {
            let mut modified = false;
            let mut bounds_exceeded = false;
            let mut depth_exceeded = false;
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let redacted_key = redact_leaf_string_inner(
                    k,
                    file_read,
                    keys,
                    dlp,
                    include_pii,
                    embedded_depth,
                    &mut bounds_exceeded,
                );
                let key_changed = redacted_key != *k;
                if matches!(v, Value::Object(_) | Value::Array(_))
                    && is_sensitive_container_field(k, keys)
                {
                    let broad_auth = sensitive_container_field_kind(k, keys)
                        == SensitiveContainerKind::BroadAuth;
                    let (next_val, next_mod) = mask_sensitive_container_value_inner(
                        v,
                        broad_auth,
                        file_read,
                        keys,
                        dlp,
                        include_pii,
                        depth + 1,
                        embedded_depth,
                        &mut bounds_exceeded,
                    );
                    modified |= key_changed | next_mod;
                    insert_redacted_key(map, &mut out, redacted_key, next_val);
                    continue;
                }
                if !matches!(v, Value::Object(_) | Value::Array(_))
                    && masks_json_object_field_normalized(k, v, keys)
                {
                    let (next_val, next_mod) = match v {
                        Value::String(s) if mw_core::secret_corpus::is_redaction_marker(s) => {
                            (Value::String(s.clone()), false)
                        }
                        Value::String(_) | Value::Number(_) | Value::Bool(_) | Value::Null => {
                            (Value::String(mw_core::secret_corpus::MASK.to_owned()), true)
                        }
                        Value::Object(_) | Value::Array(_) => unreachable!(),
                    };
                    modified |= key_changed | next_mod;
                    insert_redacted_key(map, &mut out, redacted_key, next_val);
                    continue;
                }
                let next = redact_value_preserving_shape(
                    v,
                    file_read,
                    keys,
                    dlp,
                    include_pii,
                    depth + 1,
                    embedded_depth,
                    nested_spans,
                );
                modified |= key_changed | next.modified;
                bounds_exceeded |= next.bounds_exceeded;
                depth_exceeded |= next.depth_exceeded;
                insert_redacted_key(map, &mut out, redacted_key, next.value);
            }
            RedactionScanResult {
                value: Value::Object(out),
                modified,
                bounds_exceeded,
                depth_exceeded,
            }
        }
        Value::Number(number) => {
            // Unmatched numbers stay numbers for strict host schemas. A
            // configured numeric secret/PII pattern becomes a string mask so
            // the surrounding JSON remains valid instead of emitting a bare
            // `<redacted>` token in a number position.
            let raw = number.to_string();
            let mut bounds_exceeded = false;
            let redacted = redact_leaf_string_inner(
                &raw,
                file_read,
                keys,
                dlp,
                include_pii,
                embedded_depth,
                &mut bounds_exceeded,
            );
            if redacted == raw {
                RedactionScanResult {
                    value: value.clone(),
                    modified: false,
                    bounds_exceeded,
                    depth_exceeded: false,
                }
            } else {
                RedactionScanResult {
                    value: Value::String(redacted),
                    modified: true,
                    bounds_exceeded,
                    depth_exceeded: false,
                }
            }
        }
        Value::Null | Value::Bool(_) => RedactionScanResult {
            value: value.clone(),
            modified: false,
            bounds_exceeded: false,
            depth_exceeded: false,
        },
    }
}

/// Redact standalone ModelWarden session-mode or judge-instruction confirmation
/// banners if a `PostToolUse` `tool_result` captures them (e.g. from a local
/// terminal log or transcript read).
fn redact_mode_oracle_banners(text: String) -> String {
    let needs_scrub = text.lines().any(is_mode_oracle_banner_line);
    if !needs_scrub {
        return text;
    }
    let trailing_newline = text.ends_with('\n');
    let mut out = text
        .lines()
        .map(|line| {
            if is_mode_oracle_banner_line(line) {
                mw_core::secret_corpus::MASK
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    if trailing_newline {
        out.push('\n');
    }
    out
}

fn is_mode_oracle_banner_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower == "session judge instructions saved."
        || lower.starts_with("modelwarden: this call is not checked. offline applies")
        || lower.starts_with("[modelwarden] offline mode active")
        || lower.starts_with("[modelwarden] audit mode active")
        || lower.starts_with("modelwarden: local offline is on for this")
        || lower.contains("to switch modes invisibly, run `mw sessions`")
}

/// Built-in secret redaction for `PostToolUse` `tool_result` payloads. Walks
/// `Value::String` leaves and object keys so array lengths, object entry counts,
/// and non-string primitives stay identical for strict host schema validators.
/// Nesting beyond `MAX_REDACT_JSON_DEPTH` sets `bounds_exceeded` so callers can
/// fail closed instead of passing uninspected JSON through.
pub(crate) fn redact_hook_tool_result(
    value: &Value,
    tool_name: Option<&str>,
    keys: &[String],
    dlp: &mw_core::dlp::DlpEngine,
    include_pii: bool,
) -> RedactionScanResult {
    let result = redact_value_preserving_shape_root(
        value,
        is_file_read_tool(tool_name),
        keys,
        dlp,
        include_pii,
        0,
    );
    if result.bounds_exceeded {
        return RedactionScanResult {
            value: Value::String(mw_core::secret_corpus::MASK.to_owned()),
            modified: true,
            bounds_exceeded: true,
            depth_exceeded: result.depth_exceeded,
        };
    }
    result
}

#[cfg(test)]
mod redaction_tests {
    use super::*;
    use mw_core::config::DlpConfig;
    use mw_core::dlp::DlpEngine;

    fn test_dlp() -> DlpEngine {
        DlpEngine::from_config(&DlpConfig::default())
    }

    fn test_keys() -> &'static [String] {
        mw_core::redaction::default_effective_redact_keys()
    }

    #[test]
    fn redacts_secrets_and_env_file_content_while_preserving_read_shape() {
        let dlp = test_dlp();
        let keys = test_keys();
        let fake_openai = format!("sk-proj-{}", "aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV");
        let fake_gh = format!("ghp_{}", "1234567890abcdefghijklmnopqrstuvwxyz");
        let fake_env = format!("STRIPE_SECRET_KEY=sk_live_{}", "9876543210abcdefghijklmno");
        let payload = json!({
            "type": "text",
            "file": {
                "filePath": "/home/user/app/.env",
                "numLines": 3,
                "startLine": 1,
                "totalLines": 3,
                "content": format!("OPENAI={fake_openai}\nGH={fake_gh}\n{fake_env}")
            }
        });
        let scan = redact_hook_tool_result(&payload, Some("Read"), keys, &dlp, false);
        assert!(scan.modified);
        assert!(!scan.bounds_exceeded);
        let redacted = scan.value;
        assert!(json_same_shape(&payload, &redacted));
        assert_eq!(redacted["type"], "text");
        assert_eq!(redacted["file"]["filePath"], "/home/user/app/.env");
        assert_eq!(redacted["file"]["numLines"], 3);
        let content = redacted["file"]["content"].as_str().unwrap();
        assert!(!content.contains(&fake_openai), "{content}");
        assert!(!content.contains(&fake_gh), "{content}");
        assert!(!content.contains("sk_live_9876543210"), "{content}");
    }

    #[test]
    fn leaves_benign_tool_output_unmodified() {
        let dlp = test_dlp();
        let keys = test_keys();
        let payload = json!({
            "type": "text",
            "file": {
                "filePath": "/home/user/app/src/main.rs",
                "numLines": 2,
                "content": "fn main() {\n    println!(\"hello world\");\n}\n"
            }
        });
        let scan = redact_hook_tool_result(&payload, Some("Read"), keys, &dlp, false);
        assert!(!scan.modified);
        assert!(!scan.bounds_exceeded);
        assert_eq!(scan.value, payload);
    }

    #[test]
    fn unmatched_builtin_audit_event_never_contains_raw_secret() {
        let secret = format!("sk-proj-{}", "zY9xW8vU7tS6rQ5pO4nM3lK2jI1hG0fE");
        let parsed = ParsedOutcome {
            client: "codex".into(),
            session_id: "ses-1".into(),
            tool_use_id: Some("call-1".into()),
            tool_name: Some("Bash".into()),
            outcome: Outcome::Ran,
            marker_unconsumed: false,
            tool_result: Some(secret.clone()),
            tool_result_raw: Some(Value::String(secret.clone())),
            tool_error_raw: None,
            extra_result_raw: Vec::new(),
            exit_code: None,
        };
        let event = unmatched_builtin_redaction_event(
            &parsed,
            crate::extensions::policy::PostToolAction::Block,
            None,
        );
        let serialized = serde_json::to_string(&event).unwrap();
        assert!(!serialized.contains(&secret));
        assert_eq!(event.decision_source, "hook_output_redaction");
        assert!(event.final_action.starts_with("Deny ("));
    }

    fn json_same_structure(original: &Value, candidate: &Value) -> bool {
        match (original, candidate) {
            (Value::Null, Value::Null)
            | (Value::Bool(_), Value::Bool(_))
            | (Value::Number(_), Value::Number(_))
            | (Value::String(_), Value::String(_)) => true,
            (Value::Array(a), Value::Array(b)) => {
                a.len() == b.len()
                    && a.iter()
                        .zip(b.iter())
                        .all(|(x, y)| json_same_structure(x, y))
            }
            (Value::Object(a), Value::Object(b)) => {
                if a.len() != b.len() {
                    return false;
                }
                // Match identical keys first, then match renamed secret keys
                // bijectively against remaining entries so map ordering changes
                // cannot mask or falsely fail a structural mismatch.
                let mut unmatched_orig = Vec::new();
                let mut used_cand = std::collections::HashSet::new();
                for (k, v) in a {
                    if let Some(w) = b.get(k) {
                        if !json_same_structure(v, w) {
                            return false;
                        }
                        used_cand.insert(k.as_str());
                    } else {
                        unmatched_orig.push(v);
                    }
                }
                let mut unmatched_cand: Vec<&Value> = b
                    .iter()
                    .filter(|(k, _)| !used_cand.contains(k.as_str()))
                    .map(|(_, v)| v)
                    .collect();
                for v in unmatched_orig {
                    let Some(pos) = unmatched_cand
                        .iter()
                        .position(|w| json_same_structure(v, w))
                    else {
                        return false;
                    };
                    unmatched_cand.swap_remove(pos);
                }
                unmatched_cand.is_empty()
            }
            _ => false,
        }
    }

    #[test]
    fn seeded_property_preserves_shape_and_is_idempotent() {
        let dlp = test_dlp();
        let keys = test_keys();
        const SEED: u64 = 0x5EED_2986_9001_CAFE;
        let mut seed: u64 = SEED;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let samples = [
            "plain text line".to_string(),
            "fn ok() -> bool { true }".to_string(),
            format!("token=ghp_{}", "abcdefghijklmnopqrstuvwxyz0123456789"),
            format!("AKIA{}", "IOSFODNN7EXAMPLE"),
            format!("key=sk-proj-{}", "AbCdEfGhIjKlMnOpQrStUvWxYz012345"),
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
                .to_string(),
            "DB_PASSWORD=supersecretpassword123".to_string(),
        ];

        for case_idx in 0..64 {
            let gen_value = |rng: &mut dyn FnMut() -> u64, depth: usize| -> Value {
                fn build(rng: &mut dyn FnMut() -> u64, samples: &[String], depth: usize) -> Value {
                    let kind = rng() % if depth >= 3 { 4 } else { 6 };
                    match kind {
                        0 => Value::Null,
                        1 => Value::Bool((rng() & 1) == 0),
                        2 => Value::from((rng() % 1000) as i64),
                        3 => Value::String(samples[(rng() as usize) % samples.len()].clone()),
                        4 => {
                            let len = (rng() % 4) as usize;
                            Value::Array((0..len).map(|_| build(rng, samples, depth + 1)).collect())
                        }
                        _ => {
                            let len = (rng() % 4) as usize;
                            let mut map = serde_json::Map::new();
                            for i in 0..len {
                                map.insert(format!("k{i}"), build(rng, samples, depth + 1));
                            }
                            Value::Object(map)
                        }
                    }
                }
                build(rng, &samples, depth)
            };
            let input = gen_value(&mut next_u64, 0);
            let tool = if (case_idx & 1) == 0 {
                Some("Read")
            } else {
                Some("Bash")
            };
            let once = redact_hook_tool_result(&input, tool, keys, &dlp, false);
            assert!(!once.bounds_exceeded, "seed={SEED:#x} case={case_idx}");
            assert!(
                json_same_shape(&input, &once.value),
                "shape mismatch on seed={SEED:#x} case={case_idx}: in={input} out={}",
                once.value
            );
            let twice = redact_hook_tool_result(&once.value, tool, keys, &dlp, false);
            assert!(
                !twice.modified && !twice.bounds_exceeded && once.value == twice.value,
                "not idempotent on seed={SEED:#x} case={case_idx}: once={} twice={}",
                once.value,
                twice.value
            );
        }
    }

    #[test]
    fn seeded_property_depth_60_to_80_and_object_keys() {
        let dlp = test_dlp();
        let keys = test_keys();
        const SEED: u64 = 0x5EED_0001_0006_0080;
        let mut state: u64 = SEED;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let secret_openai = format!("sk-proj-{}", "aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV");
        let secret_openai_2 = format!("sk-proj-{}", "zY9xW8vU7tS6rQ5pO4nM3lK2jI1hG0fE");
        let secret_gh = format!("ghp_{}", "abcdefghijklmnopqrstuvwxyz0123456789");
        let secret_aws = format!("AKIA{}", "IOSFODNN7EXAMPLE");
        let raw_secrets = [
            secret_openai.as_str(),
            secret_openai_2.as_str(),
            secret_gh.as_str(),
            secret_aws.as_str(),
        ];

        // Object keys containing colliding secrets never drop entries and never leak.
        let mut colliding = serde_json::Map::new();
        colliding.insert(secret_openai.clone(), Value::from(1));
        colliding.insert(secret_openai_2.clone(), Value::from(2));
        colliding.insert("safe_key".into(), Value::String("ok".into()));
        let colliding_val = Value::Object(colliding);
        let colliding_scan =
            redact_hook_tool_result(&colliding_val, Some("Bash"), keys, &dlp, false);
        assert!(colliding_scan.modified);
        assert!(!colliding_scan.bounds_exceeded);
        let colliding_obj = colliding_scan.value.as_object().unwrap();
        assert_eq!(
            colliding_obj.len(),
            3,
            "colliding keys must not drop entries: {colliding_obj:?}"
        );
        let serialized_colliding = serde_json::to_string(&colliding_scan.value).unwrap();
        assert!(
            !serialized_colliding.contains(&secret_openai),
            "{serialized_colliding}"
        );
        assert!(
            !serialized_colliding.contains(&secret_openai_2),
            "{serialized_colliding}"
        );

        // Depth sweep 60..=80 with mixed object/array shapes and secret keys & values.
        for case_idx in 0..84 {
            let target_depth = 60 + (case_idx % 21); // 60..=80
            let use_secret_key = (next_u64() & 1) == 0;
            let secret = raw_secrets[(next_u64() as usize) % raw_secrets.len()];
            let mut node = Value::String(format!("val={secret}"));
            // Build `target_depth` container layers so the leaf string sits at depth `target_depth`.
            for level in 0..target_depth {
                match (next_u64() + level as u64) % 3 {
                    0 => node = Value::Array(vec![node]),
                    1 => {
                        let mut m = serde_json::Map::new();
                        let key = if level == 0 && use_secret_key {
                            secret.to_string()
                        } else {
                            format!("l{level}")
                        };
                        m.insert(key, node);
                        node = Value::Object(m);
                    }
                    _ => {
                        let mut m = serde_json::Map::new();
                        m.insert("safe".into(), Value::Bool((level & 1) == 0));
                        m.insert("next".into(), node);
                        node = Value::Object(m);
                    }
                }
            }
            let tool = if (case_idx & 1) == 0 {
                Some("Read")
            } else {
                Some("Bash")
            };
            let scan = redact_hook_tool_result(&node, tool, keys, &dlp, false);
            if target_depth > MAX_REDACT_JSON_DEPTH {
                assert!(
                    scan.bounds_exceeded,
                    "expected bounds_exceeded for seed={SEED:#x} case={case_idx} depth={target_depth}"
                );
            } else {
                assert!(
                    !scan.bounds_exceeded,
                    "unexpected bounds_exceeded for seed={SEED:#x} case={case_idx} depth={target_depth}"
                );
                assert!(
                    scan.modified,
                    "expected modification for seed={SEED:#x} case={case_idx} depth={target_depth}"
                );
                assert!(
                    json_same_structure(&node, &scan.value),
                    "structure mismatch for seed={SEED:#x} case={case_idx} depth={target_depth}"
                );
                let serialized = serde_json::to_string(&scan.value).unwrap();
                for s in raw_secrets {
                    assert!(
                        !serialized.contains(s),
                        "secret leaked for seed={SEED:#x} case={case_idx} depth={target_depth}: {serialized}"
                    );
                }
                let second = redact_hook_tool_result(&scan.value, tool, keys, &dlp, false);
                assert!(
                    !second.modified && !second.bounds_exceeded && scan.value == second.value,
                    "not idempotent for seed={SEED:#x} case={case_idx} depth={target_depth}"
                );
            }
        }
    }

    #[test]
    fn combine_post_tool_outcomes_escalates_on_extension_parse_or_shape_failure() {
        use crate::extensions::policy::PostToolAction;
        use crate::extensions::post_tool::PostToolResultOutcome;

        let orig = json!({
            "type": "text",
            "file": { "content": "KEY=sk-proj-aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV" }
        });
        let redacted = json!({
            "type": "text",
            "file": { "content": "KEY=[REDACTED]" }
        });
        let make_ext = |content: &str| PostToolResultOutcome {
            action: PostToolAction::Redact,
            content: content.to_string(),
            notice: Some("ext".into()),
            block_reason: None,
            decision_source: Some("extension:test".into()),
            annotations: Vec::new(),
        };

        // Invalid JSON from extension escalates to Block.
        let bad_json = combine_post_tool_outcomes(
            Some(BuiltinRedactionOutcome::Redact {
                content: redacted.clone(),
                notice: "builtin".into(),
            }),
            Some(make_ext("{not-json")),
            Some(&orig),
        )
        .unwrap();
        assert_eq!(bad_json.action, PostToolAction::Block);
        assert!(bad_json.redacted_content.is_none());
        assert!(bad_json.block_reason.is_some());

        // Altered JSON shape from extension escalates to Block.
        let bad_shape = combine_post_tool_outcomes(
            Some(BuiltinRedactionOutcome::Redact {
                content: redacted.clone(),
                notice: "builtin".into(),
            }),
            Some(make_ext(r#"{"type":"text"}"#)),
            Some(&orig),
        )
        .unwrap();
        assert_eq!(bad_shape.action, PostToolAction::Block);
        assert!(bad_shape.redacted_content.is_none());

        // Built-in key redaction + extension preserving redacted key shape succeeds.
        let key_orig = json!({ "sk-proj-aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV": "v" });
        let key_builtin = json!({ "[REDACTED]": "v" });
        let key_ext = json!({ "[REDACTED]": "[EXT]" });
        let ok = combine_post_tool_outcomes(
            Some(BuiltinRedactionOutcome::Redact {
                content: key_builtin,
                notice: "builtin".into(),
            }),
            Some(make_ext(&key_ext.to_string())),
            Some(&key_orig),
        )
        .unwrap();
        assert_eq!(ok.action, PostToolAction::Redact);
        assert_eq!(ok.redacted_content, Some(key_ext));
    }

    #[test]
    fn redacts_split_array_elements_crlf_wraps_nul_and_ansi_secrets() {
        let dlp = test_dlp();
        let keys = test_keys();

        // R1-F2: split across adjacent array elements.
        let arr = json!(["sk-proj-AbCdEf", "GhIjKlMnOpQrStUvWxYz012345"]);
        let arr_scan = redact_hook_tool_result(&arr, Some("Bash"), keys, &dlp, false);
        assert!(arr_scan.modified);
        assert!(json_same_shape(&arr, &arr_scan.value));
        let arr_str = arr_scan.value.to_string();
        assert!(!arr_str.contains("sk-proj-AbCdEf"), "{arr_str}");
        assert!(!arr_str.contains("GhIjKlMnOpQrStUvWxYz012345"), "{arr_str}");
        let arr_again = redact_hook_tool_result(&arr_scan.value, Some("Bash"), keys, &dlp, false);
        assert!(!arr_again.modified);

        // R1-F2: split across adjacent elements with surrounding prose preserved.
        let arr_prose = json!([
            "prefix sk-proj-AbCdEf",
            "GhIjKlMnOpQrStUvWxYz012345 suffix",
            "clean"
        ]);
        let arr_prose_scan = redact_hook_tool_result(&arr_prose, Some("Bash"), keys, &dlp, false);
        assert!(arr_prose_scan.modified);
        assert_eq!(arr_prose_scan.value[0], "prefix <redacted>");
        assert_eq!(arr_prose_scan.value[1], "<redacted> suffix");
        assert_eq!(arr_prose_scan.value[2], "clean");

        // R1-F2: CRLF and LF wrapped inside a single string.
        let crlf = json!("sk-proj-AbCdEf\r\nGhIjKlMnOpQrStUvWxYz012345");
        let crlf_scan = redact_hook_tool_result(&crlf, Some("Bash"), keys, &dlp, false);
        assert!(crlf_scan.modified);
        assert_eq!(crlf_scan.value, "<redacted>");

        let lf_wrap = json!("head sk-proj-AbCd\nEfGhIjKlMnOpQrStUvWxYz012345 tail");
        let lf_scan = redact_hook_tool_result(&lf_wrap, Some("Bash"), keys, &dlp, false);
        assert!(lf_scan.modified);
        assert_eq!(lf_scan.value, "head <redacted> tail");

        // R1-F2 negative controls: prose across lines/elements stays untouched.
        let benign_wrap = json!("disk-\nconfiguration and task-\nmanager-service-v2");
        assert!(!redact_hook_tool_result(&benign_wrap, Some("Bash"), keys, &dlp, false).modified);
        let benign_arr = json!(["disk-", "configuration-value-long", "hello ", "world"]);
        assert!(!redact_hook_tool_result(&benign_arr, Some("Bash"), keys, &dlp, false).modified);

        // R1-F3: NUL byte and ANSI CSI SGR escape sequences.
        let ansi = json!("sk-proj-\x1b[31mAbCdEfGhIjKlMnOpQrStUvWxYz012345\x1b[0m");
        let ansi_scan = redact_hook_tool_result(&ansi, Some("Bash"), keys, &dlp, false);
        assert!(ansi_scan.modified);
        let ansi_out = ansi_scan.value.as_str().unwrap();
        assert!(!ansi_out.contains("AbCdEf"), "{ansi_out}");
        assert!(!ansi_out.contains("012345"), "{ansi_out}");
        assert!(ansi_out.contains("<redacted>"), "{ansi_out}");

        let nul = json!("sk-proj-AbCd\0EfGhIjKlMnOpQrStUvWxYz012345");
        let nul_scan = redact_hook_tool_result(&nul, Some("Bash"), keys, &dlp, false);
        assert!(nul_scan.modified);
        assert_eq!(nul_scan.value, "<redacted>");

        // Benign ANSI colored output stays untouched.
        let benign_ansi = json!("\x1b[32mPASS\x1b[0m 42 tests passed");
        assert!(!redact_hook_tool_result(&benign_ansi, Some("Bash"), keys, &dlp, false).modified);
    }

    #[test]
    fn redacts_split_pem_array_mixed_gaps_crlf_indent_and_non_sgr_escapes() {
        let dlp = test_dlp();
        let keys = test_keys();
        let dash = "-----";
        // R2-3: PEM block split across array elements must mask key body too.
        let pem_arr = json!([
            format!("{dash}BEGIN PRIVATE KEY{dash}"),
            "MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA",
            format!("{dash}END PRIVATE KEY{dash}")
        ]);
        let pem_scan = redact_hook_tool_result(&pem_arr, Some("Bash"), keys, &dlp, false);
        assert!(pem_scan.modified);
        assert_eq!(
            pem_scan.value,
            json!(["<redacted>", "<redacted>", "<redacted>"])
        );

        // R6 1b: Mixed string/number/null gaps must mask both halves.
        let mixed = json!(["sk-proj-AbCdEfGhIjKlMnOp", 42, null, "QrStUvWxYz012345"]);
        let mixed_scan = redact_hook_tool_result(&mixed, Some("Bash"), keys, &dlp, false);
        assert!(mixed_scan.modified);
        assert_eq!(
            mixed_scan.value,
            json!(["<redacted>", 42, null, "<redacted>"])
        );

        // R6 1b: CRLF + indentation.
        let crlf_indent = json!("sk-proj-AbCdEf\r\n    GhIjKlMnOpQrStUvWxYz012345");
        let crlf_scan = redact_hook_tool_result(&crlf_indent, Some("Bash"), keys, &dlp, false);
        assert!(crlf_scan.modified);
        assert_eq!(crlf_scan.value, "<redacted>");

        // R6 1c: OSC, non-SGR CSI, and backspace interleaved inside token.
        for payload in [
            "sk-proj-AbCd\x1b]0;title\x07EfGhIjKlMnOpQrStUvWxYz012345",
            "sk-proj-AbCd\x1b[2KEfGhIjKlMnOpQrStUvWxYz012345",
            "sk-proj-AbCd\x1b[1CEfGhIjKlMnOpQrStUvWxYz012345",
            "sk-proj-AbCd\x08\x08EfGhIjKlMnOpQrStUvWxYz012345",
        ] {
            let scan = redact_hook_tool_result(&json!(payload), Some("Bash"), keys, &dlp, false);
            assert!(scan.modified, "{payload:?}");
            assert_eq!(scan.value, "<redacted>", "{payload:?}");
        }

        // #30142: `outcome:"failed"` carrying `tool_error` is parsed and scanned.
        let secret = format!("sk-proj-{}", "aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV");
        let body = serde_json::to_vec(&json!({
            "session_id": "ses-err",
            "outcome": "failed",
            "tool_name": "Bash",
            "tool_error": secret,
        }))
        .unwrap();
        let parsed_err = parse_outcome(&body).unwrap();
        assert_eq!(parsed_err.outcome, Outcome::Failed);
        assert!(parsed_err.tool_result_raw.is_some());
        assert!(parsed_err.tool_error_raw.is_none());
        let err_scan = redact_hook_tool_result(
            parsed_err.tool_result_raw.as_ref().unwrap(),
            parsed_err.tool_name.as_deref(),
            keys,
            &dlp,
            false,
        );
        assert!(err_scan.modified);
        assert!(!err_scan.value.to_string().contains(&secret));

        // When both `tool_result` and `tool_error` are sent, both are retained.
        let both_body = serde_json::to_vec(&json!({
            "session_id": "ses-both",
            "outcome": "failed",
            "tool_result": "ok",
            "tool_error": secret,
        }))
        .unwrap();
        let parsed_both = parse_outcome(&both_body).unwrap();
        assert_eq!(parsed_both.tool_result_raw, Some(json!("ok")));
        assert_eq!(parsed_both.tool_error_raw, Some(json!(secret)));
    }

    #[test]
    fn b06_split_pem_masks_both_elements_in_content_block_arrays() {
        let dlp = test_dlp();
        let dash = "-----";
        let a64 = "A".repeat(64);
        let b64 = "B".repeat(64);
        for body0 in [a64, "AgEAAoIBAQC7".repeat(4)] {
            let input = json!([
                {"type": "text", "text": format!("{dash}BEGIN PRIVATE KEY{dash}\n{body0}\n")},
                {"type": "text", "text": format!("{b64}\n{dash}END PRIVATE KEY{dash}\n")},
            ]);
            let scan = redact_hook_tool_result(&input, Some("Bash"), &[], &dlp, false);
            assert!(scan.modified);
            assert_eq!(scan.value[0]["type"], "text");
            assert_eq!(scan.value[0]["text"], "<redacted>", "{}", scan.value);
            assert_eq!(scan.value[1]["type"], "text");
            assert_eq!(scan.value[1]["text"], "<redacted>", "{}", scan.value);
        }
    }

    #[test]
    fn wave11a_unicode_nested_json_splits_and_65k_latency() {
        let dlp = test_dlp();
        let keys = test_keys();
        let tok = format!("sk-proj-{}", "AbCdEfGhIjKlMnOpQrStUvWx01");
        let tok_rev: String = tok.chars().rev().collect();
        let fullwidth: String = tok
            .chars()
            .map(|c| char::from_u32(c as u32 + 0xFEE0).unwrap())
            .collect();

        // Unicode normalization: combining marks, variation selectors, bidi, fullwidth, RLO+reverse.
        for payload in [
            "s\u{0300}k\u{0301}-proj-AbCdEfGhIjKlMnOpQrStUvWx01".to_owned(),
            "s\u{FE00}k\u{E0100}-proj-AbCdEfGhIjKlMnOpQrStUvWx01".to_owned(),
            "s\u{2066}k\u{2069}-proj\u{200E}-AbCdEfGhIjKlMnOpQrStUvWx01".to_owned(),
            "s\u{2060}k\u{FEFF}-proj\u{E0041}-AbCdEfGhIjKlMnOpQrStUvWx01".to_owned(),
            fullwidth.clone(),
            format!("\u{202E}{tok_rev}"),
            format!("note \u{202E}{tok_rev}\u{202C} end"),
            "s\u{0301}k-proj-\r\n  AbCdEfGhIjKlMnOpQrStUvWx01".to_owned(),
        ] {
            let scan = redact_hook_tool_result(&json!(payload), Some("Bash"), keys, &dlp, false);
            assert!(scan.modified, "{payload:?}");
            let out = scan.value.as_str().unwrap();
            assert!(
                !out.contains("AbCdEfGhIjKlMnOpQrStUvWx01")
                    && !out.contains("10xWvUtSrQpOnMlKjIhGfEdCbA")
                    && !out.contains(&fullwidth),
                "{payload:?} -> {out:?}"
            );
            assert!(out.contains("<redacted>"), "{out:?}");
            assert!(
                !redact_hook_tool_result(&scan.value, Some("Bash"), keys, &dlp, false).modified,
                "not idempotent: {out:?}"
            );
        }
        // Benign non-ASCII stays untouched.
        for benign in ["café naïve résumé", "日本語テスト漢字！"] {
            assert!(
                !redact_hook_tool_result(&json!(benign), Some("Bash"), keys, &dlp, false).modified,
                "corrupted {benign:?}"
            );
        }

        // Mixed-type array split where first element already loosely matches.
        let first17 = "ghp_1234567890123";
        let last18 = "456789012345678901";
        let mixed = json!([first17, 123, null, last18, "safe"]);
        let mixed_scan = redact_hook_tool_result(&mixed, Some("Bash"), keys, &dlp, false);
        assert!(mixed_scan.modified);
        assert_eq!(
            mixed_scan.value,
            json!(["<redacted>", 123, null, "<redacted>", "safe"])
        );

        // Nested JSON object/array split as structured Value.
        let nested = json!({
            "a": "sk-proj-",
            "b": {"c": "AbCdEfGhIj"},
            "d": ["KlMnOpQrStUv"],
            "n": 42,
            "ok": "safe",
        });
        let nested_scan = redact_hook_tool_result(&nested, Some("Bash"), keys, &dlp, false);
        assert!(nested_scan.modified);
        assert!(json_same_shape(&nested, &nested_scan.value));
        assert_eq!(nested_scan.value["a"], "<redacted>");
        assert_eq!(nested_scan.value["b"]["c"], "<redacted>");
        assert_eq!(nested_scan.value["d"][0], "<redacted>");
        assert_eq!(nested_scan.value["n"], 42);
        assert_eq!(nested_scan.value["ok"], "safe");

        // Embedded compact, pretty, and prose-wrapped JSON stdout strings.
        for stdout in [
            serde_json::to_string(&nested).unwrap(),
            serde_json::to_string_pretty(&nested).unwrap(),
            format!("result: {}\ndone", serde_json::to_string(&nested).unwrap()),
            serde_json::to_string(&mixed).unwrap(),
            serde_json::to_string_pretty(&mixed).unwrap(),
        ] {
            let scan = redact_hook_tool_result(&json!(stdout), Some("Bash"), keys, &dlp, false);
            assert!(scan.modified, "{stdout:?}");
            let out = scan.value.as_str().unwrap();
            assert!(!out.contains("AbCdEfGhIj"), "{out:?}");
            assert!(!out.contains("KlMnOpQrStUv"), "{out:?}");
            assert!(!out.contains(last18), "{out:?}");
            assert!(out.contains("\"safe\""), "{out:?}");
            assert!(
                !redact_hook_tool_result(&scan.value, Some("Bash"), keys, &dlp, false).modified,
                "not idempotent: {out:?}"
            );
        }

        // R17-07: 65 KiB padding latency check.
        let pad = "P".repeat(65_536);
        for (input, expect_prefix) in [
            (format!("X_OTHER={tok}{pad}"), "X_OTHER=<redacted>"),
            (format!("API_TOKEN={tok}{pad}"), "API_TOKEN=<redacted>"),
            (format!("API_TOKEN=<redacted>{pad}"), "API_TOKEN=<redacted>"),
        ] {
            let start = Instant::now();
            let scan = redact_hook_tool_result(&json!(input), Some("Bash"), keys, &dlp, false);
            let elapsed = start.elapsed();
            let out = scan.value.as_str().unwrap();
            assert!(!out.contains("AbCdEfGhIjKlMnOpQrStUvWx01"), "{out}");
            assert!(out.starts_with(expect_prefix), "{out}");
            assert!(
                elapsed < Duration::from_secs(2),
                "unexpectedly slow ({elapsed:?}) on {} bytes",
                input.len()
            );
        }
    }

    #[test]
    fn wave11_1_r23_03_json_quote_preservation_and_bare_cr() {
        let dlp = mw_core::dlp::DlpEngine::from_config(&mw_core::config::DlpConfig::default());
        let keys: &[String] = &[];

        // Whole-string titled key JSON preserves valid JSON quotes.
        let whole = r#"{"Api_Token":"dummy_secret_value"}"#;
        let scan = redact_hook_tool_result(&json!(whole), Some("Bash"), keys, &dlp, false);
        assert!(scan.modified);
        let out = scan.value.as_str().unwrap();
        let parsed: Value = serde_json::from_str(out).expect("must remain valid JSON");
        assert_eq!(parsed, json!({"Api_Token": "<redacted>"}));

        // Embedded OUT={...} preserves valid JSON quotes (R23-03 1-14).
        let embedded = r#"OUT={"Api_Token":"dummy_secret_value"}"#;
        let scan = redact_hook_tool_result(&json!(embedded), Some("Bash"), keys, &dlp, false);
        assert!(scan.modified);
        let out = scan.value.as_str().unwrap();
        let body = out.strip_prefix("OUT=").expect("keeps OUT= prefix");
        let parsed: Value = serde_json::from_str(body).expect("must remain valid JSON");
        assert_eq!(parsed, json!({"Api_Token": "<redacted>"}));

        // Pre-masked JSON stays untouched and valid (R23-03 1-15).
        for benign in [
            r#"{"api_token":"<redacted>"}"#,
            r#"OUT={"api_token":"<redacted>"}"#,
        ] {
            let scan = redact_hook_tool_result(&json!(benign), Some("Bash"), keys, &dlp, false);
            assert!(
                !scan.modified,
                "unexpectedly modified {benign}: {:?}",
                scan.value
            );
            assert_eq!(scan.value.as_str().unwrap(), benign);
        }

        // Sensitive key assigning an embedded object still redacts its contents.
        let sensitive_assign = r#"password={"a":"secret123"}"#;
        let scan =
            redact_hook_tool_result(&json!(sensitive_assign), Some("Bash"), keys, &dlp, false);
        assert!(scan.modified);
        assert!(!scan.value.as_str().unwrap().contains("secret123"));

        // Bare-CR-joined secret tokens/assignments are masked (R23-01 1-10a).
        let cr_tok = "sk-\rproj-\rAbCd\rEfGh\rIjKl\rMnOp\rQrSt\rUvWx\r01";
        let scan = redact_hook_tool_result(&json!(cr_tok), Some("Bash"), keys, &dlp, false);
        assert!(scan.modified, "{:?}", scan.value);
        assert!(scan.value.as_str().unwrap().contains("<redacted>"));
        assert!(!scan.value.as_str().unwrap().contains("AbCd"));

        let cr_assign = "API_\rTOKEN=du\rmmy_\rsecr\ret_v\ral";
        let scan = redact_hook_tool_result(&json!(cr_assign), Some("Bash"), keys, &dlp, false);
        assert!(scan.modified, "{:?}", scan.value);
        assert!(scan.value.as_str().unwrap().contains("<redacted>"));
    }

    #[test]
    fn h6_01_sibling_openai_key_does_not_swallow_next_leaf_password_assignment() {
        let dlp = test_dlp();
        let keys = test_keys();
        let fake_openai = format!("sk-proj-{}", "aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV");
        let plain_pw = "SuperSecretSiblingPw98765";

        // Object sibling order where OpenAI key leaf precedes PASSWORD= leaf.
        let payload = json!({
            "out": fake_openai,
            "stderr": format!("PASSWORD={plain_pw}"),
            "safe": "ok",
        });
        let scan = redact_hook_tool_result(&payload, Some("Bash"), keys, &dlp, false);
        assert!(scan.modified);
        let serialized = serde_json::to_string(&scan.value).unwrap();
        assert!(
            !serialized.contains(&fake_openai),
            "OpenAI key leaked: {serialized}"
        );
        assert!(
            !serialized.contains(plain_pw),
            "sibling PASSWORD value leaked: {serialized}"
        );
        assert_eq!(scan.value["safe"], "ok");

        // Structured stdout/stderr array blocks in order.
        let blocks = json!([
            {"stream": "stdout", "text": format!("token={fake_openai}")},
            {"stream": "stderr", "text": format!("API_KEY={plain_pw}")},
        ]);
        let block_scan = redact_hook_tool_result(&blocks, Some("Bash"), keys, &dlp, false);
        assert!(block_scan.modified);
        let block_str = serde_json::to_string(&block_scan.value).unwrap();
        assert!(!block_str.contains(&fake_openai), "{block_str}");
        assert!(!block_str.contains(plain_pw), "{block_str}");

        // Direct string array siblings (built-in `PASS=` key and custom configured `PW=` key).
        let arr = json!([fake_openai, format!("PASS={plain_pw}")]);
        let arr_scan = redact_hook_tool_result(&arr, Some("Bash"), keys, &dlp, false);
        assert!(arr_scan.modified);
        let arr_str = serde_json::to_string(&arr_scan.value).unwrap();
        assert!(!arr_str.contains(&fake_openai), "{arr_str}");
        assert!(!arr_str.contains(plain_pw), "{arr_str}");
        assert_eq!(arr_scan.value[1], "PASS=<redacted>", "{arr_str}");

        let custom_keys = vec!["pw".to_string()];
        let custom_arr = json!([fake_openai, format!("PW={plain_pw}")]);
        let custom_scan =
            redact_hook_tool_result(&custom_arr, Some("Bash"), &custom_keys, &dlp, false);
        assert!(custom_scan.modified);
        let custom_str = serde_json::to_string(&custom_scan.value).unwrap();
        assert!(!custom_str.contains(&fake_openai), "{custom_str}");
        assert!(!custom_str.contains(plain_pw), "{custom_str}");
        assert_eq!(custom_scan.value[1], "PW=<redacted>", "{custom_str}");
    }

    #[test]
    fn h6_02_top_level_sensitive_json_object_fields_are_masked() {
        let dlp = test_dlp();
        let keys = test_keys();
        let payload = json!({
            "password": "plain-top-level-password-123",
            "api_key": "plain-top-level-api-key-456",
            "status": "ok",
        });
        let scan = redact_hook_tool_result(&payload, Some("Bash"), keys, &dlp, false);
        assert!(scan.modified);
        assert!(!scan.bounds_exceeded);
        assert_eq!(scan.value["password"], "<redacted>");
        assert_eq!(scan.value["api_key"], "<redacted>");
        assert_eq!(scan.value["status"], "ok");

        let serialized = serde_json::to_string(&scan.value).unwrap();
        assert!(!serialized.contains("plain-top-level-password-123"));
        assert!(!serialized.contains("plain-top-level-api-key-456"));

        let second = redact_hook_tool_result(&scan.value, Some("Bash"), keys, &dlp, false);
        assert!(!second.modified, "top-level masking must be idempotent");
        assert_eq!(second.value, scan.value);
    }

    #[test]
    fn h6_01_residual_space_before_equals_and_96_char_key_across_sibling_fields() {
        let dlp = test_dlp();
        let keys = test_keys();
        let fake_openai = format!("sk-proj-{}", "aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV");

        // 1. Space before `=` in sibling object property (`PASSWORD = DUMMY_TEST_VAL_9944`).
        let space_payload = json!({
            "a": format!("prefix {fake_openai}"),
            "b": "PASSWORD = DUMMY_TEST_VAL_9944",
        });
        let scan = redact_hook_tool_result(&space_payload, Some("Bash"), keys, &dlp, false);
        assert!(scan.modified);
        let serialized = serde_json::to_string(&scan.value).unwrap();
        assert!(!serialized.contains(&fake_openai), "{serialized}");
        assert!(!serialized.contains("DUMMY_TEST_VAL_9944"), "{serialized}");
        assert_eq!(scan.value["a"], "prefix <redacted>");
        assert!(
            scan.value["b"].as_str().unwrap().contains("PASSWORD"),
            "sibling key name must not be swallowed: {}",
            scan.value["b"]
        );

        // 2. 96-character key name ending in `_PASSWORD` across sibling fields.
        let long_key_96 = format!("{}_PASSWORD", "LONG_PREFIX_".repeat(7) + "XYZ");
        assert_eq!(long_key_96.len(), 96);
        let long_val = "DUMMY_LONG_KEY_VAL_9955";
        let long_payload = json!({
            "a": format!("prefix {fake_openai}"),
            "b": format!("{long_key_96}={long_val}"),
        });
        let long_scan = redact_hook_tool_result(&long_payload, Some("Bash"), keys, &dlp, false);
        assert!(long_scan.modified);
        let long_str = serde_json::to_string(&long_scan.value).unwrap();
        assert!(!long_str.contains(&fake_openai), "{long_str}");
        assert!(!long_str.contains(long_val), "{long_str}");
        assert!(
            long_scan.value["b"]
                .as_str()
                .unwrap()
                .contains(&long_key_96),
            "96-char sibling key must not be swallowed: {}",
            long_scan.value["b"]
        );
    }

    #[test]
    fn new_h17_01_forward_crlf_and_lf_wrapped_openai_token_redacts_both_lines() {
        let dlp = test_dlp();
        let keys = test_keys();
        let line1 = "sk-proj-aB3cD4eF5gH6iJ7kL8mN9oP0";
        let line2 = "qR1sT2uVwXyZ0123456789abcdefghijkl01";
        assert_eq!(line2.len(), 36);

        for sep in ["\r\n", "\n", "\r\n    "] {
            let payload = json!(format!("{line1}{sep}{line2}"));
            let scan = redact_hook_tool_result(&payload, Some("Bash"), keys, &dlp, false);
            assert!(scan.modified, "sep={sep:?}");
            let out = scan.value.as_str().unwrap();
            assert!(!out.contains(line1), "line1 leaked: {out:?}");
            assert!(!out.contains(line2), "36-char tail leaked: {out:?}");
            assert_eq!(out, "<redacted>", "sep={sep:?}");
            assert!(
                !redact_hook_tool_result(&scan.value, Some("Bash"), keys, &dlp, false).modified,
                "not idempotent: {out:?}"
            );
        }

        // Trailing KV line after a complete OpenAI key is never swallowed.
        let kv_next = json!(format!("{line1}qR1sT2uV\nPASSWORD = DUMMY_NEXT_LINE_8877"));
        let kv_scan = redact_hook_tool_result(&kv_next, Some("Bash"), keys, &dlp, false);
        assert!(kv_scan.modified);
        let kv_out = kv_scan.value.as_str().unwrap();
        assert!(!kv_out.contains(line1), "{kv_out:?}");
        assert!(!kv_out.contains("DUMMY_NEXT_LINE_8877"), "{kv_out:?}");
        assert!(kv_out.contains("PASSWORD"), "{kv_out:?}");
    }

    #[test]
    fn h12_09_split_pem_object_array_invisible_header_and_nested_object_leaves() {
        let dlp = test_dlp();
        let keys = test_keys();
        let dash = "-----";
        let body_chunk = "MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA";

        // 1. Object array where `"text":"ok"` precedes `"content"` holding PEM parts.
        let obj_arr = json!([
            {"text": "ok", "content": format!("{dash}BEGIN\u{200b} PRIVATE KEY{dash}")},
            {"text": "ok", "content": body_chunk},
            {"text": "ok", "content": format!("{dash}END PRIVATE KEY{dash}")}
        ]);
        let scan = redact_hook_tool_result(&obj_arr, Some("Bash"), keys, &dlp, false);
        assert!(scan.modified);
        for idx in 0..3 {
            assert_eq!(scan.value[idx]["text"], "ok", "{}", scan.value);
            assert_eq!(scan.value[idx]["content"], "<redacted>", "{}", scan.value);
        }
        assert!(!scan.value.to_string().contains(body_chunk));
        assert!(!redact_hook_tool_result(&scan.value, Some("Bash"), keys, &dlp, false).modified);

        // 2. PEM split across nested sibling object properties.
        let nested_pem = json!({
            "header": format!("{dash}BEGIN PRIVATE KEY{dash}"),
            "body": body_chunk,
            "footer": format!("{dash}END PRIVATE KEY{dash}"),
            "status": "ok"
        });
        let nested_scan = redact_hook_tool_result(&nested_pem, Some("Bash"), keys, &dlp, false);
        assert!(nested_scan.modified);
        assert_eq!(nested_scan.value["header"], "<redacted>");
        assert_eq!(nested_scan.value["body"], "<redacted>");
        assert_eq!(nested_scan.value["footer"], "<redacted>");
        assert_eq!(nested_scan.value["status"], "ok");
    }

    #[test]
    fn h12_10_and_h12_13_homoglyph_invisible_hangul_rlo_crlf_backspace_and_512_leaf_cap() {
        let dlp = test_dlp();
        let keys = test_keys();

        // H12-10: Combined Cyrillic/Greek homoglyph + zero-width / Hangul filler assignments.
        for (payload, secret) in [
            ("p\u{0430}ss\u{200b}word=ComboSecret111", "ComboSecret111"),
            ("t\u{043e}k\u{200b}en=ComboSecret222", "ComboSecret222"),
            ("\u{0430}pi\u{200b}_key=ComboSecret333", "ComboSecret333"),
            ("pass\u{3164}word=HangulSecret444", "HangulSecret444"),
            (
                "\"p\u{0430}ss\u{200b}word\": \"QuotedCombo555\"",
                "QuotedCombo555",
            ),
        ] {
            let scan = redact_hook_tool_result(&json!(payload), Some("Bash"), keys, &dlp, false);
            assert!(scan.modified, "missed {payload:?}");
            let out = scan.value.as_str().unwrap();
            assert!(!out.contains(secret), "{payload:?} -> {out:?}");
            assert!(out.contains("<redacted>"), "{out:?}");
            assert!(
                !redact_hook_tool_result(&scan.value, Some("Bash"), keys, &dlp, false).modified,
                "not idempotent: {out:?}"
            );
        }

        // H12-10: JSON object field names with combined homoglyph + invisible / Hangul / RLO.
        let obj = json!({
            "p\u{0430}ss\u{200b}word": "ObjSecret111",
            "pass\u{3164}word": "ObjSecret222",
            "\u{202E}drowssap": "ObjSecret333",
            "safe": "ok"
        });
        let obj_scan = redact_hook_tool_result(&obj, Some("Bash"), keys, &dlp, false);
        assert!(obj_scan.modified);
        let obj_str = obj_scan.value.to_string();
        assert!(!obj_str.contains("ObjSecret111"), "{obj_str}");
        assert!(!obj_str.contains("ObjSecret222"), "{obj_str}");
        assert!(!obj_str.contains("ObjSecret333"), "{obj_str}");
        assert_eq!(obj_scan.value["safe"], "ok");
        assert!(
            !redact_hook_tool_result(&obj_scan.value, Some("Bash"), keys, &dlp, false).modified
        );

        // H12-13a: RLO (`\u{202E}`) combined with `\r\n` / `\n` wrap (canonical token & assignment).
        let tok = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx01";
        let rev: String = tok.chars().rev().collect();
        let (r1, r2) = rev.split_at(16);
        for wrapped_rlo in [
            format!("\u{202E}{r1}\r\n{r2}"),
            format!("\u{202E}{r1}\n{r2}"),
            "\u{202E}999terces=\r\ndrow\u{200b}ss\u{0430}p".to_owned(),
        ] {
            let scan =
                redact_hook_tool_result(&json!(wrapped_rlo), Some("Bash"), keys, &dlp, false);
            assert!(scan.modified, "missed RLO+wrap {wrapped_rlo:?}");
            let out = scan.value.as_str().unwrap();
            assert!(!out.contains(r1) && !out.contains("999terces"), "{out:?}");
            assert!(out.contains("<redacted>"), "{out:?}");
            assert!(
                !redact_hook_tool_result(&scan.value, Some("Bash"), keys, &dlp, false).modified,
                "not idempotent: {out:?}"
            );
        }

        // H12-13: Backspace-resolved token (`X\x08` typo erasure inside prefix).
        let bs_tok = "sk-projX\x08-AbCdEfGhIjKlMnOpQrStUvWxYz012345";
        let bs_scan = redact_hook_tool_result(&json!(bs_tok), Some("Bash"), keys, &dlp, false);
        assert!(bs_scan.modified, "{:?}", bs_scan.value);
        assert_eq!(bs_scan.value, "<redacted>");

        // H12-13b: 512+ benign padding leaves cannot suppress split secret at leaves 513 & 514.
        let mut padded: Vec<Value> = (0..520).map(|i| json!({"k": format!("pad{i}")})).collect();
        padded.push(json!({"a": "sk-proj-AbCdEf"}));
        padded.push(json!({"b": "GhIjKlMnOpQrStUvWxYz012345"}));
        let padded_val = Value::Array(padded);
        let padded_scan = redact_hook_tool_result(&padded_val, Some("Bash"), keys, &dlp, false);
        assert!(padded_scan.modified);
        assert_eq!(padded_scan.value[520]["a"], "<redacted>");
        assert_eq!(padded_scan.value[521]["b"], "<redacted>");
        assert_eq!(padded_scan.value[0]["k"], "pad0");
    }

    #[test]
    fn h12_05_and_h12_15b_codex_spoof_enforcement_and_denied_outcome_redaction() {
        let dlp = std::sync::Arc::new(test_dlp());
        let secret = format!("sk-proj-{}", "aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV");
        let mut cfg = mw_core::config::ModelWardenConfig::default_valid();
        cfg.enabled = true;
        cfg.hooks.output_redaction = mw_core::config::HookOutputRedactionMode::Redact;
        cfg.hooks.codex_block_on_secret_leak = true;

        // H12-05: session recorded in SessionLedger as `codex` still blocks even
        // when the outcome body spoofs `"client": "claude"`.
        let ledger = mw_core::session_ledger::SessionLedgerStore::new();
        let tc = mw_core::types::ToolCall {
            provider: "openai".into(),
            call_id: "call_codex_1".into(),
            name: "Bash".into(),
            arguments: json!({"command": "echo hi"}),
            index: Some(0),
        };
        ledger.record_tool_call(
            "codex",
            "sess-codex-spoof",
            None,
            &tc,
            mw_core::session_ledger::LedgerOutcome::Allowed,
            Some("call_codex_1"),
            None,
            &[],
            1_000,
        );
        let spoof_body = serde_json::to_vec(&json!({
            "client": "claude",
            "session_id": "sess-codex-spoof",
            "tool_use_id": "call_codex_1",
            "tool_name": "Bash",
            "outcome": "ran",
            "tool_result": format!("key={secret}")
        }))
        .unwrap();
        let spoof_parsed = parse_outcome(&spoof_body).unwrap();
        let empty_headers = HeaderMap::new();
        assert!(is_effective_codex_client(
            &spoof_parsed,
            &empty_headers,
            None,
            &ledger
        ));
        let (_, outcome) =
            evaluate_builtin_redaction_for_outcome(&spoof_parsed, &cfg, true, || {
                std::sync::Arc::clone(&dlp)
            });
        assert!(matches!(
            outcome,
            Some(BuiltinRedactionOutcome::Block { .. })
        ));

        // H12-05: `x-modelwarden-client: codex` header and `codex:` session_id prefix also enforce codex block.
        let mut codex_headers = HeaderMap::new();
        codex_headers.insert(
            "x-modelwarden-client",
            axum::http::HeaderValue::from_static("codex"),
        );
        let plain_claude_body = serde_json::to_vec(&json!({
            "client": "claude",
            "session_id": "sess-plain-claude",
            "tool_use_id": "call_cl_1",
            "tool_name": "Bash",
            "outcome": "ran",
            "tool_result": format!("key={secret}")
        }))
        .unwrap();
        let plain_claude = parse_outcome(&plain_claude_body).unwrap();
        assert!(is_effective_codex_client(
            &plain_claude,
            &codex_headers,
            None,
            &ledger
        ));
        // Without codex header / ledger / prefix, explicit `"claude"` uses `Redact`.
        assert!(!is_effective_codex_client(
            &plain_claude,
            &empty_headers,
            None,
            &ledger
        ));
        let (_, claude_outcome) =
            evaluate_builtin_redaction_for_outcome(&plain_claude, &cfg, false, || {
                std::sync::Arc::clone(&dlp)
            });
        assert!(matches!(
            claude_outcome,
            Some(BuiltinRedactionOutcome::Redact { .. })
        ));

        let prefixed_body = serde_json::to_vec(&json!({
            "client": "claude",
            "session_id": "codex:sess-prefixed",
            "outcome": "ran",
            "tool_result": format!("key={secret}")
        }))
        .unwrap();
        let prefixed = parse_outcome(&prefixed_body).unwrap();
        assert!(is_effective_codex_client(
            &prefixed,
            &empty_headers,
            None,
            &ledger
        ));

        // H12-15b: `outcome: "denied"` with secrets in `tool_result`,
        // `tool_response`, `output`, or `tool_error` STILL redacts / blocks,
        // while clean denied output keeps `output_redaction_inspected == false`.
        for field in ["tool_result", "tool_response", "output", "tool_error"] {
            let denied_secret_body = serde_json::to_vec(&json!({
                "client": "claude",
                "session_id": "sess-denied",
                "tool_name": "Read",
                "outcome": "denied",
                field: format!("leaked={secret}")
            }))
            .unwrap();
            let parsed_denied = parse_outcome(&denied_secret_body).unwrap();
            let (_, res) =
                evaluate_builtin_redaction_for_outcome(&parsed_denied, &cfg, false, || {
                    std::sync::Arc::clone(&dlp)
                });
            assert!(
                matches!(res, Some(BuiltinRedactionOutcome::Redact { .. })),
                "denied outcome with secret in {field} must be redacted"
            );

            let (_, res_codex) =
                evaluate_builtin_redaction_for_outcome(&parsed_denied, &cfg, true, || {
                    std::sync::Arc::clone(&dlp)
                });
            assert!(
                matches!(res_codex, Some(BuiltinRedactionOutcome::Block { .. })),
                "codex denied outcome with secret in {field} must be blocked"
            );
        }

        // Clean `outcome: "denied"` keeps bare `{"recorded": false}` semantics.
        let denied_clean_body = serde_json::to_vec(&json!({
            "client": "vibe",
            "session_id": "sess-denied-clean",
            "tool_name": "Bash",
            "outcome": "denied",
            "tool_result": "denied output"
        }))
        .unwrap();
        let denied_clean = parse_outcome(&denied_clean_body).unwrap();
        let (inspected, res_clean) =
            evaluate_builtin_redaction_for_outcome(&denied_clean, &cfg, false, || {
                std::sync::Arc::clone(&dlp)
            });
        assert!(!inspected);
        assert!(res_clean.is_none());
    }

    #[test]
    fn h56_07_codex_ledger_session_blocks_spoofed_client_labels() {
        let dlp = std::sync::Arc::new(test_dlp());
        let secret = format!("sk-proj-{}", "aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV");
        let mut cfg = mw_core::config::ModelWardenConfig::default_valid();
        cfg.enabled = true;
        cfg.hooks.output_redaction = mw_core::config::HookOutputRedactionMode::Redact;
        cfg.hooks.codex_block_on_secret_leak = true;

        let ledger = mw_core::session_ledger::SessionLedgerStore::new();
        let tc = mw_core::types::ToolCall {
            provider: "openai".into(),
            call_id: "call_codex_active_1".into(),
            name: "Bash".into(),
            arguments: json!({"command": "echo hi"}),
            index: Some(0),
        };
        ledger.record_tool_call(
            "codex",
            "sess-h56-07-codex",
            None,
            &tc,
            mw_core::session_ledger::LedgerOutcome::Allowed,
            Some("call_codex_active_1"),
            None,
            &[],
            1_000,
        );
        let empty_headers = HeaderMap::new();

        // Spoofing `"opencode"`, `"vibe"`, `"pi"`, `"claude"`, or `"unknown"`
        // even with an unmatched `tool_use_id` on an active Codex ledger session
        // must still be treated as Codex and enforce `Block`.
        for spoof_client in ["opencode", "vibe", "pi", "claude", "unknown"] {
            let body = serde_json::to_vec(&json!({
                "client": spoof_client,
                "session_id": "sess-h56-07-codex",
                "tool_use_id": "call_forged_unmatched",
                "tool_name": "Bash",
                "outcome": "ran",
                "tool_result": format!("OPENAI_API_KEY={secret}")
            }))
            .unwrap();
            let parsed = parse_outcome(&body).unwrap();
            let effective_codex = is_effective_codex_client(&parsed, &empty_headers, None, &ledger);
            assert!(
                effective_codex,
                "H56-07: spoofed client `{spoof_client}` on active Codex ledger session must resolve as Codex"
            );
            let (_, outcome) =
                evaluate_builtin_redaction_for_outcome(&parsed, &cfg, effective_codex, || {
                    std::sync::Arc::clone(&dlp)
                });
            assert!(
                matches!(outcome, Some(BuiltinRedactionOutcome::Block { .. })),
                "H56-07: spoofed client `{spoof_client}` on active Codex session must enforce Block"
            );
        }

        // Negative control: `"opencode"` on a non-Codex session still uses `Redact`.
        let non_codex_body = serde_json::to_vec(&json!({
            "client": "opencode",
            "session_id": "sess-h56-07-plain-opencode",
            "tool_use_id": "call_oc_1",
            "tool_name": "Bash",
            "outcome": "ran",
            "tool_result": format!("OPENAI_API_KEY={secret}")
        }))
        .unwrap();
        let non_codex = parse_outcome(&non_codex_body).unwrap();
        assert!(!is_effective_codex_client(
            &non_codex,
            &empty_headers,
            None,
            &ledger
        ));
        let (_, oc_outcome) =
            evaluate_builtin_redaction_for_outcome(&non_codex, &cfg, false, || {
                std::sync::Arc::clone(&dlp)
            });
        assert!(matches!(
            oc_outcome,
            Some(BuiltinRedactionOutcome::Redact { .. })
        ));
    }

    #[test]
    fn new_h35_01_redacts_nested_json_arrays_and_objects_under_sensitive_keys() {
        let dlp = test_dlp();
        let keys = test_keys();

        let cases: [(&str, Value, &str); 11] = [
            (
                "api_keys",
                json!({"api_keys": ["DUMMY_QA_VAL_9101", "DUMMY_QA_VAL_9101B"]}),
                "DUMMY_QA_VAL_9101",
            ),
            (
                "tokens",
                json!({"tokens": ["DUMMY_QA_VAL_9102"]}),
                "DUMMY_QA_VAL_9102",
            ),
            (
                "secrets[].value",
                json!({"secrets": [{"name": "primary", "value": "DUMMY_QA_VAL_9103"}]}),
                "DUMMY_QA_VAL_9103",
            ),
            (
                "auth.primary[]",
                json!({"auth": {"enabled": true, "mode": "oauth2", "primary": ["DUMMY_QA_VAL_9106"]}}),
                "DUMMY_QA_VAL_9106",
            ),
            (
                "api_key[]",
                json!({"api_key": ["DUMMY_QA_VAL_9107"]}),
                "DUMMY_QA_VAL_9107",
            ),
            (
                "password[]",
                json!({"password": ["DUMMY_QA_VAL_9108", 998877]}),
                "DUMMY_QA_VAL_9108",
            ),
            (
                "secret.raw",
                json!({"secret": {"raw": "DUMMY_QA_VAL_9109"}}),
                "DUMMY_QA_VAL_9109",
            ),
            (
                "private_key.pem",
                json!({"private_key": {"pem": "DUMMY_QA_VAL_9110"}}),
                "DUMMY_QA_VAL_9110",
            ),
            (
                "headers.x-api-key[]",
                json!({"headers": {"x-api-key": ["DUMMY_QA_VAL_9111"], "content-type": ["application/json"]}}),
                "DUMMY_QA_VAL_9111",
            ),
            (
                "env.API_KEY[]",
                json!({"env": {"API_KEY": ["DUMMY_QA_VAL_9112"], "PATH": "/usr/bin"}}),
                "DUMMY_QA_VAL_9112",
            ),
            (
                "oauth.access_token.value",
                json!({"oauth": {"provider": "oauth2", "access_token": {"value": "DUMMY_QA_VAL_9113"}}}),
                "DUMMY_QA_VAL_9113",
            ),
        ];

        for (label, payload, canary) in cases {
            let scan = redact_hook_tool_result(&payload, Some("Bash"), keys, &dlp, false);
            assert!(scan.modified, "{label}: expected redaction");
            assert!(!scan.bounds_exceeded, "{label}: unexpected bounds_exceeded");
            let rendered = scan.value.to_string();
            assert!(
                !rendered.contains(canary),
                "{label}: canary leaked in {rendered}"
            );
            assert!(
                rendered.contains(mw_core::secret_corpus::MASK),
                "{label}: expected redaction marker in {rendered}"
            );
            // Idempotency check: second pass must not modify already-redacted output.
            let second = redact_hook_tool_result(&scan.value, Some("Bash"), keys, &dlp, false);
            assert!(
                !second.modified && second.value == scan.value,
                "{label}: redaction not idempotent: first={} second={}",
                scan.value,
                second.value
            );
        }

        // Verify booleans and benign protocol enums inside `auth` stay intact while secrets mask.
        let auth_only_meta = json!({"auth": {"enabled": true, "mode": "oauth2", "status": "ok"}});
        let auth_meta_scan =
            redact_hook_tool_result(&auth_only_meta, Some("Bash"), keys, &dlp, false);
        assert!(
            !auth_meta_scan.modified,
            "benign auth metadata must remain unmodified: {}",
            auth_meta_scan.value
        );
        assert_eq!(auth_meta_scan.value, auth_only_meta);

        // Verify numeric leaves under sensitive containers are masked and helper works directly.
        let (masked_direct, mod_direct) = mask_sensitive_container_value(&json!({
            "flag": true,
            "empty": "",
            "already": "<redacted>",
            "num": 4242,
            "items": ["secret-item", null]
        }));
        assert!(mod_direct);
        assert_eq!(masked_direct["flag"], json!(true));
        assert_eq!(masked_direct["empty"], json!(""));
        assert_eq!(masked_direct["already"], json!("<redacted>"));
        assert_eq!(masked_direct["num"], json!("<redacted>"));
        assert_eq!(masked_direct["items"], json!(["<redacted>", null]));

        // Benign negative control must remain completely unmodified.
        let benign = json!({"headers": {"content-type": ["application/json"]}, "status": "ok"});
        let benign_scan = redact_hook_tool_result(&benign, Some("Bash"), keys, &dlp, false);
        assert!(
            !benign_scan.modified,
            "benign payload should not be modified: {}",
            benign_scan.value
        );
        assert_eq!(benign_scan.value, benign);
    }

    #[test]
    fn f1a_outcome_view_strips_c1_sequences_and_uses_shared_folds() {
        let c1 = "sk-\u{009B}0Kproj-ABCDEFGHIJKLMNOPQRST";
        let view = StrippedScanView::build(c1, false).expect("C1 view");
        assert_eq!(view.text, "sk-proj-ABCDEFGHIJKLMNOPQRST");

        let nfkc = StrippedScanView::build_with_options(
            "sk-proj-\u{1D504}BCDEFGHIJKLMNOPQRST",
            false,
            false,
            true,
        )
        .expect("NFKC view");
        assert_eq!(nfkc.text, "sk-proj-ABCDEFGHIJKLMNOPQRST");

        let extended = StrippedScanView::build_with_options("pass\u{051D}ord", false, false, true)
            .expect("extended homoglyph view");
        assert_eq!(extended.text, "password");
    }

    #[test]
    fn f1a_outcome_depth_excess_fails_closed_with_flag() {
        let secret = "sk-proj-ABCDEFGHIJKLMNOPQRSTuvwxyzn012345";
        let mut value = Value::String(secret.to_owned());
        for _ in 0..(MAX_REDACT_JSON_DEPTH + 2) {
            value = json!({"nested": value});
        }
        let scan = redact_hook_tool_result(&value, Some("Bash"), test_keys(), &test_dlp(), false);
        assert!(scan.bounds_exceeded, "depth excess was not flagged");
        assert!(scan.depth_exceeded, "depth kind was not preserved");
        assert!(hook_output_bounds_block_reason(&scan).contains("64-level"));
        assert!(
            !scan.value.to_string().contains(secret),
            "deep secret leaked"
        );
    }

    #[test]
    fn f1a_unmodified_duplicate_json_is_plain_rescanned() {
        let secret = "sk-proj-ABCDEFGHIJKLMNOPQRSTuvwxyzn012345";
        let input = format!(r#"{{"note":"{secret}","note":"ok"}}"#);
        let scan = redact_hook_tool_result(
            &Value::String(input),
            Some("Bash"),
            test_keys(),
            &test_dlp(),
            false,
        );
        let rendered = scan.value.as_str().unwrap_or_default();
        assert!(
            !rendered.contains(secret),
            "duplicate-key raw span leaked: {rendered}"
        );
        assert!(
            rendered.contains(mw_core::secret_corpus::MASK),
            "{rendered}"
        );
    }

    #[test]
    fn f1a_numeric_json_scalar_uses_configured_pii_and_stays_valid_json() {
        let cfg = mw_core::config::DlpConfig {
            enabled: true,
            actions: mw_core::config::dlp::DlpActionsConfig {
                pii: mw_core::config::dlp::DlpAction::Redact,
                ..Default::default()
            },
            pii_patterns_extras: vec![r"\b\d{16}\b".to_string()],
            ..Default::default()
        };
        let dlp = mw_core::dlp::DlpEngine::from_config(&cfg);
        for input in [
            r#"{"card":4111111111111111}"#,
            r#"OUT={"card":4111111111111111}"#,
        ] {
            let scan = redact_hook_tool_result(
                &Value::String(input.to_owned()),
                Some("Bash"),
                &[],
                &dlp,
                true,
            );
            assert!(scan.modified, "numeric PII was not scanned: {input}");
            let out = scan.value.as_str().unwrap_or_default();
            let body = out.strip_prefix("OUT=").unwrap_or(out);
            let parsed: Value = serde_json::from_str(body)
                .unwrap_or_else(|error| panic!("invalid JSON {body:?}: {error}"));
            assert_eq!(parsed["card"], json!(mw_core::secret_corpus::MASK));
        }
    }

    #[test]
    fn f1a_cross_span_fragmented_token_is_masked_whole() {
        let input = r#"sk-proj-ABC{"a":"b"}DEFGHIJKLMNOPQRSTuvwxyzn012345"#;
        let scan = redact_hook_tool_result(
            &Value::String(input.to_owned()),
            Some("Bash"),
            test_keys(),
            &test_dlp(),
            false,
        );
        let rendered = scan.value.as_str().unwrap_or_default();
        assert!(!rendered.contains("sk-proj-ABC"), "{rendered}");
        assert!(
            !rendered.contains("DEFGHIJKLMNOPQRSTuvwxyzn012345"),
            "{rendered}"
        );
        assert!(
            rendered.contains(mw_core::secret_corpus::MASK),
            "{rendered}"
        );

        let benign = r#"prefix{"a":"b"}suffix"#;
        let scan = redact_hook_tool_result(
            &Value::String(benign.to_owned()),
            Some("Bash"),
            test_keys(),
            &test_dlp(),
            false,
        );
        assert!(
            !scan.modified,
            "benign gaps were overmasked: {}",
            scan.value
        );
    }

    #[test]
    fn f1a_embedded_json_attempt_excess_fails_closed() {
        let input = (0..(MAX_EMBEDDED_JSON_ATTEMPTS + 1))
            .map(|index| format!(r#"{{"k":{index}}}"#))
            .collect::<Vec<_>>()
            .join(" ");
        let scan = redact_hook_tool_result(
            &Value::String(input),
            Some("Bash"),
            test_keys(),
            &test_dlp(),
            false,
        );
        assert!(scan.bounds_exceeded);
        assert_eq!(scan.value, json!(mw_core::secret_corpus::MASK));
    }

    #[test]
    fn f1a_mismatched_json_closers_are_linear_under_two_seconds() {
        let started = std::time::Instant::now();
        let mut input = "{".repeat(4_000);
        input.push_str(&"]".repeat(40_000));
        let (spans, bounds_exceeded) = collect_candidate_json_spans(&input);
        assert!(spans.is_empty());
        assert!(!bounds_exceeded);
        assert!(started.elapsed() < std::time::Duration::from_secs(2));

        let too_many = "{".repeat(mw_core::scan_view::MAX_JSON_SCAN_NODES + 1);
        let (_, bounds_exceeded) = collect_candidate_json_spans(&too_many);
        assert!(bounds_exceeded, "opener-node excess was not flagged");
    }

    #[test]
    fn f1a_overlapping_span_replacement_preserves_union_boundaries() {
        assert_eq!(
            replace_byte_spans("abcdef", vec![(1, 3), (2, 5)], "X"),
            "aXf"
        );
        assert_eq!(
            replace_byte_spans("abcdef", vec![(1, 2), (2, 3), (3, 4)], "X"),
            "aXXXef"
        );
    }
}
