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
use crate::auth::{validate_anthropic_api_key, validate_api_key};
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
    exit_code: Option<i32>,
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
    let (tool_result_raw, tool_error_raw) = match (request.tool_result, request.tool_error) {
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
        if !validate_api_key(&headers, &config, &client_key)
            && !validate_anthropic_api_key(&headers, &config, &client_key)
        {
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
    let mut builtin_redaction_scanned = false;
    let builtin_redaction = if config.enabled
        && matches!(parsed.outcome, Outcome::Ran | Outcome::Failed)
        && config.hooks.output_redaction != mw_core::config::HookOutputRedactionMode::Off
        && let Some(raw_val) = parsed.tool_result_raw.as_ref()
    {
        let payload_len = match raw_val {
            serde_json::Value::String(s) => s.len(),
            other => serde_json::to_vec(other)
                .map(|b| b.len())
                .unwrap_or(usize::MAX),
        };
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
            let dlp = state.dlp_engine.for_config(&config.dlp);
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
            if scan.depth_exceeded {
                Some(BuiltinRedactionOutcome::Block {
                    reason: HOOK_OUTPUT_DEPTH_BLOCK_REASON.to_string(),
                })
            } else if scan.modified {
                let should_block = config.hooks.output_redaction
                    == mw_core::config::HookOutputRedactionMode::Block
                    || (parsed.client == "codex" && config.hooks.codex_block_on_secret_leak);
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
                builtin_redaction_scanned = true;
                None
            }
        }
    } else {
        None
    };
    // When both `tool_result` and `tool_error` are sent, scan
    // `tool_error` as well so secrets cannot bypass redaction alongside a
    // clean `tool_result`.
    let builtin_redaction = if config.enabled
        && matches!(parsed.outcome, Outcome::Ran | Outcome::Failed)
        && config.hooks.output_redaction != mw_core::config::HookOutputRedactionMode::Off
        && !matches!(
            builtin_redaction,
            Some(BuiltinRedactionOutcome::Block { .. })
        )
        && let Some(err_val) = parsed.tool_error_raw.as_ref()
    {
        let err_len = serde_json::to_vec(err_val)
            .map(|b| b.len())
            .unwrap_or(usize::MAX);
        if err_len > MAX_TOOL_RESULT_REDACT_BYTES {
            if config.hooks.output_redaction_fail_policy
                == mw_core::config::HookOutputRedactionFailPolicy::FailClosed
            {
                Some(BuiltinRedactionOutcome::Block {
                    reason: HOOK_OUTPUT_OVERSIZE_BLOCK_REASON.to_string(),
                })
            } else {
                builtin_redaction
            }
        } else {
            let dlp = state.dlp_engine.for_config(&config.dlp);
            let keys = mw_core::redaction::effective_redact_keys_cow(&config.redact_keys);
            let include_pii = config.dlp.enabled
                && config.dlp.actions.pii != mw_core::config::dlp::DlpAction::Off;
            let err_scan = redact_hook_tool_result(
                err_val,
                parsed.tool_name.as_deref(),
                keys.as_ref(),
                dlp.as_ref(),
                include_pii,
            );
            if err_scan.depth_exceeded {
                Some(BuiltinRedactionOutcome::Block {
                    reason: HOOK_OUTPUT_DEPTH_BLOCK_REASON.to_string(),
                })
            } else if err_scan.modified {
                Some(BuiltinRedactionOutcome::Block {
                    reason: HOOK_OUTPUT_BLOCKED_REASON.to_string(),
                })
            } else {
                builtin_redaction_scanned = true;
                builtin_redaction
            }
        }
    } else {
        builtin_redaction
    };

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

    let combined_post_tool = combine_post_tool_outcomes(
        builtin_redaction,
        post_tool_outcome,
        parsed.tool_result_raw.as_ref(),
    );

    let resolved = asks().resolve(
        &parsed.session_id,
        parsed.tool_use_id.as_deref(),
        parsed.tool_name.as_deref(),
        Instant::now(),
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
        return recorded_inspected(false, builtin_redaction_scanned);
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
        return recorded_inspected(false, builtin_redaction_scanned);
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

fn recorded_inspected(value: bool, inspected: bool) -> Response {
    if inspected {
        (
            StatusCode::OK,
            Json(json!({"recorded": value, "extension_action": "none"})),
        )
            .into_response()
    } else {
        recorded(value)
    }
}

enum BuiltinRedactionOutcome {
    Redact { content: Value, notice: String },
    Block { reason: String },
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

static CANONICAL_TOKEN_MATCHERS: std::sync::LazyLock<Vec<(&'static str, regex::Regex)>> =
    std::sync::LazyLock::new(|| {
        mw_core::secret_corpus::CANONICAL_TOKEN_RULES
            .iter()
            .map(|&(name, pat)| {
                (
                    name,
                    regex::Regex::new(pat).expect("static canonical token regex"),
                )
            })
            .collect()
    });

/// Stripped view over `input` removing zero-width invisibles, combining
/// diacritical marks, variation selectors, bidi controls, NUL bytes,
/// backspaces (`\x08`), ANSI CSI/OSC escape sequences, and optionally CR/LF
/// line breaks plus immediately following indentation, while folding fullwidth
/// ASCII to ASCII and keeping exact per-byte original UTF-8 spans.
struct StrippedScanView {
    text: String,
    starts: Vec<usize>,
    ends: Vec<usize>,
}

impl StrippedScanView {
    fn build(input: &str, strip_newlines: bool) -> Option<Self> {
        let bytes = input.as_bytes();
        let has_nul = bytes.contains(&0);
        let has_bs = bytes.contains(&0x08);
        let has_esc = bytes.contains(&0x1b);
        let has_nl = strip_newlines && (bytes.contains(&b'\r') || bytes.contains(&b'\n'));
        let has_obf = !input.is_ascii()
            && input
                .chars()
                .any(mw_core::redaction::is_obfuscation_or_fullwidth);
        if !has_nul && !has_bs && !has_esc && !has_nl && !has_obf {
            return None;
        }
        let mut text = String::with_capacity(input.len());
        let mut starts = Vec::with_capacity(input.len());
        let mut ends = Vec::with_capacity(input.len());
        let mut stripped_any = false;
        let mut after_nl = false;
        let mut idx = 0;
        while idx < bytes.len() {
            let b = bytes[idx];
            if b == 0 || b == 0x08 {
                stripped_any = true;
                idx += 1;
                continue;
            }
            if strip_newlines && matches!(b, b'\r' | b'\n') {
                stripped_any = true;
                after_nl = true;
                idx += 1;
                continue;
            }
            if strip_newlines && after_nl && matches!(b, b' ' | b'\t') {
                stripped_any = true;
                idx += 1;
                continue;
            }
            if b == 0x1b
                && let Some(esc_len) = mw_core::secret_corpus::ansi_csi_or_osc_len(bytes, idx)
            {
                stripped_any = true;
                idx += esc_len;
                continue;
            }
            let ch = input[idx..].chars().next().expect("idx < input.len()");
            let len = ch.len_utf8();
            if mw_core::redaction::is_obfuscation_invisible(ch) {
                stripped_any = true;
                idx += len;
                continue;
            }
            after_nl = false;
            let end = idx + len;
            let out_ch = if let Some(folded) = mw_core::redaction::fold_fullwidth_ascii(ch) {
                stripped_any = true;
                folded
            } else {
                ch
            };
            text.push(out_ch);
            for _ in 0..out_ch.len_utf8() {
                starts.push(idx);
                ends.push(end);
            }
            idx = end;
        }
        stripped_any.then_some(Self { text, starts, ends })
    }

    fn orig_span(&self, start: usize, end: usize) -> (usize, usize) {
        if start >= end || start >= self.starts.len() || end > self.ends.len() {
            return (0, 0);
        }
        (self.starts[start], self.ends[end - 1])
    }
}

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
    let mut spans = Vec::new();
    for m in mw_core::secret_corpus::PASSWORD_HASH_RE.find_iter(haystack) {
        if boundary_ok(m.start()) {
            spans.push((m.start(), m.end()));
        }
    }
    for &(name, ref re) in CANONICAL_TOKEN_MATCHERS.iter() {
        for m in re.find_iter(haystack) {
            if !boundary_ok(m.start()) {
                continue;
            }
            let ok = if cross_break_strict {
                is_plausible_cross_break_token(name, m.as_str())
            } else if name == "openai_api_key" {
                mw_core::secret_corpus::is_plausible_sk_token(m.as_str())
            } else {
                true
            };
            if ok {
                spans.push((m.start(), m.end()));
            }
        }
    }
    spans
}

fn replace_byte_spans(text: &str, mut spans: Vec<(usize, usize)>, replacement: &str) -> String {
    if spans.is_empty() {
        return text.to_owned();
    }
    spans.sort_unstable();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for (start, end) in spans {
        if start >= end || end > text.len() {
            continue;
        }
        if start < cursor {
            cursor = cursor.max(end);
            continue;
        }
        out.push_str(&text[cursor..start]);
        out.push_str(replacement);
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    out
}

fn redact_invisible_and_wrapped_tokens(input: &str) -> String {
    let mut out = input.to_owned();
    // Pass A (R1-F3 + R6 1c + R14-03 + R16-01 + R17-05): strip zero-width,
    // combining marks, variation selectors, bidi controls, NUL, backspaces, and
    // ANSI CSI/OSC sequences, and fold fullwidth ASCII.
    if let Some(view) = StrippedScanView::build(&out, false) {
        let bytes = view.text.as_bytes();
        let spans: Vec<(usize, usize)> = find_canonical_spans(&view.text, false, &|start| {
            start == 0 || !is_ident_byte(bytes[start - 1])
        })
        .into_iter()
        .map(|(s, e)| view.orig_span(s, e))
        .filter(|(s, e)| s < e)
        .collect();
        if !spans.is_empty() {
            out = replace_byte_spans(&out, spans, mw_core::secret_corpus::MASK);
        }
    }
    // Pass A2: when bidi RLO (`U+202E`) is present, scan reversed cleaned
    // lines/segments and map spans back to exact original UTF-8 offsets.
    if out.contains('\u{202E}') {
        let mut rlo_spans = Vec::new();
        for rlo in mw_core::redaction::build_reversed_rlo_views(&out) {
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
        if !rlo_spans.is_empty() {
            out = replace_byte_spans(&out, rlo_spans, mw_core::secret_corpus::MASK);
        }
    }
    // Pass B (R1-F2 + R6 1b): catch canonical tokens broken across CR/LF line
    // breaks and following indentation (including with NUL/BS/ANSI/obfuscation).
    if let Some(nl_view) = StrippedScanView::build(&out, true) {
        let bytes = nl_view.text.as_bytes();
        let spans: Vec<(usize, usize)> = find_canonical_spans(&nl_view.text, true, &|start| {
            start == 0 || !is_ident_byte(bytes[start - 1])
        })
        .into_iter()
        .filter_map(|(s, e)| {
            let (orig_s, orig_e) = nl_view.orig_span(s, e);
            (orig_s < orig_e && out[orig_s..orig_e].contains(['\r', '\n']))
                .then_some((orig_s, orig_e))
        })
        .collect();
        if !spans.is_empty() {
            out = replace_byte_spans(&out, spans, mw_core::secret_corpus::MASK);
        }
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
            let clean_start = joined.len();
            if let Some(stripped) = StrippedScanView::build(s, true) {
                joined.push_str(&stripped.text);
            } else {
                joined.push_str(s);
            }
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

const MAX_NESTED_SPLIT_LEAVES: usize = 512;
const MAX_EMBEDDED_JSON_DEPTH: usize = 8;
const MAX_EMBEDDED_JSON_ATTEMPTS: usize = 32;

fn collect_nested_json_leaves<'a>(value: &'a Value, depth: usize, out: &mut Vec<(usize, &'a str)>) {
    if depth > MAX_REDACT_JSON_DEPTH || out.len() >= MAX_NESTED_SPLIT_LEAVES {
        return;
    }
    match value {
        Value::String(s) => {
            if !s.is_empty() {
                out.push((std::ptr::from_ref(value).addr(), s.as_str()));
            }
        }
        Value::Array(items) => {
            for item in items {
                if out.len() >= MAX_NESTED_SPLIT_LEAVES {
                    break;
                }
                collect_nested_json_leaves(item, depth + 1, out);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                if out.len() >= MAX_NESTED_SPLIT_LEAVES {
                    break;
                }
                collect_nested_json_leaves(v, depth + 1, out);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn record_nested_leaf_match(
    joined: &str,
    ranges: &[(usize, usize, usize)],
    leaves: &[(usize, &str)],
    per_node: &mut std::collections::HashMap<usize, Vec<(usize, usize)>>,
    m_start: usize,
    m_end: usize,
    sub_matches: Option<&dyn Fn(&str) -> bool>,
) {
    let touched: Vec<(usize, usize, usize)> = ranges
        .iter()
        .copied()
        .filter(|&(_, cs, ce)| cs < m_end && ce > m_start)
        .collect();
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
        let (addr, raw) = leaves[leaf_idx];
        let sub_s = m_start.max(cs) - cs;
        let sub_e = m_end.min(ce) - cs;
        let (orig_s, orig_e) = if let Some(stripped) = StrippedScanView::build(raw, true) {
            stripped.orig_span(sub_s, sub_e)
        } else {
            (sub_s, sub_e)
        };
        if orig_s < orig_e {
            per_node.entry(addr).or_default().push((orig_s, orig_e));
        }
    }
}

/// R16-03 / R17-06: collect exact byte spans of canonical secrets, password
/// hashes, PEM blocks, and DLP matches spanning >= 2 string leaves anywhere in
/// a nested JSON tree (`depth <= 64`, `leaves <= 512`), keyed by safe node
/// address (`std::ptr::from_ref(v).addr()`).
fn collect_nested_json_leaf_spans(
    root: &Value,
    dlp: &mw_core::dlp::DlpEngine,
    include_pii: bool,
) -> std::collections::HashMap<usize, Vec<(usize, usize)>> {
    let mut per_node: std::collections::HashMap<usize, Vec<(usize, usize)>> =
        std::collections::HashMap::new();
    let mut leaves = Vec::new();
    collect_nested_json_leaves(root, 0, &mut leaves);
    if leaves.len() < 2 {
        return per_node;
    }
    let mut joined = String::new();
    let mut ranges: Vec<(usize, usize, usize)> = Vec::with_capacity(leaves.len());
    for (idx, &(_, raw)) in leaves.iter().enumerate() {
        let cs = joined.len();
        if let Some(stripped) = StrippedScanView::build(raw, true) {
            joined.push_str(&stripped.text);
        } else {
            joined.push_str(raw);
        }
        let ce = joined.len();
        if cs < ce {
            ranges.push((idx, cs, ce));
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

    for (s, e) in mw_core::private_key_block::find_pem_spans(&joined) {
        record_nested_leaf_match(&joined, &ranges, &leaves, &mut per_node, s, e, None);
    }
    for (s, e) in find_canonical_spans(&joined, true, &boundary_ok) {
        record_nested_leaf_match(
            &joined,
            &ranges,
            &leaves,
            &mut per_node,
            s,
            e,
            Some(&|sub| !find_canonical_spans(sub, true, &|start| start == 0).is_empty()),
        );
    }
    for m in dlp.scan(&joined) {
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
                Some(&|sub| {
                    dlp.scan(sub).iter().any(|sm| {
                        matches!(sm.category, mw_core::dlp::DlpCategory::Secret)
                            || (include_pii
                                && matches!(sm.category, mw_core::dlp::DlpCategory::Pii))
                    })
                }),
            );
        }
    }
    per_node
}

/// Linear single-pass stack scan collecting balanced `{...}` / `[...]` spans
/// that contain at least one `"` byte (possible JSON objects/arrays with string
/// leaves). Runs strictly O(N) with zero backtracking.
fn collect_candidate_json_spans(input: &str) -> Vec<(usize, usize)> {
    let bytes = input.as_bytes();
    let mut stack: Vec<(u8, usize, bool)> = Vec::new();
    let mut out: Vec<(usize, usize)> = Vec::new();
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
                stack.push((b, i, false));
            }
            b'}' | b']' => {
                let want = if b == b'}' { b'{' } else { b'[' };
                if let Some(&(open, start, has_quote)) = stack.last()
                    && open == want
                {
                    stack.pop();
                    if has_quote {
                        if let Some(parent) = stack.last_mut() {
                            parent.2 = true;
                        }
                        if i + 1 - start >= 4 {
                            out.push((start, i + 1));
                        }
                    }
                } else if let Some(pos) = stack.iter().rposition(|&(open, _, _)| open == want) {
                    let any_quote = stack[pos..].iter().any(|&(_, _, q)| q);
                    let (_, start, _) = stack[pos];
                    stack.truncate(pos);
                    if any_quote {
                        if let Some(parent) = stack.last_mut() {
                            parent.2 = true;
                        }
                        if i + 1 - start >= 4 {
                            out.push((start, i + 1));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out.sort_unstable_by_key(|&(s, e)| (s, std::cmp::Reverse(e)));
    out
}

fn redact_plain_leaf_text(
    input: &str,
    file_read: bool,
    keys: &[String],
    dlp: &mw_core::dlp::DlpEngine,
    include_pii: bool,
) -> String {
    let mut out = mw_core::redaction::redact_text_with_keys_and_dlp(input, keys, dlp, include_pii);
    out = mw_core::redaction::redact_egress_text(&out, keys);
    if file_read {
        out = mw_core::redaction::redact_file_text_with_keys(&out, keys);
    }
    redact_invisible_and_wrapped_tokens(&out)
}

fn prefix_assigns_sensitive_key(prefix: &str, keys: &[String]) -> bool {
    let trimmed = prefix.trim_end();
    let Some(before_sep) = trimmed
        .strip_suffix('=')
        .or_else(|| trimmed.strip_suffix(':'))
    else {
        return false;
    };
    let before_sep = before_sep.trim_end();
    let ident_len = before_sep
        .bytes()
        .rev()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        .count();
    if ident_len == 0 {
        return false;
    }
    let ident = &before_sep[before_sep.len() - ident_len..];
    mw_core::redaction::is_sensitive_field_name(ident, keys)
}

fn redact_leaf_string_inner(
    input: &str,
    file_read: bool,
    keys: &[String],
    dlp: &mw_core::dlp::DlpEngine,
    include_pii: bool,
    embedded_depth: usize,
    depth_exceeded: &mut bool,
) -> String {
    if embedded_depth < MAX_EMBEDDED_JSON_DEPTH
        && (input.contains('{') || input.contains('['))
        && (input.contains('}') || input.contains(']'))
        && input.contains('"')
    {
        let trimmed = input.trim();
        if (trimmed.starts_with('{') || trimmed.starts_with('['))
            && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
            && matches!(parsed, Value::Object(_) | Value::Array(_))
        {
            let res = redact_value_preserving_shape_root(
                &parsed,
                file_read,
                keys,
                dlp,
                include_pii,
                embedded_depth + 1,
            );
            if res.depth_exceeded {
                *depth_exceeded = true;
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
            return input.to_owned();
        }

        let candidates = collect_candidate_json_spans(input);
        let mut replacements: Vec<(usize, usize, String)> = Vec::new();
        let mut covered_until = 0usize;
        let mut attempts = 0usize;
        for (s, e) in candidates {
            if s < covered_until || attempts >= MAX_EMBEDDED_JSON_ATTEMPTS {
                continue;
            }
            if prefix_assigns_sensitive_key(&input[..s], keys) {
                continue;
            }
            attempts += 1;
            let Ok(parsed) = serde_json::from_str::<Value>(&input[s..e]) else {
                continue;
            };
            if !matches!(parsed, Value::Object(_) | Value::Array(_)) {
                continue;
            }
            covered_until = e;
            let res = redact_value_preserving_shape_root(
                &parsed,
                file_read,
                keys,
                dlp,
                include_pii,
                embedded_depth + 1,
            );
            if res.depth_exceeded {
                *depth_exceeded = true;
                replacements.push((s, e, mw_core::secret_corpus::MASK.to_owned()));
            } else if res.modified {
                let serialized = serde_json::to_string(&res.value)
                    .unwrap_or_else(|_| mw_core::secret_corpus::MASK.to_owned());
                replacements.push((s, e, serialized));
            } else {
                replacements.push((s, e, input[s..e].to_owned()));
            }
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
    pub(crate) depth_exceeded: bool,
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
    let nested_spans = collect_nested_json_leaf_spans(value, dlp, include_pii);
    redact_value_preserving_shape(
        value,
        file_read,
        keys,
        dlp,
        include_pii,
        0,
        embedded_depth,
        &nested_spans,
    )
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
            value: value.clone(),
            modified: false,
            depth_exceeded: true,
        };
    }
    match value {
        Value::String(s) => {
            let mut depth_exceeded = false;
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
            let redacted = redact_leaf_string_inner(
                &pre,
                file_read,
                keys,
                dlp,
                include_pii,
                embedded_depth,
                &mut depth_exceeded,
            );
            let modified = redacted != *s;
            RedactionScanResult {
                value: Value::String(redacted),
                modified,
                depth_exceeded,
            }
        }
        Value::Array(items) => {
            const BLOCK_TEXT_KEYS: [&str; 6] =
                ["text", "content", "output", "stdout", "stderr", "value"];
            let extracted_pem: Vec<Option<(String, Option<&'static str>)>> = items
                .iter()
                .map(|v| {
                    if let Some(s) = v.as_str() {
                        return Some((s.to_owned(), None));
                    }
                    if let Some(obj) = v.as_object() {
                        for key in BLOCK_TEXT_KEYS {
                            if let Some(s) = obj.get(key).and_then(Value::as_str) {
                                return Some((s.to_owned(), Some(key)));
                            }
                        }
                    }
                    None
                })
                .collect();
            let opt_strs: Vec<Option<&str>> = extracted_pem
                .iter()
                .map(|e| e.as_ref().map(|(s, _)| s.as_str()))
                .collect();
            let pem_indices: std::collections::BTreeSet<usize> =
                mw_core::private_key_block::pem_array_element_indices(&opt_strs)
                    .into_iter()
                    .collect();
            let split_spans = collect_split_array_token_spans(items);
            let mut modified = false;
            let mut depth_exceeded = false;
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                if pem_indices.contains(&idx) {
                    if let Value::String(s) = item {
                        modified |= s != mw_core::secret_corpus::MASK;
                        out.push(Value::String(mw_core::secret_corpus::MASK.to_owned()));
                        continue;
                    }
                    if let Value::Object(obj) = item
                        && let Some(Some((_, Some(key)))) = extracted_pem.get(idx)
                        && let Some(s) = obj.get(*key).and_then(Value::as_str)
                    {
                        let mut masked = obj.clone();
                        modified |= s != mw_core::secret_corpus::MASK;
                        masked.insert(
                            (*key).to_owned(),
                            Value::String(mw_core::secret_corpus::MASK.to_owned()),
                        );
                        out.push(Value::Object(masked));
                        continue;
                    }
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
                            &mut depth_exceeded,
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
                depth_exceeded |= next.depth_exceeded;
                out.push(next.value);
            }
            modified |= redact_split_array_strings(&mut out);
            RedactionScanResult {
                value: Value::Array(out),
                modified,
                depth_exceeded,
            }
        }
        Value::Object(map) => {
            let mut modified = false;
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
                    &mut depth_exceeded,
                );
                let key_changed = redacted_key != *k;
                if embedded_depth > 0
                    && !matches!(v, Value::Object(_) | Value::Array(_))
                    && mw_core::redaction::masks_json_object_field(k, v, keys)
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
                depth_exceeded |= next.depth_exceeded;
                insert_redacted_key(map, &mut out, redacted_key, next.value);
            }
            RedactionScanResult {
                value: Value::Object(out),
                modified,
                depth_exceeded,
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => RedactionScanResult {
            value: value.clone(),
            modified: false,
            depth_exceeded: false,
        },
    }
}

/// Built-in secret redaction for `PostToolUse` `tool_result` payloads. Walks
/// `Value::String` leaves and object keys so array lengths, object entry counts,
/// and non-string primitives stay identical for strict host schema validators.
/// Nesting beyond `MAX_REDACT_JSON_DEPTH` sets `depth_exceeded` so callers can
/// fail closed instead of passing uninspected JSON through.
pub(crate) fn redact_hook_tool_result(
    value: &Value,
    tool_name: Option<&str>,
    keys: &[String],
    dlp: &mw_core::dlp::DlpEngine,
    include_pii: bool,
) -> RedactionScanResult {
    redact_value_preserving_shape_root(
        value,
        is_file_read_tool(tool_name),
        keys,
        dlp,
        include_pii,
        0,
    )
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
        assert!(!scan.depth_exceeded);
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
        assert!(!scan.depth_exceeded);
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
            assert!(!once.depth_exceeded, "seed={SEED:#x} case={case_idx}");
            assert!(
                json_same_shape(&input, &once.value),
                "shape mismatch on seed={SEED:#x} case={case_idx}: in={input} out={}",
                once.value
            );
            let twice = redact_hook_tool_result(&once.value, tool, keys, &dlp, false);
            assert!(
                !twice.modified && !twice.depth_exceeded && once.value == twice.value,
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
        assert!(!colliding_scan.depth_exceeded);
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
                    scan.depth_exceeded,
                    "expected depth_exceeded for seed={SEED:#x} case={case_idx} depth={target_depth}"
                );
            } else {
                assert!(
                    !scan.depth_exceeded,
                    "unexpected depth_exceeded for seed={SEED:#x} case={case_idx} depth={target_depth}"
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
                    !second.modified && !second.depth_exceeded && scan.value == second.value,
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

        // `outcome:"failed"` carrying `tool_error` is parsed and scanned.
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
}
