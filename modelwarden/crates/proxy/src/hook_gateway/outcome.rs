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

struct ParsedOutcome {
    client: String,
    session_id: String,
    tool_use_id: Option<String>,
    tool_name: Option<String>,
    outcome: Outcome,
    marker_unconsumed: bool,
    tool_result: Option<String>,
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
    let tool_result = request.tool_result.map(|v| match v {
        Value::String(s) => s,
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
    let post_tool_outcome = if config.enabled
        && parsed.outcome == Outcome::Ran
        && let Some(result_text) = parsed.tool_result.as_deref()
        && state
            .extension_runner
            .has_enabled_hooks(mw_core::config::ExtensionPoint::PostToolResult)
    {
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
                    false,
                )
                .await,
        )
    } else {
        None
    };

    let resolved = asks().resolve(
        &parsed.session_id,
        parsed.tool_use_id.as_deref(),
        parsed.tool_name.as_deref(),
        Instant::now(),
    );
    let Some((ask, matched)) = resolved else {
        if let Some(ext) = post_tool_outcome {
            let mut recorded_unmatched = false;
            if ext.action != crate::extensions::policy::PostToolAction::Allow {
                let event = unmatched_post_tool_event(&parsed, &ext, header_client_context.clone());
                let persisted = record_outcome_events(&state, &config, &[event]).await;
                if !persisted && config.audit.enabled && config.audit.fail_closed {
                    return error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Audit persistence failed while audit.fail_closed is enabled.",
                    );
                }
                recorded_unmatched = true;
            }
            let mut body = json!({
                "recorded": recorded_unmatched,
                "extension_action": ext.action.as_str(),
            });
            if let Some(notice) = ext.notice {
                body["extension_notice"] = Value::String(notice);
            }
            if let Some(reason) = ext.block_reason {
                body["extension_block_reason"] = Value::String(reason);
            }
            if ext.action == crate::extensions::policy::PostToolAction::Redact {
                body["redacted_content"] = Value::String(ext.content);
            }
            return (StatusCode::OK, Json(body)).into_response();
        }
        return recorded(false);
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
    if let Some(ext) = &post_tool_outcome {
        if let Some(first) = events.first_mut() {
            if !ext.annotations.is_empty() {
                first.extension_annotations.extend(ext.annotations.clone());
            }
        } else if ext.action != crate::extensions::policy::PostToolAction::Allow {
            let mut event = unmatched_post_tool_event(
                &parsed,
                ext,
                ask.base
                    .client_context
                    .clone()
                    .or_else(|| header_client_context.clone()),
            );
            event.client_identity = ask.base.client_identity.clone();
            events.push(event);
        }
    }
    if events.is_empty() && post_tool_outcome.is_none() {
        return recorded(false);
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
    if let Some(ext) = post_tool_outcome {
        let mut body = json!({
            "recorded": was_recorded,
            "extension_action": ext.action.as_str(),
        });
        if let Some(notice) = ext.notice {
            body["extension_notice"] = Value::String(notice);
        }
        if let Some(reason) = ext.block_reason {
            body["extension_block_reason"] = Value::String(reason);
        }
        if ext.action == crate::extensions::policy::PostToolAction::Redact {
            body["redacted_content"] = Value::String(ext.content);
        }
        return (StatusCode::OK, Json(body)).into_response();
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
