//! Claude Code PermissionRequest hold: `POST /v1/hooks/permission-hold`.
//! pi with a UI uses the same hold for its own dialog (parity row 6): the
//! tool-call check sends `can_ask: 1`, and the hold names the call's
//! `tool_use_id`, which must then match exactly. ZCode's PermissionRequest
//! hook uses it like Claude Code's (its ask is always shown in ZCode's own
//! approval card) and, like pi's, names the call's `tool_use_id`.
//!
//! When the PreToolUse verdict is `ask`, Claude Code shows its own dialog and,
//! about 100 ms later, runs the plugin's PermissionRequest hook. That hook calls
//! this endpoint, which puts the same call on the Approvals page and waits:
//! the first answer wins. A terminal answer closes the dialog itself (on "No"
//! Claude Code kills the hook, and the dropped request withdraws the hold); a
//! dashboard decision is returned to the hook, which answers the dialog; an
//! unanswered hold expires to `deny` (owner decision D1), whatever
//! `approvals.expiry_action` says.
//!
//! Answers, `{"answer": "allow" | "deny" | "wait" | "queued", "reason"?, "status"?, "ttl_secs"}`
//! (`status` is the registry's terminal status of a decided hold, such as
//! `expired` or `denied`, so the plugin can word its message):
//! - `allow`: only after an operator approved this exact call on the dashboard,
//!   with dashboard authentication enabled (D5, D18), and the kill switch and
//!   license still allow tool calls.
//! - `deny`: an operator denial, the hold's expiry, the kill switch or a
//!   locked license.
//! - `wait`: no hold. The plugin keeps the dialog open until its own local
//!   deadline (`ttl_secs`) and then denies. Used when nothing matches (an exact
//!   match on session, subagent, tool and input of an `ask` issued within the
//!   last minute; no fallback), when the approval flow is off, not entitled,
//!   audit-only or safety is disabled, when dashboard authentication is
//!   disabled, and when the hold was withdrawn or swept by a reload.
//! - `queued`: the Claude Code hold budget is full. The call is listed on the
//!   Approvals page; approving it lets the identical retry through once.
//!
//! The request holds no config, pipeline or allocation lock while it waits.
//! Holds never add a session strike.

use std::time::Duration;

use axum::{
    Json,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use mw_core::approvals::{HoldClass, PendingState, RegisterRequest, TerminalStatus, TokenStatus};
use mw_core::config::{ApprovalsMode, ExpiryAction};
use serde::Deserialize;
use serde_json::{Value, json};

use super::outcome::{AskHold, PendingAsk, claim_ask_for_hold, set_ask_hold};
use super::{KILL_SWITCH_REASON, MAX_TOOL_NAME_BYTES, error, is_client_label, is_label};
use crate::auth::{validate_anthropic_api_key, validate_api_key};
use crate::response::valid_native_session_id;
use crate::server::AppState;

/// The first client with a PermissionRequest hold (TC1: Codex fails a hook
/// `ask` open, so it keeps the proxy-held path).
pub(crate) const CLAUDE_CODE_CLIENT: &str = "claude-code";
/// Longest Claude Code (and ZCode) hold. Each plugin's PermissionRequest hook
/// is allowed 600 s and its own hard timer fires at most 555 s after it starts.
pub(crate) const CLAUDE_CODE_HOOK_BUDGET_SECS: u64 = 540;

/// Clients whose own dialog always shows a ModelWarden `ask` and whose
/// PermissionRequest hook holds that call on the Approvals page: Claude Code
/// and ZCode. pi and OpenCode join them per call with `can_ask: 1`.
pub(crate) fn is_dialog_hold_client(client: &str) -> bool {
    client == CLAUDE_CODE_CLIENT || client == super::ZCODE_CLIENT
}

/// Longest hold of a client that asks in its own dialog: the Claude Code and
/// ZCode PermissionRequest budget, or pi's or OpenCode's, whose dialog or
/// prompt and hold share one timer.
pub(crate) fn dialog_hold_budget_secs(client: &str) -> u64 {
    match client {
        super::PI_CLIENT => super::PI_HOOK_BUDGET_SECS,
        super::OPENCODE_CLIENT => super::OPENCODE_HOOK_BUDGET_SECS,
        _ => CLAUDE_CODE_HOOK_BUDGET_SECS,
    }
}
/// Dialog holds (Claude Code, ZCode, pi and OpenCode) waiting at once, counted apart from the stream/Codex
/// `max_concurrent_holds` (owner decision D9). Further holds are queued.
pub(crate) const CLAUDE_CODE_MAX_HOLDS: usize = 8;
/// The hold expires this long before the plugin's local deadline, so the
/// registry's `expired` answer always reaches the hook first.
const DEADLINE_MARGIN_SECS: u64 = 5;
/// Extra wait beyond the TTL for the registry's own expiry to land.
const RESOLUTION_GRACE: Duration = Duration::from_secs(5);
const MAX_AGENT_ID_BYTES: usize = 128;

#[derive(Debug, Deserialize)]
struct PermissionHoldRequest {
    #[serde(default)]
    client: Option<String>,
    #[serde(default)]
    session_id: Value,
    /// Dropped when it is not a string, as on the tool-call endpoint, so the
    /// hold still finds that call's ask.
    #[serde(
        default,
        deserialize_with = "mw_core::client_identity::deserialize_lenient_text"
    )]
    agent_id: Option<String>,
    #[serde(default)]
    tool_name: Option<String>,
    #[serde(default)]
    tool_input: Value,
    /// pi names the call it holds; Claude Code's PermissionRequest cannot.
    #[serde(default)]
    tool_use_id: Option<String>,
    /// The plugin's local deadline minus the time already spent, in ms.
    #[serde(default)]
    remaining_ms: Option<u64>,
}

struct ParsedHold {
    client: String,
    session_id: String,
    tool_use_id: Option<String>,
    agent_id: Option<String>,
    tool_name: String,
    tool_input: Value,
    remaining_ms: Option<u64>,
}

fn parse_hold(body: &[u8]) -> Result<ParsedHold, &'static str> {
    let request: PermissionHoldRequest =
        serde_json::from_slice(body).map_err(|_| "request body must be a JSON object")?;
    let client = match request.client {
        Some(client)
            if is_client_label(&client)
                && (is_dialog_hold_client(&client)
                    || client == super::PI_CLIENT
                    || client == super::OPENCODE_CLIENT) =>
        {
            client
        }
        _ => return Err("client must be claude-code, zcode, pi or opencode"),
    };
    let session_id = valid_native_session_id(&request.session_id)
        .ok_or("session_id must be a non-empty ASCII token without whitespace")?;
    // The session the tool-call check keyed this call's ask by.
    let session_id = super::client_session_id(&client, session_id);
    let tool_name = request
        .tool_name
        .filter(|name| {
            !name.is_empty()
                && name.len() <= MAX_TOOL_NAME_BYTES
                && !name.chars().any(char::is_control)
        })
        .ok_or("tool_name must be a non-empty name without control characters")?;
    let agent_id = match request.agent_id {
        Some(id) if is_label(&id, MAX_AGENT_ID_BYTES) => Some(id),
        Some(_) => return Err("agent_id must be a short ASCII identifier"),
        None => None,
    };
    let tool_use_id = match request.tool_use_id {
        Some(id) if is_label(&id, super::MAX_TOOL_USE_ID_BYTES) => Some(id),
        Some(_) => return Err("tool_use_id must be a short ASCII identifier"),
        None => None,
    };
    Ok(ParsedHold {
        client,
        session_id,
        tool_use_id,
        agent_id,
        tool_name,
        tool_input: request.tool_input,
        remaining_ms: request.remaining_ms,
    })
}

/// The hold's TTL: the configured hold time, at most the hook budget, ending
/// [`DEADLINE_MARGIN_SECS`] before the plugin's local deadline.
fn hold_ttl_secs(client: &str, hold_ttl_secs: u64, remaining_ms: Option<u64>) -> u64 {
    let ttl = hold_ttl_secs.min(dialog_hold_budget_secs(client));
    match remaining_ms {
        Some(remaining) => ttl.min((remaining / 1000).saturating_sub(DEADLINE_MARGIN_SECS)),
        None => ttl,
    }
}

/// Key of the consume-once pre-approval for a Claude Code call: the
/// [`mw_core::approvals::call_digest`] of its tool name and tool input, without
/// the Bash `description` (the model rewords it on a retry).
pub(crate) fn claude_code_call_digest(
    tool_name: &str,
    tool_input: &Value,
) -> mw_core::approvals::CallDigest {
    mw_core::approvals::retry_digest(tool_name, tool_input)
}

fn answer(kind: &str, reason: Option<&str>, ttl_secs: u64) -> Response {
    decided_answer(kind, reason, None, ttl_secs)
}

fn decided_answer(
    kind: &str,
    reason: Option<&str>,
    status: Option<TerminalStatus>,
    ttl_secs: u64,
) -> Response {
    let mut body = json!({"answer": kind, "ttl_secs": ttl_secs});
    if let Some(reason) = reason {
        body["reason"] = json!(super::bounded_reason(reason));
    }
    if let Some(status) = status {
        body["status"] = json!(status.as_str());
    }
    (StatusCode::OK, Json(body)).into_response()
}

/// Withdraws a held entry when this request is dropped (Claude Code killed the
/// hook after a terminal "No", or the plugin gave up). Disarmed once the wait
/// produced the registry's own resolution.
struct HoldGuard {
    registry: std::sync::Arc<mw_core::approvals::DecisionRegistry>,
    token: String,
    armed: bool,
}

const CONDITIONS_CHANGED_REASON: &str =
    "The ModelWarden approval flow or dashboard login changed while this call waited; denied.";

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum HoldReleaseStage {
    BeforeAdmission,
    EarlyCheck,
    Prepared,
    Decoration,
}

/// Per-fixture barriers and an observation of the actual ledger write. These
/// are carried by this request's Extension, never a process-global hook.
#[cfg(test)]
pub(crate) struct HoldReleaseBarriers {
    pub stage: HoldReleaseStage,
    pub reached: tokio::sync::Notify,
    pub resume: tokio::sync::Notify,
    pub recorded_outcome: std::sync::Mutex<Option<(bool, bool)>>,
}

#[cfg(test)]
impl HoldReleaseBarriers {
    #[allow(dead_code)]
    pub fn new(stage: HoldReleaseStage) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            stage,
            reached: tokio::sync::Notify::new(),
            resume: tokio::sync::Notify::new(),
            recorded_outcome: std::sync::Mutex::new(None),
        })
    }
    async fn pause(&self, stage: HoldReleaseStage) {
        if self.stage == stage {
            self.reached.notify_one();
            self.resume.notified().await;
        }
    }
}

/// Prepared authorization stays provisional through warning decoration. The
/// endpoint consumes this exact proof and records release under the original
/// admission boundary as its final synchronous action.
struct ApprovedHoldRelease {
    registry: std::sync::Arc<mw_core::approvals::DecisionRegistry>,
    token: String,
    session_id: String,
    tool_use_id: String,
    tool_name: String,
    call_digest: mw_core::approvals::CallDigest,
    status: TerminalStatus,
    ttl: u64,
    #[cfg(test)]
    barriers: Option<std::sync::Arc<HoldReleaseBarriers>>,
}

impl ApprovedHoldRelease {
    fn record(&self, allowed: bool) {
        let _recorded = set_ask_hold(
            &self.session_id,
            &self.tool_use_id,
            AskHold::Decided {
                token: self.token.clone(),
                status: self.status,
                allowed,
            },
        );
        #[cfg(test)]
        if let Some(barrier) = &self.barriers {
            *barrier.recorded_outcome.lock().unwrap() = Some((_recorded, allowed));
        }
    }

    fn finish(self, response: Response) -> Response {
        let unavailable = decided_answer(
            "deny",
            Some("This approval is no longer available; the call was denied."),
            Some(self.status),
            self.ttl,
        );
        let allowed = self
            .registry
            .take_claude_code_held_approval(
                &self.token,
                &self.session_id,
                &self.tool_name,
                self.call_digest,
            )
            .is_some();
        self.record(allowed);
        if allowed { response } else { unavailable }
    }
}

/// The registration predicate, re-read after the wait (T9 MAJOR-1).
pub(super) async fn hold_conditions_still_met(state: &AppState) -> bool {
    let config = crate::free_config::effective_config(&*state.config.read().await);
    let approvals = crate::approvals::approvals_snapshot(&config);
    config.enabled
        && !config.audit_only
        && approvals.mode != ApprovalsMode::Off
        && *state.approvals_entitled.read().await
        && state.authentication.is_protected()
}

impl Drop for HoldGuard {
    fn drop(&mut self) {
        if self.armed {
            self.registry.withdraw(&self.token);
        }
    }
}

/// `POST /v1/hooks/permission-hold`: the answer, plus the session's licence
/// warning when its display slot is due (§10.7.1). An answer that is a
/// licence refusal is counted once here, after the key check that every
/// refusal follows (review #21984).
pub(crate) async fn handle_hook_permission_hold(
    State(state): State<AppState>,
    headers: HeaderMap,
    #[cfg(test)] barriers: Option<axum::Extension<std::sync::Arc<HoldReleaseBarriers>>>,
    body: Bytes,
) -> Response {
    answer_permission_hold(
        state,
        headers,
        #[cfg(test)]
        barriers,
        body,
    )
    .await
}

async fn answer_permission_hold(
    state: AppState,
    headers: HeaderMap,
    #[cfg(test)] barriers: Option<axum::Extension<std::sync::Arc<HoldReleaseBarriers>>>,
    body: Bytes,
) -> Response {
    let body = super::surrogates::replace_lone_surrogate_escapes(body);
    #[cfg(test)]
    let barriers = barriers.map(|extension| extension.0);
    let mut approved_release = None;
    let response = decide_permission_hold(
        State(state),
        headers,
        body,
        &mut approved_release,
        #[cfg(test)]
        barriers.as_ref(),
    )
    .await;
    #[cfg(test)]
    let response = if let Some(barrier) =
        barriers.filter(|barrier| barrier.stage == HoldReleaseStage::Decoration)
    {
        let (parts, response_body) = response.into_parts();
        Response::from_parts(
            parts,
            axum::body::Body::from_stream(futures::stream::once(async move {
                barrier.pause(HoldReleaseStage::Decoration).await;
                axum::body::to_bytes(response_body, 256 * 1024).await
            })),
        )
    } else {
        response
    };
    if let Some(release) = approved_release {
        release.finish(response)
    } else {
        response
    }
}

async fn decide_permission_hold(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
    approved_release: &mut Option<ApprovedHoldRelease>,
    #[cfg(test)] barriers: Option<&std::sync::Arc<HoldReleaseBarriers>>,
) -> Response {
    {
        let config = state.config.read().await;
        let client_key = state.client_key.snapshot();
        if !validate_api_key(&headers, &config, &client_key)
            && !validate_anthropic_api_key(&headers, &config, &client_key)
        {
            return error(StatusCode::UNAUTHORIZED, "Invalid API key");
        }
    }
    let parsed = match parse_hold(&body) {
        Ok(parsed) => parsed,
        Err(message) => return error(StatusCode::BAD_REQUEST, message),
    };
    let config = crate::free_config::effective_config(&*state.config.read().await);
    let approvals = crate::approvals::approvals_snapshot(&config);
    let ttl = hold_ttl_secs(&parsed.client, approvals.hold_ttl_secs, parsed.remaining_ms);
    if state.kill_switch.is_active().await {
        return answer("deny", Some(KILL_SWITCH_REASON), ttl);
    }
    if !config.enabled
        || config.audit_only
        || approvals.mode == ApprovalsMode::Off
        || !*state.approvals_entitled.read().await
        || !state.authentication.is_protected()
        || ttl == 0
    {
        return answer("wait", None, ttl);
    }
    let canonical = mw_core::approvals::canonical_args(&parsed.tool_input);
    let Some(ask) = claim_ask_for_hold(
        &parsed.client,
        parsed.tool_use_id.as_deref(),
        &parsed.session_id,
        parsed.agent_id.as_deref(),
        &parsed.tool_name,
        &canonical,
    ) else {
        return answer("wait", None, ttl);
    };
    hold(
        &state,
        &config,
        ask,
        parsed,
        ttl,
        approved_release,
        #[cfg(test)]
        barriers,
    )
    .await
}

async fn hold(
    state: &AppState,
    config: &mw_core::config::ModelWardenConfig,
    ask: PendingAsk,
    parsed: ParsedHold,
    ttl: u64,
    approved_release: &mut Option<ApprovedHoldRelease>,
    #[cfg(test)] barriers: Option<&std::sync::Arc<HoldReleaseBarriers>>,
) -> Response {
    #[cfg(test)]
    if let Some(barrier) = barriers {
        barrier.pause(HoldReleaseStage::BeforeAdmission).await;
    }
    let registry = state.approvals_runtime.registry.clone();
    let tool_use_id = ask.tool_use_id.clone().unwrap_or_default();
    let call_digest = claude_code_call_digest(&parsed.tool_name, &parsed.tool_input);
    let request = RegisterRequest {
        session_id: parsed.session_id.clone(),
        trace_id: ask.trace_id.map(|id| id.to_string()),
        tool_name: parsed.tool_name.clone(),
        call_id: tool_use_id.clone(),
        args_redacted: mw_core::audit::AuditLogger::redact_value(
            parsed.tool_input.clone(),
            &config.redact_keys,
        ),
        judge_reasoning: ask.reasoning.clone(),
        ttl_secs: ttl,
        // D1: an unanswered Claude Code hold is denied.
        expiry_action: ExpiryAction::Deny,
        // Waited on in hold and queue mode alike; only a full budget queues.
        want_hold: true,
        max_concurrent_holds: CLAUDE_CODE_MAX_HOLDS,
        call_digest,
    };
    let registered = match crate::approvals::register_or_refuse_repeat(
        &registry,
        request,
        HoldClass::ClaudeCode,
        ask.base.clone(),
        &ask.repeat_floor,
        &config.approvals,
        crate::approvals::CeilingRecordMode::CheckOnly,
    ) {
        Ok(registered) => registered,
        Err(err) => {
            let reason = err.into_reason();
            return answer("deny", Some(&reason), ttl);
        }
    };
    if registered.state == PendingState::Queued {
        set_ask_hold(
            &parsed.session_id,
            &tool_use_id,
            AskHold::Queued {
                token: registered.token.clone(),
            },
        );
        return answer(
            "queued",
            Some(
                "Queued on the ModelWarden Approvals page; if it is approved there, retry the identical call.",
            ),
            ttl,
        );
    }
    let mut guard = HoldGuard {
        registry: registry.clone(),
        token: registered.token.clone(),
        armed: true,
    };
    if !set_ask_hold(
        &parsed.session_id,
        &tool_use_id,
        AskHold::Held {
            token: registered.token.clone(),
        },
    ) {
        // The call's outcome arrived while the hold registered: it already
        // ran or was refused in the terminal.
        drop(guard);
        return answer("wait", None, ttl);
    }
    let mut registered = registered;
    let wait = Duration::from_secs(ttl).saturating_add(RESOLUTION_GRACE);
    // Antinomy #012 Bug 2: await `&mut registered.receiver` so the receiver
    // stays alive until `resolve_expiry` completes (preventing a false
    // `ApprovedNoClient` race on timeout).
    let resolution = tokio::time::timeout(wait, &mut registered.receiver).await;
    match resolution {
        Ok(Ok(_)) => guard.armed = false,
        Err(_) => {
            // The registry's own expiry should have answered first. Force it
            // while `registered.receiver` is still live so a racing approval
            // either delivers cleanly (`Approved`) or loses to `Expired`.
            registry.resolve_expiry(&registered.token);
            guard.armed = false;
        }
        Ok(Err(_)) => {}
    }
    drop(registered.receiver);
    drop(guard);
    let status = match registry.token_status(&registered.token) {
        TokenStatus::Decided { status, .. } => status,
        _ => return answer("wait", None, ttl),
    };
    // A dialog decision ends the stop-ask this call held (a no-op unless it is
    // one): its next call may ask again, and the session stays stopped.
    if let Some(reservation) = ask.stop_reservation {
        super::session_stops::release(&parsed.session_id, reservation);
    }
    let release = ApprovedHoldRelease {
        registry,
        token: registered.token,
        session_id: parsed.session_id,
        tool_use_id,
        tool_name: parsed.tool_name,
        call_digest,
        status,
        ttl,
        #[cfg(test)]
        barriers: barriers.cloned(),
    };
    match status {
        TerminalStatus::Approved => {
            if state.kill_switch.is_active().await {
                release.record(false);
                return decided_answer("deny", Some(KILL_SWITCH_REASON), Some(status), ttl);
            }
            #[cfg(test)]
            if let Some(barrier) = barriers {
                barrier.pause(HoldReleaseStage::EarlyCheck).await;
            }
            if !hold_conditions_still_met(state).await {
                release.record(false);
                return decided_answer("deny", Some(CONDITIONS_CHANGED_REASON), Some(status), ttl);
            }
            #[cfg(test)]
            if let Some(barrier) = barriers {
                barrier.pause(HoldReleaseStage::Prepared).await;
            }
            // No proof is consumed and no local allow is recorded yet.
            *approved_release = Some(release);
            decided_answer("allow", None, Some(status), ttl)
        }
        TerminalStatus::ApprovedNoClient => {
            // Antinomy #012 Bug 2: NEVER authorize execution when the registry
            // recorded `ApprovedNoClient` (Dashboard already returned 409 "did
            // not run").
            release.record(false);
            decided_answer(
                "deny",
                Some("The waiting client disconnected before approval completed; denied."),
                Some(status),
                ttl,
            )
        }
        TerminalStatus::Denied => {
            release.record(false);
            decided_answer(
                "deny",
                Some("The operator denied this call on the ModelWarden Approvals page."),
                Some(status),
                ttl,
            )
        }
        TerminalStatus::Expired => {
            release.record(false);
            decided_answer(
                "deny",
                Some("Not answered on the ModelWarden Approvals page in time; denied."),
                Some(status),
                ttl,
            )
        }
        TerminalStatus::SweptKillSwitch => {
            release.record(false);
            decided_answer("deny", Some(KILL_SWITCH_REASON), Some(status), ttl)
        }
        TerminalStatus::SweptAuthority => {
            release.record(false);
            decided_answer(
                "deny",
                Some("Approval authority changed while waiting; denied."),
                Some(status),
                ttl,
            )
        }
        TerminalStatus::SweptReload
        | TerminalStatus::SweptDisabled
        | TerminalStatus::WithdrawnByClient => {
            release.record(false);
            decided_answer("wait", None, Some(status), ttl)
        }
    }
}
