//! Stopped sessions (plan `session-stop-and-owner-review` C2, owner D-a).
//!
//! The denial limit stops a session after repeated denied calls. A Claude Code
//! session whose call could be held on the Approvals page then asks for one
//! call at a time instead of being refused silently: the call is still
//! evaluated, a denied call stays denied, and a terminal Yes runs only that one
//! call. While a stop-ask of the session is open, its other calls are refused.
//! Only an operator signed in to the password-protected dashboard can lift the
//! stop; a client's answer or report never does.
//!
//! The audit says what the client was told: the stop-ask, the refusal while
//! one is open and the plain stop each get their own row with the source
//! `session_stopped`; a denied call keeps its evaluation's `Deny` row; a retry
//! passed by an operator's approval is `approval_retry_allowed`. The
//! evaluation's own row stays as it was.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::operator_api::session_stops::{SessionStops, StoppedSessionView};
use axum::response::{IntoResponse, Response};
use mw_core::config::ModelWardenConfig;
use mw_core::types::{AuditEvent, Evaluation};
use uuid::Uuid;

use super::{
    AUDIT_WIRE_LABEL, HookToolCall, SESSION_DROPPED_REASON, Verdict, VerdictDetails, outcome,
    permission_hold, verdict_response, with_hold_ttl,
};
use crate::server::AppState;

pub(crate) const STOP_PENDING_REASON: &str = "ModelWarden stopped this session after repeated denied tool calls, and the confirmation for an earlier call is still open. Wait for its answer, or ask the owner to lift the stop on the ModelWarden Approvals page.";
const STOPPED_DENY_NOTE: &str = "ModelWarden has also stopped this session after repeated denied tool calls; the owner can lift the stop on the ModelWarden Approvals page.";
/// The audit label of a call passed by an operator's earlier approval of its
/// queued hold (the consume-once pre-approval).
pub(crate) const PRE_APPROVED_ACTION: &str = "approval_retry_allowed";
/// Slack past a stop-ask's hold for a slow outcome report.
const STOP_ASK_GRACE: Duration = Duration::from_secs(30);
/// How many of a stopped session's latest denial reasons the dashboard shows.
const STOPPED_REASONS_SHOWN: usize = 3;
/// Open stop-asks kept at once; at capacity a new one is refused (denied)
/// rather than letting an old reservation go.
const MAX_STOP_ASK_RESERVATIONS: usize = 4096;

/// The ask text of a stopped session's call.
pub(crate) fn stop_ask_reason(denied_calls: u32) -> String {
    format!(
        "ModelWarden stopped this session after {denied_calls} denied tool calls in a row. Yes runs only this one call; the owner can lift the stop on the ModelWarden Approvals page."
    )
}

/// A stopped session's evaluated call that ModelWarden denies stays denied,
/// with the stop named.
pub(super) fn stopped_deny(reason: String) -> Verdict {
    Verdict::Deny(format!("{reason} {STOPPED_DENY_NOTE}"))
}

/// Clients whose ask can be held on the Approvals page: Claude Code's and
/// ZCode's own dialog plus their PermissionRequest hold, and OpenCode's,
/// pi's, pi-bolt's, Antigravity's, and Hermes's proxy-held asks. Codex keeps
/// the plain stop: it ignores a hook `ask` and its held-approval path is
/// deliberately unchanged (AGENTS.md invariant).
fn stop_ask_capable(client: &str) -> bool {
    permission_hold::is_dialog_hold_client(client)
        || matches!(
            client,
            super::OPENCODE_CLIENT
                | super::PI_CLIENT
                | super::PI_BOLT_CLIENT
                | super::ANTIGRAVITY_CLIENT
                | super::HERMES_CLIENT
        )
}

/// Whether a stopped session's call can be asked about instead of denied.
/// Claude Code and ZCode keep their listed dialog hold; OpenCode and pi can
/// hold an ask whenever their approval flow is active (`held_approval`), and a
/// pi dialog may show the stop-ask even when it is not listed on the page.
pub(super) async fn stop_ask_possible(
    state: &AppState,
    hook: &HookToolCall,
    config: &ModelWardenConfig,
) -> bool {
    if !stop_ask_capable(&hook.client) {
        return false;
    }
    if permission_hold::is_dialog_hold_client(&hook.client) {
        return super::hold_listed(state, config).await;
    }
    super::hold_flow_active(state, config).await
}

/// The plain stop: refused without asking, with its own audit row.
pub(super) async fn plain_stop_response(
    state: &AppState,
    config: &ModelWardenConfig,
    hook: &HookToolCall,
    stored: Option<&AuditEvent>,
) -> Response {
    let event = stopped_event(
        stored,
        hook,
        format!("Deny ({SESSION_DROPPED_REASON})"),
        SESSION_DROPPED_REASON,
    );
    record_event(state, config, &event, "session_stop").await;
    verdict_response(
        Verdict::Deny(SESSION_DROPPED_REASON.into()),
        Some(&details_for(&event)),
    )
}

/// Answer a stopped session's call that was not denied: a stop-ask held on
/// the Approvals page, or a deny while another stop-ask of the session is
/// open.
#[allow(clippy::too_many_arguments)]
pub(super) async fn stop_ask_response(
    state: &AppState,
    config: &ModelWardenConfig,
    hook: &HookToolCall,
    evaluation: &Evaluation,
    stored: Option<&AuditEvent>,
    trace_id: Uuid,
    hold_ttl: u64,
    enforcement_mode: Option<super::session_modes::EnforcementMode>,
) -> Response {
    // An operator's dashboard approval of this exact call's queued dialog
    // hold lets it through once, as for any other ask.
    let floor_keys = crate::approvals::floor_keys(&evaluation.repeat_floor);
    if let Some(response) = pre_approved_retry(state, config, hook, stored, &floor_keys).await {
        return response;
    }
    let denied_calls = state
        .session_denial_tracker
        .consecutive_denials(&hook.session_id);
    let reason = stop_ask_reason(denied_calls);
    let now = Instant::now();
    let deadline = now + reservation_lifetime(hold_ttl);
    let Some(reservation) = reserve(&hook.session_id, deadline, now) else {
        let event = stopped_event(
            stored,
            hook,
            format!("Deny ({STOP_PENDING_REASON})"),
            STOP_PENDING_REASON,
        );
        record_event(state, config, &event, "session_stop").await;
        return verdict_response(
            Verdict::Deny(STOP_PENDING_REASON.into()),
            Some(&details_for(&event)),
        );
    };
    let event = stopped_event(stored, hook, "Ask".to_string(), &reason);
    let persisted = record_event(state, config, &event, "session_stop").await;
    if !persisted && config.audit.enabled && config.audit.fail_closed {
        release(&hook.session_id, reservation);
        return verdict_response(
            Verdict::Deny("Audit persistence failed while audit.fail_closed is enabled.".into()),
            Some(&details_for(&event)),
        );
    }
    let details = details_for(&event);
    if hook.dialog_ask {
        let approvals_cfg = crate::approvals::approvals_snapshot(config);
        if let Err(violation) = state.approvals_runtime.registry.check_session_ceiling(
            &hook.session_id,
            true,
            Some(approvals_cfg.max_approvals_per_session),
            Some(approvals_cfg.max_asks_per_session_per_minute),
        ) {
            state
                .approvals_runtime
                .registry
                .record_session_ask_ceiling_audit(&event, &violation);
            release(&hook.session_id, reservation);
            return verdict_response(Verdict::Deny(violation.message), Some(&details));
        }
        // Claude Code, ZCode, and pi with a UI: its own dialog, plus the same call
        // listed on the Approvals page; the first answer wins.
        outcome::register_pending_ask(
            hook,
            Some(event.event_id),
            Some(event.clone()),
            reason.clone(),
            trace_id,
            Some(reservation),
            evaluation.repeat_floor.clone(),
        );
        let response = verdict_response(Verdict::Ask(reason), Some(&details));
        // The dialog's own PermissionRequest hook claims this ask and registers
        // the hold the Approvals page lists (GW-8: `a_stop_ask_is_listed_on_the_
        // approvals_page_as_any_dialog_ask`). Claim the listing from the live
        // predicate rather than a literal, as the ordinary dialog ask does, so
        // a configuration that stopped allowing holds meanwhile is not promised
        // a page entry it cannot have.
        let listed = super::hold_listed(state, config).await;
        return with_hold_ttl(response, hold_ttl, listed).await;
    }
    // OpenCode, and pi without a UI: the gateway holds the call on the
    // Approvals page and waits, as for any other ask from those clients.
    let response = super::held_approval(
        state,
        hook,
        evaluation,
        config,
        trace_id,
        &details,
        enforcement_mode,
        Some(&reason),
    )
    .await;
    // The held answer ended this stop-ask; the next call asks again.
    release(&hook.session_id, reservation);
    response
}

/// The consume-once pass of an operator's earlier approval of this call's
/// queued Claude Code hold, with its own audit row. `None` when there is no
/// such approval.
pub(super) async fn pre_approved_retry(
    state: &AppState,
    config: &ModelWardenConfig,
    hook: &HookToolCall,
    stored: Option<&AuditEvent>,
    floor_keys: &[mw_core::approvals::FloorKey],
) -> Option<Response> {
    let grant = state
        .approvals_runtime
        .registry
        .take_claude_code_pre_approval_ending(
            &hook.session_id,
            &hook.tool_call.name,
            permission_hold::claude_code_call_digest(
                &hook.tool_call.name,
                &hook.tool_call.arguments,
            ),
            floor_keys,
        )?;
    let mut event = stopped_event(
        stored,
        hook,
        PRE_APPROVED_ACTION.to_string(),
        "An operator approved this call's queued hold on the ModelWarden Approvals page; this identical retry runs once.",
    );
    event.decision_source = "dashboard:pre_approval".to_string();
    // The approval it consumed, by its pending event (Reviewer review r2,
    // finding 3); the approval token itself is a capability and never stored.
    event.approval_ref_event_id = grant.pending_event_id;
    let persisted = record_event(state, config, &event, "pre_approval").await;
    if !persisted && config.audit.enabled && config.audit.fail_closed {
        return Some(verdict_response(
            Verdict::Deny("Audit persistence failed while audit.fail_closed is enabled.".into()),
            Some(&details_for(&event)),
        ));
    }
    Some(
        Verdict::None {
            notice: Some(std::borrow::Cow::Borrowed(
                "ModelWarden: this call was approved in the dashboard",
            )),
        }
        .into_response(),
    )
}

fn details_for(event: &AuditEvent) -> VerdictDetails {
    VerdictDetails {
        audit_event_id: Some(event.event_id),
        ..VerdictDetails::default()
    }
}

/// How long a stop-ask counts as open: a PermissionRequest may claim it up
/// to [`outcome::HOLD_MATCH_WINDOW`] after the ask, its hold then lasts up
/// to `hold_ttl`, and the outcome report may arrive a little later (Reviewer
/// review r1, finding 4).
pub(crate) fn reservation_lifetime(hold_ttl: u64) -> Duration {
    outcome::HOLD_MATCH_WINDOW + Duration::from_secs(hold_ttl) + STOP_ASK_GRACE
}

/// One open stop-ask: until when it counts as open, and which ask holds it.
#[derive(Debug, Clone, Copy)]
struct Reservation {
    until: Instant,
    id: Uuid,
}

/// Open stop-asks by session, kept apart from the bounded ask ledger so that
/// other sessions' asks can never evict one.
fn reservations() -> std::sync::MutexGuard<'static, HashMap<String, Reservation>> {
    static RESERVATIONS: OnceLock<Mutex<HashMap<String, Reservation>>> = OnceLock::new();
    RESERVATIONS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Reserve the session's one open stop-ask until `deadline`, returning the
/// reservation's id. `None` while an earlier one is still open, or when the
/// store is full.
pub(crate) fn reserve(session_id: &str, deadline: Instant, now: Instant) -> Option<Uuid> {
    let mut open = reservations();
    if open.get(session_id).is_some_and(|held| held.until > now) {
        return None;
    }
    if !open.contains_key(session_id) && open.len() >= MAX_STOP_ASK_RESERVATIONS {
        open.retain(|_, held| held.until > now);
        if open.len() >= MAX_STOP_ASK_RESERVATIONS {
            return None;
        }
    }
    let id = Uuid::new_v4();
    open.insert(
        session_id.to_string(),
        Reservation {
            until: deadline,
            id,
        },
    );
    Some(id)
}

/// The stop-ask holding reservation `id` was answered: release it, and only
/// it. A late outcome of an older ask (after a lift, or after its deadline
/// let a newer ask in) never releases the newer reservation (Reviewer review r2,
/// finding 2).
pub(crate) fn release(session_id: &str, id: Uuid) {
    let mut open = reservations();
    if open.get(session_id).is_some_and(|held| held.id == id) {
        open.remove(session_id);
    }
}

/// An operator lifted the stop: any open stop-ask of the session ends.
fn release_all(session_id: &str) {
    reservations().remove(session_id);
}

/// A stopped session's own audit row for a call: the evaluated call's row
/// (when there is one) with what the client was told instead.
fn stopped_event(
    stored: Option<&AuditEvent>,
    hook: &HookToolCall,
    final_action: String,
    reason: &str,
) -> AuditEvent {
    let base = stored.cloned().unwrap_or_else(|| AuditEvent {
        session_id: hook.session_id.clone(),
        provider: hook.tool_call.provider.clone(),
        tool_name: hook.tool_call.name.clone(),
        call_id: Some(hook.tool_call.call_id.clone()),
        wire_format: AUDIT_WIRE_LABEL.to_string(),
        client_identity: Some(Box::new(hook.identity.as_ref().clone())),
        client_context: hook.client_context.clone(),
        ..AuditEvent::default()
    });
    AuditEvent {
        timestamp: chrono::Utc::now().to_rfc3339(),
        event_id: Uuid::new_v4(),
        final_action,
        decision_source: "session_stopped".to_string(),
        judge_reasoning: Some(reason.to_string()),
        ..base
    }
}

/// Record and (when audit is on) persist one hook-side audit row.
/// Returns `false` if audit persistence failed.
pub(super) async fn record_event(
    state: &AppState,
    config: &ModelWardenConfig,
    event: &AuditEvent,
    origin: &'static str,
) -> bool {
    state.audit_store.record_event(event.clone());
    persist_event(state, config, event, origin).await
}

/// R3-H8: maximum number of concurrent detached hook audit persistence tasks.
const MAX_DETACHED_AUDIT_TASKS: usize = 64;

fn detached_audit_semaphore() -> &'static std::sync::Arc<tokio::sync::Semaphore> {
    static SEM: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    SEM.get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_DETACHED_AUDIT_TASKS)))
}

/// Record one hook-side audit row now and persist it off the reply (Reviewer
/// #21088): a deadline answer never waits for the audit write. With no
/// `config`, the effective configuration is read in the background.
/// Concurrency is bounded via a semaphore so bursts cannot spawn unbounded
/// persistence tasks (R3-H8).
pub(super) fn record_event_detached(
    state: &AppState,
    config: Option<&ModelWardenConfig>,
    event: AuditEvent,
    origin: &'static str,
) {
    state.audit_store.record_event(event.clone());
    let Ok(permit) = detached_audit_semaphore().clone().try_acquire_owned() else {
        tracing::warn!(
            origin,
            event_id = %event.event_id,
            max_tasks = MAX_DETACHED_AUDIT_TASKS,
            "detached hook audit persistence queue saturated; retained in memory store only"
        );
        return;
    };
    let state = state.clone();
    let config = config.cloned();
    tokio::spawn(async move {
        let _permit = permit;
        let config = match config {
            Some(config) => config,
            None => crate::free_config::effective_config(&*state.config.read().await),
        };
        persist_event(&state, &config, &event, origin).await;
    });
}

#[cfg(test)]
tokio::task_local! {
    /// Tests: an audit write that does not end while this is in scope.
    pub(crate) static AUDIT_PAUSE: std::sync::Arc<tokio::sync::Notify>;
}

/// Persist one hook-side audit row when audit is on. Returns `false` on error.
async fn persist_event(
    state: &AppState,
    config: &ModelWardenConfig,
    event: &AuditEvent,
    origin: &'static str,
) -> bool {
    #[cfg(test)]
    if let Ok(pause) = AUDIT_PAUSE.try_with(std::sync::Arc::clone) {
        pause.notified().await;
    }
    if config.audit.enabled {
        let logging = state.component_logger.logging_state().snapshot();
        if let Err(persist_error) = crate::audit_runtime::record_with_shared_error_sink(
            config,
            event,
            Some(&state.error_store),
            origin,
            &logging,
        )
        .await
        {
            tracing::warn!(error = %persist_error, origin, "failed to persist hook audit event");
            return false;
        }
    }
    true
}

/// The dashboard's view of stopped sessions and its operator-only lift.
pub(crate) struct ProxySessionStops {
    state: AppState,
}

impl ProxySessionStops {
    pub(crate) fn new(state: AppState) -> Self {
        Self { state }
    }
}

impl SessionStops for ProxySessionStops {
    fn stopped(&self) -> Vec<StoppedSessionView> {
        let stopped = self.state.session_denial_tracker.stopped_sessions();
        if stopped.is_empty() {
            return Vec::new();
        }
        // Who each session is and why it stopped, from its latest rows in the
        // in-memory audit (one newest-first pass for all stopped sessions);
        // empty once those rows have aged out.
        #[derive(Default)]
        struct Found {
            identity: Option<mw_core::client_identity::ClientIdentity>,
            reasons: Vec<String>,
        }
        let mut found: HashMap<&str, Found> = stopped
            .iter()
            .map(|session| (session.scope_key.as_str(), Found::default()))
            .collect();
        let mut open = found.len();
        for event in self.state.audit_store.events().iter().rev() {
            if open == 0 {
                break;
            }
            let Some(entry) = found.get_mut(event.session_id.as_str()) else {
                continue;
            };
            let was_open = entry.identity.is_none() || entry.reasons.len() < STOPPED_REASONS_SHOWN;
            if entry.identity.is_none() {
                entry.identity = event.client_identity.as_deref().cloned();
            }
            if entry.reasons.len() < STOPPED_REASONS_SHOWN
                && event.decision_source != "session_stopped"
                && let Some(reason) = event
                    .final_action
                    .strip_prefix("Deny (")
                    .and_then(|rest| rest.strip_suffix(')'))
            {
                entry.reasons.push(reason.to_string());
            }
            if was_open && entry.identity.is_some() && entry.reasons.len() >= STOPPED_REASONS_SHOWN
            {
                open -= 1;
            }
        }
        let mut found: HashMap<String, Found> = found
            .into_iter()
            .map(|(session, entry)| (session.to_string(), entry))
            .collect();
        stopped
            .into_iter()
            .map(|session| {
                let entry = found.remove(&session.scope_key).unwrap_or_default();
                let identity = entry.identity.as_ref();
                StoppedSessionView {
                    client: identity.map(|identity| identity.client.clone()),
                    cwd: identity.and_then(|identity| identity.cwd.clone()),
                    host: identity.and_then(|identity| identity.host.clone()),
                    last_reasons: entry.reasons,
                    session_id: session.scope_key,
                    consecutive_denials: session.consecutive_denials,
                    stopped_at: session.stopped_at,
                }
            })
            .collect()
    }

    fn lift<'a>(&'a self, session_id: &'a str) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        Box::pin(async move {
            if !self.state.session_denial_tracker.lift(session_id) {
                return false;
            }
            release_all(session_id);
            let config = crate::free_config::effective_config(&*self.state.config.read().await);
            let event = AuditEvent {
                timestamp: chrono::Utc::now().to_rfc3339(),
                event_id: Uuid::new_v4(),
                session_id: session_id.to_string(),
                tool_name: "session".to_string(),
                final_action: "session_stop_lifted".to_string(),
                decision_source: "dashboard:operator".to_string(),
                risk_level: "low".to_string(),
                wire_format: AUDIT_WIRE_LABEL.to_string(),
                ..AuditEvent::default()
            };
            record_event(&self.state, &config, &event, "session_stop").await;
            true
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn m1_09_stop_ask_capable_includes_pi_bolt_and_hermes_and_excludes_codex() {
        assert!(stop_ask_capable(super::super::OPENCODE_CLIENT));
        assert!(stop_ask_capable(super::super::PI_CLIENT));
        assert!(stop_ask_capable(super::super::PI_BOLT_CLIENT));
        assert!(stop_ask_capable(super::super::ANTIGRAVITY_CLIENT));
        assert!(stop_ask_capable(super::super::HERMES_CLIENT));
        assert!(!stop_ask_capable(super::super::CODEX_CLIENT));
    }
}
