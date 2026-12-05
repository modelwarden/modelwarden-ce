//! Repeated denials stop a session until a signed-in local operator lifts it.
use super::{
    AUDIT_WIRE_LABEL, HookToolCall, SESSION_DROPPED_REASON, Verdict, VerdictDetails,
    verdict_response,
};
use crate::operator_api::session_stops::{SessionStops, StoppedSessionView};
use crate::server::AppState;
use axum::response::Response;
use mw_core::config::ModelWardenConfig;
use mw_core::types::AuditEvent;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use uuid::Uuid;
const STOPPED_DENY_NOTE: &str = "ModelWarden has also stopped this session after repeated denied tool calls; the owner can lift the stop in the local dashboard.";
const STOPPED_REASONS_SHOWN: usize = 3;

pub(super) fn stopped_deny(reason: String) -> Verdict {
    Verdict::Deny(format!("{reason} {STOPPED_DENY_NOTE}"))
}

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

fn details_for(event: &AuditEvent) -> VerdictDetails {
    VerdictDetails {
        audit_event_id: Some(event.event_id),
        ..VerdictDetails::default()
    }
}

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

pub(super) async fn record_event(
    state: &AppState,
    config: &ModelWardenConfig,
    event: &AuditEvent,
    origin: &'static str,
) {
    state.audit_store.record_event(event.clone());
    if config.audit.enabled {
        let logging = state.component_logger.logging_state().snapshot();
        if let Err(persist_error) = crate::audit_runtime::record_with_error_sink(
            config,
            event,
            Some(state.error_store.as_ref()),
            origin,
            &logging,
        )
        .await
        {
            tracing::warn!(error = %persist_error, origin, "failed to persist hook audit event");
        }
    }
}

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
            let config = self.state.config.read().await.clone();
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
