//! Password re-entry for chosen dashboard actions (plan
//! `step-up-password-reentry.md`): one hash-chained audit row per dashboard
//! password check, written the way session-mode switches are. The row names
//! the step-up action and the dashboard session, never the password or the
//! token.

use mw_core::types::AuditEvent;
use serde_json::json;
use uuid::Uuid;

use super::session_stops::record_event;
use crate::server::AppState;
use crate::step_up::{OperatorAudit, OperatorAuditRecord};

/// The dashboard's [`OperatorAudit`], backed by the proxy's audit chain.
pub(crate) struct ProxyOperatorAudit {
    state: AppState,
}

impl ProxyOperatorAudit {
    #[allow(dead_code)]
    pub(crate) fn new(state: AppState) -> Self {
        Self { state }
    }

    /// R3-H7: record a dashboard step-up audit event and propagate failure so
    /// callers can refuse issuing a step-up token when audit persistence fails.
    pub(crate) async fn record_checked(
        &self,
        record: OperatorAuditRecord<'_>,
    ) -> Result<(), &'static str> {
        let config = crate::free_config::effective_config(&*self.state.config.read().await);
        let mut detail = json!({"step_up_action": record.action.id()});
        if let Some(reason) = record.reason {
            detail["reason"] = json!(reason);
        }
        let event = AuditEvent {
            timestamp: chrono::Utc::now().to_rfc3339(),
            event_id: Uuid::new_v4(),
            session_id: record.session_id.to_string(),
            tool_name: "dashboard_step_up".to_string(),
            tool_args_redacted: detail,
            final_action: if record.verified {
                "verified"
            } else {
                "refused"
            }
            .to_string(),
            decision_source: "dashboard:session".to_string(),
            risk_level: "low".to_string(),
            wire_format: "dashboard".to_string(),
            ..AuditEvent::default()
        };
        if record_event(&self.state, &config, &event, "dashboard_step_up").await {
            Ok(())
        } else {
            tracing::error!(
                session_id = %record.session_id,
                action = %record.action.id(),
                "step-up audit write failed; caller must refuse issuing step-up token"
            );
            Err("step_up_audit_write_failed")
        }
    }
}

impl OperatorAudit for ProxyOperatorAudit {
    fn record<'a>(
        &'a self,
        record: OperatorAuditRecord<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            let _ = self.record_checked(record).await;
        })
    }
}
