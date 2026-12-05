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
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct ProxyOperatorAudit {
    state: AppState,
}

#[cfg_attr(not(test), allow(dead_code))]
impl ProxyOperatorAudit {
    pub(crate) fn new(state: AppState) -> Self {
        Self { state }
    }
}

impl OperatorAudit for ProxyOperatorAudit {
    fn record<'a>(
        &'a self,
        record: OperatorAuditRecord<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            let config = self.state.config.read().await.clone();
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
            record_event(&self.state, &config, &event, "dashboard_step_up").await;
        })
    }
}
