//! Whole-call safety admission by the daemon that owns the allocation store.
//! The wire never carries allocation tickets, configuration, or credentials.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use mw_core::{
    config::{McpServerConfig, ModelWardenConfig},
    observability::{ErrorCategory, ErrorReport, ErrorSeverity},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::gate::{self, GateVerdict};
use crate::{allocations_runtime::AllocationFailure, server::AppState};

#[cfg(all(test, unix))]
mod tests;
#[cfg(unix)]
mod unix;

pub(crate) const UNAVAILABLE_MESSAGE: &str = "MCP safety evaluation is unavailable. Check the local proxy and restart this gateway after configuration changes.";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerRequest {
    version: u8,
    context: String,
    id: Uuid,
    session: Uuid,
    call_index: usize,
    config_revision: String,
    server: String,
    server_digest: String,
    tool: String,
    arguments: Value,
}

impl OwnerRequest {
    fn valid_context(&self, context: &str) -> bool {
        self.version == 1
            && self.context == context
            && !self.id.is_nil()
            && !self.session.is_nil()
            && self.call_index > 0
            && [self.config_revision.as_str(), self.server_digest.as_str()]
                .iter()
                .all(|value| value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()))
            && [&self.server, &self.tool].iter().all(|value| {
                !value.is_empty() && value.len() <= 1024 && !value.chars().any(char::is_control)
            })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
enum OwnerReply {
    Verdict {
        id: Uuid,
        allowed: bool,
        reason: String,
    },
    /// The daemon already recorded the operational failure.
    Rejected { id: Uuid },
    /// Allocation-disabled CLI overrides retain their existing local gate;
    /// they cannot borrow a configured server's allocation identity.
    Local { id: Uuid },
}

impl OwnerReply {
    fn id(&self) -> Uuid {
        match self {
            Self::Verdict { id, .. } | Self::Rejected { id } | Self::Local { id } => *id,
        }
    }

    fn verdict(id: Uuid, verdict: GateVerdict) -> Self {
        Self::Verdict {
            id,
            allowed: verdict.allowed,
            reason: verdict.reason,
        }
    }
}

fn server_digest(server: &McpServerConfig) -> String {
    fn canonical(value: Value) -> Value {
        match value {
            Value::Object(object) => {
                let mut fields = object.into_iter().collect::<Vec<_>>();
                fields.sort_by(|a, b| a.0.cmp(&b.0));
                Value::Object(
                    fields
                        .into_iter()
                        .map(|(key, value)| (key, canonical(value)))
                        .collect(),
                )
            }
            Value::Array(values) => Value::Array(values.into_iter().map(canonical).collect()),
            value => value,
        }
    }
    let value = canonical(serde_json::to_value(server).expect("MCP config is serializable"));
    format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&value).expect("JSON serializes"))
    )
}

pub(super) struct OwnerClient {
    path: PathBuf,
    config_revision: String,
    server_digest: String,
    server: String,
    required: bool,
    bound: bool,
}

impl OwnerClient {
    pub(super) fn new(path: &Path, config: &ModelWardenConfig, server: &McpServerConfig) -> Self {
        Self {
            path: path.into(),
            config_revision: crate::config_persistence::config_revision(config),
            server_digest: server_digest(server),
            server: server.name.clone(),
            required: config.enabled && config.mcp_gateway.enabled && config.allocations.enabled,
            bound: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn evaluate(
        &mut self,
        id: Uuid,
        session: &str,
        call_index: usize,
        tool: &str,
        params: &Value,
        deadline: Duration,
    ) -> Result<Option<GateVerdict>, AllocationFailure> {
        let request = OwnerRequest {
            version: 1,
            context: String::new(),
            id,
            session: Uuid::parse_str(session).map_err(|_| AllocationFailure::OwnerUnavailable)?,
            call_index,
            config_revision: self.config_revision.clone(),
            server: self.server.clone(),
            server_digest: self.server_digest.clone(),
            tool: tool.into(),
            arguments: params.get("arguments").cloned().unwrap_or(Value::Null),
        };
        #[cfg(unix)]
        let reply = unix::exchange(&self.path, request, deadline, &mut self.bound).await;
        #[cfg(not(unix))]
        let reply: std::io::Result<OwnerReply> = {
            let _ = (request, deadline);
            Err(std::io::ErrorKind::Unsupported.into())
        };
        self.finish_exchange(reply, cfg!(unix))
    }

    fn finish_exchange(
        &mut self,
        reply: std::io::Result<OwnerReply>,
        transport_supported: bool,
    ) -> Result<Option<GateVerdict>, AllocationFailure> {
        match reply {
            Ok(OwnerReply::Local { .. }) if !self.required => {
                self.bound = true;
                Ok(None)
            }
            Ok(reply) => {
                self.bound = true;
                match reply {
                    OwnerReply::Verdict {
                        allowed, reason, ..
                    } => Ok(Some(GateVerdict { allowed, reason })),
                    OwnerReply::Rejected { .. } => Err(AllocationFailure::OwnerReported),
                    OwnerReply::Local { .. } => Err(AllocationFailure::OwnerUnavailable),
                }
            }
            // A definitely absent endpoint, or a platform with no owner
            // transport, retains optional offline gating before owner contact.
            // Required enforcement and uncertain delivery never fall back.
            Err(error)
                if !self.required
                    && !self.bound
                    && (matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                    ) || (!transport_supported
                        && error.kind() == std::io::ErrorKind::Unsupported)) =>
            {
                Ok(None)
            }
            Err(_) => Err(AllocationFailure::OwnerUnavailable),
        }
    }
}

pub(crate) fn attach(router: axum::Router, state: AppState) -> axum::Router {
    #[cfg(unix)]
    {
        unix::attach(router, state)
    }
    #[cfg(not(unix))]
    {
        let _ = state;
        router
    }
}

fn reject(state: &AppState, request: &OwnerRequest) -> OwnerReply {
    let mut report = ErrorReport::new(ErrorCategory::InternalError, ErrorSeverity::Error,
        UNAVAILABLE_MESSAGE.into(), String::new())
        .with_fingerprint("mcp.owner.evaluation_unavailable")
        .with_metadata(serde_json::json!({"component":"mcp_gateway", "phase":"runtime", "session_id":request.session, "trace_id":request.id}));
    report.id = request.id;
    state
        .error_store
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .push(report);
    OwnerReply::Rejected { id: request.id }
}

/// Admission attempts before an owner call is rejected because engine-changing
/// publications kept replacing the pipeline template while it waited.
const PIPELINE_ADMISSION_ATTEMPTS: usize = 3;

async fn evaluate(state: &AppState, request: OwnerRequest) -> OwnerReply {
    // The admission snapshot and its pipeline template are captured under the
    // config writer, which is released before the operation permit and the
    // session gate waits (lock order): an earlier call of the same session
    // holds the gate across its Judge call, and a waiting call must not keep
    // publications and dashboard reads queued behind it. After the waits the
    // kill switch and the template generation are checked again; a publication
    // that replaced the template meanwhile makes the call admit again, so the
    // engine always matches the admitted configuration. No guard crosses the
    // reply/child wait.
    for attempt in 1..=PIPELINE_ADMISSION_ATTEMPTS {
        let writer = state.config_write_lock.lock().await;
        let config = crate::free_config::effective_config(&*state.config.read().await);
        if crate::config_persistence::config_revision(&config) != request.config_revision {
            return reject(state, &request);
        }
        // Disabled safety and an unmanaged gateway keep their local
        // passthrough, only after confirming this call still has the daemon's
        // effective config revision. With allocations off the daemon still
        // evaluates the call itself (no allocation scope): its kill switch and
        // its audit must cover every gateway call (handing these back left them
        // unaudited and blind to a later kill switch).
        if !config.enabled || !config.mcp_gateway.enabled {
            return OwnerReply::Local { id: request.id };
        }
        let Some(server) = config.mcp_gateway.servers.iter().find(|server| {
            server.name == request.server && server_digest(server) == request.server_digest
        }) else {
            // A server the daemon does not configure (a CLI override) keeps
            // its local gate when allocations are off: the daemon cannot
            // vouch for that server's policy. The gateway reads the kill
            // switch fresh on every call. Allocation enforcement still refuses.
            if !config.allocations.enabled {
                return OwnerReply::Local { id: request.id };
            }
            return reject(state, &request);
        };
        if state.kill_switch.is_active().await {
            drop(writer);
            return audited(
                state,
                &config,
                &request,
                "kill_switch",
                kill_switch_verdict(&request),
            )
            .await;
        }
        if let Some(pattern) = super::denied_tool(&server.name, &request.tool, &server.tools_deny) {
            let refused = OwnerReply::verdict(
                request.id,
                GateVerdict {
                    allowed: false,
                    reason: format!("tool matches mcp_gateway tools_deny entry '{pattern}'"),
                },
            );
            drop(writer);
            return audited(state, &config, &request, "tools_deny", refused).await;
        }
        let credentials = state.provider_credentials.snapshot();
        let logging = state.component_logger.logging_state().snapshot();
        let behavioral = state.behavioral.snapshot();
        // Publishers swap the template inside the config write section, so
        // this pairs it with the admitted configuration.
        let template = state.pipeline_templates.current();
        drop(writer);
        // As in the hook gateway's admission: the allocation capture waits for
        // the allocation runtime without the writer, and a publication in
        // between makes the call admit again.
        let capture = state.allocations_runtime.begin_request_capture().await;
        let view = match capture.capture_view(&config.allocations) {
            Ok(view) => view,
            Err(mw_core::allocations::AllocationRuntimeError::Unavailable)
                if attempt < PIPELINE_ADMISSION_ATTEMPTS =>
            {
                continue;
            }
            Err(error) => {
                AllocationFailure::Admission(error).report(
                    Some(&state.error_store),
                    &request.session.to_string(),
                    request.id,
                );
                return OwnerReply::Rejected { id: request.id };
            }
        };
        drop(capture);
        let permit = match view.as_ref() {
            Some(view) => match view.begin_evaluation().await {
                Ok(permit) => Some(permit),
                Err(error) => {
                    AllocationFailure::Admission(error).report(
                        Some(&state.error_store),
                        &request.session.to_string(),
                        request.id,
                    );
                    return OwnerReply::Rejected { id: request.id };
                }
            },
            None => None,
        };
        // One owner call is one request unit of its session.
        let session_gate = template
            .session_gates()
            .gate(&request.session.to_string())
            .lock_owned()
            .await;
        if state.kill_switch.is_active().await {
            return audited(
                state,
                &config,
                &request,
                "kill_switch",
                kill_switch_verdict(&request),
            )
            .await;
        }
        if state.pipeline_templates.generation() != template.generation() {
            drop(session_gate);
            drop(permit);
            continue;
        }
        // This call's pipeline failures go to the daemon in the fixed MCP
        // vocabulary a separate gateway submits (projected below).
        let call_errors = std::sync::Arc::new(std::sync::Mutex::new(
            mw_core::observability::ErrorStore::with_capacity(CALL_ERROR_CAPACITY),
        ));
        let mut pipeline = template
            .request_pipeline(
                behavioral,
                crate::pipeline::capacity::CapacityPolicy::non_hook(&config),
            )
            .with_error_store(call_errors.clone());
        let mut allocations =
            pipeline.scope_allocations(view.as_ref().map(|view| view.snapshot()), permit, false);
        let mut scoped = allocations.scope_credentials(Some(credentials), Some(logging));
        scoped.set_behavioral_scope(Some(request.session.to_string()));
        let params = serde_json::json!({"name":request.tool, "arguments":request.arguments});
        let verdict = gate::evaluate_tool_call(
            &mut scoped,
            &request.id.to_string(),
            &request.session.to_string(),
            &request.server,
            &request.tool,
            &params,
            request.call_index,
            &config,
        )
        .await;
        let failed = scoped.allocation_failure().is_some();
        drop(scoped);
        drop(allocations);
        drop(pipeline);
        drop(session_gate);
        let reports: Vec<_> = call_errors
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .all(0, CALL_ERROR_CAPACITY)
            .into_iter()
            .cloned()
            .collect();
        crate::mcp_diagnostics::record_owner_pipeline_reports(&reports, &state.error_store);
        return if failed {
            OwnerReply::Rejected { id: request.id }
        } else {
            OwnerReply::verdict(request.id, verdict)
        };
    }
    reject(state, &request)
}

/// A refusal decided before the pipeline runs (kill switch, tools_deny) gets
/// the audit row a pipeline deny would, so every gateway decision the daemon
/// makes is on record (these left none). The arguments are stored redacted, as
/// the pipeline stores them.
async fn audited(
    state: &AppState,
    config: &mw_core::config::ModelWardenConfig,
    request: &OwnerRequest,
    origin: &'static str,
    reply: OwnerReply,
) -> OwnerReply {
    if let OwnerReply::Verdict {
        allowed: false,
        reason,
        ..
    } = &reply
    {
        let event = mw_core::types::AuditEvent {
            timestamp: chrono::Utc::now().to_rfc3339(),
            event_id: Uuid::new_v4(),
            session_id: request.session.to_string(),
            provider: format!("mcp:{}", request.server),
            tool_name: crate::providers::mcp::mcp_tool_name(&request.server, &request.tool),
            tool_args_redacted: mw_core::redaction::redact_json(
                &request.arguments,
                &config.redact_keys,
            ),
            heuristic_result: reason.clone(),
            final_action: "Deny".to_string(),
            decision_source: format!("mcp_gateway:{origin}"),
            risk_level: "high".to_string(),
            wire_format: "mcp".to_string(),
            ..mw_core::types::AuditEvent::default()
        };
        state.audit_store.record_event(event.clone());
        if config.audit.enabled {
            let logging = state.component_logger.logging_state().snapshot();
            if let Err(error) = crate::audit_runtime::record_with_error_sink(
                config,
                &event,
                Some(state.error_store.as_ref()),
                "mcp_gateway_refusal",
                &logging,
            )
            .await
            {
                tracing::warn!(%error, origin, "failed to persist an MCP gateway refusal");
            }
        }
    }
    reply
}

/// Pipeline failures one owner call can record (the gateway's local store
/// keeps 64 for a whole session).
const CALL_ERROR_CAPACITY: usize = 64;

fn kill_switch_verdict(request: &OwnerRequest) -> OwnerReply {
    OwnerReply::verdict(
        request.id,
        GateVerdict {
            allowed: false,
            reason: crate::pipeline::capacity::KILL_SWITCH_DENY_REASON.into(),
        },
    )
}

#[cfg(test)]
mod transport_policy_tests {
    use super::*;

    fn client(required: bool, bound: bool) -> OwnerClient {
        OwnerClient {
            path: PathBuf::from("unused-synthetic-config"),
            config_revision: "0".repeat(64),
            server_digest: "1".repeat(64),
            server: "synthetic".into(),
            required,
            bound,
        }
    }

    #[test]
    fn unavailable_transport_preserves_only_unbound_optional_local_gate() {
        let mut optional = client(false, false);
        let result = optional.finish_exchange(Err(std::io::ErrorKind::Unsupported.into()), false);
        assert!(
            matches!(result, Ok(None)),
            "an unsupported platform must retain allocation-disabled local gating"
        );
        assert!(!optional.bound, "no owner contact must be fabricated");

        for (required, bound) in [(true, false), (true, true), (false, true)] {
            let mut client = client(required, bound);
            assert!(matches!(
                client.finish_exchange(Err(std::io::ErrorKind::Unsupported.into()), false),
                Err(AllocationFailure::OwnerUnavailable)
            ));
        }
    }

    #[test]
    fn uncertain_transport_failures_never_allow_an_offline_fallback() {
        for supported in [false, true] {
            for kind in [
                std::io::ErrorKind::TimedOut,
                std::io::ErrorKind::PermissionDenied,
                std::io::ErrorKind::InvalidData,
            ] {
                let mut optional = client(false, false);
                assert!(matches!(
                    optional.finish_exchange(Err(kind.into()), supported),
                    Err(AllocationFailure::OwnerUnavailable)
                ));
                assert!(!optional.bound);
            }
        }
        let mut optional = client(false, false);
        assert!(matches!(
            optional.finish_exchange(Err(std::io::ErrorKind::Unsupported.into()), true),
            Err(AllocationFailure::OwnerUnavailable)
        ));
    }

    #[test]
    fn absent_endpoint_fallback_requires_an_unbound_optional_owner() {
        for kind in [
            std::io::ErrorKind::NotFound,
            std::io::ErrorKind::ConnectionRefused,
        ] {
            for supported in [false, true] {
                for (required, bound) in
                    [(false, false), (false, true), (true, false), (true, true)]
                {
                    let mut owner = client(required, bound);
                    let result = owner.finish_exchange(Err(kind.into()), supported);
                    if !required && !bound {
                        assert!(matches!(result, Ok(None)));
                    } else {
                        assert!(matches!(result, Err(AllocationFailure::OwnerUnavailable)));
                    }
                    assert_eq!(
                        owner.bound, bound,
                        "an absent endpoint creates no owner contact"
                    );
                }
            }
        }
    }
}
