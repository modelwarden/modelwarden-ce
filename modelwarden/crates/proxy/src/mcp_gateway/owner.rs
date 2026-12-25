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
#[cfg(windows)]
mod windows;

pub(crate) const UNAVAILABLE_MESSAGE: &str = "MCP safety evaluation is unavailable. Check the local proxy and restart this gateway after configuration changes.";
pub(crate) const TIMEOUT_MESSAGE: &str =
    "[Judge unavailable] MCP safety evaluation timed out before returning a verdict.";

/// Compute the daemon owner's outer evaluation deadline cleanly ABOVE the
/// inner pipeline's `hook_reserve(judge.timeout_ms)` ceiling so the inner
/// `pipeline.rs` hard deadline always fires first (recording cooldown doom,
/// telemetry, and applying `on_error` cleanly instead of dropping the future
/// at a hardcoded 60s cutoff; Antinomy #002 Bug #4).
pub(super) async fn evaluation_deadline(state: &AppState) -> Duration {
    let (judge_timeout_ms, request_timeout_secs, approvals_hold_enabled, hold_ttl_secs) = {
        let config = state.config.read().await;
        (
            config.judge.timeout_ms,
            config.mcp_gateway.request_timeout_secs,
            config.enabled
                && !config.audit_only
                && config.mcp_gateway.enabled
                && config.approvals.mode == mw_core::config::ApprovalsMode::Hold,
            config.approvals.hold_ttl_secs,
        )
    };
    let mut deadline = evaluation_deadline_for(judge_timeout_ms, request_timeout_secs);
    if approvals_hold_enabled && *state.approvals_entitled.read().await {
        let bounded_hold =
            Duration::from_secs(hold_ttl_secs.min(request_timeout_secs.max(1)).max(1));
        deadline = deadline
            .saturating_add(bounded_hold)
            .saturating_add(Duration::from_secs(15));
    }
    deadline
}

pub(super) fn evaluation_deadline_for(
    judge_timeout_ms: u64,
    request_timeout_secs: u64,
) -> Duration {
    const OWNER_HEADROOM: Duration = Duration::from_secs(15);
    const MIN_OWNER_EVALUATION_DEADLINE: Duration = Duration::from_secs(90);
    let judge_ceiling = crate::pipeline::capacity::CapacityPolicy::hook_reserve(judge_timeout_ms)
        .saturating_add(OWNER_HEADROOM);
    let mcp_ceiling =
        Duration::from_secs(request_timeout_secs.max(1)).saturating_add(Duration::from_secs(5));
    judge_ceiling
        .max(mcp_ceiling)
        .max(MIN_OWNER_EVALUATION_DEADLINE)
}

/// Safe byte cap below `OwnerRequest::valid_context`'s 1024-byte field limit
/// so long rule lists or adversarial tool names never fail IPC validation.
pub(super) const MAX_OWNER_FIELD_BYTES: usize = 1000;
/// Safe byte cap for serialized `OwnerAuditReport.details` so oversized
/// adversarial tool definitions or call arguments never exceed IPC frame bounds.
const MAX_OWNER_AUDIT_DETAILS_BYTES: usize = 32 * 1024;
/// Safe byte cap for `OwnerAction::PostToolResult` content forwarded to the daemon.
const MAX_OWNER_POST_TOOL_BYTES: usize = 256 * 1024;
/// Standard reply frame cap for `Verdict`/`Rejected`/`Local` owner replies.
pub(super) const MAX_STANDARD_REPLY_BYTES: usize = 64 * 1024;
/// Dedicated reply frame cap for `OwnerReply::PostTool` so redacted tool
/// payloads up to `MAX_OWNER_POST_TOOL_BYTES` (+ envelope/notice overhead)
/// never fail IPC framing.
pub(super) const MAX_POST_TOOL_REPLY_BYTES: usize = MAX_OWNER_POST_TOOL_BYTES + 64 * 1024;

fn is_valid_extension_decision_source(source: &str) -> bool {
    if source == "extension" {
        return true;
    }
    let Some(name) = source.strip_prefix("extension:") else {
        return false;
    };
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Validate an MCP tool name before sending it to the daemon owner for policy
/// evaluation (`OwnerAction::Evaluate`). Unlike audit-only reporting, policy
/// evaluation must never silently truncate or rewrite a tool name while
/// forwarding a different `params.name` to the child.
pub(super) fn validate_owner_tool_name(tool: &str) -> Result<(), String> {
    if tool.is_empty() {
        return Err("MCP tool name must not be empty".to_string());
    }
    if tool.len() > MAX_OWNER_FIELD_BYTES {
        return Err(format!(
            "MCP tool name exceeds maximum allowed length of {MAX_OWNER_FIELD_BYTES} bytes"
        ));
    }
    if tool.chars().any(char::is_control) {
        return Err("MCP tool name contains disallowed control characters".to_string());
    }
    Ok(())
}

const MAX_OWNER_AUDIT_META_BYTES: usize = 256;

fn sanitize_owner_audit_decision_source(raw: &str) -> String {
    if matches!(
        raw,
        "mcp_tools_list_scanner"
            | "mcp_resources_list_scanner"
            | "mcp_prompts_list_scanner"
            | "mcp_gateway:poisoned_tool"
            | "mcp_gateway:invalid_tool_name"
            | "mcp_gateway:undeclared_tool"
            | "mcp_gateway:post_tool_result"
            | "mcp_gateway:schema_pin_drift"
            | "mcp_gateway:schema_pin_error"
            | "mcp_gateway:lazy_tool_invalid"
    ) {
        return raw.to_string();
    }
    if let Some(ext_name) = raw.strip_prefix("extension:") {
        let max_name = MAX_OWNER_AUDIT_META_BYTES - "extension:".len();
        let clean = sanitize_owner_field(ext_name, "unknown", max_name);
        return format!("extension:{clean}");
    }
    "mcp_gateway:post_tool_result".to_string()
}

fn sanitize_owner_audit_final_action(raw: &str) -> String {
    if matches!(raw, "Deny" | "Allow" | "Flag" | "Redact" | "Block" | "Ask") {
        return raw.to_string();
    }
    for prefix in ["Deny (", "Flag (", "Redact ("] {
        if let Some(rest) = raw.strip_prefix(prefix) {
            let inner = rest.strip_suffix(')').unwrap_or(rest);
            let max_inner = MAX_OWNER_AUDIT_META_BYTES - prefix.len() - 1;
            let clean = sanitize_owner_field(inner, "policy", max_inner);
            return format!("{prefix}{clean})");
        }
    }
    "Deny".to_string()
}

/// Replace ASCII/Unicode control characters with spaces and truncate cleanly
/// on a UTF-8 character boundary to at most `max_bytes` bytes. Falls back to
/// `fallback` when the sanitized result would be empty/blank.
pub(super) fn sanitize_owner_field(raw: &str, fallback: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    for ch in raw.chars() {
        let mapped = if ch.is_control() { ' ' } else { ch };
        let ch_len = mapped.len_utf8();
        if out.len() + ch_len > max_bytes {
            break;
        }
        out.push(mapped);
    }
    if out.trim().is_empty() {
        let mut fb = String::new();
        for ch in fallback.chars() {
            let mapped = if ch.is_control() { ' ' } else { ch };
            if fb.len() + mapped.len_utf8() > max_bytes {
                break;
            }
            fb.push(mapped);
        }
        fb
    } else {
        out
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum OwnerAction {
    #[default]
    Evaluate,
    AuditToolEvent,
    PostToolResult,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OwnerPostToolRequest {
    pub(super) content: String,
    pub(super) is_error: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) call_id: Option<String>,
}

pub(super) struct OwnerPostToolVerdict {
    pub(super) action: crate::extensions::policy::PostToolAction,
    /// Only populated when `action == PostToolAction::Redact` actually rewrote
    /// the tool result text; `None` for `Allow`, `Warn`, and `Block`.
    pub(super) content: Option<String>,
    pub(super) notice: Option<String>,
    pub(super) block_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OwnerAuditReport {
    pub(super) decision_source: String,
    pub(super) heuristic_result: String,
    pub(super) final_action: String,
    pub(super) risk_level: String,
    pub(super) details: Value,
}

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
    #[serde(default)]
    action: OwnerAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    poison_flag_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    schema_drift_ask_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    audit_event: Option<OwnerAuditReport>,
    /// Client working directory reported by the local stdio MCP gateway
    /// process so the daemon evaluates call-scoped roots (Antinomy #003 Bug #6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client_cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    post_tool_result: Option<OwnerPostToolRequest>,
}

impl OwnerRequest {
    fn valid_context(&self, context: &str) -> bool {
        let base_valid = self.version == 1
            && self.context == context
            && !self.id.is_nil()
            && !self.session.is_nil()
            && [self.config_revision.as_str(), self.server_digest.as_str()]
                .iter()
                .all(|value| value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()))
            && [&self.server, &self.tool].iter().all(|value| {
                !value.is_empty() && value.len() <= 1024 && !value.chars().any(char::is_control)
            });
        if !base_valid {
            return false;
        }
        match self.action {
            OwnerAction::Evaluate => {
                self.call_index > 0
                    && self.audit_event.is_none()
                    && self.post_tool_result.is_none()
                    && self.poison_flag_reason.as_deref().is_none_or(|reason| {
                        !reason.is_empty()
                            && reason.len() <= 1024
                            && !reason.chars().any(char::is_control)
                    })
                    && self
                        .schema_drift_ask_reason
                        .as_deref()
                        .is_none_or(|reason| {
                            !reason.is_empty()
                                && reason.len() <= 1024
                                && !reason.chars().any(char::is_control)
                        })
                    && self.client_cwd.as_deref().is_none_or(|cwd| {
                        let trimmed = cwd.trim();
                        !trimmed.is_empty()
                            && cwd.len() <= 4096
                            && !cwd.chars().any(char::is_control)
                            // R3-M3: reject literal root/home shorthand cwds at
                            // the wire boundary (canonical root/home/ancestor
                            // checks also run inside `from_client_cwd_on`).
                            && !matches!(trimmed, "/" | "\\" | "~")
                            && !trimmed.starts_with("~/")
                            && !trimmed.starts_with("~\\")
                            && matches!(
                                crate::judge_files::JudgeClientRoot::from_client_cwd(Some(trimmed)),
                                crate::judge_files::JudgeClientRoot::Known(_)
                            )
                    })
            }
            OwnerAction::AuditToolEvent => {
                self.poison_flag_reason.is_none()
                    && self.schema_drift_ask_reason.is_none()
                    && self.client_cwd.is_none()
                    && self.post_tool_result.is_none()
                    && self.audit_event.as_ref().is_some_and(|report| {
                        let source_ok = matches!(
                            report.decision_source.as_str(),
                            "mcp_tools_list_scanner"
                                | "mcp_resources_list_scanner"
                                | "mcp_prompts_list_scanner"
                                | "mcp_gateway:poisoned_tool"
                                | "mcp_gateway:invalid_tool_name"
                                | "mcp_gateway:undeclared_tool"
                                | "mcp_gateway:post_tool_result"
                                | "mcp_gateway:schema_pin_drift"
                                | "mcp_gateway:schema_pin_error"
                                | "mcp_gateway:lazy_tool_invalid"
                        ) || is_valid_extension_decision_source(
                            &report.decision_source,
                        ) || (report.decision_source.starts_with("extension:")
                            && report.decision_source.len() <= 256
                            && !report.decision_source.chars().any(char::is_control));
                        let action_ok = matches!(
                            report.final_action.as_str(),
                            "Deny" | "Allow" | "Flag" | "Redact" | "Block" | "Ask"
                        ) || ((report.final_action.starts_with("Deny (")
                            || report.final_action.starts_with("Flag (")
                            || report.final_action.starts_with("Redact ("))
                            && report.final_action.len() <= 256
                            && !report.final_action.chars().any(char::is_control));
                        source_ok
                            && action_ok
                            && matches!(
                                report.risk_level.as_str(),
                                "low" | "medium" | "high" | "critical"
                            )
                            && !report.heuristic_result.is_empty()
                            && report.heuristic_result.len() <= 1024
                            && !report.heuristic_result.chars().any(char::is_control)
                    })
            }
            OwnerAction::PostToolResult => {
                self.poison_flag_reason.is_none()
                    && self.schema_drift_ask_reason.is_none()
                    && self.client_cwd.is_none()
                    && self.audit_event.is_none()
                    && self.post_tool_result.as_ref().is_some_and(|req| {
                        req.content.len() <= MAX_OWNER_POST_TOOL_BYTES
                            && req.call_id.as_deref().is_none_or(|id| {
                                id.len() <= 256 && !id.chars().any(char::is_control)
                            })
                    })
            }
        }
    }
    fn max_reply_bytes(&self) -> usize {
        match self.action {
            OwnerAction::PostToolResult => MAX_POST_TOOL_REPLY_BYTES,
            OwnerAction::Evaluate | OwnerAction::AuditToolEvent => MAX_STANDARD_REPLY_BYTES,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
enum OwnerReply {
    Verdict {
        id: Uuid,
        allowed: bool,
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        notice: Option<String>,
    },
    PostTool {
        id: Uuid,
        action: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        content: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        notice: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        block_reason: Option<String>,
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
            Self::Verdict { id, .. }
            | Self::PostTool { id, .. }
            | Self::Rejected { id }
            | Self::Local { id } => *id,
        }
    }

    fn max_wire_bytes(&self) -> usize {
        match self {
            Self::PostTool { .. } => MAX_POST_TOOL_REPLY_BYTES,
            Self::Verdict { .. } | Self::Rejected { .. } | Self::Local { .. } => {
                MAX_STANDARD_REPLY_BYTES
            }
        }
    }

    fn verdict(id: Uuid, verdict: GateVerdict) -> Self {
        Self::Verdict {
            id,
            allowed: verdict.allowed,
            reason: verdict.reason,
            notice: verdict.notice,
        }
    }
}

fn canonical_json(value: Value) -> Value {
    match value {
        Value::Object(object) => {
            let mut fields = object.into_iter().collect::<Vec<_>>();
            fields.sort_by(|a, b| a.0.cmp(&b.0));
            Value::Object(
                fields
                    .into_iter()
                    .map(|(key, value)| (key, canonical_json(value)))
                    .collect(),
            )
        }
        Value::Array(values) => Value::Array(values.into_iter().map(canonical_json).collect()),
        value => value,
    }
}

fn server_digest(server: &McpServerConfig) -> String {
    let value = canonical_json(serde_json::to_value(server).expect("MCP config is serializable"));
    format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&value).expect("JSON serializes"))
    )
}

/// Canonical SHA-256 digest of ONLY the configuration fields that affect MCP
/// gateway admission and safety policy. Unrelated dashboard edits (such as
/// `audit.log_allowed`, logging, UI/proxy/pricing/uptime/routes) intentionally
/// keep the revision stable so live MCP sessions are not bricked.
pub(crate) fn mcp_policy_revision(config: &ModelWardenConfig) -> String {
    let policy_surface = serde_json::json!({
        "enabled": config.enabled,
        "audit_only": config.audit_only,
        "heuristics_only": config.heuristics_only,
        "heuristics": &config.heuristics,
        "self_protection": &config.self_protection,
        "judge": &config.judge,
        "thresholds": &config.thresholds,
        "allowlist": &config.allowlist,
        "denylist": &config.denylist,
        "tool_access": &config.tool_access,
        "safe_bash_commands": &config.safe_bash_commands,
        "trusted_directories": &config.trusted_directories,
        "loop_prevention": &config.loop_prevention,
        "on_error": &config.on_error,
        "redact_keys": &config.redact_keys,
        "builtin_overrides": &config.builtin_overrides,
        "blocklist_patterns": &config.blocklist_patterns,
        "heuristic_patterns": &config.heuristic_patterns,
        "tool_categories": &config.tool_categories,
        "policy_profile": &config.policy_profile,
        "wrapper_runtime": &config.wrapper_runtime,
        "kill_switch": &config.kill_switch,
        "tool_chains": &config.tool_chains,
        "command_normalizer": &config.command_normalizer,
        "enforcement": &config.enforcement,
        "stage_exclusions": &config.stage_exclusions,
        "path_policy": &config.path_policy,
        "policy_exemptions": &config.policy_exemptions,
        "danger_tiers": &config.danger_tiers,
        "dlp": &config.dlp,
        "mcp_gateway": &config.mcp_gateway,
        "extensions": &config.extensions,
        "approvals": &config.approvals,
        "allocations": &config.allocations,
    });
    let canonical = canonical_json(policy_surface);
    format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&canonical).expect("MCP policy JSON serializes"))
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
            config_revision: mcp_policy_revision(config),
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
        poison_flag_reason: Option<&str>,
        schema_drift_ask_reason: Option<&str>,
        deadline: Duration,
    ) -> Result<Option<GateVerdict>, AllocationFailure> {
        if let Err(reason) = validate_owner_tool_name(tool) {
            tracing::warn!(
                session = %session,
                server = %self.server,
                tool_len = tool.len(),
                reason = %reason,
                "mcp tools/call refused before owner evaluation: invalid tool name"
            );
            let report = OwnerAuditReport {
                decision_source: "mcp_gateway:invalid_tool_name".to_string(),
                heuristic_result: "mcp_invalid_tool_name".to_string(),
                final_action: "Deny".to_string(),
                risk_level: "high".to_string(),
                details: serde_json::json!({
                    "reason": reason,
                    "tool_len": tool.len(),
                    "has_control_chars": tool.chars().any(char::is_control),
                }),
            };
            let _ = self
                .report_audit_event(id, session, tool, report, deadline)
                .await;
            return Ok(Some(GateVerdict {
                allowed: false,
                reason,
                notice: None,
            }));
        }
        let client_cwd = std::env::current_dir()
            .ok()
            .and_then(|path| path.to_str().map(str::to_owned))
            .filter(|cwd| {
                !cwd.is_empty() && cwd.len() <= 4096 && !cwd.chars().any(char::is_control)
            });
        let request = OwnerRequest {
            version: 1,
            context: String::new(),
            id,
            session: Uuid::parse_str(session).map_err(|_| AllocationFailure::OwnerUnavailable)?,
            call_index,
            config_revision: self.config_revision.clone(),
            server: self.server.clone(),
            server_digest: self.server_digest.clone(),
            tool: tool.to_string(),
            arguments: params.get("arguments").cloned().unwrap_or(Value::Null),
            action: OwnerAction::Evaluate,
            poison_flag_reason: poison_flag_reason.map(|reason| {
                sanitize_owner_field(reason, "mcp_description_poisoning", MAX_OWNER_FIELD_BYTES)
            }),
            schema_drift_ask_reason: schema_drift_ask_reason.map(|reason| {
                sanitize_owner_field(reason, "mcp_schema_pin_drift", MAX_OWNER_FIELD_BYTES)
            }),
            audit_event: None,
            client_cwd,
            post_tool_result: None,
        };
        self.send_request(request, deadline).await
    }

    pub(super) async fn report_audit_event(
        &mut self,
        id: Uuid,
        session: &str,
        tool: &str,
        mut report: OwnerAuditReport,
        deadline: Duration,
    ) -> Result<bool, AllocationFailure> {
        report.decision_source = sanitize_owner_audit_decision_source(&report.decision_source);
        report.final_action = sanitize_owner_audit_final_action(&report.final_action);
        report.heuristic_result = sanitize_owner_field(
            &report.heuristic_result,
            "mcp_description_poisoning",
            MAX_OWNER_FIELD_BYTES,
        );
        if serde_json::to_vec(&report.details)
            .map(|bytes| bytes.len())
            .unwrap_or(usize::MAX)
            > MAX_OWNER_AUDIT_DETAILS_BYTES
        {
            report.details = serde_json::json!({
                "truncated": true,
                "reason": "audit details exceeded IPC payload bound",
            });
        }
        let request = OwnerRequest {
            version: 1,
            context: String::new(),
            id,
            session: Uuid::parse_str(session).map_err(|_| AllocationFailure::OwnerUnavailable)?,
            call_index: 0,
            config_revision: self.config_revision.clone(),
            server: self.server.clone(),
            server_digest: self.server_digest.clone(),
            tool: sanitize_owner_field(tool, "unknown_tool", MAX_OWNER_FIELD_BYTES),
            arguments: Value::Null,
            action: OwnerAction::AuditToolEvent,
            poison_flag_reason: None,
            schema_drift_ask_reason: None,
            audit_event: Some(report),
            client_cwd: None,
            post_tool_result: None,
        };
        self.send_request(request, deadline)
            .await
            .map(|verdict| verdict.is_some())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn evaluate_post_tool(
        &mut self,
        id: Uuid,
        session: &str,
        tool: &str,
        call_id: Option<&str>,
        content: &str,
        is_error: bool,
        deadline: Duration,
    ) -> Result<Option<OwnerPostToolVerdict>, AllocationFailure> {
        let mut bounded_content = content.to_string();
        if bounded_content.len() > MAX_OWNER_POST_TOOL_BYTES {
            let mut end = MAX_OWNER_POST_TOOL_BYTES;
            while end > 0 && !bounded_content.is_char_boundary(end) {
                end -= 1;
            }
            bounded_content.truncate(end);
        }
        let safe_call_id = call_id
            .map(|cid| sanitize_owner_field(cid, "call", 256))
            .filter(|cid| !cid.is_empty());
        let request = OwnerRequest {
            version: 1,
            context: String::new(),
            id,
            session: Uuid::parse_str(session).map_err(|_| AllocationFailure::OwnerUnavailable)?,
            call_index: 0,
            config_revision: self.config_revision.clone(),
            server: self.server.clone(),
            server_digest: self.server_digest.clone(),
            tool: sanitize_owner_field(tool, "unknown_tool", MAX_OWNER_FIELD_BYTES),
            arguments: Value::Null,
            action: OwnerAction::PostToolResult,
            poison_flag_reason: None,
            schema_drift_ask_reason: None,
            audit_event: None,
            client_cwd: None,
            post_tool_result: Some(OwnerPostToolRequest {
                content: bounded_content,
                is_error,
                call_id: safe_call_id,
            }),
        };
        let reply = self.exchange_raw(request, deadline).await;
        match reply {
            Ok(OwnerReply::Local { .. }) if !self.required => {
                self.bound = true;
                Ok(None)
            }
            Ok(OwnerReply::PostTool {
                action,
                content,
                notice,
                block_reason,
                ..
            }) => {
                self.bound = true;
                let parsed_action = crate::extensions::policy::PostToolAction::parse_str(&action)
                    .unwrap_or(crate::extensions::policy::PostToolAction::Block);
                Ok(Some(OwnerPostToolVerdict {
                    action: parsed_action,
                    content,
                    notice,
                    block_reason,
                }))
            }
            Ok(OwnerReply::Rejected { .. }) => Err(AllocationFailure::OwnerReported),
            Ok(OwnerReply::Local { .. } | OwnerReply::Verdict { .. }) => {
                Err(AllocationFailure::OwnerUnavailable)
            }
            Err(error)
                if !self.required
                    && !self.bound
                    && (matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                    ) || (!cfg!(any(unix, windows))
                        && error.kind() == std::io::ErrorKind::Unsupported)) =>
            {
                Ok(None)
            }
            Err(_) => Err(AllocationFailure::OwnerUnavailable),
        }
    }

    async fn exchange_raw(
        &mut self,
        request: OwnerRequest,
        deadline: Duration,
    ) -> std::io::Result<OwnerReply> {
        #[cfg(unix)]
        let reply = unix::exchange(&self.path, request, deadline, &mut self.bound).await;
        #[cfg(windows)]
        let wait_for_absent = self.required || self.bound;
        #[cfg(windows)]
        let reply = windows::exchange(
            &self.path,
            request,
            deadline,
            &mut self.bound,
            wait_for_absent,
        )
        .await;
        #[cfg(not(any(unix, windows)))]
        let reply: std::io::Result<OwnerReply> = {
            let _ = (request, deadline);
            Err(std::io::ErrorKind::Unsupported.into())
        };
        reply
    }

    async fn send_request(
        &mut self,
        request: OwnerRequest,
        deadline: Duration,
    ) -> Result<Option<GateVerdict>, AllocationFailure> {
        let reply = self.exchange_raw(request, deadline).await;
        self.finish_exchange(reply, cfg!(any(unix, windows)))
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
                        allowed,
                        reason,
                        notice,
                        ..
                    } => Ok(Some(GateVerdict {
                        allowed,
                        reason,
                        notice,
                    })),
                    OwnerReply::Rejected { .. } => Err(AllocationFailure::OwnerReported),
                    OwnerReply::Local { .. } | OwnerReply::PostTool { .. } => {
                        Err(AllocationFailure::OwnerUnavailable)
                    }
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
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                Err(AllocationFailure::OwnerTimedOut)
            }
            Err(_) => Err(AllocationFailure::OwnerUnavailable),
        }
    }
}

#[cfg(windows)]
fn listener_report(message: &'static str) -> ErrorReport {
    ErrorReport::new(
        ErrorCategory::InternalError,
        ErrorSeverity::Error,
        message.into(),
        String::new(),
    )
    .with_fingerprint("mcp.allocation_owner.listener")
}

#[cfg(windows)]
fn record_listener_failure(state: &AppState, message: &'static str) {
    if let Ok(mut errors) = state.error_store.lock() {
        errors.push(listener_report(message));
    }
}

#[cfg(windows)]
fn owner_required(state: &AppState) -> bool {
    state
        .config
        .try_read()
        .map_or(true, |config| config.allocations.enabled)
}

pub(crate) fn attach(router: axum::Router, state: AppState) -> axum::Router {
    #[cfg(unix)]
    {
        unix::attach(router, state)
    }
    #[cfg(windows)]
    {
        windows::attach(router, state)
    }
    #[cfg(not(any(unix, windows)))]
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

#[cfg(test)]
#[allow(dead_code)]
async fn evaluate(state: &AppState, request: OwnerRequest) -> OwnerReply {
    evaluate_with_deadline(state, request, None).await
}

async fn evaluate_with_deadline(
    state: &AppState,
    request: OwnerRequest,
    eval_deadline_at: Option<tokio::time::Instant>,
) -> OwnerReply {
    // The effective config and its pipeline template are captured under the
    // config writer, which is released before the operation permit and the
    // session gate waits (lock order S-7): an earlier call of the same session
    // holds the gate across its Judge call, and a waiting call must not keep
    // publications and operator reads queued behind it. After the waits the
    // kill switch and the template generation are checked again; a
    // publication that replaced the template meanwhile makes the call admit
    // again, so the engine always matches the admitted configuration. No guard
    // crosses the reply/child wait.
    for attempt in 1..=PIPELINE_ADMISSION_ATTEMPTS {
        let writer = state.config_write_lock.lock().await;
        let config = crate::free_config::effective_config(&*state.config.read().await);
        if mcp_policy_revision(&config) != request.config_revision {
            return reject(state, &request);
        }
        let template = state.pipeline_templates.current();
        // Disabled safety and an unmanaged gateway keep their local passthrough,
        // only after confirming this call still has the daemon's effective
        // config revision. With allocations off the daemon still evaluates the
        // call itself (no allocation scope): its kill switch and its audit
        // must cover every gateway call.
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
        if request.action == OwnerAction::AuditToolEvent {
            drop(writer);
            let Some(report) = request.audit_event else {
                return reject(state, &request);
            };
            let event = mw_core::types::AuditEvent {
                timestamp: chrono::Utc::now().to_rfc3339(),
                event_id: Uuid::new_v4(),
                session_id: request.session.to_string(),
                provider: format!("mcp:{}", request.server),
                tool_name: crate::providers::mcp::mcp_tool_name(&request.server, &request.tool),
                tool_args_redacted: mw_core::redaction::redact_json(
                    &report.details,
                    &config.redact_keys,
                ),
                heuristic_result: report.heuristic_result.clone(),
                final_action: report.final_action.clone(),
                decision_source: report.decision_source.clone(),
                risk_level: report.risk_level.clone(),
                wire_format: "mcp".to_string(),
                ..mw_core::types::AuditEvent::default()
            };
            state.audit_store.record_event(event.clone());
            state
                .extension_runner
                .try_enqueue_audit_event(&event, &config.redact_keys);
            if config.audit.enabled {
                let logging = state.component_logger.logging_state().snapshot();
                if let Err(error) = crate::audit_runtime::record_with_shared_error_sink(
                    &config,
                    &event,
                    Some(&state.error_store),
                    "mcp_gateway_poison",
                    &logging,
                )
                .await
                {
                    tracing::warn!(
                        %error,
                        source = %report.decision_source,
                        "failed to persist an MCP poisoning audit event"
                    );
                }
            }
            let denied = report.final_action.starts_with("Deny") || report.final_action == "Block";
            return OwnerReply::verdict(
                request.id,
                GateVerdict {
                    allowed: !denied,
                    reason: report.heuristic_result,
                    notice: None,
                },
            );
        }
        if request.action == OwnerAction::PostToolResult {
            drop(writer);
            let Some(post_req) = request.post_tool_result else {
                return reject(state, &request);
            };
            if !state
                .extension_runner
                .has_enabled_hooks(mw_core::config::ExtensionPoint::PostToolResult)
            {
                return OwnerReply::PostTool {
                    id: request.id,
                    action: "allow".into(),
                    content: None,
                    notice: None,
                    block_reason: None,
                };
            }
            let qualified_tool =
                crate::providers::mcp::mcp_tool_name(&request.server, &request.tool);
            let outcome = state
                .extension_runner
                .evaluate_post_tool(
                    crate::extensions::post_tool::SOURCE_MCP_TOOL_RESULT,
                    &request.session.to_string(),
                    &qualified_tool,
                    post_req.call_id.as_deref(),
                    &post_req.content,
                    post_req.is_error,
                )
                .await;
            if outcome.action != crate::extensions::policy::PostToolAction::Allow
                || !outcome.annotations.is_empty()
            {
                let mut event = crate::extensions::post_tool::build_post_tool_audit_event(
                    "mcp",
                    &request.session.to_string(),
                    "mcp",
                    None,
                    None,
                    &qualified_tool,
                    post_req.call_id.as_deref(),
                    &outcome,
                );
                event.provider = format!("mcp:{}", request.server);
                event.decision_source =
                    sanitize_owner_audit_decision_source(&event.decision_source);
                if outcome.action == crate::extensions::policy::PostToolAction::Redact {
                    event.final_action = "Flag (extension redacted MCP tool result)".to_string();
                } else {
                    event.final_action = sanitize_owner_audit_final_action(&event.final_action);
                }
                state.audit_store.record_event(event.clone());
                state
                    .extension_runner
                    .try_enqueue_audit_event(&event, &config.redact_keys);
                if config.audit.enabled {
                    let logging = state.component_logger.logging_state().snapshot();
                    if let Err(error) = crate::audit_runtime::record_with_error_sink(
                        &config,
                        &event,
                        Some(state.error_store.as_ref()),
                        "mcp_post_tool_result",
                        &logging,
                    )
                    .await
                    {
                        tracing::warn!(
                            %error,
                            "failed to persist daemon MCP post_tool_result audit event"
                        );
                    }
                }
            }
            let enforced_action = if config.audit_only {
                "allow".to_string()
            } else {
                outcome.action.as_str().to_string()
            };
            let rewritten_content = if !config.audit_only
                && outcome.action == crate::extensions::policy::PostToolAction::Redact
            {
                let mut text = outcome.content;
                if text.len() > MAX_OWNER_POST_TOOL_BYTES {
                    let mut end = MAX_OWNER_POST_TOOL_BYTES;
                    while end > 0 && !text.is_char_boundary(end) {
                        end -= 1;
                    }
                    text.truncate(end);
                }
                Some(text)
            } else {
                None
            };
            return OwnerReply::PostTool {
                id: request.id,
                action: enforced_action,
                content: rewritten_content,
                notice: if config.audit_only {
                    None
                } else {
                    outcome.notice
                },
                block_reason: if config.audit_only {
                    None
                } else {
                    outcome.block_reason
                },
            };
        }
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
                    notice: None,
                },
            );
            drop(writer);
            return audited(state, &config, &request, "tools_deny", refused).await;
        }
        let credentials = state.provider_credentials.snapshot();
        let wrappers = state.wrapper_credentials.snapshot();
        let logging = state.component_logger.logging_state().snapshot();
        let behavioral = state.behavioral.snapshot();
        drop(writer);
        // As in the hook gateway's admission: the allocation capture waits
        // for the allocation runtime without the writer (owner #3535), and a
        // publication in between makes the call admit again.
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
        // One owner call is one request unit of its session (plan S-6).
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
        // vocabulary a separate gateway submits (including async drain failures
        // pushed into `call_errors` after the verdict returns).
        let owner_error_store = state.error_store.clone();
        let call_errors = std::sync::Arc::new(std::sync::Mutex::new(
            mw_core::observability::ErrorStore::with_capacity(CALL_ERROR_CAPACITY).with_observer(
                move |report| {
                    crate::mcp_diagnostics::record_owner_pipeline_reports(
                        std::slice::from_ref(report),
                        &owner_error_store,
                    );
                },
            ),
        ));
        let mut pipeline = template
            .request_pipeline(
                behavioral,
                crate::pipeline::capacity::CapacityPolicy::non_hook(
                    crate::judge_concurrency::JudgePriority::Live,
                    &config,
                ),
                crate::pipeline::EndpointCeiling::Served(
                    mw_core::policy_rules::ServedEndpoint::McpGateway,
                ),
            )
            .with_error_store(call_errors.clone());
        let mut allocations =
            pipeline.scope_allocations(view.as_ref().map(|view| view.snapshot()), permit, false);
        let mut scoped =
            allocations.scope_credentials(Some(credentials), Some(wrappers), Some(logging));
        scoped.set_behavioral_scope(Some(request.session.to_string()));
        // Antinomy #003 Bug #6: the MCP owner IPC listener only accepts local
        // same-user clients over Unix domain socket / named pipe. Propagate
        // loopback peer identity and the client's working directory.
        scoped.set_wrapper_peer_context(
            None,
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        );
        if let Some(cwd) = request.client_cwd.as_deref() {
            scoped.set_judge_client_root(crate::judge_files::JudgeClientRoot::reported(Some(cwd)));
        }
        let params = serde_json::json!({"name":request.tool, "arguments":request.arguments});
        let mut outcome = gate::evaluate_tool_call_with_evaluation(
            &mut scoped,
            &request.id.to_string(),
            &request.session.to_string(),
            &request.server,
            &request.tool,
            &params,
            request.call_index,
            &config,
            request.poison_flag_reason.as_deref(),
        )
        .await;
        let failed = scoped.allocation_failure().is_some();
        drop(scoped);
        drop(allocations);
        drop(pipeline);
        drop(session_gate);
        drop(call_errors);
        if failed {
            return OwnerReply::Rejected { id: request.id };
        }
        // When schema pinning `on_drift = ask` flagged this call and the base
        // safety pipeline returned `Allow`, escalate to interactive `Ask`
        // (preserving any stronger `Deny` from heuristics/judge/extensions!).
        if matches!(
            outcome.evaluation.final_action,
            mw_core::types::FinalAction::Allow
        ) && request.schema_drift_ask_reason.is_some()
        {
            outcome.evaluation.final_action = mw_core::types::FinalAction::Ask;
        }
        if matches!(
            outcome.evaluation.final_action,
            mw_core::types::FinalAction::Ask
        ) {
            return resolve_owner_ask(
                state,
                &config,
                &request,
                &outcome.evaluation,
                eval_deadline_at,
            )
            .await;
        }
        return OwnerReply::verdict(request.id, outcome.verdict);
    }
    reject(state, &request)
}

async fn finalize_approved_mcp_call(state: &AppState, request: &OwnerRequest) -> OwnerReply {
    if state.kill_switch.is_active().await {
        let cfg = crate::free_config::effective_config(&*state.config.read().await);
        return audited(
            state,
            &cfg,
            request,
            "kill_switch",
            kill_switch_verdict(request),
        )
        .await;
    }
    let raw_cfg = state.config.read().await.clone();
    let live_cfg = crate::free_config::effective_config(&raw_cfg);
    if !live_cfg.enabled || live_cfg.audit_only {
        return OwnerReply::verdict(request.id, GateVerdict::allow_with_notice(None));
    }
    let live_entitled = *state.approvals_entitled.read().await;
    let live_approvals = crate::approvals::approvals_snapshot(&live_cfg);
    if live_approvals.mode == mw_core::config::ApprovalsMode::Off || !live_entitled {
        let refused = OwnerReply::verdict(
            request.id,
            GateVerdict::block("requires user confirmation".to_string()),
        );
        return audited(state, &live_cfg, request, "approvals_closed", refused).await;
    }
    OwnerReply::verdict(
        request.id,
        GateVerdict::allow_with_notice(Some(
            "ModelWarden: MCP tool call approved by operator".to_string(),
        )),
    )
}

struct HeldMcpApprovalGuard {
    registry: std::sync::Arc<mw_core::approvals::DecisionRegistry>,
    token: String,
    armed: bool,
}

impl Drop for HeldMcpApprovalGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.registry.withdraw(&self.token);
        }
    }
}

async fn resolve_owner_ask(
    state: &AppState,
    config: &ModelWardenConfig,
    request: &OwnerRequest,
    evaluation: &mw_core::types::Evaluation,
    eval_deadline_at: Option<tokio::time::Instant>,
) -> OwnerReply {
    use mw_core::approvals::{ApprovalResolution, HoldClass, PendingState, RegisterRequest};
    use mw_core::config::ApprovalsMode;

    let approvals_cfg = crate::approvals::approvals_snapshot(config);
    let entitled = *state.approvals_entitled.read().await;
    if !config.enabled || config.audit_only || approvals_cfg.mode == ApprovalsMode::Off || !entitled
    {
        let refused = OwnerReply::verdict(
            request.id,
            GateVerdict::block("requires user confirmation".to_string()),
        );
        if approvals_cfg.mode != ApprovalsMode::Off && !entitled {
            return audited(state, config, request, "approvals_unavailable", refused).await;
        }
        return refused;
    }

    let session_str = request.session.to_string();
    let trace_str = request.id.to_string();
    let call_digest = mw_core::approvals::call_digest(
        &evaluation.tool_call.name,
        &evaluation.tool_call.arguments,
    );
    let mut audit_context =
        crate::pipeline::approval_audit_context(&trace_str, &session_str, evaluation, config);
    audit_context.wire_format = "mcp".to_string();
    audit_context.provider = format!("mcp:{}", request.server);
    if audit_context.model.is_empty() || audit_context.model == "unknown" {
        audit_context.model = format!("mcp:{}", request.server);
    }

    let floor_keys = crate::approvals::floor_keys(&evaluation.repeat_floor);
    if let Some(consumption) = state.approvals_registry.take_pre_approval_deferred(
        &session_str,
        call_digest,
        &floor_keys,
        &audit_context,
    ) {
        if state.kill_switch.is_active().await {
            return audited(
                state,
                config,
                request,
                "kill_switch",
                kill_switch_verdict(request),
            )
            .await;
        }
        consumption.delivered();
        return OwnerReply::verdict(
            request.id,
            GateVerdict::allow_with_notice(Some(
                "ModelWarden: MCP tool call approved via queued retry grant".to_string(),
            )),
        );
    }

    let want_hold = approvals_cfg.mode == ApprovalsMode::Hold;
    let bounded_hold_ttl = approvals_cfg
        .hold_ttl_secs
        .min(config.mcp_gateway.request_timeout_secs.max(1))
        .max(1);
    let ttl_secs = if want_hold {
        if let Some(deadline) = eval_deadline_at {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining < Duration::from_secs(2) {
                let refused = OwnerReply::verdict(
                    request.id,
                    GateVerdict::block(
                        "ModelWarden: insufficient time remaining before MCP request deadline to wait for approval"
                            .to_string(),
                    ),
                );
                return audited(state, config, request, "approval_deadline", refused).await;
            }
            bounded_hold_ttl.min(remaining.as_secs().saturating_sub(1).max(1))
        } else {
            bounded_hold_ttl
        }
    } else {
        approvals_cfg.hold_ttl_secs.max(1)
    };

    let args_redacted = mw_core::audit::AuditLogger::redact_value(
        evaluation.tool_call.arguments.clone(),
        &config.redact_keys,
    );
    let fallback_reasoning = request
        .schema_drift_ask_reason
        .as_deref()
        .unwrap_or("Flagged; requires operator confirmation");
    let mut judge_reasoning = crate::approvals::approval_hold_reasoning_with_keys(
        evaluation,
        &config.redact_keys,
        fallback_reasoning,
    );
    if let Some(drift_reason) = request.schema_drift_ask_reason.as_deref()
        && !judge_reasoning.contains(drift_reason)
    {
        judge_reasoning = format!("{drift_reason} | {judge_reasoning}");
    }
    let registered = match crate::approvals::register_or_refuse_repeat(
        &state.approvals_registry,
        RegisterRequest {
            session_id: session_str,
            trace_id: Some(trace_str),
            tool_name: evaluation.tool_call.name.clone(),
            call_id: evaluation.tool_call.call_id.clone(),
            args_redacted,
            judge_reasoning,
            ttl_secs,
            expiry_action: approvals_cfg.expiry_action,
            want_hold,
            max_concurrent_holds: approvals_cfg.max_concurrent_holds,
            call_digest,
        },
        HoldClass::Shared,
        audit_context,
        &evaluation.repeat_floor,
        &approvals_cfg,
        crate::approvals::CeilingRecordMode::CheckAndRecord,
    ) {
        Ok(registered) => registered,
        Err(err) => {
            return OwnerReply::verdict(request.id, GateVerdict::block(err.into_reason()));
        }
    };

    if !want_hold || registered.state == PendingState::Queued {
        drop(registered.receiver);
        let notice = crate::approvals::approval_notice(
            &state.approvals_registry,
            &registered.token,
            ttl_secs,
            approvals_cfg.developer_urls,
            true,
        );
        return OwnerReply::verdict(request.id, GateVerdict::block(notice));
    }

    let token = registered.token.clone();
    let mut guard = HeldMcpApprovalGuard {
        registry: state.approvals_registry.clone(),
        token: token.clone(),
        armed: true,
    };
    let mut wait_deadline =
        tokio::time::Instant::now() + Duration::from_secs(ttl_secs.saturating_add(2));
    if let Some(deadline) = eval_deadline_at {
        let cap = deadline
            .checked_sub(Duration::from_secs(1))
            .unwrap_or(deadline);
        if cap < wait_deadline {
            wait_deadline = cap;
        }
    }

    let mut receiver = registered.receiver;
    let outcome = tokio::time::timeout_at(wait_deadline, &mut receiver).await;

    match outcome {
        Ok(Ok(ApprovalResolution::Approved)) => {
            guard.armed = false;
            finalize_approved_mcp_call(state, request).await
        }
        Ok(Ok(ApprovalResolution::Denied { reason })) => {
            guard.armed = false;
            OwnerReply::verdict(
                request.id,
                GateVerdict::block(format!("ModelWarden: MCP tool call denied ({reason})")),
            )
        }
        Ok(Err(_)) => {
            guard.armed = false;
            OwnerReply::verdict(
                request.id,
                GateVerdict::block(
                    "ModelWarden: MCP approval registry closed before a decision was received"
                        .to_string(),
                ),
            )
        }
        Err(_) => {
            if let Ok(ApprovalResolution::Approved) = receiver.try_recv() {
                guard.armed = false;
                return finalize_approved_mcp_call(state, request).await;
            }
            guard.armed = false;
            let _ = state.approvals_registry.withdraw(&token);
            let refused = OwnerReply::verdict(
                request.id,
                GateVerdict::block(
                    "ModelWarden: MCP approval hold expired before operator decision".to_string(),
                ),
            );
            audited(state, config, request, "approval_timeout", refused).await
        }
    }
}

/// A refusal decided before the pipeline runs (kill switch, tools_deny) gets
/// the audit row a pipeline deny would, so every gateway decision the daemon
/// makes is on record.
/// The arguments are stored redacted, as the pipeline stores them.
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
        state
            .extension_runner
            .try_enqueue_audit_event(&event, &config.redact_keys);
        if config.audit.enabled {
            let logging = state.component_logger.logging_state().snapshot();
            if let Err(error) = crate::audit_runtime::record_with_shared_error_sink(
                config,
                &event,
                Some(&state.error_store),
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
            notice: None,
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
            let mut optional = client(false, false);
            assert!(matches!(
                optional.finish_exchange(Err(std::io::ErrorKind::TimedOut.into()), supported),
                Err(AllocationFailure::OwnerTimedOut)
            ));
            assert!(!optional.bound);
            for kind in [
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
