//! Operational severity is distinct from the risk of a successfully blocked
//! tool call. These projections also apply to historical, unchanged log files.

use super::error_monitoring::ErrorSeverity;
use serde_json::Value;

pub fn audit_severity(risk: &str, action: &str) -> ErrorSeverity {
    let action = action.trim().to_ascii_lowercase();
    let risk = risk.trim().to_ascii_lowercase();
    if action.starts_with("error") || action.starts_with("failed") || action.starts_with("failure")
    {
        ErrorSeverity::Error
    } else if action.starts_with("deny")
        || action.starts_with("block")
        || action.starts_with("ask")
        || action.starts_with("flag")
        || matches!(risk.as_str(), "critical" | "high" | "medium" | "warn")
    {
        ErrorSeverity::Warning
    } else {
        ErrorSeverity::Info
    }
}

/// Shared log-level projection for both `audit_index::logs_line_projection`
/// and `dashboard::log_search`: extends [`audit_severity`] so events whose
/// `enforced_outcome` overrode a nominal `Allow` (e.g. `BlockedApprovalsOff`,
/// `RemovedUnparsable`, `ItemNotDelivered`) surface as `Warning` rather than
/// `Info`, while preserving identical behavior for all events without an
/// override.
pub fn audit_severity_with_outcome(
    risk: &str,
    action: &str,
    decision_source: &str,
    enforced_outcome: Option<crate::types::EnforcedOutcome>,
) -> ErrorSeverity {
    use crate::types::AuditOutcomeClassification;
    let base = audit_severity(risk, action);
    if matches!(base, ErrorSeverity::Error) || enforced_outcome.is_none() {
        return base;
    }
    match crate::types::classify_audit_outcome(action, decision_source, enforced_outcome) {
        AuditOutcomeClassification::BlockedByPolicy | AuditOutcomeClassification::Withheld => {
            ErrorSeverity::Warning
        }
        _ => base,
    }
}

pub fn failover_severity(record: &Value) -> ErrorSeverity {
    let followed_by = record
        .get("followed_by")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let skipped = record
        .get("outcome")
        .and_then(|value| value.get("skipped"))
        .is_some();
    let status = record
        .get("outcome")
        .and_then(|value| value.get("upstream"))
        .and_then(|value| value.get("status"))
        .and_then(Value::as_u64);
    if skipped || followed_by == "served" {
        ErrorSeverity::Info
    } else if followed_by == "retried"
        || followed_by == "rethought"
        || matches!(status, Some(400 | 404 | 409 | 422))
    {
        ErrorSeverity::Warning
    } else if matches!(followed_by, "exhausted" | "terminal_early_abort") {
        ErrorSeverity::Error
    } else {
        // Legacy records without terminal evidence describe an attempt; never
        // fabricate a request failure from missing metadata.
        ErrorSeverity::Warning
    }
}

pub fn component_severity(event: &str, data: &Value) -> ErrorSeverity {
    let event = event.to_ascii_lowercase();
    if event == "provider_catalog.chatgpt.failed" {
        // The dashboard can recover a transient live-catalog failure by
        // returning its bundled catalog. Only the producer's explicit
        // recovery discriminator is enough to weaken the generic `.failed`
        // classification; missing or malformed historical metadata stays an
        // operational error.
        if data.get("authentication_required").and_then(Value::as_bool) == Some(false) {
            ErrorSeverity::Warning
        } else {
            ErrorSeverity::Error
        }
    } else if event == "provider_auth.openai_oauth.resolve_failed"
        && data.get("status").and_then(Value::as_str) == Some("refresh_failed")
    {
        // Older credential health probes used the same event name for
        // transient refresh outages and credentials requiring re-authentication.
        ErrorSeverity::Warning
    } else if event.ends_with(".failed")
        || event.ends_with("_failed")
        || event.ends_with(".error")
        || event.ends_with(".invalid_response")
    {
        ErrorSeverity::Error
    } else if event == "output_leakage.detected"
        || event == "output_leakage.coverage_incomplete"
        || event == "session_replay.restart_required"
        || event.contains("retry_summary")
        || event.ends_with(".invalid")
        || event.ends_with(".denied")
        || event.ends_with(".rejected")
        || event.ends_with(".unavailable")
        || event.ends_with(".expired")
    {
        ErrorSeverity::Warning
    } else if data
        .get("error")
        .and_then(Value::as_str)
        .is_some_and(|error| !error.is_empty())
    {
        ErrorSeverity::Error
    } else {
        ErrorSeverity::Info
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn transient_oauth_health_refresh_is_a_warning_in_existing_logs() {
        assert_eq!(
            component_severity(
                "provider_auth.openai_oauth.resolve_failed",
                &json!({"status":"refresh_failed"})
            ),
            ErrorSeverity::Warning
        );
        assert_eq!(
            component_severity(
                "provider_auth.openai_oauth.resolve_failed",
                &json!({"status":"reauth_required"})
            ),
            ErrorSeverity::Error
        );
    }

    #[test]
    fn transient_chatgpt_catalog_fallback_is_a_warning() {
        for data in [
            json!({
                "authentication_required": false,
                "status_code": 503,
                "cache_expired": false,
            }),
            json!({
                "authentication_required": false,
                "status_code": null,
                "cache_expired": true,
            }),
        ] {
            assert_eq!(
                component_severity("provider_catalog.chatgpt.failed", &data),
                ErrorSeverity::Warning
            );
        }
    }

    #[test]
    fn chatgpt_catalog_auth_or_unknown_failure_is_an_error() {
        for data in [
            json!({"authentication_required": true, "status_code": 401}),
            json!({}),
            json!({"authentication_required": null, "status_code": 503}),
            json!({"authentication_required": "false", "status_code": 503}),
        ] {
            assert_eq!(
                component_severity("provider_catalog.chatgpt.failed", &data),
                ErrorSeverity::Error
            );
        }
    }

    #[test]
    fn policy_risk_is_not_an_internal_failure() {
        assert_eq!(
            audit_severity("critical", "Deny (unsafe command)"),
            ErrorSeverity::Warning
        );
        assert_eq!(audit_severity("low", "Allow"), ErrorSeverity::Info);
        assert_eq!(audit_severity("medium", "Ask"), ErrorSeverity::Warning);
        assert_eq!(
            audit_severity("low", "Error (audit write failed)"),
            ErrorSeverity::Error
        );
    }

    #[test]
    fn attempts_and_terminal_failures_have_distinct_levels() {
        for (outcome, followed_by, severity) in [
            (
                json!({"upstream":{"status":503}}),
                "retried",
                ErrorSeverity::Warning,
            ),
            (
                json!({"upstream":{"status":503}}),
                "exhausted",
                ErrorSeverity::Error,
            ),
            (
                json!({"upstream":{"status":429}}),
                "terminal_early_abort",
                ErrorSeverity::Error,
            ),
            (
                json!({"upstream":{"status":400}}),
                "exhausted",
                ErrorSeverity::Warning,
            ),
            (
                json!({"skipped":{"reason":"time_window"}}),
                "exhausted",
                ErrorSeverity::Info,
            ),
            (json!("transport"), "", ErrorSeverity::Warning),
        ] {
            assert_eq!(
                failover_severity(&json!({"outcome":outcome,"followed_by":followed_by})),
                severity
            );
        }
    }
}
