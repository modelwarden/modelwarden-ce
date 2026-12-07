use super::{Event, FailureKind};
use mw_core::observability::{ErrorCategory, ErrorReport};

/// Project local reports into the fixed MCP wire vocabulary. No report text,
/// stack, fingerprint suffix or arbitrary metadata can cross this boundary.
pub(super) fn event(report: &ErrorReport) -> Option<Event> {
    if !report.severity.is_error() {
        return None;
    }
    let fingerprint = report.fingerprint.as_deref().unwrap_or_default();
    let kind = if report.category == ErrorCategory::JudgeFailure {
        FailureKind::JudgeUnavailable
    } else if matches!(
        fingerprint,
        "allocations.evaluation_unavailable"
            | "allocations.observe_failed"
            | "mcp.owner.transport_unavailable"
    ) {
        FailureKind::AllocationEnforcement
    } else if fingerprint.starts_with("audit_persistence:") {
        FailureKind::AuditPersistence
    } else if fingerprint.starts_with("log_drain:") {
        if report.category == ErrorCategory::ConfigError {
            FailureKind::LogDrainConfiguration
        } else {
            FailureKind::LogDrainDelivery
        }
    } else {
        // Keep unexpected terminal pipeline faults visible without treating
        // their unconstrained error text as a trusted diagnostic payload.
        FailureKind::PipelineFailure
    };
    Some(Event {
        kind,
        id: report.id,
        timestamp_ms: report.timestamp_ms,
        fatal: report.severity == mw_core::observability::ErrorSeverity::Fatal,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mw_core::observability::ErrorSeverity;

    #[test]
    fn pipeline_projection_preserves_identity_and_ignores_non_errors() {
        for severity in [
            ErrorSeverity::Warning,
            ErrorSeverity::Info,
            ErrorSeverity::Error,
            ErrorSeverity::Fatal,
        ] {
            let mut report = ErrorReport::new(
                ErrorCategory::JudgeFailure,
                severity,
                "private-message-canary".into(),
                "private-stack-canary".into(),
            )
            .with_fingerprint("judge_terminal:private-fingerprint-canary")
            .with_metadata(
                serde_json::json!({"trace_id":"private-trace-canary","tool":"private-tool-canary"}),
            );
            report.timestamp_ms -= 2500;
            let event = event(&report);
            assert_eq!(
                event.is_some(),
                matches!(severity, ErrorSeverity::Error | ErrorSeverity::Fatal)
            );
            if let Some(event) = event {
                assert!(matches!(event.kind, FailureKind::JudgeUnavailable));
                assert_eq!(event.id, report.id);
                assert_eq!(event.timestamp_ms, report.timestamp_ms);
                assert_eq!(event.fatal, severity == ErrorSeverity::Fatal);
            }
        }
    }

    #[test]
    fn pipeline_projection_classifies_audit_drain_and_unknown_faults() {
        for (category, fingerprint, expected) in [
            (
                ErrorCategory::InternalError,
                "allocations.evaluation_unavailable",
                "allocation_enforcement",
            ),
            (
                ErrorCategory::InternalError,
                "allocations.observe_failed",
                "allocation_enforcement",
            ),
            (
                ErrorCategory::InternalError,
                "mcp.owner.transport_unavailable",
                "allocation_enforcement",
            ),
            (
                ErrorCategory::InternalError,
                "allocations.persist_failed",
                "pipeline_failure",
            ),
            (
                ErrorCategory::InternalError,
                "audit_persistence:pipeline",
                "audit_persistence",
            ),
            (
                ErrorCategory::ConfigError,
                "log_drain:pipeline:private-name:configuration",
                "log_drain_configuration",
            ),
            (
                ErrorCategory::InternalError,
                "log_drain:pipeline:private-name:transport",
                "log_drain_delivery",
            ),
            (
                ErrorCategory::InternalError,
                "unexpected-private-fingerprint",
                "pipeline_failure",
            ),
        ] {
            let report = ErrorReport::new(
                category,
                ErrorSeverity::Error,
                "private-message".into(),
                "private-stack".into(),
            )
            .with_fingerprint(fingerprint);
            assert_eq!(
                serde_json::to_value(event(&report).unwrap().kind).unwrap(),
                expected
            );
        }
    }
}
