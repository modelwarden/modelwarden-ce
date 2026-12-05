use mw_core::{
    redaction::redact_audit_event,
    types::{AuditEvent, Evaluation},
};
use serde_json::json;

#[test]
fn legacy_evaluation_does_not_gain_an_allocation_or_new_serialized_field() {
    let legacy = json!({
        "tool_call": {"provider":"fixture", "call_id":"one", "name":"shell", "arguments":{"command":"git status"}, "index":null},
        "heuristic_verdict":"Allow", "judge_verdict":null, "final_action":"Allow",
        "latency_ms":0, "risk_score":0.0
    });
    let evaluation: Evaluation = serde_json::from_value(legacy).unwrap();
    assert!(evaluation.allocation_decision.is_none());
    let serialized = serde_json::to_value(evaluation).unwrap();
    assert!(serialized.get("allocation_decision").is_none());
    let old_audit = serde_json::to_value(AuditEvent::default()).unwrap();
    assert!(old_audit.get("allocation_id").is_none());
    assert!(old_audit.get("allocation_displaced_flag_reason").is_none());
    let decoded: AuditEvent = serde_json::from_value(old_audit).unwrap();
    assert!(decoded.allocation_id.is_none());
    assert!(decoded.allocation_displaced_flag_reason.is_none());
}

#[test]
fn displaced_flag_is_redacted_without_mutating_the_original_audit_record() {
    let reason = "flag: token=synthetic-secret-canary tenant_code=synthetic-private-canary";
    let event = AuditEvent {
        allocation_id: Some("a".repeat(64)),
        allocation_displaced_flag_reason: Some(reason.into()),
        allocation_observation_status: None,
        decision_source: "allocation".into(),
        ..Default::default()
    };
    let redacted = redact_audit_event(&event, &["tenant_code".into()]);
    assert_eq!(redacted.allocation_id, event.allocation_id);
    assert_eq!(redacted.decision_source, "allocation");
    let projected = redacted.allocation_displaced_flag_reason.unwrap();
    assert!(!projected.contains("synthetic-secret-canary"));
    assert!(!projected.contains("synthetic-private-canary"));
    assert_eq!(
        event.allocation_displaced_flag_reason.as_deref(),
        Some(reason)
    );
}
