use super::*;
use crate::config::retired_judge::{
    RetiredJudgeField, RetiredJudgeMetadata, RetiredJudgeWarningRegistry,
};
use crate::observability::{AlertStatus, AlertStore};
use serde_json::json;
use std::sync::RwLock;

fn metadata(text: &str) -> RetiredJudgeMetadata {
    RetiredJudgeMetadata::from_document(&json!({"judge":{"custom_instructions":text}})).unwrap()
}
fn history(store: &RwLock<AlertStore>) -> Vec<crate::observability::AlertEvent> {
    store.read().unwrap().get_owned_history()
}
fn rows(directory: &std::path::Path) -> Vec<String> {
    let mut rows = Vec::new();
    for file in std::fs::read_dir(directory).unwrap() {
        let file = file.unwrap();
        if component_log_day(&file.file_name().to_string_lossy()).is_some() {
            rows.extend(
                std::fs::read_to_string(file.path())
                    .unwrap()
                    .lines()
                    .map(str::to_owned),
            );
        }
    }
    rows
}

#[test]
fn accepted_source_registry_is_bounded_opaque_and_tracks_independent_episodes() {
    let registry = RetiredJudgeWarningRegistry::default();
    let a = metadata("PRIVATE_REGISTRY_A");
    let b = metadata("PRIVATE_REGISTRY_B");
    assert!(!registry.has_accepted_source());
    assert_eq!(
        registry.reconcile(&a),
        (vec![RetiredJudgeField::CustomInstructions], vec![])
    );
    assert!(registry.has_accepted_source());
    assert_eq!(registry.reconcile(&a), (vec![], vec![]));
    assert_eq!(
        registry.reconcile(&b),
        (vec![RetiredJudgeField::CustomInstructions], vec![])
    );
    assert_eq!(
        registry.reconcile(&RetiredJudgeMetadata::default()),
        (vec![], vec![RetiredJudgeField::CustomInstructions])
    );
    assert_eq!(
        registry.reconcile(&RetiredJudgeMetadata::default()),
        (vec![], vec![])
    );
    assert_eq!(
        registry.reconcile(&a),
        (vec![RetiredJudgeField::CustomInstructions], vec![])
    );
    assert_eq!(format!("{registry:?}"), "RetiredJudgeWarningRegistry(..)");
    let all=RetiredJudgeMetadata::from_document(&json!({"judge":{"smart_mode":true,"self_consistency":true,"self_consistency_retries":4,"confidence_rethreshold":0.75,"custom_instructions":"PRIVATE_ALL_FIELDS"}})).unwrap();
    let (active, cleared) = registry.reconcile(&all);
    assert_eq!(active, RetiredJudgeField::ALL.to_vec());
    assert!(cleared.is_empty());
    assert_eq!(registry.reconcile(&all), (vec![], vec![]));
}

#[test]
fn accepted_warning_has_fixed_labels_and_survives_logging_reconfiguration_and_rebind() {
    let directory = crate::sensitive_file::private_test_tempdir().unwrap();
    let logger = ComponentLogger::new(directory.path().to_path_buf());
    let store = RwLock::new(AlertStore::new());
    let facts = metadata("PRIVATE_WARNING_SENTINEL_7CA2");
    logger.publish_retired_judge_warnings(&facts, Some(&store));
    logger.publish_retired_judge_warnings(&facts, Some(&store));
    let mut next = crate::config::ModelWardenConfig::default_valid();
    next.logging.folder = directory.path().display().to_string();
    next.logging.retention_days += 1;
    logger.logging_state().publish(Arc::new(
        crate::logging_runtime::PreparedLogging::prepare_sync(&next),
    ));
    logger.publish_retired_judge_warnings(&facts, Some(&store));
    let replacement = ComponentLogger::with_logging_state_and_warning_registry(
        logger.logging_state(),
        logger.retired_judge_warning_registry(),
    );
    replacement.publish_retired_judge_warnings(&facts, Some(&store));
    let events = history(&store);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].rule_name, "judge.custom_instructions");
    assert_eq!(
        events[0].message,
        "ignored on Free: judge.custom_instructions"
    );
    assert_eq!(events[0].status, AlertStatus::Firing);
    let logs = rows(directory.path());
    assert_eq!(logs.len(), 1);
    let event: serde_json::Value = serde_json::from_str(&logs[0]).unwrap();
    assert!(
        event
            .to_string()
            .contains("ignored on Free: judge.custom_instructions")
    );
    let visible = format!(
        "{} {:?} {:?}",
        serde_json::to_string(&events).unwrap(),
        facts,
        replacement.retired_judge_warning_registry()
    );
    assert!(!visible.contains("PRIVATE_WARNING_SENTINEL_7CA2"));
    assert!(!logs[0].contains("PRIVATE_WARNING_SENTINEL_7CA2"));
    replacement.publish_retired_judge_warnings(&RetiredJudgeMetadata::default(), Some(&store));
    let resolved = history(&store);
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].status, AlertStatus::Resolved);
    assert!(resolved[0].resolved_at.is_some());
    assert_eq!(rows(directory.path()).len(), 1);
    replacement.publish_retired_judge_warnings(&facts, Some(&store));
    assert_eq!(history(&store).len(), 2);
    assert_eq!(rows(directory.path()).len(), 2);
}

#[test]
fn absent_file_logging_stays_absent_while_dashboard_warning_is_recorded_once() {
    let logger = ComponentLogger::unavailable();
    let store = RwLock::new(AlertStore::new());
    let facts = metadata("PRIVATE_DISABLED_SENTINEL");
    logger.publish_retired_judge_warnings(&facts, Some(&store));
    logger.publish_retired_judge_warnings(&facts, Some(&store));
    assert!(logger.log_dir().is_none());
    assert_eq!(history(&store).len(), 1);
    assert!(
        !serde_json::to_string(&history(&store))
            .unwrap()
            .contains("PRIVATE_DISABLED_SENTINEL")
    );
}
