//! Cancellation progress captures the evaluated view before audit delivery
//! can wait for observability. A malformed built-in is removed structurally
//! even when audit-only allows the evaluated view.

use std::sync::Arc;
use std::time::Duration;

use mw_core::audit::InMemoryAuditStore;
use mw_core::config::ModelWardenConfig;
use mw_core::observability::ObservabilityStore;
use mw_core::observability::error_monitoring::ErrorStore;
use mw_core::types::{EnforcedOutcome, FinalAction, HeuristicVerdict, ProviderFormat};
use serde_json::json;
use tokio::sync::{Mutex as AsyncMutex, RwLock};
use uuid::Uuid;

use super::trace_timing::CancellationProgress;
use super::{BuiltinDirective, PipelineResult, SafetyPipeline};

const WAIT_FOR_AUDIT: Duration = Duration::from_secs(5);
const MARKER: &str = "mw-cancelled-builtin-marker";
const RESTRICTION: &str = "fixture source restriction";

fn fixture_config(root: &std::path::Path, audit_only: bool) -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.heuristics_only = true;
    config.audit_only = audit_only;
    config.tool_access = serde_json::from_value(json!({
        "deny_rules": [{
            "tool_name_pattern": "local_shell_call",
            "source_provider_pattern": ProviderFormat::OpenAIResponses.as_wire_format(),
            "reason": RESTRICTION
        }]
    }))
    .unwrap();
    config.audit.enabled = true;
    config.audit.log_allowed = false;
    config.audit.log_denied = true;
    config.audit.log_dir = root.join("audit").display().to_string();
    let signing_key = root.join("audit-chain-key");
    mw_core::sensitive_file::write_sensitive_file_sync(&signing_key, &[7_u8; 32]).unwrap();
    config.audit_chain.signing_key_path = signing_key.display().to_string();
    config.logging.folder = root.join("logs").display().to_string();
    config.loop_prevention.enabled = false;
    config
}

async fn evaluate_item(
    pipeline: &mut SafetyPipeline,
    trace_id: &str,
    session: &str,
    config: &ModelWardenConfig,
) -> PipelineResult {
    let body = json!({
        "id": format!("fixture-{session}"),
        "object": "response",
        "status": "completed",
        "output": [{
            "type": "local_shell_call",
            "id": format!("item-{session}"),
            "call_id": format!("call-{session}"),
            "status": "completed",
            "action": {"type": "exec", "command": MARKER}
        }]
    });
    let directives = crate::builtin_items::collect_records(&body)
        .into_iter()
        .map(BuiltinDirective::for_record)
        .collect();
    let response = crate::intercept::parse_provider_response(ProviderFormat::OpenAIResponses, body);
    let mut scope = pipeline.scope_builtin_items(directives);
    scope.set_upstream_context(
        &ProviderFormat::OpenAIResponses,
        "fixture",
        "",
        "",
        "",
        None,
    );
    scope
        .process_response(trace_id, session, response, config)
        .await
}

fn assert_effective_action(action: &FinalAction, audit_only: bool) {
    if audit_only {
        assert_eq!(action, &FinalAction::Allow);
    } else {
        assert!(matches!(action, FinalAction::Deny(reason) if reason.contains(RESTRICTION)));
    }
}

async fn wait_for_one_audit(store: &InMemoryAuditStore) {
    tokio::time::timeout(WAIT_FOR_AUDIT, async {
        loop {
            if store.events().len() == 1 {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("audit store commit should precede the held observability write");
}

#[tokio::test]
async fn structural_refusal_progress_survives_cancelled_observability_projection() {
    for audit_only in [true, false] {
        check_cancelled_projection(audit_only).await;
    }
}

async fn check_cancelled_projection(audit_only: bool) {
    let directory =
        mw_core::sensitive_file::private_test_tempdir().expect("temporary audit directory");
    let config = fixture_config(directory.path(), audit_only);
    let audit_store = Arc::new(InMemoryAuditStore::new(10));
    let observability_store = Arc::new(RwLock::new(ObservabilityStore::new()));
    let error_store = Arc::new(std::sync::Mutex::new(ErrorStore::new()));
    let pipeline = Arc::new(AsyncMutex::new(
        SafetyPipeline::new(4)
            .with_audit_store(audit_store.clone())
            .with_observability_store(observability_store.clone())
            .with_error_store(error_store.clone()),
    ));
    let previous_progress = Arc::new(std::sync::Mutex::new(CancellationProgress::default()));
    pipeline.lock().await.cancellation_progress = Some(previous_progress.clone());
    let progress = Arc::new(std::sync::Mutex::new(CancellationProgress::default()));
    let trace_id = Uuid::new_v4();
    let session_id = "cancelled-structural-failure";

    // Holding this lock creates a precise barrier after the authoritative
    // in-memory audit commit and before its observability projection.
    let observability_guard = observability_store.write().await;
    let task_pipeline = pipeline.clone();
    let task_progress = progress.clone();
    let task_config = config.clone();
    let task = tokio::spawn(async move {
        let mut pipeline_guard = task_pipeline.lock().await;
        let mut scope = pipeline_guard.scope_credentials(None, None);
        scope.observe_cancellation(task_progress);
        evaluate_item(&mut scope, &trace_id.to_string(), session_id, &task_config).await
    });

    wait_for_one_audit(&audit_store).await;

    {
        let progress = progress.lock().unwrap_or_else(|error| error.into_inner());
        assert_eq!(progress.decisions.len(), 1);
        let evaluation = &progress.decisions[0].evaluation;
        assert_effective_action(&evaluation.final_action, audit_only);
        assert!(matches!(
            &evaluation.heuristic_verdict,
            HeuristicVerdict::Block(reason) if reason.contains(RESTRICTION)
        ));
    }
    assert!(
        !task.is_finished(),
        "audit committed before projection completed"
    );
    assert_eq!(
        observability_guard.get_overview(60).total_calls,
        0,
        "the held projection has published no completed call"
    );

    let events = audit_store.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].tool_name, "local_shell_call");
    if audit_only {
        assert_eq!(events[0].final_action, "Allow");
    } else {
        assert!(events[0].final_action.starts_with("Deny"));
    }
    assert!(events[0].heuristic_result.contains(RESTRICTION));
    assert_eq!(
        events[0].enforced_outcome,
        Some(EnforcedOutcome::RemovedUnparsable)
    );
    assert!(events[0].was_blocked());

    task.abort();
    let join = task
        .await
        .expect_err("cancelling the held projection must abort");
    assert!(join.is_cancelled());
    drop(observability_guard);

    assert_eq!(
        observability_store
            .read()
            .await
            .get_overview(60)
            .total_calls,
        0,
        "cancelled projection must not create an observability call"
    );
    assert!(
        observability_store
            .read()
            .await
            .get_tool_list(60)
            .is_empty(),
        "the cancelled request has no completed tool projection"
    );
    assert!(
        error_store
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .is_empty(),
        "cancellation at a successful audit projection must not report an error"
    );

    // CredentialScope::drop must restore the observer that was active before
    // the cancelled request.  A later request receives a fresh observer and
    // therefore cannot mutate either the prior or cancelled request state.
    {
        let pipeline_guard = pipeline.lock().await;
        let restored = pipeline_guard
            .cancellation_progress
            .as_ref()
            .expect("cancelled scope must restore its previous observer");
        assert!(Arc::ptr_eq(restored, &previous_progress));
    }
    let later_progress = Arc::new(std::sync::Mutex::new(CancellationProgress::default()));
    let later_trace_id = Uuid::new_v4();
    {
        let mut pipeline_guard = pipeline.lock().await;
        let mut scope = pipeline_guard.scope_credentials(None, None);
        scope.observe_cancellation(later_progress.clone());
        let result = evaluate_item(
            &mut scope,
            &later_trace_id.to_string(),
            "later-structural-failure",
            &config,
        )
        .await;
        assert_eq!(result.evaluations.len(), 1);
        assert_effective_action(&result.evaluations[0].final_action, audit_only);
        assert!(!result.body.to_string().contains(MARKER));
    }
    assert_eq!(
        observability_store
            .read()
            .await
            .get_overview(60)
            .total_calls,
        1,
        "only the completed request publishes its tool projection"
    );

    {
        let pipeline_guard = pipeline.lock().await;
        let restored = pipeline_guard
            .cancellation_progress
            .as_ref()
            .expect("completed scope must restore its previous observer");
        assert!(Arc::ptr_eq(restored, &previous_progress));
    }

    assert_eq!(
        progress
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .decisions
            .len(),
        1,
        "later request must not append to cancelled request progress"
    );
    assert_eq!(
        later_progress
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .decisions
            .len(),
        1
    );
}
