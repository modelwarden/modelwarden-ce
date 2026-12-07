//! Cancellation progress is request scoped and records only decisions that
//! reached a stable safety action.  The audit-only denylist case is useful
//! here because its stored audit action is Deny while its delivered action is
//! Allow; the progress observer must retain the latter before audit delivery
//! awaits the observability projection.

use std::sync::Arc;
use std::time::Duration;

use mw_core::audit::InMemoryAuditStore;
use mw_core::config::ModelWardenConfig;
use mw_core::observability::ObservabilityStore;
use mw_core::observability::error_monitoring::ErrorStore;
use mw_core::observability::trace::{TraceStage, TraceStore};
use mw_core::types::{FinalAction, ProviderFormat, ProviderResponse, ToolCall};
use tokio::sync::{Mutex as AsyncMutex, RwLock};
use uuid::Uuid;

use super::SafetyPipeline;
use super::trace_timing::CancellationProgress;

const WAIT_FOR_AUDIT: Duration = Duration::from_secs(5);

fn audit_only_denylist_config(root: &std::path::Path) -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.audit_only = true;
    config.denylist = vec!["blocked_tool".to_owned()];
    config.audit.enabled = true;
    config.audit.log_allowed = false;
    config.audit.log_denied = true;
    config.audit.persist_enabled = false;
    config.audit.log_dir = root.join("audit").display().to_string();
    config.audit_chain.enabled = false;
    config.logging.folder = root.join("logs").display().to_string();
    config.loop_prevention.enabled = false;
    config
}

fn denylisted_response(session: &str) -> ProviderResponse {
    ProviderResponse {
        format: ProviderFormat::OpenAI,
        body: serde_json::json!({"id": format!("fixture-{session}")}),
        tool_calls: vec![ToolCall {
            provider: "openai".to_owned(),
            call_id: format!("call-{session}"),
            name: "blocked_tool".to_owned(),
            arguments: serde_json::json!({"fixture": true}),
            index: Some(0),
        }],
        text_content: None,
        stop_reason: Some("tool_calls".to_owned()),
        model: "fixture-model".to_owned(),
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
async fn audit_only_denylist_progress_survives_cancelled_observability_projection() {
    let directory =
        mw_core::sensitive_file::private_test_tempdir().expect("temporary audit directory");
    let config = audit_only_denylist_config(directory.path());
    let audit_store = Arc::new(InMemoryAuditStore::new(10));
    let observability_store = Arc::new(RwLock::new(ObservabilityStore::new()));
    let trace_store = Arc::new(RwLock::new(TraceStore::new()));
    let error_store = Arc::new(std::sync::Mutex::new(ErrorStore::new()));
    let pipeline = Arc::new(AsyncMutex::new(
        SafetyPipeline::new(4)
            .with_audit_store(audit_store.clone())
            .with_observability_store(observability_store.clone())
            .with_trace_store(trace_store.clone())
            .with_error_store(error_store.clone()),
    ));
    let previous_progress = Arc::new(std::sync::Mutex::new(CancellationProgress::default()));
    pipeline.lock().await.cancellation_progress = Some(previous_progress.clone());
    let progress = Arc::new(std::sync::Mutex::new(CancellationProgress::default()));
    let trace_id = Uuid::new_v4();
    let session_id = "cancelled-audit-only";

    // Holding this lock creates a precise barrier after the authoritative
    // in-memory audit commit and before its observability projection.
    let observability_guard = observability_store.write().await;
    let task_pipeline = pipeline.clone();
    let task_progress = progress.clone();
    let task_config = config.clone();
    let task = tokio::spawn(async move {
        let mut pipeline_guard = task_pipeline.lock().await;
        let mut scope = pipeline_guard.scope_credentials(None, None, None);
        scope.observe_cancellation(task_progress);
        scope
            .process_response(
                &trace_id.to_string(),
                session_id,
                denylisted_response(session_id),
                &task_config,
            )
            .await
    });

    wait_for_one_audit(&audit_store).await;

    {
        let progress = progress.lock().unwrap_or_else(|error| error.into_inner());
        assert_eq!(progress.decisions.len(), 1);
        assert_eq!(
            progress.decisions[0].evaluation.final_action,
            FinalAction::Allow
        );
        assert!(
            progress.decisions[0]
                .stages
                .iter()
                .all(|stage| stage.stage != TraceStage::AuditRecord),
            "a held observability projection must not publish a completed AuditRecord span"
        );
    }

    let events = audit_store.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].tool_name, "blocked_tool");
    assert!(
        events[0].final_action.starts_with("Deny"),
        "audit truth must retain the original denylist action: {}",
        events[0].final_action
    );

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
        trace_store.read().await.get(trace_id).is_none(),
        "cancelled request must not publish a completed trace"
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
        let mut scope = pipeline_guard.scope_credentials(None, None, None);
        scope.observe_cancellation(later_progress.clone());
        let result = scope
            .process_response(
                &later_trace_id.to_string(),
                "later-audit-only",
                denylisted_response("later-audit-only"),
                &config,
            )
            .await;
        assert_eq!(result.evaluations.len(), 1);
        assert_eq!(result.evaluations[0].final_action, FinalAction::Allow);
    }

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
