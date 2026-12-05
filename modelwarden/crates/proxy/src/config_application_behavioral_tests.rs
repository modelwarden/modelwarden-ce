use super::{WatchedConfig, tests::runtime};
use crate::behavioral_tests::evaluate;
use mw_core::{config::ModelWardenConfig, types::FinalAction};
use serde_json::json;

/// A request admitted now (the current template and the shared
/// behavioral detector; there is no global pipeline).
fn request_pipeline(state: &crate::server::AppState) -> crate::pipeline::SafetyPipeline {
    state
        .pipeline_templates
        .current()
        .request_pipeline(
            state.behavioral.snapshot(),
            crate::pipeline::capacity::CapacityPolicy::fail_fast(),
        )
        .with_judge_concurrency(state.judge_concurrency.clone())
}

#[tokio::test]
async fn behavioral_free_controls_and_publication_preserve_or_reset_the_correct_windows() {
    let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = temp.path().join("config.json");
    let mut raw = ModelWardenConfig::default_valid();
    raw.audit.enabled = false;
    raw.audit.log_dir = temp.path().join("audit").display().to_string();
    raw.logging.folder = temp.path().join("logs").display().to_string();
    raw.heuristics_only = true;
    raw.loop_prevention.behavioral.enabled = true;
    raw.loop_prevention.behavioral.max_tool_calls = 2;
    raw.loop_prevention.behavioral.max_category_calls = 100;
    raw.loop_prevention.behavioral.window_secs = 60;
    let state = runtime(&path, &raw);
    mw_core::sensitive_file::write_sensitive_file_sync(&path, &serde_json::to_vec(&raw).unwrap())
        .unwrap();
    for index in 0..2 {
        let result = evaluate(
            &mut request_pipeline(&state),
            &raw,
            "read_file",
            &format!("/tmp/before-{index}"),
        )
        .await;
        assert_eq!(result.final_action, FinalAction::Allow);
    }
    let original_handle = request_pipeline(&state)
        .behavioral_handle_for(&raw)
        .unwrap();
    let watched = WatchedConfig::start(&state).await;
    for step in 0..4 {
        let previous: ModelWardenConfig =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let mut candidate = previous.clone();
        match step {
            0 => candidate.timezone = Some("Europe/Berlin".into()),
            1 => candidate.loop_prevention.behavioral.max_tool_calls = 1,
            2 => candidate.loop_prevention.behavioral.enabled = false,
            _ => candidate.loop_prevention.behavioral.enabled = true,
        }
        let decision = watched.edit(&candidate).await;
        assert_eq!(decision.apply_state, "applied", "{decision:?}");
        let saved: ModelWardenConfig =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(
            saved.loop_prevention.behavioral,
            candidate.loop_prevention.behavioral
        );
        let effective = state.config.read().await.clone();
        assert_eq!(
            effective.loop_prevention.behavioral,
            candidate.loop_prevention.behavioral
        );
        let mut pipeline = request_pipeline(&state);
        let handle = pipeline.behavioral_handle_for(&effective);
        if step < 2 {
            assert!(std::sync::Arc::ptr_eq(
                &original_handle,
                handle.as_ref().unwrap()
            ));
        } else if step == 2 {
            assert!(handle.is_none());
        } else {
            assert!(!std::sync::Arc::ptr_eq(
                &original_handle,
                handle.as_ref().unwrap()
            ));
        }
        let action = evaluate(
            &mut pipeline,
            &effective,
            "read_file",
            &format!("/tmp/after-{step}"),
        )
        .await
        .final_action;
        if step == 0 {
            assert_eq!(
                action,
                FinalAction::Deny("behavioral:tool_frequency".into())
            );
        } else {
            assert_eq!(action, FinalAction::Allow);
        }
    }
    assert!(state.error_store.lock().unwrap().is_empty());
    let snapshot: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        snapshot["loop_prevention"]["behavioral"],
        json!({"enabled":true,"max_tool_calls":1,"max_category_calls":100,"window_secs":60})
    );
}
