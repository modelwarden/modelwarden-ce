use super::tests::runtime;
use crate::behavioral_tests::evaluate;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
    routing::put,
};
use mw_core::{config::ModelWardenConfig, types::FinalAction};
use serde_json::json;
use tower::ServiceExt;

/// A request admitted now (the current template and the shared
/// behavioral detector; there is no global pipeline).
fn request_pipeline(state: &crate::server::AppState) -> crate::pipeline::SafetyPipeline {
    state
        .pipeline_templates
        .current()
        .request_pipeline(
            state.behavioral.snapshot(),
            crate::pipeline::capacity::CapacityPolicy::fail_fast(),
            crate::pipeline::EndpointCeiling::Unknown,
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
    raw.dashboard.config_file_path = Some(path.clone());
    raw.dashboard.password = "behavioral-config-password".into();
    raw.heuristics_only = true;
    raw.loop_prevention.behavioral.enabled = true;
    raw.loop_prevention.behavioral.max_tool_calls = 2;
    raw.loop_prevention.behavioral.max_category_calls = 100;
    raw.loop_prevention.behavioral.window_secs = 60;
    mw_core::sensitive_file::write_sensitive_file_sync(&path, &serde_json::to_vec(&raw).unwrap())
        .unwrap();
    let state = runtime(&path, &raw);
    const OP_TOKEN: &str = "mwop_behavioral_app_test_operator_token_0123456789";
    state
        .authentication
        .set_operator_token(Some(
            mw_core::credentials::SecretValue::new(OP_TOKEN.to_owned()).unwrap(),
        ))
        .expect("install test operator token");
    let bearer = format!("Bearer {OP_TOKEN}");
    let app = Router::new()
        .route(
            "/admin/api/v1/config",
            put(crate::handlers::admin::handle_config_write),
        )
        .with_state(state.clone());
    for index in 0..2 {
        let result = evaluate(
            &mut request_pipeline(&state),
            &raw,
            "write_file",
            &format!("/tmp/before-{index}"),
        )
        .await;
        assert_eq!(result.final_action, FinalAction::Allow);
    }
    let original_handle = request_pipeline(&state)
        .behavioral_handle_for(&raw)
        .unwrap();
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
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/admin/api/v1/config")
                    .header("authorization", &bearer)
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&candidate).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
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
        if step == 0 {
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
            "write_file",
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
