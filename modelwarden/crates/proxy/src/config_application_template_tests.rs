//! S3/S6: every request pipeline is built from the current `PipelineTemplate`,
//! and an engine-changing publication swaps the template inside the active
//! config's write section. Since S6 there is no global pipeline to
//! rebuild.

use super::{
    prepare,
    tests::{raw_preferences, runtime},
};
use crate::{pipeline::SafetyPipeline, pipeline::capacity::CapacityPolicy, server::AppState};
use mw_core::{
    config::ModelWardenConfig,
    heuristic::{Pattern, PatternType},
    types::{FinalAction, ToolCall},
};
use std::time::Duration;

const MARKER: &str = "template-publication-marker";
const TRACE: &str = "00000000-0000-0000-0000-0000000000c7";

fn block_marker(config: &mut ModelWardenConfig) {
    config.heuristic_patterns.push(
        serde_json::to_value(Pattern {
            name: MARKER.into(),
            pattern_type: PatternType::ArgRegex {
                cmd: "echo".into(),
                regex: MARKER.into(),
            },
            risk_level: "low".into(),
            description: "Inert command marker for template publication tests".into(),
            enabled: "true".into(),
            allowed_dirs: None,
        })
        .unwrap(),
    );
}

fn marker_call() -> ToolCall {
    ToolCall {
        provider: "fixture".into(),
        call_id: "template-call".into(),
        name: "bash".into(),
        arguments: serde_json::json!({"command": format!("echo {MARKER}")}),
        index: None,
    }
}

fn repeated_call() -> ToolCall {
    ToolCall {
        provider: "fixture".into(),
        call_id: "repeat".into(),
        name: "bash".into(),
        arguments: serde_json::json!({"command": "echo again"}),
        index: None,
    }
}

async fn evaluate(
    pipeline: &mut SafetyPipeline,
    config: &ModelWardenConfig,
    session: &str,
    call: &ToolCall,
) -> FinalAction {
    pipeline
        .evaluate(TRACE, session, call, config)
        .await
        .final_action
}

fn breaker_tripped(action: &FinalAction) -> bool {
    matches!(action, FinalAction::Deny(reason) if reason.starts_with("Circuit breaker"))
}

struct Published {
    state: AppState,
    raw: ModelWardenConfig,
    _directory: tempfile::TempDir,
}

fn published() -> Published {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = directory.path().join("config.json");
    let mut raw = raw_preferences();
    raw.heuristics_only = true;
    raw.audit.log_dir = directory.path().join("audit").display().to_string();
    raw.logging.folder = directory.path().join("logs").display().to_string();
    raw.loop_prevention.enabled = true;
    raw.loop_prevention.max_consecutive = 2;
    let state = runtime(&path, &raw);
    Published {
        state,
        raw,
        _directory: directory,
    }
}

impl Published {
    async fn publish(&self, next: ModelWardenConfig) -> ModelWardenConfig {
        let _writer = self.state.config_write_lock.clone().lock_owned().await;
        prepare(&self.state, &self.raw, next, Default::default())
            .await
            .unwrap()
            .commit()
            .await
            .unwrap()
    }
}

/// Hang guard for a condition another task makes true.
async fn until(mut condition: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !condition() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("condition never became true");
}

/// Admitted now: the current template with the shared behavioral detector.
fn admitted(state: &AppState) -> SafetyPipeline {
    state
        .pipeline_templates
        .current()
        .request_pipeline(
            state.behavioral.snapshot(),
            CapacityPolicy::fail_fast(),
            crate::pipeline::EndpointCeiling::Unknown,
        )
        .with_judge_concurrency(state.judge_concurrency.clone())
}

#[tokio::test]
async fn engine_publication_updates_every_later_request_pipeline() {
    let fixture = published();
    let state = &fixture.state;
    let before = state.pipeline_templates.current();
    let held_gate = before.session_gates().gate("gated-session");
    let config = state.config.read().await.clone();
    assert_eq!(
        evaluate(&mut admitted(state), &config, "template", &marker_call()).await,
        FinalAction::Allow
    );
    // Request pipelines of one template share one breaker history.
    for _ in 0..2 {
        evaluate(&mut admitted(state), &config, "shared", &repeated_call()).await;
    }
    assert!(breaker_tripped(
        &evaluate(&mut admitted(state), &config, "shared", &repeated_call()).await
    ));

    let mut next = fixture.raw.clone();
    block_marker(&mut next);
    fixture.publish(next).await;

    let after = state.pipeline_templates.current();
    assert_eq!(after.generation(), before.generation() + 1);
    let config = state.config.read().await.clone();
    assert!(matches!(
        evaluate(&mut admitted(state), &config, "template", &marker_call()).await,
        FinalAction::Deny(_)
    ));
    // Fresh state for the new engine, shared again across requests.
    for _ in 0..2 {
        assert!(!breaker_tripped(
            &evaluate(&mut admitted(state), &config, "shared", &repeated_call()).await
        ));
    }
    assert!(breaker_tripped(
        &evaluate(&mut admitted(state), &config, "shared", &repeated_call()).await
    ));
    // Session gates survive the swap.
    assert!(std::sync::Arc::ptr_eq(
        &held_gate,
        &after.session_gates().gate("gated-session")
    ));
    // Requests evaluate with the published behavioral snapshot.
    match (
        state.behavioral.snapshot(),
        admitted(state).behavioral_handle_for(&config),
    ) {
        (Some(published), Some(attached)) => {
            assert!(std::sync::Arc::ptr_eq(&published, &attached))
        }
        (published, attached) => assert_eq!(published.is_some(), attached.is_some()),
    }
}

#[tokio::test]
async fn template_swap_happens_inside_config_write() {
    let fixture = published();
    let state = fixture.state.clone();
    let before = state.pipeline_templates.generation();
    let mut next = fixture.raw.clone();
    block_marker(&mut next);

    let reader = state.config.read().await;
    let writer = state.config_write_lock.clone().lock_owned().await;
    let plan = prepare(&state, &fixture.raw, next, Default::default())
        .await
        .unwrap();
    let publishing = tokio::spawn(async move {
        let _writer = writer;
        plan.commit().await.unwrap()
    });
    // A queued writer blocks new readers (tokio's RwLock is fair): from here
    // the publisher waits for the active config's write guard.
    let probe = state.clone();
    until(|| probe.config.try_read().is_err()).await;
    assert_eq!(
        state.pipeline_templates.generation(),
        before,
        "the template must not change before the active config does"
    );
    assert!(
        !reader
            .heuristic_patterns
            .iter()
            .any(|pattern| pattern["name"] == MARKER)
    );
    drop(reader);
    tokio::time::timeout(Duration::from_secs(10), publishing)
        .await
        .expect("publication finishes")
        .unwrap();
    let config = state.config.read().await;
    assert!(
        config
            .heuristic_patterns
            .iter()
            .any(|pattern| pattern["name"] == MARKER)
    );
    assert_eq!(state.pipeline_templates.generation(), before + 1);
}
