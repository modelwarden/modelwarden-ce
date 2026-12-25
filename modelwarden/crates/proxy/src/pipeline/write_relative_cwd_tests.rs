//! Wave B item 1 (#20881): the pipeline hands the ordinary heuristics the
//! call's validated working directory (the owner-mode guard's join base), so
//! the built-in `write_system_path` row joins a relative path to where the
//! agent runs, and judges one whose working directory is unknown.
//! `src/new.rs` resolves under this test process's folder (the crate root,
//! under /home), so the proxy-folder resolution alone allows it.
#![cfg(unix)]

use mw_core::arbitration::Arbitrator;
use mw_core::config::ModelWardenConfig;
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

use super::SafetyPipeline;

async fn heuristic_verdict(root: Option<crate::judge_files::JudgeClientRoot>) -> HeuristicVerdict {
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.loop_prevention.enabled = false;
    let engine = HeuristicEngine::from_config(&config);
    let mut pipeline = SafetyPipeline::with_stages(
        engine,
        crate::judge::mock::MockJudge::allowing(),
        Arbitrator,
        8,
    );
    if let Some(root) = root {
        pipeline.set_judge_client_root(root);
    }
    let call = ToolCall {
        provider: "anthropic".into(),
        call_id: "wave-b-relative-write".into(),
        name: "Write".into(),
        arguments: json!({"file_path": "src/new.rs", "content": "x"}),
        index: None,
    };
    pipeline
        .evaluate(
            "00000000-0000-0000-0000-0000000000b1",
            "wave-b-relative-session",
            &call,
            &config,
        )
        .await
        .heuristic_verdict
}

#[tokio::test]
async fn a_relative_write_is_joined_to_the_calls_validated_cwd() {
    let flagged = HeuristicVerdict::Flag("write_system_path".into());
    let call = ToolCall {
        provider: "anthropic".into(),
        call_id: "wave-b-relative-write".into(),
        name: "Write".into(),
        arguments: json!({"file_path": "src/new.rs", "content": "x"}),
        index: None,
    };
    // Commit e2b3cc25a (Wave 2, A8-F2) stopped `normalize_path` from resolving
    // relative paths against the proxy process's own `current_dir()`, failing closed.
    assert_eq!(
        HeuristicEngine::from_config(&ModelWardenConfig::default_valid()).evaluate(&call),
        flagged,
        "precondition (A8-F2 fail-closed): relative paths without a call cwd are not resolved against the proxy's folder"
    );
    let etc = std::path::Path::new("/etc").canonicalize().unwrap();
    assert_eq!(
        heuristic_verdict(Some(crate::judge_files::JudgeClientRoot::Known(etc))).await,
        flagged,
        "an agent in /etc writing src/new.rs"
    );
    let crate_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .canonicalize()
        .unwrap();
    assert_eq!(
        heuristic_verdict(Some(crate::judge_files::JudgeClientRoot::Known(crate_root))).await,
        HeuristicVerdict::Allow,
        "an agent in its project"
    );
    assert_eq!(
        heuristic_verdict(None).await,
        flagged,
        "no working directory"
    );
    assert_eq!(
        heuristic_verdict(Some(crate::judge_files::JudgeClientRoot::Unknown(
            "the agent did not report its working directory".into()
        )))
        .await,
        flagged,
        "an unvalidated working directory"
    );
    assert_eq!(
        heuristic_verdict(Some(crate::judge_files::JudgeClientRoot::reported(Some(
            "relative/dir"
        ))))
        .await,
        flagged,
        "a reported but not absolute working directory"
    );
}
