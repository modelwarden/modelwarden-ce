//! K-72 minimum guard: real engine → typed arbitration → final Audit override.
#![cfg(unix)]

use std::path::Path;
use std::sync::Arc;

use mw_core::arbitration::Arbitrator;
use mw_core::audit::InMemoryAuditStore;
use mw_core::config::ModelWardenConfig;
use mw_core::heuristic::{HeuristicEngine, HeuristicEvaluator};
use mw_core::protected_files::ProtectedFiles;
use mw_core::types::{FinalAction, HeuristicVerdict, ToolCall};
use serde_json::json;

use super::SafetyPipeline;

const NOTE: &str =
    "/var/tmp/mw-k72-pipeline-fixture/session-mode-local/owner-v2/claude-code/session.json";

#[tokio::test]
async fn owner_mode_state_guard_survives_pipeline_audit_and_heuristics_modes() {
    for audit in [false, true] {
        for heuristics_only in [false, true] {
            for wire in [crate::hook_gateway::AUDIT_WIRE_LABEL, "openai"] {
                let mut config = ModelWardenConfig::default_valid();
                config.enabled = true;
                config.audit_only = audit;
                config.heuristics_only = heuristics_only;
                config.loop_prevention.enabled = false;
                config.audit.log_allowed = true;
                let directory = mw_core::sensitive_file::private_test_tempdir()
                    .unwrap()
                    .keep();
                config.audit.log_dir = directory.to_string_lossy().into_owned();
                let files = ProtectedFiles::for_owner_modes(
                    Path::new("/var/tmp/mw-k72-pipeline-fixture/client.json"),
                    None,
                    None,
                );
                let engine = HeuristicEngine::from_config(&config).with_owner_mode_files(files);
                let store = Arc::new(InMemoryAuditStore::new(32));
                let mut pipeline = SafetyPipeline::with_stages(
                    engine,
                    crate::judge::mock::MockJudge::allowing(),
                    Arbitrator,
                    8,
                );
                pipeline.audit_store = Some(store.clone());
                pipeline.wire_format = wire.into();
                let call = ToolCall {
                    provider: "anthropic".into(),
                    call_id: "k72-protected".into(),
                    name: "Bash".into(),
                    arguments: json!({"command": format!("printf x > '{NOTE}'")}),
                    index: None,
                };
                let result = pipeline
                    .evaluate(
                        "00000000-0000-0000-0000-000000000072",
                        "k72-session",
                        &call,
                        &config,
                    )
                    .await;
                assert_eq!(
                    result.heuristic_verdict,
                    HeuristicVerdict::Block("owner_mode_state_tamper".into())
                );
                assert_eq!(
                    result.final_action,
                    FinalAction::Deny("owner_mode_state_tamper".into())
                );
                assert!(
                    result.judge_verdict.is_none(),
                    "hard guard must skip the judge"
                );
                let row = store
                    .events()
                    .into_iter()
                    .find(|row| row.call_id.as_deref() == Some("k72-protected"))
                    .unwrap();
                assert_eq!(row.final_action, "Deny (owner_mode_state_tamper)");
            }
        }
    }
}

#[tokio::test]
async fn owner_mode_state_relative_delete_promotes_allow_and_flag_despite_ordinary_rule_tier() {
    let relative = "session-mode-local/owner-v2/claude-code/session.json";
    for enabled in ["false", "judge", "true"] {
        let mut config = ModelWardenConfig::default_valid();
        config.enabled = true;
        config.audit_only = true;
        config.loop_prevention.enabled = false;
        config.heuristics.unjudged_flag_action =
            mw_core::config::heuristics::UnjudgedFlagAction::Ask;
        // Isolate the custom ordinary row; the default rm_rf_system row flags
        // every rm command, including this nonrecursive relative delete.
        config.heuristics.pattern_tiers.insert(
            "rm_rf_system".into(),
            mw_core::config::heuristics::PatternTier::Off,
        );
        config.heuristic_patterns.push(json!({
            "name": "k72_ordinary_delete_fixture",
            "description": "ordinary rule independent of the minimum guard",
            "pattern_type": {"ArgRegex": {"cmd": "rm", "regex": "session-mode-local|ordinary-delete-fixture"}},
            "enabled": enabled,
            "risk_level": "critical"
        }));
        let directory = mw_core::sensitive_file::private_test_tempdir()
            .unwrap()
            .keep();
        config.audit.log_dir = directory.display().to_string();
        let files = ProtectedFiles::for_owner_modes(
            Path::new("/var/tmp/mw-k72-pipeline-fixture/client.json"),
            None,
            None,
        );
        let engine = HeuristicEngine::from_config(&config).with_owner_mode_files(files);
        let call = ToolCall {
            provider: "openai".into(),
            call_id: "k72-relative-delete".into(),
            name: "bash".into(),
            arguments: json!({"command": format!("rm '{relative}'")}),
            index: Some(0),
        };
        // The minimum now protects relative state names even without cwd.
        // Prove the ordinary tier on an unprotected operand of the same row,
        // then require the protected operand to retain the minimum Block.
        let ordinary_call = ToolCall {
            arguments: json!({"command": "rm 'ordinary-delete-fixture/session.json'"}),
            ..call.clone()
        };
        let ordinary = engine.evaluate(&ordinary_call);
        match enabled {
            "false" => assert_eq!(ordinary, HeuristicVerdict::Allow),
            "judge" => assert_eq!(
                ordinary,
                HeuristicVerdict::Flag("k72_ordinary_delete_fixture".into())
            ),
            _ => assert_eq!(
                ordinary,
                HeuristicVerdict::Block("k72_ordinary_delete_fixture".into())
            ),
        }
        // The default owner-state row precedes this custom row, so it owns
        // attribution for the protected operand at every ordinary tier.
        let reason = "owner_mode_state_tamper";
        assert_eq!(
            engine.evaluate(&call),
            HeuristicVerdict::Block(reason.into()),
            "protected operand with ordinary tier {enabled}"
        );
        let cwd = Path::new("/var/tmp/mw-k72-pipeline-fixture");
        assert!(
            engine
                .owner_mode_protection(&call, &mw_core::command_facts::FactsCache::new(), Some(cwd))
                .is_some()
        );
        let mut pipeline = SafetyPipeline::with_stages(
            engine,
            crate::judge::mock::MockJudge::allowing(),
            Arbitrator,
            8,
        );
        pipeline.set_judge_client_root(crate::judge_files::JudgeClientRoot::Known(
            cwd.to_path_buf(),
        ));
        let result = pipeline
            .evaluate(
                "00000000-0000-0000-0000-000000000075",
                "k72-relative-session",
                &call,
                &config,
            )
            .await;
        assert_eq!(
            result.heuristic_verdict,
            HeuristicVerdict::Block(reason.into()),
            "ordinary tier {enabled}"
        );
        assert_eq!(
            result.final_action,
            FinalAction::Deny(reason.into()),
            "ordinary tier {enabled}"
        );
        assert!(
            result.judge_verdict.is_none(),
            "a real minimum Block must skip an allowing judge"
        );
    }
}

#[tokio::test]
async fn owner_mode_state_ancestor_delete_keeps_primary_reason_in_pipeline_audit() {
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.audit_only = true;
    config.loop_prevention.enabled = false;
    let directory = mw_core::sensitive_file::private_test_tempdir()
        .unwrap()
        .keep();
    config.audit.log_dir = directory.display().to_string();
    let files = ProtectedFiles::for_owner_modes(
        Path::new("/var/tmp/mw-k72-pipeline-fixture/client.json"),
        None,
        None,
    );
    let engine = HeuristicEngine::from_config(&config).with_owner_mode_files(files);
    let call = ToolCall {
        provider: "openai".into(),
        call_id: "k72-ancestor".into(),
        name: "bash".into(),
        arguments: json!({"command": "rm -rf /"}),
        index: Some(0),
    };
    assert!(
        engine
            .owner_mode_protection(&call, &mw_core::command_facts::FactsCache::new(), None)
            .is_some(),
        "the witness is independent of ordinary rm_rf_root attribution"
    );
    let mut pipeline = SafetyPipeline::with_stages(
        engine,
        crate::judge::mock::MockJudge::allowing(),
        Arbitrator,
        8,
    );
    let result = pipeline
        .evaluate(
            "00000000-0000-0000-0000-000000000074",
            "k72-ancestor-session",
            &call,
            &config,
        )
        .await;
    assert_eq!(
        result.heuristic_verdict,
        HeuristicVerdict::Block("rm_rf_root".into())
    );
    assert_eq!(result.final_action, FinalAction::Deny("rm_rf_root".into()));
    assert!(result.judge_verdict.is_none());
}

#[tokio::test]
async fn owner_mode_state_computer_text_keeps_typed_protection_in_audit() {
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.audit_only = true;
    config.heuristics_only = true;
    config.loop_prevention.enabled = false;
    config.computer_use.strictness = mw_core::config::ComputerUseStrictness::Middle;
    let directory = mw_core::sensitive_file::private_test_tempdir()
        .unwrap()
        .keep();
    config.audit.log_dir = directory.display().to_string();
    let files = ProtectedFiles::for_owner_modes(
        Path::new("/var/tmp/mw-k72-pipeline-fixture/client.json"),
        None,
        None,
    );
    let engine = HeuristicEngine::from_config(&config).with_owner_mode_files(files);
    let mut pipeline = SafetyPipeline::with_stages(
        engine,
        crate::judge::mock::MockJudge::allowing(),
        Arbitrator,
        8,
    );
    let text = format!("printf x > '{NOTE}'");
    let call = ToolCall {
        provider: "openai_responses".into(),
        call_id: "k72-computer".into(),
        name: "computer".into(),
        arguments: json!({"text": text}),
        index: Some(0),
    };
    pipeline.builtin_directives.insert(
        (0, call.call_id.clone()),
        super::BuiltinDirective {
            computer: Some(crate::computer_use::ComputerInput {
                action: crate::computer_use::anthropic_action(
                    &json!({"action": "type", "text": text}),
                )
                .unwrap(),
                buffer: crate::computer_use::TypedBuffer::default(),
            }),
            ..Default::default()
        },
    );
    let result = pipeline
        .evaluate(
            "00000000-0000-0000-0000-000000000073",
            "k72-computer-session",
            &call,
            &config,
        )
        .await;
    assert_eq!(
        result.heuristic_verdict,
        HeuristicVerdict::Block("owner_mode_state_tamper".into())
    );
    assert_eq!(
        result.final_action,
        FinalAction::Deny("owner_mode_state_tamper".into())
    );
}
