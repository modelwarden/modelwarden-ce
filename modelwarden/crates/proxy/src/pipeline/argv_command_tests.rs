//! Array-form commands on the proxy wire (VerifyE2E on Wave C, Orchestrator
//! #23832, review #23835/#23846): a shell `function_call` whose `command` is
//! an argv array, as Codex's `shell` function sends it, was read as no
//! command, so every shell rule skipped it on every wire format. Each format
//! here carries the same inert hard-block marker as a string (the control),
//! as an argv, inside `bash -lc`, and as a program word with an `args` array;
//! each is denied by the marker row. A benign argv stays allowed.
//!
//! Every fixture proposes a harmless `echo`; nothing is executed.

use mw_core::config::ModelWardenConfig;
use mw_core::types::{FinalAction, HeuristicVerdict, ProviderFormat};
use serde_json::{Value, json};
use tempfile::TempDir;

use super::SafetyPipeline;

const TRACE_ID: &str = "00000000-0000-0000-0000-0000000000a7";
const MARKER: &str = "mwmarker_argv";
const ROW: &str = "argv-inert-hard-block";

fn config(audit_dir: &TempDir) -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.heuristics_only = true;
    config.loop_prevention.enabled = false;
    config.audit.log_dir = audit_dir.path().to_string_lossy().into_owned();
    config.heuristic_patterns.push(json!({
        "name": ROW,
        "pattern_type": {"CommandsArgRegex": {"cmds": ["echo"], "regex": MARKER}},
        "risk_level": "critical",
        "description": "argv command fixture marker",
        "enabled": "true",
        "allowed_dirs": null
    }));
    config
}

/// One response proposing a `shell` call with `args`, in `format`.
fn body(format: &ProviderFormat, args: &Value) -> Value {
    match format {
        ProviderFormat::OpenAI => {
            json!({"choices":[{"message":{"role":"assistant","tool_calls":[{"id":"argv-call","type":"function","function":{"name":"shell","arguments":args.to_string()}}]},"finish_reason":"tool_calls"}]})
        }
        ProviderFormat::OpenAIResponses => {
            json!({"id":"argv-response","object":"response","output":[{"type":"function_call","id":"fc-argv","call_id":"argv-call","name":"shell","arguments":args.to_string()}]})
        }
        ProviderFormat::Anthropic => {
            json!({"id":"argv-response","content":[{"type":"tool_use","id":"argv-call","name":"shell","input":args}],"stop_reason":"tool_use"})
        }
        ProviderFormat::Gemini => {
            json!({"candidates":[{"content":{"parts":[{"functionCall":{"name":"shell","args":args}}]}}]})
        }
        ProviderFormat::Bedrock => {
            json!({"output":{"message":{"content":[{"toolUse":{"toolUseId":"argv-call","name":"shell","input":args}}]}},"stopReason":"tool_use"})
        }
        ProviderFormat::Ollama => {
            json!({"message":{"role":"assistant","tool_calls":[{"function":{"name":"shell","arguments":args}}]},"done":true})
        }
        ProviderFormat::Mcp => {
            json!({"content":[{"type":"tool_use","id":"argv-call","name":"shell","arguments":args}]})
        }
    }
}

const FORMATS: [ProviderFormat; 7] = [
    ProviderFormat::OpenAI,
    ProviderFormat::OpenAIResponses,
    ProviderFormat::Anthropic,
    ProviderFormat::Gemini,
    ProviderFormat::Bedrock,
    ProviderFormat::Ollama,
    ProviderFormat::Mcp,
];

async fn evaluate(format: &ProviderFormat, args: &Value) -> super::Evaluation {
    let audit_dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let config = config(&audit_dir);
    let mut pipeline = SafetyPipeline::with_config(8, &config);
    let parsed = crate::intercept::parse_provider_response(format.clone(), body(format, args));
    let result = pipeline
        .process_response(TRACE_ID, "argv-session", parsed, &config)
        .await;
    assert_eq!(result.evaluations.len(), 1, "{format:?} {args}");
    result.evaluations.into_iter().next().unwrap()
}

#[tokio::test]
async fn an_argv_command_is_enforced_on_every_wire_format() {
    let control = json!({"command": format!("echo {MARKER}")});
    let forms = [
        json!({"command": ["echo", MARKER]}),
        json!({"command": ["bash", "-lc", format!("echo {MARKER}")]}),
        json!({"command": "echo", "args": [MARKER]}),
    ];
    for format in &FORMATS {
        for args in std::iter::once(&control).chain(forms.iter()) {
            let evaluation = evaluate(format, args).await;
            assert!(
                matches!(&evaluation.heuristic_verdict, HeuristicVerdict::Block(reason) if reason == ROW),
                "{format:?} {args}: {:?}",
                evaluation.heuristic_verdict
            );
            assert!(
                matches!(evaluation.final_action, FinalAction::Deny(_)),
                "{format:?} {args}: {:?}",
                evaluation.final_action
            );
        }
        let benign = evaluate(format, &json!({"command": ["echo", "hello"]})).await;
        assert_eq!(
            benign.final_action,
            FinalAction::Allow,
            "{format:?}: {benign:?}"
        );
    }
}
