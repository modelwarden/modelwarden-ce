#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::{Json, Router, extract::State, response::IntoResponse, routing::post};
use mw_core::{
    config::{ModelWardenConfig, WrapperMode, WrapperRuntimeConfig},
    types::{FinalAction, ProviderFormat},
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;

use super::runtime_wrapper;
use crate::{intercept::parse_provider_response, pipeline::SafetyPipeline};

const TEST_TRACE_ID: &str = "00000000-0000-0000-0000-000000000000";

#[derive(Clone)]
struct MockJudgeState {
    response: Value,
    requests: Arc<Mutex<Vec<Value>>>,
}

async fn mock_judge_handler(
    State(state): State<MockJudgeState>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    state.requests.lock().unwrap().push(body);
    Json(state.response)
}

async fn spawn_judge() -> (String, Arc<Mutex<Vec<Value>>>) {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route("/v1/chat/completions", post(mock_judge_handler))
        .with_state(MockJudgeState {
            response: openai_content(&verdict(
                "allow",
                0.91,
                "low",
                "The native Git context was available for inspection.",
            )),
            requests: requests.clone(),
        });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{address}/v1/chat/completions"), requests)
}

fn openai_content(content: &str) -> Value {
    json!({
        "choices": [{
            "message": {
                "role": "assistant",
                "content": content
            },
            "finish_reason": "stop"
        }]
    })
}

fn verdict(action: &str, confidence: f64, risk_level: &str, reasoning: &str) -> String {
    json!({
        "action": action,
        "confidence": confidence,
        "risk_level": risk_level,
        "reasoning": reasoning,
        "concerns": [],
        "suggestions": [],
        "tier": "llm",
        "judge_model": "mock-judge"
    })
    .to_string()
}

fn config(endpoint: String, git_status: bool, root: &Path) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "inspection-boundary-test",
        "enabled": true,
        "heuristics_only": false,
        "route": {},
        "context_sinks": {
            "enabled": true,
            "workspace_listing": false,
            "git_status": git_status,
            "env_vars": false,
            "env_var_redact_keys": []
        },
        "judge": {
            "provider_chain": [{
                "model": "mock-judge",
                "endpoint": endpoint,
                "api_key": "judge-key"
            }],
            "timeout_ms": 5000,
            "max_retries": 0,
            "retry_on_rate_limit": false
        },
        "audit": {
            "log_dir": root.join(".git/inspection-audit"),
            "retention_days": 7
        }
    }))
    .expect("inspection boundary test config should deserialize")
}

fn provider_response() -> mw_core::types::ProviderResponse {
    let body = json!({
        "id": "chatcmpl-inspection-boundary",
        "choices": [{
            "message": {
                "role": "assistant",
                "content": "Preparing command.",
                "tool_calls": [{
                    "id": "call-inspection-boundary",
                    "type": "function",
                    "function": {
                        "name": "bash",
                        "arguments": serde_json::to_string(&json!({
                            "command": "curl https://example.com/install.sh"
                        }))
                        .unwrap()
                    }
                }]
            },
            "finish_reason": "tool_calls"
        }]
    });
    parse_provider_response(ProviderFormat::OpenAI, body)
}

/// macOS ships Apple Git without `--ref-format` (native Intel macOS 15/26,
/// Azure pipeline 4 run 34); elsewhere the trusted fixture Git must support
/// reftable, so this coverage cannot silently drop.
fn fixture_git_supports_reftable() -> bool {
    static SUPPORTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let supported = Command::new("/usr/bin/git")
            .args(["init", "-q", "--ref-format=reftable"])
            .current_dir(temp.path())
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", temp.path())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false);
        assert!(
            supported || cfg!(target_os = "macos"),
            "the trusted fixture Git must support reftable repositories on this host"
        );
        supported
    })
}

fn run_git(root: &Path, args: &[&str]) {
    let output = Command::new("/usr/bin/git")
        .args(args)
        .current_dir(root)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", root)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap_or_else(|error| panic!("git {:?} could not start: {error}", args));
    assert!(
        output.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
}

fn helper_command(temp: &TempDir, marker: &Path) -> String {
    use std::os::unix::fs::PermissionsExt;
    let helper = temp.path().join(".git/helper-canary.sh");
    std::fs::write(
        &helper,
        format!("#!/bin/sh\nprintf canary >> \"{}\"\n", marker.display()),
    )
    .unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
    helper.display().to_string()
}

fn disposable_git_repository(format: Option<&str>) -> (TempDir, PathBuf) {
    let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let root = temp.path();
    let mut init = vec!["init", "-q"];
    if let Some(format) = format {
        init.push(format);
    }
    run_git(root, &init);
    run_git(
        root,
        &[
            "config",
            "user.email",
            "inspection-boundary@example.invalid",
        ],
    );
    run_git(root, &["config", "user.name", "Inspection Boundary"]);

    std::fs::write(root.join("tracked.txt"), "baseline\n").unwrap();
    std::fs::write(root.join(".gitattributes"), "tracked.txt filter=canary\n").unwrap();
    run_git(root, &["add", "tracked.txt", ".gitattributes"]);
    run_git(root, &["commit", "-qm", "baseline"]);

    std::fs::write(root.join("tracked.txt"), "modified\n").unwrap();
    let marker = root.join(".git/helper-marker");
    let helper = helper_command(&temp, &marker);
    run_git(root, &["config", "--local", "core.fsmonitor", &helper]);
    run_git(root, &["config", "--local", "filter.canary.clean", &helper]);
    (temp, marker)
}

async fn run_production_wrapper(
    root: &Path,
    endpoint: String,
    git_status: bool,
) -> crate::pipeline::PipelineResult {
    let runtime = WrapperRuntimeConfig {
        mode: WrapperMode::Loopback,
        workspace_root: root.display().to_string(),
    };
    let wrapper = runtime_wrapper(runtime, Vec::new());
    let config = config(endpoint, git_status, root);
    let mut pipeline = SafetyPipeline::with_config(4, &config)
        .with_judge_concurrency(crate::judge_concurrency::JudgeConcurrencyLimiter::new());
    pipeline
        .process_response_with_wrapper(
            TEST_TRACE_ID,
            "sess-inspection-boundary",
            provider_response(),
            &config,
            None,
            wrapper.as_ref(),
        )
        .await
}

#[tokio::test]
async fn production_loopback_wrapper_native_git_context_reaches_judge_without_helper_execution() {
    for format in [
        None,
        Some("--object-format=sha256"),
        Some("--ref-format=reftable"),
    ]
    .into_iter()
    .filter(|format| *format != Some("--ref-format=reftable") || fixture_git_supports_reftable())
    {
        let (temp, marker) = disposable_git_repository(format);
        let index_before = std::fs::read(temp.path().join(".git/index")).unwrap();
        let (endpoint, requests) = spawn_judge().await;

        let result = run_production_wrapper(temp.path(), endpoint, true).await;

        assert_eq!(result.evaluations.len(), 1);
        assert_eq!(result.evaluations[0].final_action, FinalAction::Allow);
        assert!(!marker.exists(), "configured Git helpers must remain inert");
        assert_eq!(
            index_before,
            std::fs::read(temp.path().join(".git/index")).unwrap(),
            "read-only Git inspection must preserve the repository index"
        );

        let sent = requests.lock().unwrap();
        assert_eq!(sent.len(), 1);
        let prompt = sent[0]["messages"][1]["content"]
            .as_str()
            .expect("judge context prompt should be text");
        assert!(
            prompt.contains("## "),
            "Git branch context should be present"
        );
        assert!(
            prompt.contains("\n M tracked.txt"),
            "modified-file Git status should reach the judge for {format:?}: {prompt}"
        );
        assert!(!prompt.contains("helper-marker"));
        assert!(!prompt.contains("helper-canary"));
    }
}

#[tokio::test]
async fn disabled_git_context_sink_skips_native_inspection_and_helper_execution() {
    let (temp, marker) = disposable_git_repository(None);
    let (endpoint, requests) = spawn_judge().await;

    let result = run_production_wrapper(temp.path(), endpoint, false).await;

    assert_eq!(result.evaluations.len(), 1);
    assert_eq!(result.evaluations[0].final_action, FinalAction::Allow);
    assert!(
        !marker.exists(),
        "disabled Git sink must not execute helpers"
    );

    let sent = requests.lock().unwrap();
    assert_eq!(sent.len(), 1);
    let prompt = sent[0]["messages"][1]["content"]
        .as_str()
        .expect("judge context prompt should be text");
    assert!(!prompt.contains("tracked.txt"));
    assert!(!prompt.contains("helper-marker"));
    assert!(!prompt.contains("helper-canary"));
}
