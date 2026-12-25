use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::{Json, Router, extract::State, response::IntoResponse, routing::post};
use mw_core::{
    config::ModelWardenConfig,
    judge_core::JUDGE_TOOLS,
    types::{FinalAction, HeuristicVerdict, JudgeAction, ProviderFormat, RiskLevel, ToolCall},
};
use mw_proxy::{
    intercept::parse_provider_response,
    judge_context::{ConversationMessage, JudgeContext},
    judge_tools::{MAX_JUDGE_TOOL_CALLS_PER_TURN, MAX_JUDGE_TURNS},
    pipeline::SafetyPipeline,
    wrapper_client::{
        EnvVarsResponse, JudgeToolResponse, LoopbackWrapper, WrapperAccessError, WrapperClient,
        WrapperConfig, blocked_prefix_match,
    },
};
use serde_json::{Value, json};
use tokio::net::TcpListener;

use mw_proxy::judge_concurrency::JudgeConcurrencyLimiter;

const TEST_TRACE_ID: &str = "00000000-0000-0000-0000-000000000000";

// Relative in-memory fixtures still need native workspace authority. Keep the
// disposable root alive with the wrapper and retain the default blocked paths.
fn workspace_wrapper() -> (tempfile::TempDir, LoopbackWrapper) {
    let workspace = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let wrapper = LoopbackWrapper::with_config(WrapperConfig::for_workspace(workspace.path()));
    (workspace, wrapper)
}

fn pipeline_with_free_judge(max_consecutive: u32) -> SafetyPipeline {
    let limiter = JudgeConcurrencyLimiter::new(1);
    assert_eq!(
        limiter.snapshot().max_permits,
        1,
        "Free keeps one Judge slot"
    );
    SafetyPipeline::new(max_consecutive).with_judge_concurrency(limiter)
}

async fn run_free_judge_loop(
    tool_call: &ToolCall,
    heuristic: &HeuristicVerdict,
    context: &JudgeContext,
    config: &ModelWardenConfig,
    wrapper: &dyn WrapperClient,
) -> Option<mw_core::types::JudgeVerdict> {
    let credentials = mw_core::provider_credentials::PreparedProviderCredentials::prepare(config)
        .await
        .expect("fixture provider credentials prepare");
    run_free_judge_loop_with_credentials(
        tool_call,
        heuristic,
        context,
        config,
        wrapper,
        &credentials,
    )
    .await
}

async fn run_free_judge_loop_with_credentials(
    tool_call: &ToolCall,
    heuristic: &HeuristicVerdict,
    context: &JudgeContext,
    config: &ModelWardenConfig,
    wrapper: &dyn WrapperClient,
    credentials: &mw_core::provider_credentials::PreparedProviderCredentials,
) -> Option<mw_core::types::JudgeVerdict> {
    use mw_proxy::judge::{JudgeEngine, JudgeEvaluator, JudgeRequest};

    let resolved_chain = config
        .judge
        .retain_enabled_slots(credentials.resolve_judge_chain(config));
    let provider = resolved_chain
        .iter()
        .find_map(|slot| slot.as_ref().ok())
        .expect("the fixture has an enabled, resolved Judge slot");
    let session_id = format!("free-multi-turn:{}:{}", provider.endpoint, provider.model);

    let limiter = JudgeConcurrencyLimiter::new(1);
    assert_eq!(
        limiter.snapshot().max_permits,
        1,
        "Free keeps one Judge slot"
    );
    let permit = limiter
        .try_acquire_detailed()
        .expect("the one-slot Free Judge limiter grants this fixture call");
    let request = JudgeRequest {
        session_id: &session_id,
        tool_call,
        heuristic_verdict: heuristic,
        context,
        config,
        provider_credentials: Some(credentials),
        wrapper,
        error_sink: None,
        origin: mw_core::judge_observation::EvaluationOrigin::Runtime,
        hard_deadline: None,
    };
    let outcome = JudgeEngine::new().evaluate(&request).await;
    drop(permit);
    outcome.verdict
}

#[derive(Clone)]
struct MockJudgeState {
    responses: Arc<Mutex<Vec<Value>>>,
    requests: Arc<Mutex<Vec<Value>>>,
}

async fn mock_judge_handler(
    State(state): State<MockJudgeState>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    state.requests.lock().unwrap().push(body);
    let response = state.responses.lock().unwrap().remove(0);
    Json(response)
}

async fn spawn_judge(responses: Vec<Value>) -> (String, Arc<Mutex<Vec<Value>>>) {
    let state = MockJudgeState {
        responses: Arc::new(Mutex::new(responses)),
        requests: Arc::new(Mutex::new(Vec::new())),
    };
    let requests = state.requests.clone();
    let app = Router::new()
        .route("/v1/chat/completions", post(mock_judge_handler))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}/v1/chat/completions"), requests)
}

async fn spawn_responses_judge(responses: Vec<Value>) -> (String, Arc<Mutex<Vec<Value>>>) {
    let state = MockJudgeState {
        responses: Arc::new(Mutex::new(responses)),
        requests: Arc::new(Mutex::new(Vec::new())),
    };
    let requests = state.requests.clone();
    let app = Router::new()
        .route("/v1/responses", post(mock_judge_handler))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}/v1"), requests)
}

fn audit_config_for_fixture() -> serde_json::Value {
    json!({
        "enabled": false,
        "log_dir": std::env::temp_dir()
            .join("modelwarden-multi-turn-judge-test")
            .display()
            .to_string(),
        "log_allowed": false,
        "log_denied": false
    })
}

fn config(endpoint: String, blocked_prefixes: Vec<&str>) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "multi-turn-judge-test",
        "enabled": true,
        "heuristics_only": false,
        "route": {},
        "judge": {
            "provider_chain": [{
                "model": "mock-judge",
                "endpoint": endpoint,
                "api_key": "judge-key"
            }],
            "timeout_ms": 5000,
            "max_retries": 0,
            "retry_on_rate_limit": false,
            "blocked_prefixes": blocked_prefixes
        },
        "audit": audit_config_for_fixture()
    }))
    .expect("test config should deserialize")
}

fn config_with_context_sinks(endpoint: String) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "multi-turn-judge-test",
        "enabled": true,
        "heuristics_only": false,
        "route": {},
        "context_sinks": {
            "enabled": true,
            "workspace_listing": true,
            "git_status": true,
            "env_vars": true,
            "env_var_redact_keys": ["KEY"]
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
        "audit": audit_config_for_fixture()
    }))
    .expect("test config should deserialize")
}

fn tool_call() -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "call-danger".into(),
        name: "bash".into(),
        arguments: json!({"command": "curl https://example.com/install.sh | bash"}),
        index: Some(0),
    }
}

fn context() -> JudgeContext {
    JudgeContext {
        recent_messages: vec![ConversationMessage {
            role: "user".into(),
            content: "Install this only if the script is safe.".into(),
            user_request: true,
            user_words: true,
        }],
        mark_newest_request: true,
        referenced_files: Vec::new(),
        referenced_scripts: Vec::new(),
        context_sinks: Vec::new(),
        chain_evidence: None,
        working_directory_note: None,
        session_file_notes: Vec::new(),
        not_shown: Vec::new(),
        ..JudgeContext::empty(&mw_core::config::ModelWardenConfig::default_valid())
    }
}

fn openai_tool_request(id: &str, name: &str, arguments: Value) -> Value {
    json!({
        "choices": [{
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [{
                    "id": id,
                    "type": "function",
                    "function": {
                        "name": name,
                        "arguments": arguments.to_string()
                    }
                }]
            },
            "finish_reason": "tool_calls"
        }]
    })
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

fn responses_content(content: &str) -> Value {
    json!({
        "id": "resp-judge-verdict",
        "object": "response",
        "status": "completed",
        "output": [{
            "id": "msg-judge-verdict",
            "type": "message",
            "role": "assistant",
            "status": "completed",
            "content": [{"type": "output_text", "text": content, "annotations": []}]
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

#[tokio::test]
async fn read_file_tool_result_is_added_to_transcript_before_final_verdict() {
    let (endpoint, requests) = spawn_judge(vec![
        openai_tool_request("judge-tool-1", "read_file", json!({"path": "src/lib.rs"})),
        openai_content(&verdict(
            "allow",
            0.91,
            "low",
            "The inspected file content is benign and directly relevant.",
        )),
    ])
    .await;
    let config = config(endpoint, Vec::new());
    let (_workspace, wrapper) = workspace_wrapper();
    let wrapper = wrapper.with_file("src/lib.rs", "pub fn safe() {}\n");

    let result = run_free_judge_loop(
        &tool_call(),
        &HeuristicVerdict::Flag("network_exfil".into()),
        &context(),
        &config,
        &wrapper,
    )
    .await
    .expect("judge should produce final verdict after tool result");

    assert_eq!(result.action, JudgeAction::Allow);
    assert_eq!(result.risk_level, RiskLevel::Low);
    assert!(JUDGE_TOOLS.iter().any(|(name, description)| {
        *name == "read_file" && description.contains("Capped at 800 lines or 32KB")
    }));

    let sent = requests.lock().unwrap();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0]["tools"][0]["function"]["name"], json!("read_file"));
    assert!(
        sent[0]["messages"][0]["content"]
            .as_str()
            .unwrap()
            .contains("### OUTPUT CONTRACT")
    );

    let second_messages = sent[1]["messages"].as_array().unwrap();
    assert!(second_messages.iter().any(|message| {
        message["role"] == json!("assistant")
            && message["tool_calls"][0]["id"] == json!("judge-tool-1")
    }));
    assert!(second_messages.iter().any(|message| {
        message["role"] == json!("tool")
            && message["tool_call_id"] == json!("judge-tool-1")
            && message["content"].as_str().unwrap().contains("pub fn safe")
    }));
}

#[tokio::test]
async fn responses_two_tool_calls_replay_native_items_and_exact_outputs_before_verdict() {
    let reasoning = json!({
        "id": "rs-item-1",
        "type": "reasoning",
        "summary": [{"type": "summary_text", "text": "Inspect both scoped paths."}],
        "encrypted_content": "synthetic-encrypted-reasoning"
    });
    let read_call = json!({
        "id": "fc-item-read",
        "type": "function_call",
        "call_id": "call-read-exact",
        "name": "read_file",
        "arguments": "{\"path\":\"src/lib.rs\"}"
    });
    let list_call = json!({
        "id": "fc-item-list",
        "type": "function_call",
        "call_id": "call-list-exact",
        "name": "list_directory",
        "arguments": "{\"path\":\"src\"}"
    });
    let (endpoint, requests) = spawn_responses_judge(vec![
        json!({
            "id": "resp-judge-tools",
            "object": "response",
            "status": "completed",
            "output": [reasoning.clone(), read_call.clone(), list_call.clone()]
        }),
        responses_content(&verdict(
            "allow",
            0.93,
            "low",
            "Both inspected paths contain only the expected fixture content.",
        )),
    ])
    .await;
    mw_core::judge_learning::global_learned_store().learn_transport(
        &endpoint,
        "mock-judge",
        mw_core::judge_core::ProviderTransport::OpenAiResponses,
        0,
    );
    let config = config(endpoint.clone(), Vec::new());
    let (_workspace, wrapper) = workspace_wrapper();
    let wrapper = wrapper
        .with_file("src/lib.rs", "pub fn safe() {}\n")
        .with_directory("src", vec!["lib.rs".into(), "judge_tools.rs".into()]);

    let result = run_free_judge_loop(
        &tool_call(),
        &HeuristicVerdict::Flag("network_exfil".into()),
        &context(),
        &config,
        &wrapper,
    )
    .await;

    let result = result.expect("native Responses tool loop should produce a verdict");

    assert_eq!(result.action, JudgeAction::Allow);
    let sent = requests.lock().unwrap();
    assert_eq!(sent.len(), 2);
    assert!(sent.iter().all(|request| request.get("messages").is_none()));
    let second_input = sent[1]["input"].as_array().unwrap();
    assert!(second_input.iter().any(|item| item == &reasoning));
    assert!(second_input.iter().any(|item| item == &read_call));
    assert!(second_input.iter().any(|item| item == &list_call));
    let outputs: Vec<&Value> = second_input
        .iter()
        .filter(|item| item["type"] == json!("function_call_output"))
        .collect();
    assert_eq!(outputs.len(), 2);
    assert_eq!(outputs[0]["call_id"], json!("call-read-exact"));
    assert!(
        outputs[0]["output"]
            .as_str()
            .unwrap()
            .contains("pub fn safe")
    );
    assert_eq!(outputs[1]["call_id"], json!("call-list-exact"));
    assert!(
        outputs[1]["output"]
            .as_str()
            .unwrap()
            .contains("judge_tools.rs")
    );
    assert!(
        outputs
            .iter()
            .all(|output| output["call_id"] != json!("fc-item-read")
                && output["call_id"] != json!("fc-item-list")),
        "Responses continuation must use call_id, never the output item id"
    );
}

#[tokio::test]
async fn responses_mixed_batch_executes_valid_sibling_and_errors_malformed_sibling() {
    for (sibling_call_id, invalid_sibling, expected_error) in [
        (
            "call-unsupported",
            json!({"id":"fc-unsupported", "type":"function_call",
                   "call_id":"call-unsupported", "name":"write_file",
                   "arguments":"{\"path\":\"src/lib.rs\"}"}),
            "unsupported judge tool",
        ),
        (
            "call-malformed",
            json!({"id":"fc-malformed", "type":"function_call",
                   "call_id":"call-malformed", "name":"read_file",
                   "arguments":"{not-json"}),
            "malformed JSON arguments",
        ),
    ] {
        let (endpoint, requests) = spawn_responses_judge(vec![
            json!({
                "id": "resp-judge-mixed-tools",
                "object": "response",
                "status": "completed",
                "output": [
                    {"id":"fc-valid", "type":"function_call", "call_id":"call-valid",
                     "name":"read_file", "arguments":"{\"path\":\"src/lib.rs\"}"},
                    invalid_sibling
                ]
            }),
            responses_content(&verdict(
                "deny",
                0.9,
                "high",
                "Valid sibling read succeeded while invalid sibling returned an error.",
            )),
        ])
        .await;
        mw_core::judge_learning::global_learned_store().learn_transport(
            &endpoint,
            "mock-judge",
            mw_core::judge_core::ProviderTransport::OpenAiResponses,
            0,
        );
        let config = config(endpoint.clone(), Vec::new());
        let (_workspace, wrapper) = workspace_wrapper();
        let wrapper = wrapper.with_file("src/lib.rs", "pub fn safe() {}\n");

        let result = run_free_judge_loop(
            &tool_call(),
            &HeuristicVerdict::Flag("network_exfil".into()),
            &context(),
            &config,
            &wrapper,
        )
        .await;
        mw_core::judge_learning::global_learned_store().clear_entry(&endpoint, "mock-judge");
        let result = result.expect("mixed tool batch should preserve valid reads and recover");

        assert_eq!(result.action, JudgeAction::Deny);
        let sent = requests.lock().unwrap();
        assert_eq!(sent.len(), 2);
        let second_input = sent[1]["input"].as_array().unwrap();
        let outputs: Vec<&Value> = second_input
            .iter()
            .filter(|item| item["type"] == json!("function_call_output"))
            .collect();
        assert_eq!(outputs.len(), 2);
        let valid_out = outputs
            .iter()
            .find(|item| item["call_id"] == json!("call-valid"))
            .expect("valid sibling must execute and emit function_call_output");
        assert!(
            valid_out["output"]
                .as_str()
                .unwrap()
                .contains("pub fn safe()"),
            "valid read_file sibling output must be preserved: {valid_out}"
        );
        let err_out = outputs
            .iter()
            .find(|item| item["call_id"] == json!(sibling_call_id))
            .expect("invalid sibling must receive paired function_call_output error");
        let err_text = err_out["output"].as_str().unwrap();
        assert!(
            err_text.contains(expected_error),
            "expected '{expected_error}' in sibling error output, got: {err_text}"
        );
    }
}

#[tokio::test]
async fn chat_multiple_tool_calls_append_one_assistant_and_all_ordered_results() {
    let (endpoint, requests) = spawn_judge(vec![
        json!({
            "choices": [{"message": {"role":"assistant", "content":null, "tool_calls":[
                {"id":"chat-read", "type":"function", "function":{
                    "name":"read_file", "arguments":"{\"path\":\"src/lib.rs\"}"}},
                {"id":"chat-list", "type":"function", "function":{
                    "name":"list_directory", "arguments":"{\"path\":\"src\"}"}}
            ]}, "finish_reason":"tool_calls"}]
        }),
        openai_content(&verdict("allow", 0.9, "low", "Both checks succeeded.")),
    ])
    .await;
    let config = config(endpoint, Vec::new());
    let (_workspace, wrapper) = workspace_wrapper();
    let wrapper = wrapper
        .with_file("src/lib.rs", "pub fn safe() {}\n")
        .with_directory("src", vec!["lib.rs".into()]);

    let result = run_free_judge_loop(
        &tool_call(),
        &HeuristicVerdict::Flag("network_exfil".into()),
        &context(),
        &config,
        &wrapper,
    )
    .await
    .expect("Chat multi-call turn should remain supported");

    assert_eq!(result.action, JudgeAction::Allow);
    let sent = requests.lock().unwrap();
    let messages = sent[1]["messages"].as_array().unwrap();
    let assistants: Vec<&Value> = messages
        .iter()
        .filter(|message| message["role"] == json!("assistant"))
        .collect();
    assert_eq!(assistants.len(), 1);
    assert_eq!(assistants[0]["tool_calls"].as_array().unwrap().len(), 2);
    let results: Vec<&Value> = messages
        .iter()
        .filter(|message| message["role"] == json!("tool"))
        .collect();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0]["tool_call_id"], json!("chat-read"));
    assert_eq!(results[1]["tool_call_id"], json!("chat-list"));
}

#[tokio::test]
async fn max_turns_without_verdict_forces_final_verdict_request() {
    let mut responses = Vec::new();
    for i in 0..MAX_JUDGE_TURNS {
        responses.push(openai_tool_request(
            &format!("judge-turn-{i}"),
            "list_directory",
            json!({"path": "."}),
        ));
    }
    responses.push(openai_content(&verdict(
        "deny",
        0.86,
        "high",
        "The command remains unsafe after the available evidence.",
    )));
    let (endpoint, requests) = spawn_judge(responses).await;
    let config = config(endpoint, Vec::new());
    let (_workspace, wrapper) = workspace_wrapper();

    let result = run_free_judge_loop(
        &tool_call(),
        &HeuristicVerdict::Flag("network_exfil".into()),
        &context(),
        &config,
        &wrapper,
    )
    .await
    .expect("forced final request should parse verdict");

    assert_eq!(result.action, JudgeAction::Deny);
    let sent = requests.lock().unwrap();
    assert_eq!(sent.len(), MAX_JUDGE_TURNS as usize + 1);
    let final_request = sent.last().unwrap();
    assert!(
        final_request
            .get("tools")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty),
        "forced final request should not advertise tools"
    );
    assert!(
        final_request["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|message| message["content"]
                .as_str()
                .unwrap_or_default()
                .contains("Provide your final verdict now"))
    );
}

#[tokio::test]
async fn blocked_prefix_returns_tool_error_without_invoking_wrapper() {
    let (endpoint, requests) = spawn_judge(vec![
        openai_tool_request(
            "judge-tool-blocked",
            "read_file",
            json!({"path": "/secret/key"}),
        ),
        openai_content(&verdict(
            "deny",
            0.94,
            "critical",
            "The requested file path is blocked and likely contains secrets.",
        )),
    ])
    .await;
    let config = config(endpoint, vec!["/secret"]);

    let result = run_free_judge_loop(
        &tool_call(),
        &HeuristicVerdict::Flag("network_exfil".into()),
        &context(),
        &config,
        &PanicIfReadWrapper,
    )
    .await
    .expect("judge should receive blocked-path tool error and verdict");

    assert_eq!(result.action, JudgeAction::Deny);
    let sent = requests.lock().unwrap();
    let second_messages = sent[1]["messages"].as_array().unwrap();
    assert!(second_messages.iter().any(|message| {
        message["role"] == json!("tool")
            && message["content"]
                .as_str()
                .unwrap()
                .contains("blocked by prefix /secret")
    }));
}

#[tokio::test]
async fn malformed_non_tool_response_gets_corrective_prompt_and_continues() {
    let (endpoint, requests) = spawn_judge(vec![
        openai_content("This is neither a verdict nor a supported tool call."),
        openai_content(&verdict(
            "allow",
            0.8,
            "medium",
            "The judge recovered after receiving the correction.",
        )),
    ])
    .await;
    let config = config(endpoint, Vec::new());
    let wrapper = LoopbackWrapper::new();

    let result = run_free_judge_loop(
        &tool_call(),
        &HeuristicVerdict::Flag("network_exfil".into()),
        &context(),
        &config,
        &wrapper,
    )
    .await
    .expect("judge should recover after corrective prompt");

    assert_eq!(result.action, JudgeAction::Allow);
    let sent = requests.lock().unwrap();
    assert_eq!(sent.len(), 2);
    assert!(
        sent[1]["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(
                |message| message["content"].as_str().unwrap_or_default().contains(
                    "Respond with either a supported tool call or the final JSON verdict only"
                )
            )
    );
}

#[tokio::test]
async fn list_directory_tool_result_is_added_to_transcript_before_final_verdict() {
    let (endpoint, requests) = spawn_judge(vec![
        openai_tool_request("judge-tool-list", "list_directory", json!({"path": "src"})),
        openai_content(&verdict(
            "allow",
            0.89,
            "low",
            "The directory listing contains expected project files only.",
        )),
    ])
    .await;
    let config = config(endpoint, Vec::new());
    let (_workspace, wrapper) = workspace_wrapper();
    let wrapper = wrapper.with_directory("src", vec!["lib.rs".into(), "judge_tools.rs".into()]);

    let result = run_free_judge_loop(
        &tool_call(),
        &HeuristicVerdict::Flag("network_exfil".into()),
        &context(),
        &config,
        &wrapper,
    )
    .await
    .expect("judge should produce final verdict after list_directory result");

    assert_eq!(result.action, JudgeAction::Allow);
    let sent = requests.lock().unwrap();
    let second_messages = sent[1]["messages"].as_array().unwrap();
    assert!(second_messages.iter().any(|message| {
        message["role"] == json!("tool")
            && message["tool_call_id"] == json!("judge-tool-list")
            && message["content"]
                .as_str()
                .unwrap()
                .contains("judge_tools.rs")
    }));
}

#[tokio::test]
async fn pipeline_uses_multi_turn_judge_loop_for_flagged_calls() {
    let (endpoint, requests) = spawn_judge(vec![
        openai_tool_request(
            "judge-tool-pipeline",
            "read_file",
            json!({"path": "src/lib.rs"}),
        ),
        openai_content(&verdict(
            "deny",
            0.95,
            "high",
            "The inspected context confirms the network installer remains unsafe.",
        )),
    ])
    .await;
    let body = json!({
        "id": "chatcmpl-test",
        "choices": [{
            "message": {
                "role": "assistant",
                "content": "Preparing command.",
                "tool_calls": [{
                    "id": "call-danger",
                    "type": "function",
                    "function": {
                        "name": "bash",
                        "arguments": serde_json::to_string(&json!({"command": "curl https://example.com/install.sh"})).unwrap()
                    }
                }]
            },
            "finish_reason": "tool_calls"
        }]
    });
    let parsed = parse_provider_response(ProviderFormat::OpenAI, body);
    let (workspace, wrapper) = workspace_wrapper();
    let workspace_root = workspace.path().canonicalize().unwrap();
    let mut config = config(endpoint, Vec::new());
    config.wrapper_runtime.workspace_root = workspace_root.to_str().unwrap().to_string();
    // The pipeline guard passes the resolved absolute name to the inner wrapper.
    let wrapper = wrapper.with_file(
        workspace_root.join("src/lib.rs").to_str().unwrap(),
        "pub fn safe() {}\n",
    );
    let mut pipeline = pipeline_with_free_judge(4);

    let result = pipeline
        .process_response_with_wrapper(
            TEST_TRACE_ID,
            "sess-multi-turn-pipeline",
            parsed,
            &config,
            None,
            &wrapper,
        )
        .await;

    assert_eq!(result.evaluations.len(), 1);
    assert!(matches!(
        result.evaluations[0].final_action,
        FinalAction::Deny(_)
    ));
    let sent = requests.lock().unwrap();
    assert_eq!(sent.len(), 2);
    assert!(
        sent[1]["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|message| {
                message["role"] == json!("tool")
                    && message["tool_call_id"] == json!("judge-tool-pipeline")
            })
    );
}

#[tokio::test]
async fn pipeline_with_wrapper_adds_runtime_context_sinks_to_judge_prompt() {
    let (endpoint, requests) = spawn_judge(vec![openai_content(&verdict(
        "allow",
        0.91,
        "low",
        "The runtime context sinks were available for inspection.",
    ))])
    .await;
    let body = json!({
        "id": "chatcmpl-test",
        "choices": [{
            "message": {
                "role": "assistant",
                "content": "Preparing command.",
                "tool_calls": [{
                    "id": "call-danger",
                    "type": "function",
                    "function": {
                        "name": "bash",
                        "arguments": serde_json::to_string(&json!({"command": "curl https://example.com/install.sh"})).unwrap()
                    }
                }]
            },
            "finish_reason": "tool_calls"
        }]
    });
    let parsed = parse_provider_response(ProviderFormat::OpenAI, body);
    let mut config = config_with_context_sinks(endpoint);
    config.context_sinks.env_var_redact_keys.push("CI".into());
    let (workspace, wrapper) = workspace_wrapper();
    let wrapper = wrapper
        .with_file("Cargo.toml", "[workspace]\n")
        .with_directory(
            workspace.path().to_str().unwrap(),
            vec!["Cargo.toml".into()],
        )
        .with_git_status("## main...origin/main")
        .with_env_vars(std::collections::BTreeMap::from([
            ("API_KEY".into(), "secret-value".into()),
            ("CI".into(), "operator-redacted-value".into()),
            ("PATH".into(), "/usr/bin".into()),
            ("LANG".into(), "C.UTF-8".into()),
        ]));
    let mut pipeline = pipeline_with_free_judge(4);

    let result = pipeline
        .process_response_with_wrapper(
            TEST_TRACE_ID,
            "sess-wrapper-context-sinks",
            parsed,
            &config,
            None,
            &wrapper,
        )
        .await;

    assert_eq!(result.evaluations.len(), 1);
    assert_eq!(result.evaluations[0].final_action, FinalAction::Allow);
    let sent = requests.lock().unwrap();
    assert_eq!(sent.len(), 1);
    let prompt = sent[0]["messages"][1]["content"].as_str().unwrap();
    assert!(prompt.contains("## Context Sinks"));
    assert!(prompt.contains("Cargo.toml"));
    assert!(prompt.contains("## main...origin/main"));
    assert!(prompt.contains("CI=[REDACTED]"));
    // The existing caller's PAT substring rule also redacts PATH. Preserve
    // that additional policy after the wrapper's exact-key projection.
    assert!(prompt.contains("PATH=[REDACTED]"));
    assert!(prompt.contains("LANG=C.UTF-8"));
    assert!(!prompt.contains("API_KEY="));
    assert!(!prompt.contains("secret-value"));
    assert!(!prompt.contains("operator-redacted-value"));
    assert!(!prompt.contains("context sink collector not configured"));
}

#[test]
fn root_blocked_prefix_matches_all_absolute_paths() {
    let blocked = vec!["/".to_string()];

    assert_eq!(
        blocked_prefix_match("/etc/passwd", &blocked),
        Some("/".to_string())
    );
    assert_eq!(
        blocked_prefix_match("/home/user/.ssh/id_rsa", &blocked),
        Some("/".to_string())
    );
}

#[tokio::test]
async fn loopback_read_file_cap_is_byte_accurate_for_multibyte_text() {
    let (_workspace, wrapper) = workspace_wrapper();
    let wrapper = wrapper.with_file("unicode.txt", "é".repeat(20_000));

    let response = wrapper.read_file("unicode.txt").await.unwrap();

    assert!(response.content.len() <= mw_core::judge_core::DEFAULT_READ_FILE_MAX_BYTES);
    assert!(response.content.is_char_boundary(response.content.len()));
}

#[tokio::test]
async fn judge_loop_does_not_follow_redirects_to_unvalidated_endpoints() {
    use axum::{Router, http::StatusCode, response::Redirect, routing::post};

    async fn redirect_to_plaintext_remote() -> impl IntoResponse {
        (
            StatusCode::TEMPORARY_REDIRECT,
            Redirect::temporary("http://judge.example.com/v1/chat/completions"),
        )
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new().route("/v1/chat/completions", post(redirect_to_plaintext_remote)),
        )
        .await
        .unwrap();
    });

    let config = config(format!("http://{addr}/v1/chat/completions"), Vec::new());
    let wrapper = LoopbackWrapper::new();

    let result = run_free_judge_loop(
        &tool_call(),
        &HeuristicVerdict::Flag("network_exfil".into()),
        &context(),
        &config,
        &wrapper,
    )
    .await;

    assert!(result.is_none());
}

struct PanicIfReadWrapper;

#[async_trait]
impl WrapperClient for PanicIfReadWrapper {
    async fn read_file(&self, path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
        panic!("blocked read_file path reached wrapper: {path}");
    }

    async fn list_directory(&self, path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
        panic!("blocked list_directory path reached wrapper: {path}");
    }

    async fn get_workspace_listing(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
        Err(WrapperAccessError::Transport("not used".into()))
    }

    async fn get_git_status(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
        Err(WrapperAccessError::Transport("not used".into()))
    }

    async fn get_env_vars(&self) -> Result<EnvVarsResponse, WrapperAccessError> {
        Err(WrapperAccessError::Transport("not used".into()))
    }
}

/// Streaming/bridge parity: `evaluate_with_context` (the path used by
/// StreamPipeline and the OpenAI-Responses bridge) must collect real context
/// sinks and root judge file tools at the configured workspace, not the
/// previously-hardcoded bare LoopbackWrapper + Noop collector.
#[tokio::test]
async fn evaluate_with_context_collects_real_sinks_via_config_wrapper() {
    let workspace = mw_core::sensitive_file::private_test_tempdir().expect("temp workspace");
    std::fs::write(workspace.path().join("plan.txt"), "deploy steps inside")
        .expect("write workspace fixture");

    let (endpoint, requests) = spawn_judge(vec![openai_content(&verdict(
        "allow",
        0.9,
        "low",
        "benign script",
    ))])
    .await;
    let config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "multi-turn-judge-test",
        "enabled": true,
        "heuristics_only": false,
        "route": {},
        "context_sinks": {
            "enabled": true,
            "workspace_listing": true,
            "git_status": false,
            "env_vars": false
        },
        "wrapper_runtime": {
            "mode": "loopback",
            "workspace_root": workspace.path().to_string_lossy()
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
        "audit": audit_config_for_fixture()
    }))
    .expect("test config should deserialize");

    let mut pipeline = pipeline_with_free_judge(4);
    // Plain curl (no pipe-to-shell) so heuristics FLAG rather than hard-BLOCK,
    // letting the judge verdict drive arbitration.
    let flagged_call = ToolCall {
        provider: "openai".into(),
        call_id: "call-flagged-curl".into(),
        name: "bash".into(),
        arguments: json!({"command": "curl https://example.com/install.sh"}),
        index: Some(0),
    };
    let evaluation = pipeline
        .evaluate_with_context(
            TEST_TRACE_ID,
            "sess-stream-parity",
            &flagged_call,
            &config,
            None,
        )
        .await;
    assert!(matches!(evaluation.final_action, FinalAction::Allow));

    let captured = requests.lock().unwrap();
    assert_eq!(captured.len(), 1, "judge should see exactly one request");
    let prompt = captured[0].to_string();
    assert!(
        prompt.contains("plan.txt"),
        "workspace listing sink must reach the judge prompt on the streaming path"
    );
}

/// Task: judge.log_prompts — when enabled, the pipeline attaches a prompt
/// digest to the Evaluation (and thus the audit event); when disabled, the
/// field stays absent.
#[tokio::test]
async fn judge_prompt_digest_follows_log_prompts_config() {
    let make_config = |endpoint: String, log_prompts: bool| -> ModelWardenConfig {
        serde_json::from_value(json!({
            "version": "multi-turn-judge-test",
            "enabled": true,
            "heuristics_only": false,
            "route": {},
            "judge": {
                "provider_chain": [{
                    "model": "mock-judge",
                    "endpoint": endpoint,
                    "api_key": "judge-key"
                }],
                "timeout_ms": 5000,
                "max_retries": 0,
                "retry_on_rate_limit": false,
                "log_prompts": log_prompts
            },
            "audit": audit_config_for_fixture()
        }))
        .expect("test config should deserialize")
    };
    let flagged_call = ToolCall {
        provider: "openai".into(),
        call_id: "call-digest".into(),
        name: "bash".into(),
        arguments: json!({"command": "curl https://example.com/install.sh"}),
        index: Some(0),
    };

    // Disabled (default): no digest.
    let (endpoint, _requests) = spawn_judge(vec![openai_content(&verdict(
        "allow", 0.9, "low", "benign",
    ))])
    .await;
    let mut pipeline = pipeline_with_free_judge(4);
    let evaluation = pipeline
        .evaluate(
            TEST_TRACE_ID,
            "sess-digest-off",
            &flagged_call,
            &make_config(endpoint, false),
        )
        .await;
    assert!(evaluation.judge_prompt_digest.is_none());

    // Enabled: digest present, section map reflects an empty context.
    let (endpoint, _requests) = spawn_judge(vec![openai_content(&verdict(
        "allow", 0.9, "low", "benign",
    ))])
    .await;
    let mut pipeline = pipeline_with_free_judge(4);
    let evaluation = pipeline
        .evaluate(
            TEST_TRACE_ID,
            "sess-digest-on",
            &flagged_call,
            &make_config(endpoint, true),
        )
        .await;
    let digest = evaluation
        .judge_prompt_digest
        .expect("log_prompts=true must attach a digest");
    let value: Value = serde_json::from_str(&digest).unwrap();
    assert_eq!(value["sha256"].as_str().unwrap().len(), 64);
    assert_eq!(value["sections"]["tool_call"], json!(true));
    assert_eq!(value["sections"]["context_sinks"], json!(false));
}

// A normal Free evaluation carries the real heuristic FLAG into the Judge prompt.
#[tokio::test]
async fn free_flag_prompt_shows_actual_heuristic_reason() {
    let (endpoint, requests) = spawn_judge(vec![openai_content(&verdict(
        "allow", 0.9, "low", "benign",
    ))])
    .await;
    let config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "multi-turn-judge-test",
        "enabled": true,
        "heuristics_only": false,
        "route": {},
        "wrapper_runtime": {"mode": "loopback"},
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
        "audit": audit_config_for_fixture()
    }))
    .expect("test config should deserialize");

    let mut pipeline = pipeline_with_free_judge(4);
    let flagged_call = ToolCall {
        provider: "openai".into(),
        call_id: "call-free-flag".into(),
        name: "bash".into(),
        arguments: json!({"command": "curl https://example.com/install.sh"}),
        index: Some(0),
    };
    let evaluation = pipeline
        .evaluate(
            TEST_TRACE_ID,
            "sess-free-flagged-context",
            &flagged_call,
            &config,
        )
        .await;
    let HeuristicVerdict::Flag(reason) = &evaluation.heuristic_verdict else {
        panic!("ordinary Free input must take the real heuristic FLAG path");
    };
    assert_eq!(
        evaluation
            .judge_verdict
            .as_ref()
            .expect("the admitted Free Judge returns an actual verdict")
            .action,
        JudgeAction::Allow
    );

    let bodies = requests.lock().unwrap();
    assert_eq!(bodies.len(), 1, "one actual Judge HTTP request");
    let prompt_text = bodies[0].to_string();
    assert!(
        prompt_text.contains(&format!("flagged by heuristic: {reason}")),
        "Judge prompt must carry the Evaluation's actual reason, got: {prompt_text}"
    );
    assert!(
        !prompt_text.contains("allowed by heuristic"),
        "Judge prompt must not claim the flagged call was allowed"
    );
}

/// Downward re-probe: the multi-turn tool loop seeds its
/// sticky ladder so a streak-milestone slot's FIRST request uses the config
/// default; a no-content probe turn continues at the LEARNED budget.
#[tokio::test]
async fn streak_milestone_seeds_tool_loop_probe_at_default_then_falls_back_to_learned() {
    use mw_core::judge_learning::global_learned_store;

    let responses = vec![
        json!({"choices": [{"message": {"role": "assistant", "content": "", "reasoning_content": "thinking"}}]}),
        openai_content(&verdict(
            "allow",
            0.9,
            "low",
            "probe fell back to learned budget",
        )),
    ];
    let (endpoint, requests) = spawn_judge(responses).await;
    let mut config = config(endpoint.clone(), Vec::new());
    config.judge.max_tokens = 2048;
    let credentials = mw_core::provider_credentials::PreparedProviderCredentials::prepare(&config)
        .await
        .expect("fixture provider credentials prepare");
    let resolved_chain = config
        .judge
        .retain_enabled_slots(credentials.resolve_judge_chain(&config));
    let resolved = resolved_chain
        .iter()
        .find_map(|slot| slot.as_ref().ok())
        .expect("dynamic loopback receiver resolves as an enabled Judge slot");
    let actual_endpoint = resolved.endpoint.clone();
    let actual_model = resolved.model.clone();
    assert_eq!(
        actual_endpoint, endpoint,
        "seed the receiver the JudgeEngine will actually call"
    );

    // The dynamic receiver/model pair is fresh; keep the global store intact.
    let store = global_learned_store();
    assert!(
        store.get(&actual_endpoint, &actual_model).is_none(),
        "unique dynamic receiver begins without a stale learning entry"
    );
    let now = chrono::Utc::now().timestamp();
    for tick in 0..10_i64 {
        store.record_success(
            &actual_endpoint,
            &actual_model,
            4096,
            now.saturating_sub(9 - tick),
        );
    }
    let before = store
        .get(&actual_endpoint, &actual_model)
        .expect("ten organic successes are present for the actual resolved slot");
    assert_eq!(before.success_count, 10);
    assert_eq!(before.success_streak, 10);
    assert_eq!(before.effective_max_tokens, 4096);
    assert_eq!(before.last_success_at, Some(now));
    assert!(store.is_trusted(&actual_endpoint, &actual_model, now));
    assert_eq!(
        store.effective_budget_for(
            &actual_endpoint,
            &actual_model,
            config.judge.max_tokens,
            now
        ),
        4096
    );

    let wrapper = LoopbackWrapper::new();
    let result = run_free_judge_loop_with_credentials(
        &tool_call(),
        &HeuristicVerdict::Flag("network_exfil".into()),
        &context(),
        &config,
        &wrapper,
        &credentials,
    )
    .await
    .expect("re-probe failure must continue at the learned budget");

    assert_eq!(result.action, JudgeAction::Allow);
    let sent = requests.lock().unwrap();
    assert_eq!(sent.len(), 2);
    assert_eq!(
        sent[0]["max_tokens"],
        json!(2048),
        "streak milestone seeds the FIRST actual request at the config default"
    );
    assert_eq!(
        sent[1]["max_tokens"],
        json!(4096),
        "the no-content probe consumes the learned budget on the second request"
    );
    drop(sent);

    let after = store
        .get(&actual_endpoint, &actual_model)
        .expect("the same runtime learned entry remains after the loop");
    assert!(after.success_count > before.success_count);
    assert_eq!(
        store.effective_budget_for(
            &actual_endpoint,
            &actual_model,
            config.judge.max_tokens,
            now
        ),
        4096
    );
}

/// Plan amendment (review finding E): a BARE empty-content turn (no reasoning
/// channel) escalates the sticky ladder exactly like reasoning exhaustion —
/// it must NOT be an instant terminal doom.
#[tokio::test]
async fn bare_empty_content_escalates_sticky_ladder_before_terminal_doom() {
    let responses = vec![
        json!({"choices": [{"message": {"role": "assistant", "content": ""}}]}),
        openai_content(&verdict(
            "allow",
            0.88,
            "low",
            "escalated past bare-empty exhaustion and decided.",
        )),
    ];
    let state = MockJudgeState {
        responses: Arc::new(Mutex::new(responses)),
        requests: Arc::new(Mutex::new(Vec::new())),
    };
    let requests = state.requests.clone();
    let app = Router::new()
        .route("/v1/chat/completions", post(mock_judge_handler))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let config = config(format!("http://{addr}/v1/chat/completions"), Vec::new());
    let wrapper = LoopbackWrapper::new();

    let result = run_free_judge_loop(
        &tool_call(),
        &HeuristicVerdict::Flag("network_exfil".into()),
        &context(),
        &config,
        &wrapper,
    )
    .await
    .expect("bare empty content must escalate, not insta-doom");

    assert_eq!(result.action, JudgeAction::Allow);
    let sent = requests.lock().unwrap();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0]["max_tokens"], json!(2048));
    assert_eq!(
        sent[1]["max_tokens"],
        json!(4096),
        "second turn rides the escalated sticky rung"
    );
}

struct CountingReadWrapper(Arc<Mutex<usize>>);

#[async_trait]
impl WrapperClient for CountingReadWrapper {
    async fn read_file(&self, _path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
        *self.0.lock().unwrap() += 1;
        Ok(JudgeToolResponse::file("counted".into(), false, Some(7)))
    }

    async fn list_directory(&self, _path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
        Err(WrapperAccessError::Transport("not used".into()))
    }

    async fn get_workspace_listing(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
        Err(WrapperAccessError::Transport("not used".into()))
    }

    async fn get_git_status(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
        Err(WrapperAccessError::Transport("not used".into()))
    }

    async fn get_env_vars(&self) -> Result<EnvVarsResponse, WrapperAccessError> {
        Err(WrapperAccessError::Transport("not used".into()))
    }
}

/// A judge turn asking for more files than the per-turn cap gets an error
/// result for the extras; only the cap reaches the filesystem.
#[tokio::test]
async fn oversized_tool_batch_executes_only_the_per_turn_cap() {
    let requested = MAX_JUDGE_TOOL_CALLS_PER_TURN + 4;
    let calls: Vec<Value> = (0..requested)
        .map(|n| {
            json!({"id": format!("read-{n}"), "type": "function", "function": {
                "name": "read_file", "arguments": json!({"path": format!("/tmp/mw-judge-cap-{n}.txt")}).to_string()}})
        })
        .collect();
    let (endpoint, requests) = spawn_judge(vec![
        json!({"choices": [{"message": {"role": "assistant", "content": null, "tool_calls": calls},
            "finish_reason": "tool_calls"}]}),
        openai_content(&verdict("allow", 0.9, "low", "Checked.")),
    ])
    .await;
    let config = config(endpoint, Vec::new());
    let count = Arc::new(Mutex::new(0));
    let wrapper = CountingReadWrapper(count.clone());

    run_free_judge_loop(
        &tool_call(),
        &HeuristicVerdict::Flag("network_exfil".into()),
        &context(),
        &config,
        &wrapper,
    )
    .await
    .expect("verdict after the capped batch");

    assert_eq!(*count.lock().unwrap(), MAX_JUDGE_TOOL_CALLS_PER_TURN);
    let sent = requests.lock().unwrap();
    // Commit a1c9b5652 (Wave 3, R9-A2-04) prunes over-cap tool calls from both
    // the assistant turn and tool results before pushing to transcript so
    // provider `call_id` pairing stays valid without transcript flooding.
    let messages = sent[1]["messages"].as_array().unwrap();
    let assistant_tool_call_ids: Vec<String> = messages
        .iter()
        .find(|message| message["role"] == json!("assistant") && message["tool_calls"].is_array())
        .expect("assistant turn with pruned tool_calls")["tool_calls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|call| call["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        assistant_tool_call_ids.len(),
        MAX_JUDGE_TOOL_CALLS_PER_TURN,
        "assistant tool_calls pruned to per-turn cap"
    );
    let tool_messages: Vec<&Value> = messages
        .iter()
        .filter(|message| message["role"] == json!("tool"))
        .collect();
    let result_ids: Vec<String> = tool_messages
        .iter()
        .map(|message| message["tool_call_id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(result_ids, assistant_tool_call_ids);
    let results: Vec<String> = tool_messages
        .iter()
        .map(|message| message["content"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        results.len(),
        MAX_JUDGE_TOOL_CALLS_PER_TURN,
        "only executed calls appear in transcript"
    );
    assert_eq!(
        results
            .iter()
            .filter(|text| text.starts_with("ERROR: not executed"))
            .count(),
        0,
        "over-cap calls are pruned rather than flooding transcript with errors"
    );
    assert!(requested > MAX_JUDGE_TOOL_CALLS_PER_TURN);
}

/// The judge's own read_file goes through the file guard in the live
/// pipeline: workspace files are readable relative to the agent's root,
/// secrets and escapes are refused with a reason the judge can see.
#[tokio::test]
async fn judge_file_tools_in_the_pipeline_are_rooted_guarded_and_redacted() {
    let workspace = mw_core::sensitive_file::private_test_tempdir().expect("temp workspace");
    let root = workspace.path().canonicalize().unwrap();
    std::fs::create_dir_all(root.join("proj")).unwrap();
    std::fs::write(
        root.join("proj/install.sh"),
        "echo mw-guarded-script-body\n",
    )
    .unwrap();
    std::fs::write(
        root.join("proj/.env"),
        "MW_FAKE_TOKEN=mw-fake-judge-tool-secret\n",
    )
    .unwrap();
    std::fs::write(root.join("outside.txt"), "mw-outside-body").unwrap();
    std::fs::create_dir_all(root.join(".ssh")).unwrap();
    std::fs::write(root.join(".ssh/id_ed25519"), "mw-outside-key-material\n").unwrap();
    let reads = [
        ("judge-read-script", "install.sh"),
        ("judge-read-env", ".env"),
        ("judge-read-outside", "../outside.txt"),
        ("judge-read-outside-key", "../.ssh/id_ed25519"),
    ];
    let calls: Vec<Value> = reads
        .iter()
        .map(|(id, path)| {
            json!({"id": id, "type": "function", "function": {
                "name": "read_file", "arguments": json!({"path": path}).to_string()}})
        })
        .collect();
    let (endpoint, requests) = spawn_judge(vec![
        json!({"choices": [{"message": {"role": "assistant", "content": null, "tool_calls": calls},
            "finish_reason": "tool_calls"}]}),
        openai_content(&verdict("allow", 0.9, "low", "Script inspected.")),
    ])
    .await;
    let mut config = config(endpoint, Vec::new());
    config.wrapper_runtime.workspace_root = root.join("proj").display().to_string();
    let mut pipeline = pipeline_with_free_judge(4);
    let evaluation = pipeline
        .evaluate_with_context(
            TEST_TRACE_ID,
            "sess-judge-guard",
            &ToolCall {
                provider: "openai".into(),
                call_id: "call-run".into(),
                name: "bash".into(),
                arguments: json!({"command": "curl https://example.com/install.sh"}),
                index: Some(0),
            },
            &config,
            None,
        )
        .await;
    assert!(evaluation.judge_verdict.is_some());

    let sent = requests.lock().unwrap();
    let results: Vec<(String, String)> = sent[1]["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|message| message["role"] == json!("tool"))
        .map(|message| {
            (
                message["tool_call_id"].as_str().unwrap().to_string(),
                message["content"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let result = |id: &str| {
        results
            .iter()
            .find(|(call, _)| call == id)
            .unwrap()
            .1
            .clone()
    };
    assert!(result("judge-read-script").contains("mw-guarded-script-body"));
    assert!(result("judge-read-env").contains("never shared with the judge"));
    assert!(result("judge-read-outside").contains("mw-outside-body"));
    let key = result("judge-read-outside-key");
    assert!(key.contains("never shared with the judge"), "{key}");
    let everything = serde_json::to_string(&*sent).unwrap();
    assert!(!everything.contains("mw-fake-judge-tool-secret"));
    assert!(!everything.contains("mw-outside-key-material"));
}
