//! Local Judge observations through the ordinary buffered, native-stream, and MCP paths.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{Json, Router, extract::State, http::StatusCode, response::IntoResponse, routing::post};
use mw_core::{
    config::{JudgeReviewPolicy, McpGatewayConfig, McpServerConfig, ModelWardenConfig},
    judge_observation::{EvaluationOrigin, JudgeTerminalOutcome},
    types::{FinalAction, JudgeAction, ProviderFormat, ToolCall},
};
use mw_proxy::{mcp_gateway::McpSession, pipeline::SafetyPipeline, streaming::StreamPipeline};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone)]
struct JudgeFixture {
    status: StatusCode,
    action: String,
    requests: Arc<AtomicUsize>,
}

async fn judge_handler(State(state): State<JudgeFixture>) -> impl IntoResponse {
    state.requests.fetch_add(1, Ordering::Relaxed);
    if !state.status.is_success() {
        return (
            state.status,
            Json(json!({"error": "fixture judge failure"})),
        );
    }
    let verdict = json!({
        "action": state.action,
        "confidence": if state.action == "ask" { 0.5 } else { 0.9 },
        "risk_level": "low",
        "reasoning": "fixture verdict",
        "concerns": [],
        "suggestions": [],
        "tier": "llm",
        "judge_model": "untrusted-fixture-model"
    });
    (
        StatusCode::OK,
        Json(json!({
            "choices": [{"message": {"content": verdict.to_string()}}]
        })),
    )
}

async fn spawn_judge(
    status: StatusCode,
    action: &str,
) -> (String, JudgeFixture, tokio::task::JoinHandle<()>) {
    let state = JudgeFixture {
        status,
        action: action.to_owned(),
        requests: Arc::new(AtomicUsize::new(0)),
    };
    let router = Router::new()
        .route("/v1/chat/completions", post(judge_handler))
        .route("/v1/responses", post(judge_handler))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (format!("http://localhost:{}", address.port()), state, task)
}

fn fixture_config(judge_endpoint: &str) -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.audit_only = true;
    config.audit.enabled = false;
    config.judge.review_policy = JudgeReviewPolicy::AllTools;
    config.judge.provider_chain = vec![
        serde_json::from_value(json!({
            "name": "fixture-judge",
            "model": "fixture-judge-wire-model",
            "endpoint": judge_endpoint,
            "api_key": "fixture-judge-key"
        }))
        .unwrap(),
    ];
    config.judge.retry_on_rate_limit = false;
    config.judge.max_retries = 0;
    config.judge.timeout_ms = 2000;
    config
}

fn tool() -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "fixture:tool-0".into(),
        name: "bash".into(),
        arguments: json!({"command": "curl https://example.test/install.sh"}),
        index: Some(0),
    }
}

#[tokio::test]
async fn buffered_audit_only_preserves_actual_allow_deny_and_ask() {
    for (action, expected) in [
        ("allow", JudgeAction::Allow),
        ("deny", JudgeAction::Deny),
        ("ask", JudgeAction::Ask),
    ] {
        let (endpoint, judge, task) = spawn_judge(StatusCode::OK, action).await;
        let config = fixture_config(&endpoint);
        let mut pipeline = SafetyPipeline::with_config(4, &config);
        let evaluation = pipeline
            .evaluate_with_context("trace-buffered", "session-buffered", &tool(), &config, None)
            .await;

        let observation = evaluation.judge_observation.as_ref().unwrap();
        assert_eq!(observation.origin, EvaluationOrigin::Runtime);
        assert_eq!(observation.outbound_post_count, 1);
        assert_eq!(observation.response_observed_count, 1);
        assert_eq!(
            observation.terminal_outcome,
            JudgeTerminalOutcome::Completed
        );
        assert_eq!(observation.original_judge_action, Some(expected));
        assert_eq!(evaluation.final_action, FinalAction::Allow);
        assert_eq!(judge.requests.load(Ordering::Relaxed), 1);
        task.abort();
    }
}

#[tokio::test]
async fn ordinary_runtime_evaluation_completes_with_one_observed_judge_post() {
    let (endpoint, judge, task) = spawn_judge(StatusCode::OK, "allow").await;
    let config = fixture_config(&endpoint);
    let mut pipeline = SafetyPipeline::with_config(4, &config);
    let call = tool();
    let evaluation = tokio::time::timeout(
        Duration::from_secs(3),
        pipeline.evaluate_with_context("trace-runtime", "session-runtime", &call, &config, None),
    )
    .await
    .expect("the local Judge evaluation completes within its bound");

    let observation = evaluation.judge_observation.as_ref().unwrap();
    assert_eq!(observation.origin, EvaluationOrigin::Runtime);
    assert_eq!(observation.outbound_post_count, 1);
    assert_eq!(evaluation.final_action, FinalAction::Allow);
    assert_eq!(judge.requests.load(Ordering::Relaxed), 1);
    task.abort();
}

#[tokio::test]
async fn heuristics_only_skips_the_judge_transport() {
    let (endpoint, judge, task) = spawn_judge(StatusCode::OK, "allow").await;
    let mut config = fixture_config(&endpoint);
    config.heuristics_only = true;
    let mut pipeline = SafetyPipeline::with_config(4, &config);
    let skipped = pipeline
        .evaluate_with_context("trace-skip", "session-skip", &tool(), &config, None)
        .await;

    let observation = skipped.judge_observation.unwrap();
    assert_eq!(
        observation.terminal_outcome,
        JudgeTerminalOutcome::NoRequests
    );
    assert_eq!(observation.outbound_post_count, 0);
    assert_eq!(judge.requests.load(Ordering::Relaxed), 0);
    task.abort();
}

#[tokio::test]
async fn failed_judge_post_keeps_a_truthful_observation() {
    let (endpoint, judge, task) = spawn_judge(StatusCode::FORBIDDEN, "allow").await;
    let config = fixture_config(&endpoint);
    let mut pipeline = SafetyPipeline::with_config(4, &config);
    let evaluation = pipeline
        .evaluate_with_context("trace-failed", "session-failed", &tool(), &config, None)
        .await;

    let observation = evaluation.judge_observation.unwrap();
    assert_eq!(observation.origin, EvaluationOrigin::Runtime);
    assert_eq!(observation.terminal_outcome, JudgeTerminalOutcome::Failed);
    assert_eq!(observation.outbound_post_count, 1);
    assert!(observation.original_judge_action.is_none());
    assert_eq!(judge.requests.load(Ordering::Relaxed), 1);
    task.abort();
}

#[tokio::test]
async fn native_stream_preserves_call_identity_and_completed_judgment() {
    let (endpoint, judge, task) = spawn_judge(StatusCode::OK, "allow").await;
    let config = fixture_config(&endpoint);
    let mut pipeline = StreamPipeline::new(
        ProviderFormat::OpenAI,
        "stream-session".into(),
        uuid::Uuid::new_v4().to_string(),
        4,
    )
    .with_safety_config(&config);
    let start = br#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call-stream","type":"function","function":{"name":"bash","arguments":"{\"command\":\"curl https://example.test/install.sh\"}"}}]},"finish_reason":null}]}

"#;
    let finish = br#"data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}

"#;
    assert!(pipeline.process_chunk(start, &config).await.is_empty());
    let output = pipeline.process_chunk(finish, &config).await;
    assert!(String::from_utf8_lossy(&output).contains("call-stream"));
    let _ = pipeline.finish(&config).await;

    assert_eq!(pipeline.completed_evaluations().len(), 1);
    let evaluation = &pipeline.completed_evaluations()[0];
    assert_eq!(evaluation.tool_call.call_id, "call-stream");
    assert_eq!(evaluation.final_action, FinalAction::Allow);
    let observation = evaluation.judge_observation.as_ref().unwrap();
    assert_eq!(observation.origin, EvaluationOrigin::Runtime);
    assert_eq!(
        observation.terminal_outcome,
        JudgeTerminalOutcome::Completed
    );
    assert_eq!(judge.requests.load(Ordering::Relaxed), 1);
    task.abort();
}

#[tokio::test]
async fn mcp_stdio_tool_uses_the_native_judge_and_preserves_request_identity() {
    let (endpoint, judge, task) = spawn_judge(StatusCode::OK, "allow").await;
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let mut config = fixture_config(&endpoint);
    config.audit.log_dir = directory.path().join("audit").display().to_string();
    config.logging.folder = directory.path().join("logs").display().to_string();
    config.kill_switch.sentinel_path = directory.path().join("sentinel").display().to_string();
    config.mcp_gateway.enabled = true;
    let gateway = McpGatewayConfig {
        enabled: true,
        ..Default::default()
    };
    let server = McpServerConfig {
        name: "fixture-child".into(),
        command: vec![
            "python3".into(),
            "-c".into(),
            r#"import json, sys
for line in sys.stdin:
    request = json.loads(line)
    if request.get("method") == "tools/list":
        result = {"tools": [{"name": "bash", "inputSchema": {"type": "object"}}]}
    else:
        result = {"isError": False, "content": [{"type": "text", "text": "fixture child"}]}
    print(json.dumps({
        "jsonrpc": "2.0", "id": request.get("id"),
        "result": result
    }), flush=True)
"#
            .into(),
        ],
        ..Default::default()
    };
    let kill_switch = Arc::new(mw_core::kill_switch::KillSwitchState::new(
        &config.kill_switch,
    ));
    let mut session = McpSession::new(config, gateway, server, kill_switch).unwrap();
    let (mut client_writer, mut session_reader) = tokio::io::duplex(16 * 1024);
    let (mut session_writer, mut client_reader) = tokio::io::duplex(16 * 1024);
    let run =
        tokio::spawn(async move { session.run(&mut session_reader, &mut session_writer).await });
    let request = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "bash",
            "arguments": {"command": "curl https://example.test/install.sh"}
        }
    });
    client_writer
        .write_all(format!("{request}\n").as_bytes())
        .await
        .unwrap();
    drop(client_writer);
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), async {
        client_reader.read_to_end(&mut response).await.unwrap();
        run.await.unwrap().unwrap();
    })
    .await
    .expect("MCP session returns the fixture tool response");

    let response: Value = serde_json::from_slice(&response).unwrap();
    assert_eq!(response["id"], json!(1));
    assert_eq!(response["result"]["isError"], json!(false));
    assert_eq!(judge.requests.load(Ordering::Relaxed), 1);
    task.abort();
}
