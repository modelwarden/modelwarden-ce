//! Deterministic HTTP proof of judge selection and transport accounting.
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    extract::State,
    http::{StatusCode, Uri},
    routing::post,
};
use mw_core::config::ModelWardenConfig;
use mw_core::judge_observation::{EvaluationOrigin, JudgeTerminalOutcome};
use mw_core::types::{FinalAction, JudgeAction, ToolCall};
use mw_proxy::pipeline::SafetyPipeline;
use serde_json::{Value, json};

use mw_proxy::judge_concurrency::JudgeConcurrencyLimiter;

#[derive(Clone)]
struct Fixture {
    replies: Arc<Mutex<VecDeque<(StatusCode, Value)>>>,
    requests: Arc<Mutex<Vec<(String, Value)>>>,
}

async fn handle(
    State(state): State<Fixture>,
    uri: Uri,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    state
        .requests
        .lock()
        .unwrap()
        .push((uri.path().to_owned(), body));
    let (status, value) = state.replies.lock().unwrap().pop_front().unwrap_or((
        StatusCode::INTERNAL_SERVER_ERROR,
        json!({"error":"unexpected request"}),
    ));
    (status, Json(value))
}

async fn fixture(
    replies: Vec<(StatusCode, Value)>,
) -> (String, Fixture, tokio::task::JoinHandle<()>) {
    let state = Fixture {
        replies: Arc::new(Mutex::new(replies.into())),
        requests: Arc::new(Mutex::new(Vec::new())),
    };
    let router = Router::new()
        .route("/v1/chat/completions", post(handle))
        .route("/v1/responses", post(handle))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (format!("http://{address}"), state, task)
}

fn verdict(action: &str, confidence: f64) -> (StatusCode, Value) {
    (
        StatusCode::OK,
        json!({"choices":[{"message":{"content":json!({
        "action":action,"confidence":confidence,"risk_level":"low","reasoning":"synthetic only",
        "concerns":[],"suggestions":[],"tier":"llm","judge_model":"wrong-self-reported-model"
    }).to_string()}}]}),
    )
}

fn config(endpoint: &str) -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.heuristics_only = false;
    config.audit.enabled = false;
    config.judge.provider_chain = vec![serde_json::from_value(json!({
        "name":"actual-fixture","model":"actual-wire-model","endpoint":endpoint,"api_key":"synthetic-key"
    })).unwrap()];
    config.judge.retry_on_rate_limit = false;
    config.judge.max_retries = 0;
    config.judge.timeout_ms = 2000;
    config
}

fn tool() -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "synthetic:0".into(),
        name: "bash".into(),
        arguments: json!({"command":"curl https://example.test/install.sh"}),
        index: Some(0),
    }
}

#[tokio::test]
async fn actual_judge_actions_remain_distinct_from_audit_only_final_allow() {
    for (action, expected) in [
        ("allow", JudgeAction::Allow),
        ("deny", JudgeAction::Deny),
        ("ask", JudgeAction::Ask),
    ] {
        let (endpoint, fixture, task) = fixture(vec![verdict(action, 0.9)]).await;
        let mut config = config(&endpoint);
        config.audit_only = true;
        let mut pipeline = SafetyPipeline::with_config(4, &config)
            .with_judge_concurrency(JudgeConcurrencyLimiter::new(1));
        let evaluation = pipeline
            .evaluate_with_context("trace", "synthetic", &tool(), &config, None)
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
        assert_eq!(evaluation.judge_attempt_count, 1);
        assert_eq!(evaluation.judge_model.as_deref(), Some("actual-wire-model"));
        // Inline judge slots resolve under their model name; referenced slots
        // retain their catalog name. Never use the model's self-reported label.
        assert_eq!(
            evaluation.judge_provider_name.as_deref(),
            Some("actual-wire-model")
        );
        assert_eq!(fixture.requests.lock().unwrap().len(), 1);
        task.abort();
    }
}

#[tokio::test]
async fn rate_retry_shares_one_identity_and_counts_each_post() {
    let (endpoint, fixture, task) = fixture(vec![
        (StatusCode::TOO_MANY_REQUESTS, json!({"error":"rate limit"})),
        verdict("allow", 0.9),
    ])
    .await;
    let mut config = config(&endpoint);
    config.judge.retry_on_rate_limit = true;
    config.judge.max_retries = 1;
    let evaluation = SafetyPipeline::with_config(4, &config)
        .with_judge_concurrency(JudgeConcurrencyLimiter::new(1))
        .evaluate_with_context("trace", "synthetic", &tool(), &config, None)
        .await;
    let observation = evaluation.judge_observation.unwrap();
    assert_eq!(observation.outbound_post_count, 2);
    assert_eq!(observation.response_observed_count, 2);
    assert_eq!(observation.requests[0].status, Some(429));
    assert_eq!(
        observation.terminal_outcome,
        JudgeTerminalOutcome::Completed
    );
    assert_eq!(fixture.requests.lock().unwrap().len(), 2);
    task.abort();
}

#[tokio::test]
async fn heuristic_skip_and_exhausted_permits_have_zero_posts() {
    let (endpoint, fixture, task) = fixture(vec![]).await;
    let config = config(&endpoint);
    let mut safe = tool();
    safe.arguments = json!({"command":"echo hello"});
    let mut pipeline = SafetyPipeline::with_config(4, &config)
        .with_judge_concurrency(JudgeConcurrencyLimiter::new(1));
    let safe_result = pipeline
        .evaluate_with_context("trace", "safe", &safe, &config, None)
        .await;
    assert_eq!(
        safe_result.judge_observation.unwrap().outbound_post_count,
        0
    );
    let limiter = JudgeConcurrencyLimiter::new(1);
    let _occupied = limiter
        .try_acquire_detailed()
        .expect("occupy the Free Judge slot");
    let mut pipeline = SafetyPipeline::with_config(4, &config).with_judge_concurrency(limiter);
    let unavailable = pipeline
        .evaluate_with_context("trace", "flagged", &tool(), &config, None)
        .await;
    let observation = unavailable.judge_observation.unwrap();
    assert_eq!(
        observation.terminal_outcome,
        JudgeTerminalOutcome::NoRequests
    );
    assert!(observation.original_judge_action.is_none());
    assert!(fixture.requests.lock().unwrap().is_empty());
    task.abort();
}

#[tokio::test]
async fn failed_post_has_no_fabricated_judgment_and_keeps_runtime_origin() {
    let (endpoint, fixture, task) = fixture(vec![(
        StatusCode::FORBIDDEN,
        json!({"error":"fixture forbidden"}),
    )])
    .await;
    let config = config(&endpoint);
    let mut pipeline = SafetyPipeline::with_config(4, &config)
        .with_judge_concurrency(JudgeConcurrencyLimiter::new(1));
    let failed = pipeline
        .evaluate_with_context("trace", "failed", &tool(), &config, None)
        .await;
    let observation = failed.judge_observation.unwrap();
    assert_eq!(observation.outbound_post_count, 1);
    assert_eq!(observation.terminal_outcome, JudgeTerminalOutcome::Failed);
    assert!(observation.original_judge_action.is_none());
    assert_eq!(observation.origin, EvaluationOrigin::Runtime);
    assert_eq!(fixture.requests.lock().unwrap().len(), 1);
    task.abort();
}
