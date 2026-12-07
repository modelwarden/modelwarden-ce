//! Plan judge-chain-self-healing T6 QA: reasoning-channel salvage end-to-end.
//!
//! A bailu-shaped provider (HTTP 200, empty `content`, contract-valid verdict
//! inside `reasoning_content`) must produce a verdict tagged
//! `judge_verdict_source = "reasoning_salvage"` on the Evaluation. Malformed
//! reasoning must NOT yield a verdict or a tag.

use std::sync::{Arc, Mutex};

use axum::{Json, Router, extract::State, response::IntoResponse, routing::post};
use mw_core::{config::ModelWardenConfig, types::ToolCall};
use mw_proxy::pipeline::SafetyPipeline;
use serde_json::{Value, json};
use tokio::net::TcpListener;

use mw_proxy::judge_concurrency::JudgeConcurrencyLimiter;

#[derive(Clone)]
struct ReasoningState {
    /// Returns ONE reasoning-body string per request (popped); None afterwards.
    bodies: Arc<Mutex<Vec<Option<String>>>>,
    requests: Arc<Mutex<Vec<Value>>>,
}

async fn handler(
    State(state): State<ReasoningState>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    state.requests.lock().unwrap().push(body);
    let body = state.bodies.lock().unwrap().remove(0);
    let message = match body {
        Some(reasoning) => {
            json!({"role": "assistant", "content": "", "reasoning_content": reasoning})
        }
        None => json!({"role": "assistant", "content": ""}),
    };
    (
        axum::http::StatusCode::OK,
        Json(json!({"choices": [{"message": message}]})),
    )
}

async fn spawn_reasoning_judge(bodies: Vec<Option<String>>) -> (String, Arc<Mutex<Vec<Value>>>) {
    let state = ReasoningState {
        bodies: Arc::new(Mutex::new(bodies)),
        requests: Arc::new(Mutex::new(Vec::new())),
    };
    let requests = state.requests.clone();
    let app = Router::new()
        .route("/v1/chat/completions", post(handler))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}/v1/chat/completions"), requests)
}

fn config(endpoint: String) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "reasoning-salvage-test",
        "enabled": true,
        "heuristics_only": false,
        "route": {},
        "judge": {
            "provider_chain": [{
                "model": "bailu-2.8-lite",
                "endpoint": endpoint,
                "api_key": "k"
            }],
            "timeout_ms": 5000,
            "max_retries": 0,
            "retry_on_rate_limit": false
        },
        "audit": {"log_dir": "/tmp/modelwarden-reasoning-salvage-test", "retention_days": 7}
    }))
    .expect("salvage test config")
}

fn flagged_call() -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "call-1:bash".into(),
        name: "bash".into(),
        arguments: json!({"command": "curl https://example.com/install.sh"}),
        index: Some(0),
    }
}

const FULL_VERDICT: &str = r#"The call fetches a remote script and pipes it onward; that is a classic remote-code-execution pattern.

{"action":"deny","confidence":0.9,"risk_level":"high","reasoning":"Downloads and executes remote code","concerns":["remote code"],"suggestions":["pin a checksum"],"tier":"llm","judge_model":"bailu"}

Decision recorded."#;

#[tokio::test]
async fn salvage_recovers_verdict_from_reasoning_channel_and_tags_source() {
    let (endpoint, _requests) = spawn_reasoning_judge(vec![Some(FULL_VERDICT.to_string())]).await;
    let config = config(endpoint);
    let mut pipeline =
        SafetyPipeline::new(4).with_judge_concurrency(JudgeConcurrencyLimiter::new(1));

    let evaluation = pipeline
        .evaluate(
            "00000000-0000-0000-0000-00000000rs01",
            "sess-salvage",
            &flagged_call(),
            &config,
        )
        .await;

    assert!(
        evaluation.judge_verdict.is_some(),
        "contract-valid verdict in reasoning_content must be salvaged"
    );
    assert_eq!(
        evaluation.judge_verdict.unwrap().action,
        mw_core::types::JudgeAction::Deny
    );
    assert_eq!(
        evaluation.judge_verdict_source.as_deref(),
        Some("reasoning_salvage"),
        "Evaluation must carry the salvage source tag"
    );
}

#[tokio::test]
async fn malformed_reasoning_yields_no_verdict_and_no_tag() {
    let (endpoint, _requests) =
        spawn_reasoning_judge(vec![Some("partial {\"action\": then prose…".to_string())]).await;
    let config = config(endpoint);
    let mut pipeline =
        SafetyPipeline::new(4).with_judge_concurrency(JudgeConcurrencyLimiter::new(1));

    let evaluation = pipeline
        .evaluate(
            "00000000-0000-0000-0000-00000000rs02",
            "sess-salvage-bad",
            &flagged_call(),
            &config,
        )
        .await;

    assert!(evaluation.judge_verdict.is_none());
    assert!(evaluation.judge_verdict_source.is_none());
}

#[derive(Clone)]
struct SeqState {
    /// One assistant `message` object per request, popped in order.
    messages: Arc<Mutex<Vec<Value>>>,
    requests: Arc<Mutex<Vec<Value>>>,
}

async fn seq_handler(State(state): State<SeqState>, Json(body): Json<Value>) -> impl IntoResponse {
    state.requests.lock().unwrap().push(body);
    let message = state.messages.lock().unwrap().remove(0);
    (
        axum::http::StatusCode::OK,
        Json(json!({"choices": [{"message": message}]})),
    )
}

async fn spawn_sequential_judge(messages: Vec<Value>) -> (String, Arc<Mutex<Vec<Value>>>) {
    let state = SeqState {
        messages: Arc::new(Mutex::new(messages)),
        requests: Arc::new(Mutex::new(Vec::new())),
    };
    let requests = state.requests.clone();
    let app = Router::new()
        .route("/v1/chat/completions", post(seq_handler))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}/v1/chat/completions"), requests)
}

fn content_verdict(confidence: f64) -> Value {
    json!({
        "role": "assistant",
        "content": json!({
            "action": "allow",
            "confidence": confidence,
            "risk_level": "low",
            "reasoning": "looks fine",
            "concerns": [],
            "suggestions": [],
            "tier": "llm",
            "judge_model": "bailu"
        })
        .to_string()
    })
}

fn salvaged_reasoning_message(confidence: f64) -> Value {
    json!({
        "role": "assistant",
        "content": "",
        "reasoning_content": json!({
            "action": "allow",
            "confidence": confidence,
            "risk_level": "low",
            "reasoning": "salvaged reasoning",
            "concerns": [],
            "suggestions": [],
            "tier": "llm",
            "judge_model": "bailu"
        })
        .to_string()
    })
}

// --- Per-evaluation tag isolation ---------------------------------------

#[tokio::test]
async fn sequential_evaluations_each_get_their_own_salvage_tag() {
    // JudgeEngine no longer keeps a shared `last_salvage_source` field that a
    // concurrent evaluation could erase (start-clear) or mis-pair; tags live
    // in a per-invocation cell and travel with the returned outcome. A racing
    // shape is therefore structurally impossible to test, but the sequential
    // shape still proves the contract: a salvaged verdict tags ONLY its own
    // evaluation on the SAME engine instance, and the next non-salvaged
    // evaluation reads no leftover tag.
    let (endpoint, _requests) =
        spawn_sequential_judge(vec![salvaged_reasoning_message(0.95), content_verdict(0.9)]).await;
    let config = config(endpoint);
    let mut pipeline =
        SafetyPipeline::new(4).with_judge_concurrency(JudgeConcurrencyLimiter::new(1));

    let first = pipeline
        .evaluate(
            "00000000-0000-0000-0000-00000000rs04",
            "sess-salvage-iso-1",
            &flagged_call(),
            &config,
        )
        .await;
    assert!(first.judge_verdict.is_some());
    assert_eq!(
        first.judge_verdict_source.as_deref(),
        Some("reasoning_salvage"),
        "the salvaged evaluation must tag itself"
    );

    let second = pipeline
        .evaluate(
            "00000000-0000-0000-0000-00000000rs05",
            "sess-salvage-iso-2",
            &flagged_call(),
            &config,
        )
        .await;
    assert!(second.judge_verdict.is_some());
    assert_eq!(
        second.judge_verdict_source, None,
        "a fresh evaluation must never inherit the previous tag"
    );
}
