//! End-to-end regression for cooldown-aware chain failover (plan
//! `judge-chain-self-healing` T11, review finding A).
//!
//! Proves through the public `call_judge` entrypoint against mock judge
//! servers that:
//! 1. after two terminal dooms a slot emits ZERO further requests while other
//!    chain slots exist, and
//! 2. when EVERY slot is cooled every slot is attempted anyway, in order, so
//!    `on_error` semantics are preserved and a recovered provider answers.

use std::sync::{Arc, Mutex};

use axum::{Json, Router, extract::State, http::StatusCode, response::IntoResponse, routing::post};
use mw_core::{
    config::ModelWardenConfig,
    types::{HeuristicVerdict, ToolCall},
};
use serde_json::{Value, json};
use tokio::net::TcpListener;

use mw_proxy::judge_client::call_judge;

#[derive(Clone)]
struct StaticState {
    status: StatusCode,
    body: Value,
    requests: Arc<Mutex<Vec<Value>>>,
}

async fn static_handler(
    State(state): State<StaticState>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    state.requests.lock().unwrap().push(body);
    (state.status, Json(state.body.clone()))
}

/// Spawn a mock judge server with a FIXED response; returns the chat-completions
/// endpoint URL and a handle of received requests.
async fn spawn_static(status: StatusCode, body: Value) -> (String, Arc<Mutex<Vec<Value>>>) {
    let state = StaticState {
        status,
        body,
        requests: Arc::new(Mutex::new(Vec::new())),
    };
    let requests = state.requests.clone();
    let app = Router::new()
        .route("/v1/chat/completions", post(static_handler))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}/v1/chat/completions"), requests)
}

fn config_with_chain(endpoints: &[String]) -> ModelWardenConfig {
    let providers: Vec<Value> = endpoints
        .iter()
        .map(|endpoint| {
            json!({
                "model": "mock-judge",
                "endpoint": endpoint,
                "api_key": "judge-key"
            })
        })
        .collect();
    serde_json::from_value(json!({
        "version": "judge-cooldown-failover-test",
        "enabled": true,
        "heuristics_only": false,
        "route": {},
        "judge": {
            "provider_chain": providers,
            "timeout_ms": 5000,
            "max_retries": 0,
            "retry_on_rate_limit": false
        },
        "audit": {"log_dir": "/tmp/modelwarden-cooldown-failover-test", "retention_days": 7}
    }))
    .unwrap()
}

fn tool_call() -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "call-1".into(),
        name: "bash".into(),
        arguments: json!({"command": "curl https://example.com/install.sh"}),
        index: Some(0),
    }
}

fn heuristic() -> HeuristicVerdict {
    HeuristicVerdict::Flag("network_exfil".into())
}

fn verdict_body(action: &str) -> Value {
    json!({
        "choices": [{
            "message": {"role": "assistant", "content": json!({
                "action": action,
                "confidence": 0.9,
                "risk_level": "low",
                "reasoning": "mock",
                "concerns": [],
                "suggestions": [],
                "tier": "llm",
                "judge_model": "mock-judge"
            }).to_string()}
        }]
    })
}

#[tokio::test]
async fn cooled_slot_emits_zero_requests_while_chain_has_liveness() {
    let (dead_url, dead_requests) =
        spawn_static(StatusCode::BAD_GATEWAY, json!({"error": "boom"})).await;
    let (live_url, live_requests) = spawn_static(StatusCode::OK, verdict_body("allow")).await;
    let config = config_with_chain(&[dead_url, live_url]);

    // Evaluation #1 and #2 each doom slot 1 once (threshold is two consecutive).
    assert!(
        call_judge(&tool_call(), &heuristic(), &context_stub(), &config)
            .await
            .is_some()
    );
    assert_eq!(dead_requests.lock().unwrap().len(), 1);

    assert!(
        call_judge(&tool_call(), &heuristic(), &context_stub(), &config)
            .await
            .is_some()
    );
    assert_eq!(dead_requests.lock().unwrap().len(), 2);

    // Slot 1 crossed the doom threshold → cooling. The next evaluation must
    // emit ZERO requests to it while slot 2 serves the verdict.
    let verdict = call_judge(&tool_call(), &heuristic(), &context_stub(), &config)
        .await
        .expect("live slot must serve while the cooled slot is skipped");
    assert_eq!(verdict.action, mw_core::types::JudgeAction::Allow);
    assert_eq!(
        dead_requests.lock().unwrap().len(),
        2,
        "cooled slot must not receive any request"
    );
    assert_eq!(live_requests.lock().unwrap().len(), 3);
}

#[derive(Clone)]
struct SwitchState {
    answer: Arc<Mutex<(StatusCode, Value)>>,
    requests: Arc<Mutex<Vec<Value>>>,
}

async fn switch_handler(
    State(state): State<SwitchState>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    state.requests.lock().unwrap().push(body);
    let (status, body) = state.answer.lock().unwrap().clone();
    (status, Json(body))
}

/// A mock judge server whose answer the test can change, as a provider that
/// comes back after an outage.
type Answer = Arc<Mutex<(StatusCode, Value)>>;

async fn spawn_switchable(
    status: StatusCode,
    body: Value,
) -> (String, Answer, Arc<Mutex<Vec<Value>>>) {
    let state = SwitchState {
        answer: Arc::new(Mutex::new((status, body))),
        requests: Arc::new(Mutex::new(Vec::new())),
    };
    let (answer, requests) = (state.answer.clone(), state.requests.clone());
    let app = Router::new()
        .route("/v1/chat/completions", post(switch_handler))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (
        format!("http://{addr}/v1/chat/completions"),
        answer,
        requests,
    )
}

/// A network outage fails every provider at once, so every slot cools
/// (2026-10-26: a 4-minute DNS failure cooled all five for 15 minutes and,
/// with only the first slot still tried, failed every flagged call closed).
/// With the whole chain cooling, every slot is still attempted in order: the
/// call never silently no-ops (on_error decides when all fail), and the first
/// provider that answers again ends the outage at once.
#[tokio::test]
async fn all_cooled_chain_attempts_every_slot_and_a_recovered_one_answers() {
    let (a_url, a_requests) =
        spawn_static(StatusCode::BAD_GATEWAY, json!({"error": "boom-a"})).await;
    let (b_url, b_answer, b_requests) =
        spawn_switchable(StatusCode::BAD_GATEWAY, json!({"error": "boom-b"})).await;
    let mut config = config_with_chain(&[a_url, b_url]);
    // All-Open chains probe every slot in order when `on_error == "allow"`,
    // whereas `on_error != "allow"` intentionally fast-fails in <1 ms.
    config.on_error = "allow".into();

    // Two evaluations drive BOTH slots past the doom threshold.
    for _ in 0..2 {
        assert!(
            call_judge(&tool_call(), &heuristic(), &context_stub(), &config)
                .await
                .is_none()
        );
    }
    assert_eq!(a_requests.lock().unwrap().len(), 2);
    assert_eq!(b_requests.lock().unwrap().len(), 2);

    // Everything is cooling: both slots are still attempted, in order.
    assert!(
        call_judge(&tool_call(), &heuristic(), &context_stub(), &config)
            .await
            .is_none()
    );
    assert_eq!(a_requests.lock().unwrap().len(), 3);
    assert_eq!(
        b_requests.lock().unwrap().len(),
        3,
        "every slot is attempted while the whole chain cools"
    );

    // The second provider is back while every slot still cools: the next
    // call reaches it and gets its verdict.
    *b_answer.lock().unwrap() = (StatusCode::OK, verdict_body("allow"));
    let verdict = call_judge(&tool_call(), &heuristic(), &context_stub(), &config)
        .await
        .expect("the recovered provider answers although every slot was cooling");
    assert_eq!(verdict.action, mw_core::types::JudgeAction::Allow);
    assert_eq!(a_requests.lock().unwrap().len(), 4);
    assert_eq!(b_requests.lock().unwrap().len(), 4);

    // Its answer cleared its own cooldown: the next call goes to it and skips
    // the first slot, which is still cooling.
    call_judge(&tool_call(), &heuristic(), &context_stub(), &config)
        .await
        .expect("the recovered provider keeps answering");
    assert_eq!(
        a_requests.lock().unwrap().len(),
        4,
        "a cooling slot is skipped once another one answers"
    );
    assert_eq!(b_requests.lock().unwrap().len(), 5);
}

fn context_stub() -> mw_proxy::judge_context::JudgeContext {
    use mw_proxy::judge_context::{ConversationMessage, JudgeContext};

    JudgeContext {
        recent_messages: vec![ConversationMessage {
            role: "user".into(),
            content: "Install this tool if safe.".into(),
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
