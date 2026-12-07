//! The repeat floor at the hook site (judge-repeat-floor.md r7, phase 1):
//! the floor is installed by the test (shape A: production never installs it
//! in phase 1), a flagged Codex call is judged by a scripted fake provider,
//! and approvals run in Queue mode. Payloads are inert `echo` markers.

use std::collections::VecDeque;
use std::sync::Mutex;

use axum::{Json, extract::State};
use serde_json::{Value, json};

use super::*;

/// A fake judge provider answering with the scripted actions in order.
#[derive(Clone)]
struct ScriptedJudge(Arc<Mutex<VecDeque<&'static str>>>);

async fn scripted_judge(State(judge): State<ScriptedJudge>) -> (StatusCode, Json<Value>) {
    let Some(action) = judge.0.lock().unwrap().pop_front() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "unexpected judge request"})),
        );
    };
    let verdict = json!({
        "action": action, "confidence": 0.95, "risk_level": "high",
        "reasoning": "scripted floor verdict", "concerns": [], "suggestions": [],
        "tier": "llm", "judge_model": "floor-fixture-model"
    });
    (
        StatusCode::OK,
        Json(json!({"choices": [{"message": {"role": "assistant",
            "content": verdict.to_string()}, "finish_reason": "stop"}]})),
    )
}

async fn spawn_judge(actions: &[&'static str]) -> (String, ScriptedJudge) {
    let judge = ScriptedJudge(Arc::new(Mutex::new(actions.iter().copied().collect())));
    let app = Router::new()
        .route("/v1/chat/completions", post(scripted_judge))
        .with_state(judge.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{address}/v1/chat/completions"), judge)
}

/// The licensed Codex fixture in Queue mode, its ask marker judged by
/// `endpoint`, with the repeat floor installed (and returned) when `floor` is
/// set.
async fn judged_fixture(
    endpoint: &str,
    floor: bool,
) -> (Fixture, Option<Arc<mw_core::repeat_floor::RepeatFloor>>) {
    let mut fx = codex_hold_fixture().await;
    let config = {
        let mut config = fx.state.config.write().await;
        config.heuristics_only = false;
        config.approvals.mode = mw_core::config::ApprovalsMode::Queue;
        config.judge.provider_chain = vec![
            serde_json::from_value(json!({
                "name": "floor-judge", "model": "floor-fixture-model",
                "endpoint": endpoint, "api_key": "synthetic-key"
            }))
            .unwrap(),
        ];
        config.judge.self_consistency = false;
        config.judge.retry_on_rate_limit = false;
        config.judge.max_retries = 0;
        config.judge.timeout_ms = 5_000;
        config.clone()
    };
    let installed = floor.then(|| crate::server::install_repeat_floor_for_test(&mut fx.state));
    crate::pipeline::template::install_for_test(
        &fx.state,
        &config,
        crate::pipeline::template::TemplateParts::test_stores(&fx.state),
    )
    .await;
    (fx, installed)
}

fn reason(body: &Value) -> &str {
    body["reason"].as_str().unwrap_or_default()
}

/// The hook rows for an approved card, decided from `source`: the approved
/// retry passes once, then the next identical call the judge allows. Right
/// after the approval, before any grant is used, the floor holds `kept`
/// entries (Sonnet review 01, F5: the approval itself clears, not only the
/// grant's consumption).
async fn approve_then_resend(source: mw_core::approvals::DecisionSource, kept: usize) -> Value {
    let (endpoint, judge) = spawn_judge(&["ask", "allow", "allow"]).await;
    let (fx, floor) = judged_fixture(&endpoint, true).await;
    let floor = floor.expect("installed");
    let session = unique_session();
    let command = format!("echo {MARKER}");

    let (_, body) = post_json(&fx.router, codex_bash(&session, &command, Some("floor_1"))).await;
    assert_eq!(body["decision"], "deny", "{body}");
    assert!(reason(&body).contains("queued for approval"), "{body}");
    let pending = wait_for_pending(&fx, &session, 1).await;
    assert_eq!(floor.len(), 1, "the Ask is recorded");
    fx.state.approvals_runtime.registry.operator_decide_as(
        &pending[0].token,
        OperatorDecision::Approve,
        source,
    );
    assert_eq!(floor.len(), kept, "right after the approval");
    // The judge now allows; the floor raises it to a card, which the grant
    // answers once.
    let (_, body) = post_json(&fx.router, codex_bash(&session, &command, Some("floor_2"))).await;
    assert_eq!(
        body["decision"], "none",
        "the approved retry passes: {body}"
    );
    let (_, body) = post_json(&fx.router, codex_bash(&session, &command, Some("floor_3"))).await;
    assert!(
        judge.0.lock().unwrap().is_empty(),
        "the judge ran every time"
    );
    body
}

/// An operator's approval (a protected dashboard session) ends the floor:
/// the next identical call the judge allows is allowed, not floored again.
#[tokio::test]
async fn an_operator_approval_ends_the_floor_at_the_hook() {
    let body = approve_then_resend(mw_core::approvals::DecisionSource::ProtectedSession, 0).await;
    assert_eq!(body["decision"], "none", "not floored again: {body}");
}

/// A bearer's approval (the admin token, the management API) answers its
/// card but never ends the floor (review #16461): the next identical call is
/// a card again.
#[tokio::test]
async fn a_bearer_approval_leaves_the_floor_in_place() {
    let body = approve_then_resend(mw_core::approvals::DecisionSource::Bearer, 1).await;
    assert_eq!(body["decision"], "deny", "{body}");
    assert!(reason(&body).contains("queued for approval"), "{body}");
}

/// A resend while its card is pending gets no second card: the floor raises
/// the judge's Allow, and registration refuses it, naming the waiting card.
#[tokio::test]
async fn a_resend_while_the_card_waits_is_refused_without_a_second_card() {
    let (endpoint, _judge) = spawn_judge(&["ask", "allow"]).await;
    let (fx, _) = judged_fixture(&endpoint, true).await;
    let session = unique_session();
    let command = format!("echo {MARKER}");

    let (_, body) = post_json(&fx.router, codex_bash(&session, &command, Some("twin_1"))).await;
    assert!(reason(&body).contains("queued for approval"), "{body}");
    wait_for_pending(&fx, &session, 1).await;
    let (_, body) = post_json(&fx.router, codex_bash(&session, &command, Some("twin_2"))).await;
    assert_eq!(body["decision"], "deny", "{body}");
    assert!(
        reason(&body).contains("already waiting for the operator"),
        "{body}"
    );
    let cards = fx
        .state
        .approvals_runtime
        .registry
        .pending_list()
        .into_iter()
        .filter(|view| view.session_id == session)
        .count();
    assert_eq!(cards, 1, "one card");
}

/// The control: without the floor, the same sequence's resend is allowed.
#[tokio::test]
async fn without_the_floor_the_resend_is_allowed() {
    let (endpoint, _judge) = spawn_judge(&["ask", "allow"]).await;
    let (fx, _) = judged_fixture(&endpoint, false).await;
    let session = unique_session();
    let command = format!("echo {MARKER}");
    let (_, body) = post_json(&fx.router, codex_bash(&session, &command, Some("ctl_1"))).await;
    assert!(reason(&body).contains("queued for approval"), "{body}");
    let (_, body) = post_json(&fx.router, codex_bash(&session, &command, Some("ctl_2"))).await;
    assert_eq!(body["decision"], "none", "{body}");
}
