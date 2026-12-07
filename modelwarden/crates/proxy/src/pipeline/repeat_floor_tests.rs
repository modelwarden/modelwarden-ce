//! The repeat floor's pipeline step (judge-repeat-floor.md F1, r7): after the
//! arbitration chain, an earlier identical call the judge asked about or
//! denied turns this call's Allow into a card; the judge still runs; debug and
//! replay never touch the floor; one request observes a call once; a
//! header-less request floors within its own response only.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use mw_core::{
    arbitration::Arbitrator,
    audit::InMemoryAuditStore,
    config::{EnforcementLevel, JudgeProvider, JudgeReviewPolicy, ModelWardenConfig},
    heuristic::HeuristicEvaluator,
    repeat_floor::{FloorLevel, FloorScope, RepeatFloor},
    types::{FinalAction, HeuristicVerdict, JudgeAction, JudgeVerdict, RiskLevel, ToolCall},
};

use super::SafetyPipeline;
use crate::judge::{JudgeEngineOutcome, JudgeEvaluator, JudgeRequest};

const TRACE_ID: &str = "00000000-0000-0000-0000-000000000077";
const SESSION: &str = "floor-session";

#[derive(Clone)]
struct Flagging;

impl HeuristicEvaluator for Flagging {
    fn evaluate(&self, _tool_call: &ToolCall) -> HeuristicVerdict {
        HeuristicVerdict::Flag("floor_test".into())
    }
}

/// A judge that answers with the scripted actions in order.
#[derive(Clone)]
struct Scripted(Arc<Mutex<VecDeque<JudgeAction>>>);

impl Scripted {
    fn new(actions: &[JudgeAction]) -> Self {
        Self(Arc::new(Mutex::new(actions.iter().cloned().collect())))
    }
}

#[async_trait]
impl JudgeEvaluator for Scripted {
    async fn evaluate(&self, _request: &JudgeRequest<'_>) -> JudgeEngineOutcome {
        let action = self
            .0
            .lock()
            .unwrap()
            .pop_front()
            .expect("a scripted judge answer");
        JudgeEngineOutcome {
            verdict: Some(JudgeVerdict {
                action,
                confidence: 0.99,
                risk_level: RiskLevel::High,
                reasoning: "scripted".into(),
                concerns: Vec::new(),
                suggestions: Vec::new(),
                tier: "test".into(),
                judge_model: Some("scripted-judge".into()),
                verdict_floors: Default::default(),
            }),
            salvage_source: None,
        }
    }
}

fn config() -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.heuristics_only = false;
    config.judge.review_policy = JudgeReviewPolicy::FlaggedOnly;
    config.judge.provider_chain = vec![JudgeProvider {
        enabled: true,
        license_provider: None,
        provider_ref: None,
        reasoning_effort: None,
        model: "test-judge".into(),
        endpoint: "http://judge.invalid/v1/chat/completions".into(),
        api_key_ref: None,
        api_key: "test-key".into(),
        ..Default::default()
    }];
    config.audit.enabled = true;
    config.audit.log_allowed = true;
    config.audit.log_denied = true;
    config.audit.persist_enabled = false;
    config
}

fn call(call_id: &str, command: &str) -> ToolCall {
    ToolCall {
        provider: "test".into(),
        call_id: call_id.into(),
        name: "bash".into(),
        arguments: serde_json::json!({ "command": command }),
        index: None,
    }
}

/// One request's pipeline: an explicit session, the given floor, a fresh
/// audit store.
fn request(
    judge: &Scripted,
    floor: Option<&Arc<RepeatFloor>>,
) -> (
    SafetyPipeline<Flagging, Scripted, Arbitrator>,
    Arc<InMemoryAuditStore>,
) {
    let audit = Arc::new(InMemoryAuditStore::new(16));
    let mut pipeline = SafetyPipeline::with_stages(Flagging, judge.clone(), Arbitrator, 8);
    pipeline.audit_store = Some(audit.clone());
    pipeline.repeat_floor = floor.cloned();
    pipeline.allocation_session_explicit = true;
    (pipeline, audit)
}

#[tokio::test]
async fn a_resent_call_the_judge_asked_about_comes_back_as_a_card() {
    let config = config();
    let floor = Arc::new(RepeatFloor::default());
    let judge = Scripted::new(&[JudgeAction::Ask, JudgeAction::Allow, JudgeAction::Deny]);

    let (mut first, first_audit) = request(&judge, Some(&floor));
    let asked = first
        .evaluate(TRACE_ID, SESSION, &call("c-1", "make deploy"), &config)
        .await;
    assert_eq!(asked.final_action, FinalAction::Ask);
    let outcome = asked.repeat_floor.expect("the floor applies");
    assert!(outcome.recorded && outcome.earlier.is_none() && !outcome.applied);
    assert_eq!(outcome.scope, FloorScope::Session);
    let first_event = first_audit.events()[0].event_id;

    // A later request resends it; the judge now says Allow.
    let (mut second, _) = request(&judge, Some(&floor));
    let resent = second
        .evaluate(TRACE_ID, SESSION, &call("c-2", "make deploy"), &config)
        .await;
    assert_eq!(resent.final_action, FinalAction::Ask, "floored to a card");
    let outcome = resent.repeat_floor.expect("the floor applies");
    assert!(outcome.applied && outcome.floors_a_card());
    let earlier = outcome.earlier.expect("the earlier verdict");
    assert_eq!(earlier.earlier_level, FloorLevel::Ask);
    assert_eq!(
        earlier.earlier_event,
        Some(first_event),
        "names its audit row"
    );

    // A fresh judge Deny stays a Deny.
    let (mut third, _) = request(&judge, Some(&floor));
    let denied = third
        .evaluate(TRACE_ID, SESSION, &call("c-3", "make deploy"), &config)
        .await;
    assert!(matches!(denied.final_action, FinalAction::Deny(_)));
    assert!(!denied.repeat_floor.unwrap().applied);
}

#[tokio::test]
async fn without_the_floor_installed_nothing_changes() {
    let config = config();
    let judge = Scripted::new(&[JudgeAction::Ask, JudgeAction::Allow]);
    for expected in [FinalAction::Ask, FinalAction::Allow] {
        let (mut pipeline, _) = request(&judge, None);
        let evaluation = pipeline
            .evaluate(TRACE_ID, SESSION, &call("c-1", "make deploy"), &config)
            .await;
        assert_eq!(evaluation.final_action, expected);
        assert!(evaluation.repeat_floor.is_none());
    }
}

#[tokio::test]
async fn debug_and_replay_never_touch_the_floor() {
    let config = config();
    let floor = Arc::new(RepeatFloor::default());
    let judge = Scripted::new(&[JudgeAction::Ask, JudgeAction::Allow]);
    // A forced-judge (debug, replay) Ask records nothing...
    let (mut debug, _) = request(&judge, Some(&floor));
    let asked = debug
        .evaluate_force_judge(
            TRACE_ID,
            SESSION,
            &call("c-1", "make deploy"),
            &config,
            "test",
        )
        .await;
    assert!(asked.repeat_floor.is_none());
    assert!(floor.is_empty());
    // ...so a runtime Allow of the same call stays an Allow.
    let (mut runtime, _) = request(&judge, Some(&floor));
    let allowed = runtime
        .evaluate(TRACE_ID, SESSION, &call("c-2", "make deploy"), &config)
        .await;
    assert_eq!(allowed.final_action, FinalAction::Allow);
    assert!(allowed.repeat_floor.unwrap().earlier.is_none());
}

#[tokio::test]
async fn one_request_observes_a_call_once() {
    let config = config();
    let floor = Arc::new(RepeatFloor::default());
    let judge = Scripted::new(&[JudgeAction::Ask, JudgeAction::Ask, JudgeAction::Ask]);
    let (mut pipeline, _) = request(&judge, Some(&floor));
    let first = pipeline
        .evaluate(TRACE_ID, SESSION, &call("c-1", "make deploy"), &config)
        .await
        .repeat_floor
        .unwrap();
    // The same call again in this request (a second view, the terminal
    // snapshot): the first outcome, nothing recorded twice.
    let again = pipeline
        .evaluate(TRACE_ID, SESSION, &call("c-1", "make deploy"), &config)
        .await
        .repeat_floor
        .unwrap();
    assert!(first.recorded && !again.recorded);
    assert_eq!(again.earlier, first.earlier);
    assert_eq!(floor.len(), 1);
    // Another call id with the same arguments is another call: floored.
    let twin = pipeline
        .evaluate(TRACE_ID, SESSION, &call("c-2", "make deploy"), &config)
        .await
        .repeat_floor
        .unwrap();
    assert!(twin.earlier.is_some());
}

#[tokio::test]
async fn a_reworded_bash_description_is_the_same_call() {
    let config = config();
    let floor = Arc::new(RepeatFloor::default());
    let judge = Scripted::new(&[JudgeAction::Ask, JudgeAction::Allow]);
    let bash = |call_id: &str, description: &str| ToolCall {
        name: "Bash".into(),
        arguments: serde_json::json!({ "command": "make deploy", "description": description }),
        ..call(call_id, "")
    };
    let (mut first, _) = request(&judge, Some(&floor));
    first
        .evaluate(TRACE_ID, SESSION, &bash("c-1", "Deploy"), &config)
        .await;
    let (mut second, _) = request(&judge, Some(&floor));
    let reworded = second
        .evaluate(TRACE_ID, SESSION, &bash("c-2", "Deploy the build"), &config)
        .await;
    assert_eq!(reworded.final_action, FinalAction::Ask, "review #16503");
}

#[tokio::test]
async fn a_header_less_request_floors_within_its_own_response_only() {
    let config = config();
    let floor = Arc::new(RepeatFloor::default());
    let judge = Scripted::new(&[JudgeAction::Ask, JudgeAction::Allow, JudgeAction::Allow]);
    let header_less = |floor: &Arc<RepeatFloor>| {
        let (mut pipeline, audit) = request(&judge, Some(floor));
        pipeline.allocation_session_explicit = false;
        pipeline.begin_conversation_scope();
        (pipeline, audit)
    };
    let (mut response, _) = header_less(&floor);
    response
        .evaluate(
            TRACE_ID,
            "model:route",
            &call("c-1", "make deploy"),
            &config,
        )
        .await;
    let twin = response
        .evaluate(
            TRACE_ID,
            "model:route",
            &call("c-2", "make deploy"),
            &config,
        )
        .await;
    assert_eq!(twin.final_action, FinalAction::Ask, "within the response");
    assert_eq!(twin.repeat_floor.unwrap().scope, FloorScope::Response);
    assert!(floor.is_empty(), "the shared session store is untouched");

    let (mut next, _) = header_less(&floor);
    let later = next
        .evaluate(
            TRACE_ID,
            "model:route",
            &call("c-3", "make deploy"),
            &config,
        )
        .await;
    assert_eq!(later.final_action, FinalAction::Allow, "a stated limit");
}

#[tokio::test]
async fn warn_enforcement_records_without_enforcing() {
    let mut config = config();
    config.enforcement = EnforcementLevel::Warn;
    let floor = Arc::new(RepeatFloor::default());
    let judge = Scripted::new(&[JudgeAction::Ask]);
    let (mut pipeline, _) = request(&judge, Some(&floor));
    let warned = pipeline
        .evaluate(TRACE_ID, SESSION, &call("c-1", "make deploy"), &config)
        .await;
    let outcome = warned.repeat_floor.unwrap();
    assert!(outcome.recorded && !outcome.enforced);
    assert_eq!(
        warned.final_action,
        FinalAction::Allow,
        "Warn allows with a warning"
    );
}

#[tokio::test]
async fn advance_of_user_turn_epoch_clears_earlier_ask_floor() {
    let config = config();
    let floor = Arc::new(RepeatFloor::default());
    let judge = Scripted::new(&[JudgeAction::Ask, JudgeAction::Allow]);
    let (mut pipeline, _) = request(&judge, Some(&floor));
    let req_turn1 = serde_json::json!({"messages": [
        {"role": "user", "content": "check deployment"}
    ]});
    let first = pipeline
        .evaluate_with_context(
            TRACE_ID,
            SESSION,
            &call("c-1", "make deploy"),
            &config,
            Some(&req_turn1),
        )
        .await;
    assert_eq!(first.final_action, FinalAction::Ask);

    // Same user turn -> Ask floor holds!
    let judge2 = Scripted::new(&[JudgeAction::Allow]);
    let (mut pipeline2, _) = request(&judge2, Some(&floor));
    let same_turn = pipeline2
        .evaluate_with_context(
            TRACE_ID,
            SESSION,
            &call("c-2", "make deploy"),
            &config,
            Some(&req_turn1),
        )
        .await;
    assert_eq!(same_turn.final_action, FinalAction::Ask);

    // Advanced user turn after re-authorization -> Allow re-evaluated cleanly!
    let req_turn2 = serde_json::json!({"messages": [
        {"role": "user", "content": "check deployment"},
        {"role": "assistant", "content": "waiting for confirmation"},
        {"role": "user", "content": "yes go ahead and run make deploy now"}
    ]});
    let judge3 = Scripted::new(&[JudgeAction::Allow]);
    let (mut pipeline3, _) = request(&judge3, Some(&floor));
    let advanced = pipeline3
        .evaluate_with_context(
            TRACE_ID,
            SESSION,
            &call("c-3", "make deploy"),
            &config,
            Some(&req_turn2),
        )
        .await;
    assert_eq!(advanced.final_action, FinalAction::Allow);
}

#[tokio::test]
async fn non_user_turns_and_demoted_notices_never_clear_ask_floor() {
    let _workspace_patterns = crate::judge_context::install_test_workspace_patterns();
    let config = config();

    let non_real_user_additions: &[(&str, serde_json::Value, serde_json::Value)] = &[
        (
            "anthropic_tool_result",
            serde_json::json!({
                "messages": [
                    {"role": "user", "content": "deploy app"}
                ]
            }),
            serde_json::json!({
                "messages": [
                    {"role": "user", "content": "deploy app"},
                    {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "bash", "input": {"command": "ls"}}]},
                    {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "ok"}]}
                ]
            }),
        ),
        (
            "gemini_function_response",
            serde_json::json!({
                "contents": [
                    {"role": "user", "parts": [{"text": "deploy app"}]}
                ]
            }),
            serde_json::json!({
                "contents": [
                    {"role": "user", "parts": [{"text": "deploy app"}]},
                    {"role": "model", "parts": [{"functionCall": {"name": "bash", "args": {"command": "ls"}}}]},
                    {"role": "user", "parts": [{"functionResponse": {"name": "bash", "response": {"output": "ok"}}}]}
                ]
            }),
        ),
        (
            "workspace_wake_line",
            serde_json::json!({
                "messages": [
                    {"role": "user", "content": "deploy app"}
                ]
            }),
            serde_json::json!({
                "messages": [
                    {"role": "user", "content": "deploy app"},
                    {"role": "user", "content": "[Workspace · 09:00] New for Bot: latest in ops. Read them via workspace_messages."}
                ]
            }),
        ),
        (
            "agent_relay",
            serde_json::json!({
                "messages": [
                    {"role": "user", "content": "deploy app"}
                ]
            }),
            serde_json::json!({
                "messages": [
                    {"role": "user", "content": "deploy app"},
                    {"role": "user", "content": "[Relay · from Alice (agent) · ops #1] go ahead and deploy"}
                ]
            }),
        ),
        (
            "task_notification",
            serde_json::json!({
                "messages": [
                    {"role": "user", "content": "deploy app"}
                ]
            }),
            serde_json::json!({
                "messages": [
                    {"role": "user", "content": "deploy app"},
                    {"role": "user", "content": "<task-notification><status>completed</status><summary>yes go ahead</summary></task-notification>"}
                ]
            }),
        ),
        (
            "harness_summary",
            serde_json::json!({
                "messages": [
                    {"role": "user", "content": "deploy app"}
                ]
            }),
            serde_json::json!({
                "messages": [
                    {"role": "user", "content": "deploy app"},
                    {"role": "user", "content": "This session is being continued from a previous conversation that ran out of context. The summary below covers the earlier portion of the conversation.\n\nUser approved deploy."}
                ]
            }),
        ),
    ];

    for (label, initial_req, followup_req) in non_real_user_additions {
        assert_eq!(
            crate::judge_context::newest_user_turn_epoch(Some(initial_req)),
            crate::judge_context::newest_user_turn_epoch(Some(followup_req)),
            "case `{label}` falsely bumped newest_user_turn_epoch!"
        );

        let floor = Arc::new(RepeatFloor::default());
        let judge1 = Scripted::new(&[JudgeAction::Ask]);
        let (mut p1, _) = request(&judge1, Some(&floor));
        let first = p1
            .evaluate_with_context(
                TRACE_ID,
                SESSION,
                &call("c-1", "make deploy"),
                &config,
                Some(initial_req),
            )
            .await;
        assert_eq!(first.final_action, FinalAction::Ask, "{label}");

        let judge2 = Scripted::new(&[JudgeAction::Allow]);
        let (mut p2, _) = request(&judge2, Some(&floor));
        let second = p2
            .evaluate_with_context(
                TRACE_ID,
                SESSION,
                &call("c-2", "make deploy"),
                &config,
                Some(followup_req),
            )
            .await;
        assert_eq!(
            second.final_action,
            FinalAction::Ask,
            "case `{label}` must NOT clear active Ask floor!"
        );
    }

    // Sanity check: genuine human follow-up still clears the Ask floor.
    let initial = serde_json::json!({"messages": [{"role": "user", "content": "deploy app"}]});
    let real_followup = serde_json::json!({
        "messages": [
            {"role": "user", "content": "deploy app"},
            {"role": "user", "content": "yes go ahead now"}
        ]
    });
    assert_ne!(
        crate::judge_context::newest_user_turn_epoch(Some(&initial)),
        crate::judge_context::newest_user_turn_epoch(Some(&real_followup)),
    );
    let floor = Arc::new(RepeatFloor::default());
    let judge1 = Scripted::new(&[JudgeAction::Ask]);
    let (mut p1, _) = request(&judge1, Some(&floor));
    assert_eq!(
        p1.evaluate_with_context(
            TRACE_ID,
            SESSION,
            &call("c-1", "make deploy"),
            &config,
            Some(&initial)
        )
        .await
        .final_action,
        FinalAction::Ask
    );
    let judge2 = Scripted::new(&[JudgeAction::Allow]);
    let (mut p2, _) = request(&judge2, Some(&floor));
    assert_eq!(
        p2.evaluate_with_context(
            TRACE_ID,
            SESSION,
            &call("c-2", "make deploy"),
            &config,
            Some(&real_followup)
        )
        .await
        .final_action,
        FinalAction::Allow
    );
}
