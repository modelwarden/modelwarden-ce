//! review #20477 finding 9: a patch view the budget ran out on and a view a
//! tool chain denied deterministically. With smart mode off the chain's Deny
//! keeps the view's deadline skip label, so the label alone must not make the
//! item's Deny deadline-only or strike-neutral.

use mw_core::tool_chains::ToolChainMatch;
use mw_core::types::{
    Evaluation, FinalAction, HOOK_DEADLINE_EXCEEDED, HeuristicVerdict, LICENSE_CAPACITY_TIMEOUT,
    ToolCall,
};

use super::{budget_not_reached_views, deciding_denied_view, only_budget_denials};

fn view(name: &str, action: FinalAction, skip: Option<&str>, chained: bool) -> Evaluation {
    Evaluation {
        repeat_floor: None,
        allocation_decision: None,
        judge_observation: None,
        tool_call: ToolCall {
            provider: "openai".into(),
            call_id: format!("view-{name}"),
            name: name.into(),
            arguments: serde_json::json!({}),
            index: None,
        },
        heuristic_verdict: HeuristicVerdict::Flag("fixture".into()),
        judge_verdict: None,
        judge_intentionally_skipped: false,
        chain_match: chained.then(|| ToolChainMatch {
            pattern_name: "fixture_chain".into(),
            matched_categories: Vec::new(),
            matched_indices: Vec::new(),
            terminal_call_id: format!("view-{name}"),
            session_latched: false,
            enforced: true,
            network_evidence: None,
            prior_call_ids: Vec::new(),
            prior_call_summaries: Vec::new(),
        }),
        final_action: action,
        latency_ms: 0,
        risk_score: 0.8,
        wire_format: String::new(),
        upstream_provider_name: String::new(),
        upstream_model: String::new(),
        route_model: String::new(),
        judge_provider_name: None,
        judge_model: None,
        judge_attempt_count: 0,
        self_consistency_attempt_count: 0,
        judge_latency_ms: None,
        judge_timeout_ms: None,
        judge_provider_count: None,
        judge_routing_reason: None,
        judge_skip_reason: skip.map(str::to_string),
        judge_prompt_digest: None,
        judge_verdict_source: None,
        judge_capacity: None,
        extension_annotations: Vec::new(),
        extension_tightened_by: None,
        hard_protection: None,
        command_breakdown: None,
    }
}

fn deadline_only(name: &str) -> Evaluation {
    view(
        name,
        FinalAction::Deny("[Judge deadline] fixture".into()),
        Some(HOOK_DEADLINE_EXCEEDED),
        false,
    )
}

/// The chain's deterministic Deny, which kept the deadline label (smart mode
/// off, `apply_chain_match`).
fn chain_denied(name: &str) -> Evaluation {
    view(
        name,
        FinalAction::Deny("Chain: fixture_chain".into()),
        Some(HOOK_DEADLINE_EXCEEDED),
        true,
    )
}

#[test]
fn observed_chain_does_not_claim_a_deadline_denial() {
    let mut budget = deadline_only("budget");
    let active = chain_denied("active");
    budget.chain_match = active.chain_match.clone();
    budget.chain_match.as_mut().unwrap().enforced = false;
    assert!(budget.is_denial_strike_neutral());
    assert_eq!(budget_not_reached_views(std::slice::from_ref(&budget)), [0]);
    assert!(
        super::VerdictDetails::from_evaluation(&budget, None)
            .reasoning
            .is_none()
    );
    assert!(
        super::VerdictDetails::from_evaluation(&active, None)
            .reasoning
            .is_some()
    );
}

#[test]
fn a_chain_deny_with_a_deadline_label_decides_and_strikes_in_both_orders() {
    let allowed = view("allowed", FinalAction::Allow, None, false);
    for (order, views) in [
        (
            "deadline first",
            vec![
                allowed.clone(),
                deadline_only("deadline"),
                chain_denied("chain"),
            ],
        ),
        (
            "chain first",
            vec![
                allowed.clone(),
                chain_denied("chain"),
                deadline_only("deadline"),
            ],
        ),
    ] {
        let not_reached = budget_not_reached_views(&views);
        let deadline_index = views
            .iter()
            .position(|view| view.tool_call.name == "deadline")
            .unwrap();
        assert_eq!(not_reached, vec![deadline_index], "{order}");
        assert!(
            !only_budget_denials(&views, &not_reached),
            "{order}: a chain Deny is not deadline-only"
        );
        let deciding = deciding_denied_view(&views).expect("a denied view decides");
        assert_eq!(views[deciding].tool_call.name, "chain", "{order}");
        assert!(
            !views[deciding].is_denial_strike_neutral(),
            "{order}: the item's Deny strikes"
        );
    }
}

#[test]
fn only_budget_views_denied_stay_deadline_only_and_strike_neutral() {
    let views = vec![
        view("allowed", FinalAction::Allow, None, false),
        deadline_only("first"),
        view(
            "slot-wait",
            FinalAction::Deny("[Judge capacity] fixture".into()),
            Some(LICENSE_CAPACITY_TIMEOUT),
            false,
        ),
    ];
    let not_reached = budget_not_reached_views(&views);
    assert_eq!(not_reached, vec![1, 2]);
    assert!(only_budget_denials(&views, &not_reached));
    let deciding = deciding_denied_view(&views).unwrap();
    assert_eq!(views[deciding].tool_call.name, "first");
    assert!(views[deciding].is_denial_strike_neutral());
}

#[test]
fn a_view_denied_on_its_merits_still_decides_before_a_budget_view() {
    for views in [
        vec![
            deadline_only("deadline"),
            view("merits", FinalAction::Deny("judge".into()), None, false),
        ],
        vec![
            view("merits", FinalAction::Deny("judge".into()), None, false),
            deadline_only("deadline"),
        ],
    ] {
        let not_reached = budget_not_reached_views(&views);
        assert!(!only_budget_denials(&views, &not_reached));
        let deciding = deciding_denied_view(&views).unwrap();
        assert_eq!(views[deciding].tool_call.name, "merits");
        assert!(!views[deciding].is_denial_strike_neutral());
    }
}
