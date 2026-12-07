//! review #20477 finding 11: the hook gateway's size backstop can leave user
//! rows out, and its count was folded into a note that could say only
//! assistant and tool messages went and the user's were kept. The gateway now
//! says how many of the rows were the user's; the note is neutral when one
//! was (or when it did not say), and a line under it names the roles. Every
//! row asserts on the final prompt.

use serde_json::{Value, json};

use super::*;

const KEPT_CLAIM: &str = "the user's own messages are kept";

fn final_prompt(provider: &str, backstop: Value) -> String {
    let config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "test",
        "heuristics_only": true,
        "judge": {"provider_chain": []},
        "audit": {"log_dir": "/tmp", "retention_days": 7}
    }))
    .expect("test config parses");
    let call = ToolCall {
        provider: provider.into(),
        call_id: "call-backstop-note".into(),
        name: "Bash".into(),
        arguments: json!({"command": "cargo fmt"}),
        index: Some(0),
    };
    let mut body = json!({"messages": [
        {"role": "user", "content": "mw-backstop-task: tidy the module"},
        {"role": "assistant", "content": "mw-backstop-reply: on it"}
    ]});
    body[HOOK_BACKSTOP_KEY] = backstop;
    let context = JudgeContext::from_request(&call, &config, Some(&body));
    render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config).0
}

#[test]
fn a_backstop_that_dropped_a_user_row_names_the_roles_and_claims_nothing() {
    let prompt = final_prompt(
        "hook:claude-code",
        json!({"messages_dropped": 3, "user_messages_dropped": 1}),
    );
    assert!(!prompt.contains(KEPT_CLAIM), "{prompt}");
    assert!(
        prompt.contains("[3 earlier messages shed to fit judge.context_token_budget]"),
        "{prompt}"
    );
    assert!(
        prompt.contains(
            "[3 of these were left out by the hook's context size limit: 2 assistant, 1 user]"
        ),
        "{prompt}"
    );
}

#[test]
fn a_backstop_that_dropped_only_assistant_rows_keeps_the_claim() {
    let prompt = final_prompt(
        "hook:claude-code",
        json!({"messages_dropped": 3, "user_messages_dropped": 0}),
    );
    assert!(prompt.contains(KEPT_CLAIM), "{prompt}");
    assert!(
        prompt.contains(
            "[3 of these were left out by the hook's context size limit: 3 assistant, 0 user]"
        ),
        "{prompt}"
    );
}

#[test]
fn a_backstop_count_without_roles_is_neutral() {
    let prompt = final_prompt("hook:claude-code", json!({"messages_dropped": 3}));
    assert!(!prompt.contains(KEPT_CLAIM), "{prompt}");
    assert!(
        prompt.contains("[3 of these were left out by the hook's context size limit]"),
        "{prompt}"
    );
}

#[test]
fn a_routed_body_cannot_supply_the_backstop_note() {
    let prompt = final_prompt(
        "anthropic",
        json!({"messages_dropped": 3, "user_messages_dropped": 1}),
    );
    assert!(!prompt.contains("hook's context size limit"), "{prompt}");
}
