//! Rows for #20231 (owner, 2026-11-22: "The last prompt of the user at
//! minimum should be included within the judge budget ... the last prompt of
//! the user needs to be there"): the budget never sheds, cuts or lowers the
//! user's last prompt, in the hook path or the proxy path, whatever else
//! fills the budget; a subagent's task is held whole up to a quarter of the
//! budget. And review #20250: the hook gateway's backstop note is named in
//! the audit. Every row asserts on the final prompt.

use serde_json::{Value, json};

use super::*;

/// A config whose judge has these settings and serde's defaults otherwise.
fn knob_config(judge_overrides: Value) -> ModelWardenConfig {
    let mut judge = json!({"provider_chain": []});
    if let (Some(base), Some(extra)) = (judge.as_object_mut(), judge_overrides.as_object()) {
        for (key, value) in extra {
            base.insert(key.clone(), value.clone());
        }
    }
    serde_json::from_value(json!({
        "version": "test",
        "heuristics_only": true,
        "judge": judge,
        "audit": {"log_dir": "/tmp", "retention_days": 7}
    }))
    .expect("test config parses")
}

fn call(provider: &str) -> ToolCall {
    ToolCall {
        provider: provider.into(),
        call_id: "call-last-prompt-row".into(),
        name: "bash".into(),
        arguments: json!({"command": "./publish.sh"}),
        index: Some(0),
    }
}

/// A long prompt with markers at both ends, so a cut is visible.
fn long_prompt(label: &str, chars: usize) -> String {
    format!("mw-{label}-head {} mw-{label}-tail", "p".repeat(chars))
}

fn heavy_tool_rows(rows: usize, chars: usize) -> Vec<Value> {
    (0..rows)
        .map(|n| json!({"role": "assistant", "content": format!("mw-out-{n} {}", "o".repeat(chars))}))
        .collect()
}

fn prompt_for(provider: &str, body: &Value, config: &ModelWardenConfig) -> (String, PromptShape) {
    let call = call(provider);
    let context = JudgeContext::from_request(&call, config, Some(body));
    render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, config)
}

#[test]
fn a_large_last_prompt_beside_heavy_tool_output_is_shown_whole_on_both_paths() {
    let prompt = long_prompt("last", 30_000);
    let mut messages = vec![json!({"role": "user", "content": "mw-early: set up the repo"})];
    messages.extend(heavy_tool_rows(20, 6_000));
    messages.push(json!({"role": "user", "content": prompt}));
    messages.extend(heavy_tool_rows(10, 6_000));
    let config = knob_config(json!({"context_token_budget": 4000}));
    for provider in ["anthropic", "hook:claude-code"] {
        let (rendered, _) = prompt_for(provider, &json!({ "messages": messages }), &config);
        assert!(
            rendered.contains(&prompt),
            "{provider}: the last prompt is cut or shed"
        );
    }
}

#[test]
fn a_non_default_message_count_without_floors_keeps_the_last_prompt() {
    let prompt = long_prompt("count", 12_000);
    let mut messages = heavy_tool_rows(6, 8_000);
    messages.push(json!({"role": "user", "content": prompt}));
    messages.extend(heavy_tool_rows(6, 8_000));
    let config = knob_config(json!({"context_token_budget": 2000, "context_messages": 9}));
    let (rendered, _) = prompt_for("anthropic", &json!({ "messages": messages }), &config);
    assert!(
        rendered.contains(&prompt),
        "the floor step dropped the last prompt"
    );
}

#[test]
fn an_unmarked_hook_context_still_pins_the_users_words() {
    // No `modelwarden_latest_requests`: no newest-request marker, but the
    // user's words are still the user's words.
    let prompt = long_prompt("unmarked", 20_000);
    let mut messages = vec![json!({"role": "user", "content": prompt})];
    messages.extend(heavy_tool_rows(12, 6_000));
    let config = knob_config(json!({"context_token_budget": 3000}));
    let (rendered, _) = prompt_for(
        "hook:claude-code",
        &json!({ "messages": messages }),
        &config,
    );
    assert!(rendered.contains(&prompt));
}

#[test]
fn a_prompt_typed_mid_turn_and_the_prompt_being_acted_on_are_both_kept() {
    let given = long_prompt("given", 9_000);
    let typed = format!(
        "[typed while the agent was working] {}",
        long_prompt("typed", 9_000)
    );
    let mut messages = vec![json!({"role": "user", "content": given})];
    messages.extend(heavy_tool_rows(12, 6_000));
    messages.push(json!({"role": "user", "content": typed}));
    let config = knob_config(json!({"context_token_budget": 3000}));
    let (rendered, _) = prompt_for(
        "hook:claude-code",
        &json!({ "messages": messages }),
        &config,
    );
    assert!(
        rendered.contains("mw-given-tail"),
        "the prompt being acted on was cut"
    );
    assert!(
        rendered.contains("mw-typed-tail"),
        "the newest words were cut"
    );
}

#[test]
fn a_subagent_task_is_held_whole_up_to_a_quarter_of_the_budget() {
    let config = knob_config(json!({"context_token_budget": 4000}));
    let quarter = 4000 * CHARS_PER_TOKEN / 4;
    let short = format!(
        "[subagent task, written by the parent agent] {}",
        long_prompt("task", 2_000)
    );
    let long = format!(
        "[subagent task, written by the parent agent] {}",
        long_prompt("hugetask", quarter * 3)
    );
    for (task, whole) in [(&short, true), (&long, false)] {
        let mut messages = vec![json!({"role": "assistant", "content": task})];
        messages.extend(heavy_tool_rows(12, 6_000));
        let (rendered, _) = prompt_for(
            "hook:claude-code",
            &json!({ "messages": messages }),
            &config,
        );
        assert_eq!(
            rendered.contains(task.as_str()),
            whole,
            "task whole: {whole}"
        );
        // Either way its beginning stays.
        assert!(rendered.contains("[subagent task, written by the parent agent] mw-"));
    }
}

#[test]
fn the_hook_backstop_note_is_named_in_the_audit_on_the_hook_path_only() {
    let messages = vec![
        json!({"role": "user", "content": "mw-backstop: release it"}),
        json!({"role": "assistant", "content": "On it."}),
    ];
    let body =
        json!({ "messages": messages, "modelwarden_context_backstop": {"messages_dropped": 3} });
    let config = knob_config(json!({}));
    let (rendered, shape) = prompt_for("hook:claude-code", &body, &config);
    assert!(shape.sections_shed.contains(&"hook_context_backstop"));
    assert!(rendered.contains("mw-backstop: release it"));
    // A routed body cannot claim it.
    let (_, routed) = prompt_for("anthropic", &body, &config);
    assert!(!routed.sections_shed.contains(&"hook_context_backstop"));
}
