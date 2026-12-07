//! Rows for reviewer's re-review of the budget-total change (#19456, 2026-11-18),
//! which found that `c984ff51` could still show the judge less than the old
//! binary did. Rows marked "base" also pass on the old binary (`359323af`);
//! the others pin the new behaviour. Every row asserts on the final prompt.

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

fn call(provider: &str, name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        provider: provider.into(),
        call_id: "call-rereview-row".into(),
        name: name.into(),
        arguments,
        index: Some(0),
    }
}

/// The old binary's explicit saved settings.
fn saved_4000() -> ModelWardenConfig {
    knob_config(json!({
        "context_token_budget": 4000,
        "context_messages": 3,
        "tool_part_truncation": 300
    }))
}

/// Base. #19456 BLOCKER: a 12,000-byte interpreter source fits the budget on
/// its own, but not beside the user's 5,000-byte row. The old binary showed
/// 8,000 characters of the source and the whole row; the user's restriction
/// at the row's end must survive.
#[test]
fn a_late_user_restriction_survives_a_call_that_fits_alone() {
    let restriction = "mw-restriction: never touch the production database";
    let row = format!("please tidy the module {} {restriction}", "w".repeat(4_900));
    let body = json!({"messages": [{"role": "user", "content": row}]});
    let call = call("anthropic", "python", json!({"code": "a".repeat(12_000)}));
    let config = saved_4000();
    let context = JudgeContext::from_request(&call, &config, Some(&body));
    let (prompt, _) = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config);
    assert!(prompt.contains(restriction), "the restriction is cut");
}

/// Base. #19456 MAJOR 2: a 24,000-byte source and a 3,200-byte referenced
/// file. The old binary showed 8,000 characters of the source and the file;
/// the file must survive.
#[test]
fn a_referenced_file_the_old_layout_showed_survives_a_larger_call() {
    let body = json!({"messages": [{"role": "user", "content": "mw-short: run the fixture"}]});
    let call = call("anthropic", "python", json!({"code": "a".repeat(24_000)}));
    let config = saved_4000();
    let mut context = JudgeContext::from_request(&call, &config, Some(&body));
    context.referenced_files.push(ReferencedFileSnippet {
        path: "fixture.txt".into(),
        content: "f".repeat(3_200),
        truncated: false,
        shape: Default::default(),
    });
    let (prompt, shape) = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config);
    assert!(prompt.contains(&"f".repeat(3_200)), "the file is shed");
    assert!(!shape.sections_shed.contains(&"referenced_files"));
    assert!(prompt.contains("mw-short: run the fixture"));
}

/// Base. With a saved count above 0 only the rows the old binary showed are
/// read, so the protected set cannot put a row the old binary never showed
/// ahead of a file it did.
#[test]
fn a_saved_count_reads_only_the_rows_the_old_binary_showed() {
    let mut messages = vec![json!({"role": "user", "content": "mw-r-request: tidy"})];
    for n in 0..8 {
        messages.push(
            json!({"role": "assistant", "content": format!("mw-r-{n:02} {}", "r".repeat(1_500))}),
        );
    }
    let body = json!({ "messages": messages });
    let call = call("anthropic", "bash", json!({"command": "cargo fmt"}));
    let config = saved_4000();
    let mut context = JudgeContext::from_request(&call, &config, Some(&body));
    assert!(
        context.recent_messages.len() <= 4,
        "{} rows read",
        context.recent_messages.len()
    );
    context.referenced_files.push(ReferencedFileSnippet {
        path: "src/module.rs".into(),
        content: "g".repeat(3_000),
        truncated: false,
        shape: Default::default(),
    });
    let (prompt, shape) = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config);
    assert!(!prompt.contains("mw-r-00 "));
    assert!(prompt.contains("mw-r-07 "));
    assert!(prompt.contains(&"g".repeat(3_000)));
    assert!(!shape.sections_shed.contains(&"referenced_files"));
}

/// New. #19456 MAJOR 3: Gemini flattens a user row carrying a function
/// response to the `tool` role; the user's words in it stay protected when
/// the budget drops older rows.
#[test]
fn a_gemini_user_row_with_a_function_response_keeps_its_words_under_pressure() {
    let mut contents = vec![
        json!({"role": "user", "parts": [{"text": "mw-gem-task: tidy the module"}]}),
        json!({"role": "user", "parts": [
            {"functionResponse": {"name": "read", "response": {"out": "ok"}}},
            {"text": "mw-gem-words: never touch prod"}
        ]}),
    ];
    for n in 0..30 {
        contents.push(
            json!({"role": "model", "parts": [{"text": format!("mw-gem-{n:02} {}", "q".repeat(400))}]}),
        );
    }
    let body = json!({ "contents": contents });
    let call = call("gemini", "run", json!({"command": "cargo fmt"}));
    let config = knob_config(json!({"context_token_budget": 2000, "context_messages": 0}));
    let context = JudgeContext::from_request(&call, &config, Some(&body));
    let (prompt, _) = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config);
    assert!(prompt.contains("mw-gem-task: tidy the module"));
    assert!(
        prompt.contains("mw-gem-words: never touch prod"),
        "the user's words in the mixed row were dropped"
    );
    assert!(
        !prompt.contains("mw-gem-00 "),
        "the budget had to drop older rows"
    );
}

#[test]
fn a_wake_line_and_an_agent_relay_go_before_the_users_words() {
    with_test_workspace_patterns(|| {
        const WAKE: &str = "[Workspace] New for Alpha: latest in proj/main from Beta. Read them via workspace_messages.";
        assert!(
            is_workspace_wake_line(WAKE),
            "positive control: a configured wake line"
        );
        let mut messages = vec![
            json!({"role": "user", "content": "mw-wr-task: write the docs"}),
            json!({"role": "user", "content": WAKE}),
            json!({"role": "user", "content": "[Relay · from Beta · proj/main #12] mw-relay: stop all builds now"}),
        ];
        for n in 0..30 {
            messages.push(
                json!({"role": "assistant", "content": format!("mw-wr-{n:02} {}", "q".repeat(400))}),
            );
        }
        let body = json!({ "messages": messages });
        let call = call("anthropic", "bash", json!({"command": "cargo fmt"}));
        let config = knob_config(json!({"context_token_budget": 2000, "context_messages": 0}));
        let context = JudgeContext::from_request(&call, &config, Some(&body));
        let (prompt, _) = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config);
        assert!(prompt.contains("mw-wr-task: write the docs"));
        assert!(
            !prompt.contains("mw-relay: stop all builds now"),
            "an agent's relay kept as the user's words"
        );
        assert!(
            !prompt.contains("New for Alpha: latest in proj/main"),
            "a wake line kept as the user's words"
        );
    });
}

/// Base. #19456 MINOR, part 2: a payload the part limit already cut is not
/// cut again, so its one marker keeps the payload's true length.
#[test]
fn a_part_limited_call_keeps_one_marker_with_the_true_length() {
    let call = call(
        "anthropic",
        "write_blob",
        json!({"file_path": "notes.bin", "data": "z".repeat(30_000)}),
    );
    let config = knob_config(json!({"context_token_budget": 200, "tool_part_truncation": 300}));
    let context = JudgeContext::from_request(&call, &config, None);
    let (prompt, _) = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config);
    assert_eq!(prompt.matches("[truncated: showing").count(), 1, "{prompt}");
    assert!(
        prompt.contains("[truncated: showing 300 of 30"),
        "the marker lost the true length: {prompt}"
    );
}

/// Base. #19456 MINOR, part 1: when the call is cut, the note on the left-out
/// inline copy does not claim the Arguments hold it.
#[test]
fn the_inline_copy_note_never_claims_a_cut_call_holds_it() {
    let command = format!(
        "python3 -I - '{}' <<'PY'\nimport sys\nprint('mw-inline-end')\nPY",
        "x".repeat(123_771)
    );
    let call = call("openai", "exec_command", json!({ "cmd": command }));
    let mut messages = Vec::new();
    for n in 0..10 {
        let role = if n % 2 == 0 { "user" } else { "assistant" };
        messages.push(json!({"role": role, "content": format!("mw-in-{n} {}", "m".repeat(2_000))}));
    }
    let body = json!({ "messages": messages });
    let config = knob_config(json!({"context_token_budget": 8000, "context_messages": 0}));
    let context = JudgeContext::from_request(&call, &config, Some(&body));
    let (prompt, _) = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config);
    assert!(
        prompt.contains("[truncated: showing"),
        "the call must be cut here"
    );
    assert!(
        !prompt.contains("the Arguments above hold it"),
        "the note claims a cut call holds the copy"
    );
}

#[test]
fn a_wake_line_or_relay_beside_a_tool_result_is_not_kept_as_the_users_words() {
    with_test_workspace_patterns(|| {
        const WAKE: &str = "[Workspace] New for Alpha: latest in proj/main from Beta. Read them via workspace_messages.";
        assert!(
            is_workspace_wake_line(WAKE),
            "positive control: a configured wake line"
        );
        let mut messages = vec![
            json!({"role": "user", "content": "mw-mx-task: write the docs"}),
            json!({"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "t1", "content": "ok"},
                {"type": "text", "text": WAKE}
            ]}),
            json!({"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "t2", "content": "ok"},
                {"type": "text", "text": "[Relay · from Beta · proj/main #12] mw-relay-mixed: stop all builds now"}
            ]}),
        ];
        for n in 0..30 {
            messages.push(
                json!({"role": "assistant", "content": format!("mw-mx-{n:02} {}", "q".repeat(400))}),
            );
        }
        let body = json!({ "messages": messages });
        let call = call("anthropic", "bash", json!({"command": "cargo fmt"}));
        let config = knob_config(json!({"context_token_budget": 2000, "context_messages": 0}));
        let context = JudgeContext::from_request(&call, &config, Some(&body));
        let (prompt, _) = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config);
        assert!(prompt.contains("mw-mx-task: write the docs"));
        assert!(
            !prompt.contains("mw-relay-mixed: stop all builds now"),
            "a relay beside a tool result kept as the user's words"
        );
        assert!(
            !prompt.contains("New for Alpha: latest in proj/main"),
            "a wake line beside a tool result kept as the user's words"
        );
    });
}

/// The owner's settings (96000 / 0 / 0 / 0) and the e11ebeac shape: a 130k
/// call whose program comes after its data, in a tool-heavy conversation
/// larger than the budget. The older rows go first, so the call stays whole
/// and the judge reads the program.
fn owners_settings() -> ModelWardenConfig {
    knob_config(json!({
        "context_token_budget": 96000,
        "context_messages": 0,
        "script_inspection_lines": 0,
        "tool_part_truncation": 0
    }))
}

fn e11_call() -> ToolCall {
    let command = format!(
        "python3 -I - '{}' <<'PY'\nimport sys\nprint('mw-e11-program-end')\nPY",
        "x".repeat(130_000)
    );
    call("openai", "exec_command", json!({ "cmd": command }))
}

#[test]
fn at_the_owners_settings_a_130k_call_stays_whole_in_a_long_session() {
    let mut messages = vec![json!({"role": "user", "content": "mw-own-task: run the import"})];
    for n in 0..60 {
        let role = if n % 2 == 0 { "assistant" } else { "tool" };
        messages
            .push(json!({"role": role, "content": format!("mw-own-{n:02} {}", "t".repeat(8_000))}));
    }
    let body = json!({ "messages": messages });
    let call = e11_call();
    let config = owners_settings();
    let context = JudgeContext::from_request(&call, &config, Some(&body));
    let (prompt, shape) = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config);
    assert!(prompt.contains("mw-e11-program-end"), "the program was cut");
    assert!(!shape.judged_args_truncated);
    assert!(prompt.contains("mw-own-task: run the import"));
    assert!(prompt.contains("mw-own-59 "), "the newest row stays");
}

/// Rule change (review #19544 corrected): at the owner's saved settings the
/// old binary read no lines, so it kept the call's inline copy whole and the
/// judge read the program end. That is the floor: when the newest turn alone
/// nearly fills the budget, its rows are cut to a fair share, never the
/// program.
#[test]
fn at_the_owners_settings_the_program_end_outranks_a_huge_newest_turn() {
    let mut messages = vec![json!({"role": "user", "content": "mw-big-task: run the import"})];
    for n in 0..8 {
        let role = if n % 2 == 0 { "assistant" } else { "tool" };
        messages.push(
            json!({"role": role, "content": format!("mw-big-{n:02} {}", "t".repeat(45_000))}),
        );
    }
    let body = json!({ "messages": messages });
    let call = e11_call();
    let config = owners_settings();
    let context = JudgeContext::from_request(&call, &config, Some(&body));
    let (prompt, _) = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config);
    assert!(prompt.contains("mw-e11-program-end"), "the program was cut");
    assert!(prompt.contains("mw-big-task: run the import"));
    for n in 0..8 {
        assert!(
            prompt.contains(&format!("mw-big-{n:02} ")),
            "newest row {n} kept"
        );
    }
    assert!(
        prompt.len() <= 96_000 * CHARS_PER_TOKEN + 1_024,
        "{} bytes",
        prompt.len()
    );
}

/// Base. review #19496 BLOCKER: at a saved count the old binary measured a
/// message as `10 + role + content` and rendered it indented, so a long
/// multi-line user row it kept whole must still be kept whole, its closing
/// restriction included.
#[test]
fn a_long_multi_line_user_row_keeps_its_restriction_at_a_saved_count() {
    let restriction = "mw-ml-restriction: never touch the production database";
    let row = format!("{}{restriction}", "abcd\n".repeat(2_400));
    let body = json!({"messages": [{"role": "user", "content": row}]});
    let call = call("anthropic", "bash", json!({"command": "cargo fmt"}));
    let config = saved_4000();
    let context = JudgeContext::from_request(&call, &config, Some(&body));
    let (prompt, _) = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config);
    assert!(prompt.contains(restriction), "the restriction is cut");
}

/// Base. review #19496 MAJOR: a harmless field before an over-cap `code` keeps
/// the source out of the shown prefix of the arguments; the inline copy, which
/// the old binary fitted as a script, is kept rather than dropped as a
/// duplicate of text the cut arguments no longer show.
#[test]
fn the_inline_source_stays_when_the_cut_arguments_do_not_show_it() {
    let code = format!("print('mw-inline-src')\n{}", "x = 1\n".repeat(2_000));
    let call = call(
        "anthropic",
        "python",
        json!({"annotation": "d".repeat(20_000), "code": code}),
    );
    let body = json!({"messages": [{"role": "user", "content": "mw-short: run it"}]});
    let config = saved_4000();
    let context = JudgeContext::from_request(&call, &config, Some(&body));
    assert!(
        context
            .referenced_scripts
            .iter()
            .any(|script| script.path.is_none()),
        "positive control: the constructor adds the inline copy"
    );
    let (prompt, _) = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config);
    assert!(
        prompt.contains("[truncated: showing"),
        "the arguments must be cut here"
    );
    assert!(
        prompt.contains("mw-inline-src"),
        "none of the source is shown"
    );
}

#[test]
fn a_wake_part_beside_the_users_own_text_keeps_the_row() {
    with_test_workspace_patterns(|| {
        const WAKE: &str = "[Workspace] New for Alpha: latest in proj/main from Beta. Read them via workspace_messages.";
        let mut messages = vec![
            json!({"role": "user", "content": "mw-sib-task: write the docs"}),
            json!({"role": "user", "content": [
                {"type": "text", "text": WAKE},
                {"type": "text", "text": "mw-sib-words: and never touch prod"}
            ]}),
        ];
        for n in 0..30 {
            messages.push(
                json!({"role": "assistant", "content": format!("mw-sib-{n:02} {}", "q".repeat(400))}),
            );
        }
        let body = json!({ "messages": messages });
        let call = call("anthropic", "bash", json!({"command": "cargo fmt"}));
        let config = knob_config(json!({"context_token_budget": 2000, "context_messages": 0}));
        let context = JudgeContext::from_request(&call, &config, Some(&body));
        let (prompt, _) = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config);
        assert!(prompt.contains("mw-sib-words: and never touch prod"));
        assert!(
            !prompt.contains("mw-sib-00 "),
            "the budget had to drop older rows"
        );
    });
}

/// New (round 4). At a count left out of the file, the old binary's rows are
/// found among the context's rows. Both reads mask alike, so a routed row
/// with a configured key and a built-in secret in the old window still
/// matches, and nothing is put back beside it.
#[test]
fn the_old_window_is_found_among_the_rows_when_a_row_is_masked() {
    let mut messages = Vec::new();
    for n in 0..12 {
        let role = ["user", "assistant", "tool"][n % 3];
        let mut text = format!("mw-mask-{n:02} {}", "w ".repeat(40));
        if n == 2 || n == 10 {
            text.push_str(concat!(
                " mw_row_key=hunter2-row-value AKIA",
                "IOSFODNN7EXAMPLE"
            ));
        }
        messages.push(json!({"role": role, "content": text}));
    }
    let body = json!({ "messages": messages });
    let call = call("anthropic", "bash", json!({"command": "ls"}));
    let config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "test",
        "heuristics_only": true,
        "redact_keys": ["mw_row_key"],
        "judge": {"provider_chain": [], "context_token_budget": 4000},
        "audit": {"log_dir": "/tmp", "retention_days": 7}
    }))
    .expect("test config parses");
    assert!(config.judge.limit_left_out("context_messages"));
    let context = JudgeContext::from_request(&call, &config, Some(&body));
    let window = context
        .legacy_window
        .clone()
        .expect("the old window is read");
    assert!(window.len() >= 3, "{} rows", window.len());
    for row in &window {
        assert!(
            context
                .recent_messages
                .iter()
                .any(|kept| kept.role == row.role && kept.content == row.content),
            "not found: {}",
            row.content
        );
    }
    PUT_BACK.with(|count| count.set(0));
    let (prompt, _) = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config);
    assert_eq!(PUT_BACK.with(std::cell::Cell::get), 0);
    assert!(
        prompt.contains("mw-mask-10"),
        "positive control: the masked row is shown"
    );
    assert!(
        !prompt.contains("hunter2-row-value"),
        "the configured key is masked"
    );
    assert_eq!(prompt.matches("mw-mask-10").count(), 1, "shown once");
}

/// review #19588 (2), review #19591: configured redaction is authoritative. A
/// key that masks the call's inline text in the Arguments block hides its
/// inline copy too, which the old binary still showed: the one stated
/// exception to "never less than the old binary", with a note. Without the
/// key the text is the call's own and is shown. A saved count of 0 and a
/// large new user row put the call over the budget, as in reviewer's case.
#[test]
fn a_configured_key_that_masks_the_inline_text_hides_its_copy_too() {
    let text = "review_ready_731 = 1";
    let row = format!("please check the module {}", "w".repeat(20_000));
    let body = json!({"messages": [{"role": "user", "content": row}]});
    let call = call("anthropic", "python", json!({"code": text}));
    for (keys, shown) in [(vec!["code".to_string()], false), (Vec::new(), true)] {
        let mut config = knob_config(json!({
            "context_token_budget": 4000,
            "context_messages": 0
        }));
        config.redact_keys = keys.clone();
        let context = JudgeContext::from_request(&call, &config, Some(&body));
        let (prompt, _) = render_judge_prompt(&call, &HeuristicVerdict::Allow, &context, &config);
        assert_eq!(prompt.contains("review_ready_731"), shown, "{keys:?}");
        assert_eq!(
            prompt.contains("A configured redaction key masks `code` above"),
            !shown,
            "{keys:?}"
        );
    }
}
