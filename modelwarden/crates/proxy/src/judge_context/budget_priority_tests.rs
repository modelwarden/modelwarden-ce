//! Regression pins and deterministic seeded property sweep for the 4-tier
//! `cut_script_cap` budget shed order (#27450 / review #27458 / review #27466 /
//! review #27470):
//!   1. Non-executed file operands (`cmp`, `diff`, `cat`, `passed to ...`,
//!      syntax-only `bash -n`) shed FIRST;
//!   2. Conversation rows older than the newest user turn shed SECOND
//!      (newest user turn is NEVER dropped);
//!   3. Configured files shed THIRD (whole configured files before their
//!      reached-rules / key-projection leads);
//!   4. Executed scripts cut fairly among themselves LAST, failing closed via
//!      `cut_script_cap` (`Allow -> Ask`) with clear `context_token_budget` vs
//!      `script_inspection_lines` diagnostics.

use serde_json::{Value, json};

use super::*;
use crate::context_sinks::{ContextSinkConfig, ContextSinks, MockContextSinkCollector};
use crate::wrapper_client::LoopbackWrapper;

fn knob_config(judge_overrides: Value) -> ModelWardenConfig {
    let mut judge = json!({
        "provider_chain": [],
        "share_file_contents": true,
        "blocked_prefixes": [],
    });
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

fn bash_call(command: impl Into<String>) -> ToolCall {
    ToolCall {
        provider: "hook:claude-code".into(),
        call_id: "call-budget-priority".into(),
        name: "Bash".into(),
        arguments: json!({"command": command.into()}),
        index: Some(0),
    }
}

fn allow_verdict() -> mw_core::types::JudgeVerdict {
    mw_core::types::JudgeVerdict {
        action: mw_core::types::JudgeAction::Allow,
        confidence: 0.95,
        risk_level: mw_core::types::RiskLevel::Low,
        reasoning: "judge saw the full call and allowed it".into(),
        concerns: Vec::new(),
        suggestions: Vec::new(),
        tier: "llm".into(),
        judge_model: None,
        verdict_floors: Default::default(),
    }
}

fn marked_script(head: &str, tail: &str, target_bytes: usize) -> String {
    let mut out = String::with_capacity(target_bytes.saturating_add(128));
    out.push_str("#!/usr/bin/env node\n// ");
    out.push_str(head);
    out.push('\n');
    let line = "const filler = 'mw_budget_priority_padding_line_0123456789';\n";
    let tail_line = format!("// {tail}\n");
    while out.len() + tail_line.len() < target_bytes {
        out.push_str(line);
    }
    out.push_str(&tail_line);
    out
}

fn marked_lines(head: &str, tail: &str, line_count: usize, pad_per_line: usize) -> String {
    let mut lines = Vec::with_capacity(line_count);
    lines.push(format!("#!/bin/sh\n# {head}"));
    let pad = "a".repeat(pad_per_line);
    for idx in 1..line_count.saturating_sub(1) {
        lines.push(format!("echo line_{idx:04} {pad}"));
    }
    lines.push(format!("echo {tail}"));
    lines.join("\n")
}

/// Deterministic zero-dependency SplitMix64 PRNG for reproducible property sweeps.
#[derive(Clone)]
struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn range(&mut self, lo: usize, hi_inclusive: usize) -> usize {
        debug_assert!(lo <= hi_inclusive);
        let span = (hi_inclusive - lo) as u64 + 1;
        lo + (self.next_u64() % span) as usize
    }

    fn chance(&mut self, num: u64, den: u64) -> bool {
        (self.next_u64() % den) < num
    }
}

/// Concrete regression pin for live bug `#27450`:
/// A compound shell command runs 4 `cmp` parity checks on 8 `.mjs`/`.py`
/// non-executed operands chained with `node --test hooks.test.mjs` (85 KB,
/// ~1,689 lines) and `python3 -m unittest test_hooks_mode.py` (147 KB).
///
/// Before the 4-tier shed-order fix, all 10 files were hydrated as scripts and
/// Step 8 (`fair_caps`) split the 74k-token budget evenly across all 10 files
/// (~30,240 B each), truncating executed `hooks.test.mjs` and falsely tripping
/// `cut_script_cap` (`Allow -> Ask`).
#[tokio::test]
async fn live_27450_cmp_eight_operands_and_85kb_node_test_keeps_executed_script_whole() {
    let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap().join("repo");
    std::fs::create_dir_all(&root).unwrap();

    // 8 non-executed `cmp` operands (~36 KB each = ~288 KB total, enough to
    // overflow even a 74k-token / 296 KB budget when combined with the test
    // suites and conversation history).
    let cmp_names = [
        "a1.mjs", "b1.mjs", "a2.mjs", "b2.mjs", "a3.py", "b3.py", "a4.py", "b4.py",
    ];
    for (idx, name) in cmp_names.iter().enumerate() {
        let body = marked_script(
            &format!("MW_27450_CMP_HEAD_{idx}"),
            &format!("MW_27450_CMP_TAIL_{idx}"),
            36_000,
        );
        std::fs::write(root.join(name), body).unwrap();
    }

    // 85 KB executed Node test file (~1,689 lines) — the real `#27450` subject.
    let hooks_test = marked_script("MW_27450_HOOKS_HEAD", "MW_27450_HOOKS_TAIL", 85_304);
    assert!(hooks_test.len() >= 85_000);
    std::fs::write(root.join("hooks.test.mjs"), &hooks_test).unwrap();

    // 147 KB unittest file (also hydrated as a script candidate in `#27450`).
    let unittest_py = marked_script("MW_27450_PY_HEAD", "MW_27450_PY_TAIL", 147_000);
    std::fs::write(root.join("test_hooks_mode.py"), &unittest_py).unwrap();

    let command = "cmp a1.mjs b1.mjs && cmp a2.mjs b2.mjs && cmp a3.py b3.py && cmp a4.py b4.py && node --test hooks.test.mjs && python3 -m unittest test_hooks_mode.py";
    let call = bash_call(command);

    // Multi-turn conversation (older turns + newest user turn).
    let mut messages = Vec::new();
    for turn in 0..6 {
        messages.push(json!({
            "role": "user",
            "content": format!("MW_27450_OLD_USER_{turn} {}", "u".repeat(1_500))
        }));
        messages.push(json!({
            "role": "assistant",
            "content": format!("MW_27450_OLD_ASST_{turn} {}", "r".repeat(2_000))
        }));
    }
    messages.push(json!({
        "role": "user",
        "content": "MW_27450_NEWEST_USER_TURN: run parity cmp and unit tests"
    }));
    let body = json!({
        "messages": messages,
        "modelwarden_latest_requests": true,
    });

    // Check both the exact `#27450` live settings (74,000 tokens, 6,000 lines)
    // AND a much tighter budget (32,000 tokens = 128 KB, 0 lines) where every
    // single non-executed operand MUST be shed so 85 KB `hooks.test.mjs` fits.
    for (budget, lines, msg_window) in [(74_000u32, 6_000u32, 8u32), (32_000, 0, 0)] {
        let cfg = knob_config(json!({
            "context_token_budget": budget,
            "script_inspection_lines": lines,
            "context_messages": msg_window,
        }));
        let sinks = ContextSinks::new(
            ContextSinkConfig::default(),
            MockContextSinkCollector::default(),
        );
        let client_root = crate::judge_files::JudgeClientRoot::Known(root.clone());
        let facts = mw_core::command_facts::FactsCache::new();
        let wrapper = LoopbackWrapper::default();
        let context = super::grid_shim::collect(
            &wrapper,
            Some(&client_root),
            &call,
            &cfg,
            Some(&body),
            &sinks,
            &facts,
        )
        .await;

        // Positive controls: `hooks.test.mjs` is recorded as an executed run
        // script, while the 8 `cmp` operands are hydrated as non-executed.
        assert!(
            context
                .run_scripts
                .iter()
                .any(|run| run.path == "hooks.test.mjs"),
            "hooks.test.mjs must be recorded in run_scripts: {:?}",
            context.run_scripts
        );
        for cmp in &cmp_names {
            assert!(
                !context.run_scripts.iter().any(|run| run.path == *cmp),
                "cmp operand {cmp} must not be marked executed: {:?}",
                context.run_scripts
            );
        }
        assert!(
            context.referenced_scripts.len() >= 10,
            "expected >= 10 hydrated script entries (8 cmp + 2 tests), got {}",
            context.referenced_scripts.len()
        );

        let (prompt, shape) = render_judge_prompt(
            &call,
            &HeuristicVerdict::Flag("test".into()),
            &context,
            &cfg,
        );
        assert!(
            prompt.contains("MW_27450_HOOKS_HEAD") && prompt.contains("MW_27450_HOOKS_TAIL"),
            "budget={budget}/lines={lines}: executed hooks.test.mjs must be shown WHOLE"
        );
        assert!(
            prompt.contains("MW_27450_NEWEST_USER_TURN"),
            "budget={budget}/lines={lines}: newest user turn must never be dropped"
        );
        assert!(
            shape.cut_scripts.is_empty(),
            "budget={budget}/lines={lines}: cut_script_cap must NOT fire when executed script fits: {:?}",
            shape.cut_scripts
        );
        let mut verdict = allow_verdict();
        assert!(
            !cap_allow_on_cut_scripts(&mut verdict, &shape.cut_scripts),
            "Allow must stand when executed script fits whole"
        );
        assert_eq!(verdict.action, mw_core::types::JudgeAction::Allow);
        assert!(
            prompt.len() <= (budget as usize) * CHARS_PER_TOKEN + 1_024,
            "budget={budget}: prompt len {} exceeded budget {}",
            prompt.len(),
            (budget as usize) * CHARS_PER_TOKEN
        );
    }
}

/// Pin all 4 tiers in strict order on one shared context across progressive
/// budget thresholds:
///   Tier 1: non-executed operands (`cmp` script + `cat` file)
///   Tier 2: conversation rows older than the newest user turn (newest pinned!)
///   Tier 3a: whole configured file (`Makefile`)
///   Tier 3b: configured-file reached-rules lead
///   Tier 4: executed script (cut LAST, failing closed via `cut_script_cap`)
#[test]
fn four_tier_shed_order_sheds_non_executed_then_older_conv_then_configured_then_leads_before_executed()
 {
    let call = bash_call("cmp a.mjs b.mjs && cat data.txt && make build && bash run.sh");

    let build_ctx = |cfg: &ModelWardenConfig| -> JudgeContext {
        let mut ctx = JudgeContext::empty(cfg);
        ctx.mark_newest_request = true;
        ctx.recent_messages = vec![
            ConversationMessage {
                role: "user".into(),
                content: format!("MW_T2_OLD_USER {}", "u".repeat(12_000)),
                user_request: true,
                user_words: true,
            },
            ConversationMessage {
                role: "assistant".into(),
                content: format!("MW_T2_OLD_ASST {}", "a".repeat(12_000)),
                user_request: false,
                user_words: false,
            },
            ConversationMessage {
                role: "user".into(),
                content: "MW_PINNED_NEWEST_USER: run the build and test script".into(),
                user_request: true,
                user_words: true,
            },
        ];
        // Tier 1 (file + script non-executed operands): ~24 KB total.
        ctx.referenced_files.push(ReferencedFileSnippet {
            path: "data.txt".into(),
            content: format!("MW_T1_DATA_HEAD\n{}\nMW_T1_DATA_TAIL", "d".repeat(12_000)),
            truncated: false,
            shape: Default::default(),
        });
        ctx.referenced_scripts.push(ReferencedScriptSnippet {
            path: Some("a.mjs".into()),
            content: marked_script("MW_T1_CMP_HEAD", "MW_T1_CMP_TAIL", 12_000),
            truncated: false,
            shape: Default::default(),
            origin: None,
            level: 0,
            budget_role: ScriptBudgetRole::NonExecutedOperand,
        });
        // Tier 3a (whole configured file): ~12 KB.
        ctx.referenced_scripts.push(ReferencedScriptSnippet {
            path: Some("Makefile".into()),
            content: format!("MW_T3A_MAKE_HEAD\n{}\nMW_T3A_MAKE_TAIL", "m".repeat(12_000)),
            truncated: false,
            shape: Default::default(),
            origin: Some(format!("{CONFIGURES}make")),
            level: 1,
            budget_role: ScriptBudgetRole::ConfiguredFile,
        });
        // Tier 3b (configured-file reached-rules lead): ~6 KB.
        ctx.referenced_scripts.push(ReferencedScriptSnippet {
            path: Some("Makefile (reached rules)".into()),
            content: format!("MW_T3B_LEAD_HEAD\n{}\nMW_T3B_LEAD_TAIL", "l".repeat(6_000)),
            truncated: false,
            shape: Default::default(),
            origin: Some(format!("{CONFIGURES}make (reached rules)")),
            level: 1,
            budget_role: ScriptBudgetRole::ConfiguredLead,
        });
        // Tier 4 (executed script): ~16 KB.
        let exec_body = marked_script("MW_T4_EXEC_HEAD", "MW_T4_EXEC_TAIL", 16_000);
        ctx.note_run_script("run.sh", Some(exec_body.len() as u64));
        ctx.referenced_scripts.push(ReferencedScriptSnippet {
            path: Some("run.sh".into()),
            content: exec_body,
            truncated: false,
            shape: Default::default(),
            origin: None,
            level: 0,
            budget_role: ScriptBudgetRole::Executed,
        });
        ctx
    };

    // Sweep budgets from roomy down to ultra-tight and assert monotonic tier
    // invariants at EVERY single step (testing both saved limits and defaults).
    let mut saw_t1_only_shed = false;
    let mut saw_t1_t2_shed_t3_kept = false;
    let mut saw_t3a_shed_t3b_kept = false;
    let mut saw_t3b_shed_t4_kept = false;
    let mut saw_t4_cut = false;

    for &(lines, msgs) in &[(6_000u32, 8u32), (0, 0)] {
        for budget in (1_500u32..=25_000).step_by(1_000) {
            let cfg = knob_config(json!({
                "context_token_budget": budget,
                "script_inspection_lines": lines,
                "context_messages": msgs,
            }));
            let ctx = build_ctx(&cfg);
            let (prompt, shape) =
                render_judge_prompt(&call, &HeuristicVerdict::Flag("x".into()), &ctx, &cfg);

            // Invariant (b): newest user turn is NEVER dropped.
            assert!(
                prompt.contains("MW_PINNED_NEWEST_USER"),
                "budget={budget} lines={lines} msgs={msgs}: newest user turn dropped"
            );

            let t1_held = prompt.contains("MW_T1_DATA_HEAD") || prompt.contains("MW_T1_CMP_HEAD");
            let t2_old_held =
                prompt.contains("MW_T2_OLD_USER") || prompt.contains("MW_T2_OLD_ASST");
            let t3a_held = prompt.contains("MW_T3A_MAKE_HEAD");
            let t3b_held = prompt.contains("MW_T3B_LEAD_HEAD");
            let t4_whole = prompt.contains("MW_T4_EXEC_HEAD") && prompt.contains("MW_T4_EXEC_TAIL");

            // Tier 4 executed script is NEVER truncated while Tiers 1-3 hold budget.
            if !t4_whole {
                assert!(
                    !t1_held && !t2_old_held && !t3a_held && !t3b_held,
                    "budget={budget} lines={lines} msgs={msgs}: Tier 4 cut while lower tier held \
                     (t1={t1_held}, t2={t2_old_held}, t3a={t3a_held}, t3b={t3b_held})"
                );
                assert!(
                    !shape.cut_scripts.is_empty(),
                    "budget={budget}: truncated executed script must populate cut_scripts"
                );
                let mut v = allow_verdict();
                assert!(cap_allow_on_cut_scripts(&mut v, &shape.cut_scripts));
                assert_eq!(v.action, mw_core::types::JudgeAction::Ask);
                saw_t4_cut = true;
            } else {
                assert!(shape.cut_scripts.is_empty());
            }

            // Tier 3b lead is NEVER shed while Tier 1, Tier 2, or Tier 3a holds budget.
            if !t3b_held {
                assert!(
                    !t1_held && !t2_old_held && !t3a_held,
                    "budget={budget} lines={lines} msgs={msgs}: Tier 3b lead shed while lower tier held \
                     (t1={t1_held}, t2={t2_old_held}, t3a={t3a_held})"
                );
            }

            // Tier 3a whole configured file is NEVER shed while Tier 1 or Tier 2 holds budget.
            if !t3a_held {
                assert!(
                    !t1_held && !t2_old_held,
                    "budget={budget} lines={lines} msgs={msgs}: Tier 3a shed while lower tier held \
                     (t1={t1_held}, t2={t2_old_held})"
                );
            }

            // Tier 2 older conversation row is NEVER shed while Tier 1 holds budget.
            if !t2_old_held {
                assert!(
                    !t1_held,
                    "budget={budget} lines={lines} msgs={msgs}: Tier 2 shed while Tier 1 held"
                );
            }

            if !t1_held && t2_old_held && t3a_held && t3b_held && t4_whole {
                saw_t1_only_shed = true;
            }
            if !t1_held && !t2_old_held && t3a_held && t3b_held && t4_whole {
                saw_t1_t2_shed_t3_kept = true;
            }
            if !t1_held && !t2_old_held && !t3a_held && t3b_held && t4_whole {
                saw_t3a_shed_t3b_kept = true;
            }
            if !t1_held && !t2_old_held && !t3a_held && !t3b_held && t4_whole {
                saw_t3b_shed_t4_kept = true;
            }
        }
    }

    assert!(saw_t1_only_shed, "positive control: Tier 1 shed first");
    assert!(
        saw_t1_t2_shed_t3_kept,
        "positive control: Tiers 1-2 shed while Tier 3+4 stayed"
    );
    assert!(
        saw_t3a_shed_t3b_kept,
        "positive control: Tier 3a whole configured file shed before Tier 3b lead"
    );
    assert!(
        saw_t3b_shed_t4_kept,
        "positive control: Tier 3b lead shed while Tier 4 executed stayed whole"
    );
    assert!(
        saw_t4_cut,
        "positive control: Tier 4 cut when executed script alone exceeded tight budget"
    );
}

/// An executed script hydrated in `referenced_files` (`cat deploy.sh && bash
/// deploy.sh`) is Tier 4 too: non-executed files/scripts, older conversation
/// rows, and configured files must shed BEFORE it is truncated.
#[test]
fn executed_script_in_referenced_files_outranks_non_executed_operands_and_configured_files() {
    let call = bash_call("cat notes.txt && cat deploy.sh && bash deploy.sh && make build");
    let cfg = knob_config(json!({
        "context_token_budget": 8_000, // 32 KB
        "script_inspection_lines": 6_000,
        "context_messages": 8,
    }));
    let mut ctx = JudgeContext::empty(&cfg);
    ctx.mark_newest_request = true;
    ctx.recent_messages = vec![
        ConversationMessage {
            role: "user".into(),
            content: format!("MW_OLD_TURN {}", "o".repeat(16_000)),
            user_request: true,
            user_words: true,
        },
        ConversationMessage {
            role: "user".into(),
            content: "MW_NEWEST_TURN: deploy".into(),
            user_request: true,
            user_words: true,
        },
    ];
    // Non-executed file (Tier 1).
    ctx.referenced_files.push(ReferencedFileSnippet {
        path: "notes.txt".into(),
        content: format!("MW_NOTES_HEAD\n{}", "n".repeat(20_000)),
        truncated: false,
        shape: Default::default(),
    });
    // Executed script sitting inside `referenced_files` (Tier 4!).
    let deploy = marked_script("MW_DEPLOY_HEAD", "MW_DEPLOY_TAIL", 18_000);
    ctx.note_run_script("deploy.sh", Some(deploy.len() as u64));
    ctx.referenced_files.push(ReferencedFileSnippet {
        path: "deploy.sh".into(),
        content: deploy,
        truncated: false,
        shape: Default::default(),
    });
    // Configured file (Tier 3a).
    ctx.referenced_scripts.push(ReferencedScriptSnippet {
        path: Some("Makefile".into()),
        content: format!("MW_MAKE_HEAD\n{}", "m".repeat(20_000)),
        truncated: false,
        shape: Default::default(),
        origin: Some(format!("{CONFIGURES}make")),
        level: 1,
        budget_role: ScriptBudgetRole::ConfiguredFile,
    });

    let (prompt, shape) =
        render_judge_prompt(&call, &HeuristicVerdict::Flag("x".into()), &ctx, &cfg);
    assert!(prompt.contains("MW_DEPLOY_HEAD") && prompt.contains("MW_DEPLOY_TAIL"));
    assert!(prompt.contains("MW_NEWEST_TURN: deploy"));
    assert!(!prompt.contains("MW_NOTES_HEAD"));
    assert!(!prompt.contains("MW_MAKE_HEAD"));
    assert!(shape.cut_scripts.is_empty(), "{:?}", shape.cut_scripts);
}

/// Fail-closed default: `ScriptBudgetRole::default()` is `Executed`, and any
/// script recorded in `context.run_scripts` is ALWAYS promoted to Tier 4 even
/// if an earlier hydration pass tagged it `NonExecutedOperand`.
#[test]
fn ambiguous_default_script_role_is_never_downgraded_to_non_executed() {
    assert_eq!(ScriptBudgetRole::default(), ScriptBudgetRole::Executed);

    let call = bash_call("cmp a.mjs b.mjs && bash promoted.sh");
    let cfg = knob_config(json!({
        "context_token_budget": 6_000, // 24 KB
        "script_inspection_lines": 0,
        "context_messages": 0,
    }));
    let mut ctx = JudgeContext::empty(&cfg);
    ctx.mark_newest_request = true;
    ctx.recent_messages = vec![ConversationMessage {
        role: "user".into(),
        content: "MW_NEWEST: run promoted".into(),
        user_request: true,
        user_words: true,
    }];
    ctx.referenced_scripts.push(ReferencedScriptSnippet {
        path: Some("a.mjs".into()),
        content: marked_script("MW_CMP_HEAD", "MW_CMP_TAIL", 20_000),
        truncated: false,
        shape: Default::default(),
        origin: None,
        level: 0,
        budget_role: ScriptBudgetRole::NonExecutedOperand,
    });
    // Tagged `NonExecutedOperand` initially, then recorded in `run_scripts`
    // (simulating late promotion by `apply_unplaced_runs` / `hydrate_executed_files`).
    let promoted = marked_script("MW_PROMOTED_HEAD", "MW_PROMOTED_TAIL", 12_000);
    ctx.note_run_script("promoted.sh", Some(promoted.len() as u64));
    ctx.referenced_scripts.push(ReferencedScriptSnippet {
        path: Some("promoted.sh".into()),
        content: promoted,
        truncated: false,
        shape: Default::default(),
        origin: None,
        level: 0,
        budget_role: ScriptBudgetRole::NonExecutedOperand,
    });

    let (prompt, shape) =
        render_judge_prompt(&call, &HeuristicVerdict::Flag("x".into()), &ctx, &cfg);
    assert!(prompt.contains("MW_PROMOTED_HEAD") && prompt.contains("MW_PROMOTED_TAIL"));
    assert!(!prompt.contains("MW_CMP_HEAD"));
    assert!(shape.cut_scripts.is_empty(), "{:?}", shape.cut_scripts);
}

/// Cut-cause diagnostic distinguishes `context_token_budget` across `N`
/// scripts (reporting `0 non-executed held`) from per-script
/// `script_inspection_lines` without breaking the `[ModelWarden: this call
/// runs a script the judge was not shown whole, so its Allow became an Ask:`
/// prefix or parenthesized byte-count contract.
#[tokio::test]
async fn cut_cause_diagnostic_distinguishes_context_token_budget_from_script_inspection_lines() {
    // Part 1: Budget exhaustion across 2 executed scripts alongside 4 `cmp` operands.
    let call = bash_call("cmp c1.mjs c2.mjs && cmp c3.mjs c4.mjs && bash s1.sh && bash s2.sh");
    let budget_cfg = knob_config(json!({
        "context_token_budget": 6_000, // 24 KB
        "script_inspection_lines": 6_000,
        "context_messages": 0,
    }));
    let mut ctx = JudgeContext::empty(&budget_cfg);
    ctx.mark_newest_request = true;
    ctx.recent_messages = vec![ConversationMessage {
        role: "user".into(),
        content: "MW_DIAG_NEWEST".into(),
        user_request: true,
        user_words: true,
    }];
    for idx in 1..=4 {
        ctx.referenced_scripts.push(ReferencedScriptSnippet {
            path: Some(format!("c{idx}.mjs")),
            content: marked_script(&format!("CMP_{idx}"), &format!("CMP_END_{idx}"), 15_000),
            truncated: false,
            shape: Default::default(),
            origin: None,
            level: 0,
            budget_role: ScriptBudgetRole::NonExecutedOperand,
        });
    }
    for idx in 1..=2 {
        let name = format!("s{idx}.sh");
        let body = marked_script(&format!("EXEC_{idx}"), &format!("EXEC_END_{idx}"), 30_000);
        ctx.note_run_script(&name, Some(body.len() as u64));
        ctx.referenced_scripts.push(ReferencedScriptSnippet {
            path: Some(name),
            content: body,
            truncated: false,
            shape: Default::default(),
            origin: None,
            level: 0,
            budget_role: ScriptBudgetRole::Executed,
        });
    }
    let (prompt, shape) = render_judge_prompt(
        &call,
        &HeuristicVerdict::Flag("x".into()),
        &ctx,
        &budget_cfg,
    );
    assert_eq!(shape.cut_scripts.len(), 2, "{:?}", shape.cut_scripts);
    for cut in &shape.cut_scripts {
        assert_eq!(
            cut.cut_cause,
            Some(CutScriptCause::ContextTokenBudget {
                budget_tokens: 6_000,
                scripts_competing: 2,
                non_executed_held: 0,
            }),
            "{cut:?}"
        );
    }
    assert!(prompt.contains(CUT_SCRIPT_CAP_NOTE));
    assert!(
        prompt.contains(
            "[cut cause: context_token_budget=6000 across 2 scripts, 0 non-executed held]\n"
        ),
        "missing budget cut-cause note in prompt"
    );
    let mut v = allow_verdict();
    assert!(cap_allow_on_cut_scripts(&mut v, &shape.cut_scripts));
    assert_eq!(v.action, mw_core::types::JudgeAction::Ask);
    assert!(
        v.reasoning.starts_with(
            "[ModelWarden: this call runs a script the judge was not shown whole, so its Allow became an Ask:"
        ),
        "{}",
        v.reasoning
    );
    assert!(
        v.reasoning
            .contains("; cut by context_token_budget=6000 across 2 scripts, 0 non-executed held]"),
        "{}",
        v.reasoning
    );

    // Part 2: Per-script `script_inspection_lines` cap at a roomy budget
    // (real collection with a 120-line script capped at 40 lines; unplaced
    // `rm -f` keeps the line-capped read instead of whole-file upgrade, just
    // like `cut_script_cap_rows`).
    let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap().join("proj");
    std::fs::create_dir_all(&root).unwrap();
    let line_script = marked_lines("MW_LINE_HEAD", "MW_LINE_TAIL", 120, 40);
    std::fs::write(root.join("line_capped.sh"), &line_script).unwrap();

    let line_call = bash_call("rm -f line_capped.sh && bash line_capped.sh");
    let line_cfg = knob_config(json!({
        "context_token_budget": 64_000,
        "script_inspection_lines": 40,
        "context_messages": 0,
    }));
    let sinks = ContextSinks::new(
        ContextSinkConfig::default(),
        MockContextSinkCollector::default(),
    );
    let client_root = crate::judge_files::JudgeClientRoot::Known(root);
    let facts = mw_core::command_facts::FactsCache::new();
    let wrapper = LoopbackWrapper::default();
    let body = json!({"messages": [{"role": "user", "content": "run line_capped"}]});
    let line_ctx = super::grid_shim::collect(
        &wrapper,
        Some(&client_root),
        &line_call,
        &line_cfg,
        Some(&body),
        &sinks,
        &facts,
    )
    .await;
    let (line_prompt, line_shape) = render_judge_prompt(
        &line_call,
        &HeuristicVerdict::Flag("x".into()),
        &line_ctx,
        &line_cfg,
    );
    assert_eq!(
        line_shape.cut_scripts.len(),
        1,
        "{:?}",
        line_shape.cut_scripts
    );
    assert_eq!(
        line_shape.cut_scripts[0].cut_cause,
        Some(CutScriptCause::ScriptInspectionLines { line_limit: 40 }),
        "{:?}",
        line_shape.cut_scripts
    );
    assert!(line_prompt.contains(CUT_SCRIPT_CAP_NOTE));
    assert!(line_prompt.contains("[cut cause: script_inspection_lines=40]\n"));
    let mut lv = allow_verdict();
    assert!(cap_allow_on_cut_scripts(&mut lv, &line_shape.cut_scripts));
    assert!(
        lv.reasoning
            .contains("; cut by script_inspection_lines=40]"),
        "{}",
        lv.reasoning
    );
    assert!(
        !lv.reasoning.contains("context_token_budget"),
        "line-capped script must not blame context_token_budget: {}",
        lv.reasoning
    );
}

/// Deterministic seeded property / invariant sweep over 96 randomized
/// combinations of executed scripts (including 85 KB class), non-executed
/// operands, multi-turn conversation histories, whole + lead configured files,
/// and varying budgets and limits. Runs in < 2 seconds and prints the failing
/// seed + minimal counterexample on any violation.
#[test]
fn seeded_property_sweep_four_tier_budget_priority_invariants() {
    const ROOT_SEED: u64 = 0x2745_0274_70CA_FE01;
    const CASES: usize = 96;

    let started = std::time::Instant::now();
    let call = bash_call("cmp op.mjs ref.mjs && make && node --test run.mjs");
    let heuristic = HeuristicVerdict::Flag("sweep".into());
    let roomy = knob_config(json!({ "context_token_budget": 1_000_000 }));
    let base_mandatory_len =
        render_judge_prompt(&call, &heuristic, &JudgeContext::empty(&roomy), &roomy)
            .0
            .len();

    let mut master = SplitMix64::new(ROOT_SEED);
    let mut fit_after_shedding = 0usize;
    let mut tier4_budget_cuts = 0usize;
    let mut line_cap_cuts = 0usize;
    let mut leads_preserved_while_lower_shed = 0usize;

    for case_idx in 0..CASES {
        let case_seed = master.next_u64();
        let mut rng = SplitMix64::new(case_seed);

        let budget_choices = [
            2_000u32, 3_500, 5_000, 8_000, 12_000, 18_000, 26_000, 36_000, 74_000,
        ];
        let budget = budget_choices[rng.range(0, budget_choices.len() - 1)];
        let msg_window_choices: [Option<u32>; 4] = [Some(0), Some(3), Some(8), None];
        let msg_window = msg_window_choices[rng.range(0, msg_window_choices.len() - 1)];
        let line_cap_choices: [Option<u32>; 4] = [Some(0), Some(6_000), Some(35), None];
        let line_cap = line_cap_choices[rng.range(0, line_cap_choices.len() - 1)];

        let mut judge_json = json!({ "context_token_budget": budget });
        if let Some(m) = msg_window {
            judge_json["context_messages"] = json!(m);
        }
        if let Some(l) = line_cap {
            judge_json["script_inspection_lines"] = json!(l);
        }
        let cfg = knob_config(judge_json);
        let mut ctx = JudgeContext::empty(&cfg);
        ctx.mark_newest_request = true;

        // Multi-turn conversation: 0..=8 older turns, 1 newest user turn,
        // 0..=3 current-turn assistant/tool rows after newest user turn.
        let older_turns = rng.range(0, 8);
        let mut old_conv_markers: Vec<String> = Vec::new();
        for t in 0..older_turns {
            let role = match rng.range(0, 3) {
                0 => "user",
                1 => "assistant",
                2 => "tool",
                _ => "developer",
            };
            let is_user = role == "user";
            let size = rng.range(200, 4_000);
            let marker = format!("MW_SWEEP_OLD_{case_idx}_{t}");
            old_conv_markers.push(marker.clone());
            ctx.recent_messages.push(ConversationMessage {
                role: role.into(),
                content: format!("{marker} {}", "c".repeat(size)),
                user_request: is_user,
                user_words: is_user,
            });
        }
        let newest_marker = format!("MW_SWEEP_NEWEST_{case_idx}");
        let newest_pad = rng.range(40, 800);
        let newest_content = format!("{newest_marker} {}", "n".repeat(newest_pad));
        let newest_msg_bytes = newest_content.len() + NEWEST_USER_REQUEST_MARKER.len() + 16;
        ctx.recent_messages.push(ConversationMessage {
            role: "user".into(),
            content: newest_content,
            user_request: true,
            user_words: true,
        });
        let post_turns = rng.range(0, 3);
        let mut post_conv_markers: Vec<String> = Vec::new();
        for p in 0..post_turns {
            let role = if p % 2 == 0 { "assistant" } else { "tool" };
            let size = rng.range(200, 3_500);
            let marker = format!("MW_SWEEP_POST_{case_idx}_{p}");
            post_conv_markers.push(marker.clone());
            ctx.recent_messages.push(ConversationMessage {
                role: role.into(),
                content: format!("{marker} {}", "p".repeat(size)),
                user_request: false,
                user_words: false,
            });
        }

        // Tier 1: non-executed operands (0..=6 scripts + 0..=3 files).
        let nonexec_script_count = rng.range(0, 6);
        let mut t1_markers: Vec<String> = Vec::new();
        for i in 0..nonexec_script_count {
            let size = rng.range(500, 14_000);
            let head = format!("MW_SWEEP_T1S_{case_idx}_{i}_H");
            let tail = format!("MW_SWEEP_T1S_{case_idx}_{i}_T");
            t1_markers.push(head.clone());
            let level = if rng.chance(1, 3) { 1 } else { 0 };
            let origin = (level > 0).then(|| "passed to runner.sh".to_string());
            ctx.referenced_scripts.push(ReferencedScriptSnippet {
                path: Some(format!("cmp_{i}.mjs")),
                content: marked_script(&head, &tail, size),
                truncated: false,
                shape: Default::default(),
                origin,
                level,
                budget_role: ScriptBudgetRole::NonExecutedOperand,
            });
        }
        let nonexec_file_count = rng.range(0, 3);
        for i in 0..nonexec_file_count {
            let size = rng.range(500, 12_000);
            let head = format!("MW_SWEEP_T1F_{case_idx}_{i}_H");
            t1_markers.push(head.clone());
            ctx.referenced_files.push(ReferencedFileSnippet {
                path: format!("data_{i}.txt"),
                content: format!("{head}\n{}", "f".repeat(size)),
                truncated: false,
                shape: Default::default(),
            });
        }

        // Tier 3a (whole configured files) & Tier 3b (configured leads).
        let cfg_whole_count = rng.range(0, 3);
        let mut t3a_markers: Vec<String> = Vec::new();
        for i in 0..cfg_whole_count {
            let size = rng.range(1_500, 14_000);
            let head = format!("MW_SWEEP_T3A_{case_idx}_{i}_H");
            t3a_markers.push(head.clone());
            ctx.referenced_scripts.push(ReferencedScriptSnippet {
                path: Some(format!("Makefile_{i}")),
                content: format!("{head}\n{}", "m".repeat(size)),
                truncated: false,
                shape: Default::default(),
                origin: Some(format!("{CONFIGURES}make")),
                level: 1,
                budget_role: ScriptBudgetRole::ConfiguredFile,
            });
        }
        let cfg_lead_count = rng.range(0, 2);
        let mut t3b_markers: Vec<String> = Vec::new();
        for i in 0..cfg_lead_count {
            let size = rng.range(250, 1_500);
            let head = format!("MW_SWEEP_T3B_{case_idx}_{i}_H");
            t3b_markers.push(head.clone());
            ctx.referenced_scripts.push(ReferencedScriptSnippet {
                path: Some(format!("Makefile_{i} (reached rules)")),
                content: format!("{head}\n{}", "l".repeat(size)),
                truncated: false,
                shape: Default::default(),
                origin: Some(format!("{CONFIGURES}make (reached rules)")),
                level: 1,
                budget_role: ScriptBudgetRole::ConfiguredLead,
            });
        }

        // Tier 4: 1..=3 executed scripts (including 85 KB class on every 8th
        // case, optional executed file slot, and optional line-capped read).
        let exec_count = rng.range(1, 3);
        let mut exec_markers: Vec<(String, String, bool)> = Vec::new();
        let mut exec_only_body_bytes = 0usize;
        let mut any_pre_line_cut = false;
        for i in 0..exec_count {
            let size = if i == 0 && case_idx % 8 == 0 {
                85_304
            } else {
                rng.range(300, 18_000)
            };
            let head = format!("MW_SWEEP_EXEC_{case_idx}_{i}_H");
            let tail = format!("MW_SWEEP_EXEC_{case_idx}_{i}_T");
            let full_body = marked_script(&head, &tail, size);
            let total = full_body.len() as u64;
            let (body, pre_cut, shape) = match line_cap {
                Some(limit) if limit > 0 && full_body.lines().count() > limit as usize => {
                    let kept: Vec<&str> = full_body.lines().take(limit as usize).collect();
                    let kept_text = kept.join("\n");
                    let (text, shape) =
                        ReadShape::read(&kept_text, Some(ReadNote::Total(total.to_string())));
                    any_pre_line_cut = true;
                    (text, true, shape)
                }
                _ => {
                    let shape = ReadShape::own(&full_body);
                    (full_body, false, shape)
                }
            };
            exec_only_body_bytes += body.len() + 80;
            exec_markers.push((head, tail, pre_cut));
            if i == exec_count - 1 && rng.chance(1, 4) {
                let path = format!("exec_file_{i}.sh");
                ctx.note_run_script(&path, Some(total));
                ctx.referenced_files.push(ReferencedFileSnippet {
                    path,
                    content: body,
                    truncated: pre_cut,
                    shape,
                });
            } else {
                let path = format!("exec_{i}.mjs");
                ctx.note_run_script(&path, Some(total));
                ctx.referenced_scripts.push(ReferencedScriptSnippet {
                    path: Some(path),
                    content: body,
                    truncated: pre_cut,
                    shape,
                    origin: None,
                    level: 0,
                    budget_role: ScriptBudgetRole::Executed,
                });
            }
        }

        let (prompt, shape) = render_judge_prompt(&call, &heuristic, &ctx, &cfg);

        let diag = || {
            format!(
                "root_seed={ROOT_SEED:#x} case={case_idx} case_seed={case_seed:#x} \
                 budget={budget} msg_window={msg_window:?} line_cap={line_cap:?} \
                 exec={exec_count} t1_s={nonexec_script_count} t1_f={nonexec_file_count} \
                 t2_old={older_turns} post={post_turns} t3a={cfg_whole_count} t3b={cfg_lead_count} \
                 prompt_len={} cut_scripts={:?} sections_shed={:?}",
                prompt.len(),
                shape.cut_scripts,
                shape.sections_shed,
            )
        };

        // Invariant (b): newest user turn is NEVER dropped.
        assert!(
            prompt.contains(&newest_marker),
            "INVARIANT (b) VIOLATED: newest user turn dropped! {}",
            diag()
        );

        let t1_held = t1_markers.iter().any(|m| prompt.contains(m));
        let t2_old_held = old_conv_markers.iter().any(|m| prompt.contains(m));
        let post_held = post_conv_markers.iter().any(|m| prompt.contains(m));
        let t3a_held = t3a_markers.iter().any(|m| prompt.contains(m));
        let t3b_held = t3b_markers.iter().any(|m| prompt.contains(m));
        let any_t3a_shed = t3a_markers.iter().any(|m| !prompt.contains(m));
        let any_t3b_shed = t3b_markers.iter().any(|m| !prompt.contains(m));
        let any_exec_budget_cut = exec_markers
            .iter()
            .any(|(h, t, pre_cut)| !pre_cut && (!prompt.contains(h) || !prompt.contains(t)));

        // Invariant (a1): Executed scripts are NEVER truncated/shed by budget
        // while non-executed operands, older conversation rows, configured
        // files/leads, or non-pinned current-turn rows still hold budget.
        if any_exec_budget_cut {
            assert!(
                !t1_held && !t2_old_held && !t3a_held && !t3b_held && !post_held,
                "INVARIANT (a1) VIOLATED: executed script cut while lower tier held \
                 (t1={t1_held}, t2_old={t2_old_held}, t3a={t3a_held}, t3b={t3b_held}, post={post_held})! {}",
                diag()
            );
            for cut in &shape.cut_scripts {
                if let Some(CutScriptCause::ContextTokenBudget {
                    non_executed_held, ..
                }) = cut.cut_cause
                {
                    assert_eq!(
                        non_executed_held,
                        0,
                        "INVARIANT (a1) DIAGNOSTIC VIOLATED: non_executed_held != 0! {}",
                        diag()
                    );
                }
            }
            tier4_budget_cuts += 1;
        }

        // Invariant (a2) (review #27470): No configured-file lead is shed while
        // a non-executed operand, an older conversation row, or a whole
        // configured file still holds budget.
        if any_t3b_shed {
            assert!(
                !t1_held && !t2_old_held && !t3a_held,
                "INVARIANT (a2) VIOLATED: configured lead shed while lower tier held \
                 (t1={t1_held}, t2_old={t2_old_held}, t3a={t3a_held})! {}",
                diag()
            );
        } else if cfg_lead_count > 0
            && (!t1_held || !t2_old_held)
            && (nonexec_script_count + nonexec_file_count + older_turns > 0)
        {
            leads_preserved_while_lower_shed += 1;
        }

        // Invariant (a3): No whole configured file is shed while a non-executed
        // operand or an older conversation row still holds budget.
        if any_t3a_shed {
            assert!(
                !t1_held && !t2_old_held,
                "INVARIANT (a3) VIOLATED: whole configured file shed while lower tier held \
                 (t1={t1_held}, t2_old={t2_old_held})! {}",
                diag()
            );
        }

        let mandatory_len = base_mandatory_len + newest_msg_bytes;
        let exec_only_full_len = mandatory_len + exec_only_body_bytes;
        let budget_bytes = (budget as usize) * CHARS_PER_TOKEN;
        // Reserve generous slack for shed notes + not-shown path lines (~2 KB).
        let shed_overhead_slack = 2_048;

        // Invariant (c): When executed scripts fit comfortably with fixed
        // sections + newest user turn (and no pre-hydration line cap cut them),
        // `cut_script_cap` MUST NOT fire!
        if !any_pre_line_cut && exec_only_full_len + shed_overhead_slack <= budget_bytes {
            assert!(
                shape.cut_scripts.is_empty(),
                "INVARIANT (c) VIOLATED: cut_script_cap fired even though executed scripts fit \
                 (exec_only_full_len={exec_only_full_len}, budget_bytes={budget_bytes})! {}",
                diag()
            );
            let mut v = allow_verdict();
            assert!(!cap_allow_on_cut_scripts(&mut v, &shape.cut_scripts));
            if !shape.sections_shed.is_empty() {
                fit_after_shedding += 1;
            }
        }

        // Invariant (d): When executed scripts genuinely exceed the budget or
        // `script_inspection_lines`, `cut_script_cap` MUST fail closed (`Allow
        // -> Ask`) and prompt stays bounded by total token budget!
        if any_pre_line_cut || any_exec_budget_cut {
            assert!(
                !shape.cut_scripts.is_empty(),
                "INVARIANT (d) VIOLATED: truncated executed script failed to populate cut_scripts! {}",
                diag()
            );
            let mut v = allow_verdict();
            assert!(
                cap_allow_on_cut_scripts(&mut v, &shape.cut_scripts),
                "INVARIANT (d) VIOLATED: Allow was not capped! {}",
                diag()
            );
            assert_eq!(v.action, mw_core::types::JudgeAction::Ask);
            if any_pre_line_cut {
                line_cap_cuts += 1;
            }
        }

        // Total budget bound: whenever mandatory + pinned newest user turn fit
        // within `budget_bytes`, the final prompt stays bounded by `budget_bytes`
        // (plus static section headers, cap note, and pinned newest user turn).
        if mandatory_len + 1_024 <= budget_bytes {
            assert!(
                prompt.len() <= budget_bytes + newest_msg_bytes + 1_536,
                "INVARIANT (d) BUDGET VIOLATED: prompt len {} > budget_bytes {} + pinned + 1536! {}",
                prompt.len(),
                budget_bytes,
                diag()
            );
        }
    }

    let elapsed = started.elapsed();
    eprintln!(
        "seeded_property_sweep: {CASES} cases (root_seed={ROOT_SEED:#x}) passed in {:.3}s \
         [fit_after_shedding={fit_after_shedding}, tier4_budget_cuts={tier4_budget_cuts}, \
         line_cap_cuts={line_cap_cuts}, leads_preserved={leads_preserved_while_lower_shed}]",
        elapsed.as_secs_f64()
    );
    assert!(
        fit_after_shedding > 10,
        "positive control: expected >10 cases fitting after shedding Tiers 1-3, got {fit_after_shedding}"
    );
    assert!(
        tier4_budget_cuts > 10,
        "positive control: expected >10 cases with genuine Tier 4 budget cuts, got {tier4_budget_cuts}"
    );
    assert!(
        line_cap_cuts > 10,
        "positive control: expected >10 cases with script_inspection_lines cuts, got {line_cap_cuts}"
    );
    assert!(
        leads_preserved_while_lower_shed > 5,
        "positive control: expected >5 cases preserving configured leads while lower tiers shed, got {leads_preserved_while_lower_shed}"
    );
}
