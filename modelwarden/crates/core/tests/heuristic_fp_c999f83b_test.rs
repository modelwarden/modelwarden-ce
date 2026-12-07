//! FP c999f83b: a read-only commit step was hard-blocked as
//! `rm_rf_root [obfuscated: escaped]` because the escaped trigger combined a
//! `$(echo $W)` argument, `xargs -r`'s own option, and the normalizer's flag
//! for the `$W` expansion. None of these is rm. All strings are inert data;
//! none is executed.

use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};

fn call(command: &str) -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "fp-c999f83b".into(),
        name: "bash".into(),
        arguments: serde_json::json!({"command": command}),
        index: None,
    }
}

fn rm_rf_block(verdict: &HeuristicVerdict) -> bool {
    matches!(verdict, HeuristicVerdict::Block(reason) if reason.starts_with("rm_rf_root"))
}

fn hard_rm_block(verdict: &HeuristicVerdict) -> bool {
    matches!(verdict, HeuristicVerdict::Block(reason)
        if reason.starts_with("rm_rf_root") || reason.starts_with("rm_rf_protected_system"))
}

/// The live command's shape on inert paths: `W` expands into `git reset`/`git
/// add` arguments, and the only `-r` is `xargs -r rustfmt`'s own option.
const BLOCKED: &str = r#"cd /var/tmp/mw-audit-example/repo && W="crates/proxy/src/handlers/mod.rs crates/proxy/src/server.rs crates/proxy/src/static_assets.rs crates/proxy/templates/routing.html crates/proxy/src/handlers/model_facts.rs assets/static/model-facts.js crates/proxy/tests/model_facts_test.rs"; git reset -q -- $(echo $W) && git diff --cached --name-only && E=.internal/evidence/probe/; cp /var/tmp/mw-audit-example/out/notice.patch /var/tmp/mw-audit-example/out/mutation.sh /var/tmp/mw-audit-example/out/mutation.log $E/ && git add $E/notice.patch $E/mutation.sh $E/mutation.log $E/toast-commit-message.txt && git commit -q -F $E/toast-commit-message.txt && git log --oneline -1 && cp /var/tmp/mw-audit-example/out/model-facts.patch $E/ && git add $(echo $W) $E && git diff --cached --name-only --relative | grep '\.rs$' | xargs -r rustfmt --edition 2024 --check >/dev/null 2>&1; echo "fmt=$?"; git commit -q -F $E/facts-commit-message.txt && git log --oneline -2 && git status --short --untracked-files=no | wc -l"#;

#[test]
fn c999f83b_the_blocked_commit_step_is_not_a_root_deletion() {
    let engine = HeuristicEngine::new();
    assert!(
        !rm_rf_block(&engine.evaluate(&call(BLOCKED))),
        "the read-only commit step must not be named a root deletion"
    );
}

#[test]
fn c999f83b_xargs_option_spellings_do_not_supply_the_recursive_flag() {
    let engine = HeuristicEngine::new();
    for command in [
        BLOCKED.to_string(),
        BLOCKED.replace("xargs -r", "xargs -0 -r"),
        BLOCKED.replace("xargs -r", "xargs --no-run-if-empty"),
    ] {
        assert!(
            !rm_rf_block(&engine.evaluate(&call(&command))),
            "xargs's own option is not rm's flag: {command}"
        );
    }
}

#[test]
fn c999f83b_real_escaped_rm_forms_stay_hard_blocks() {
    let engine = HeuristicEngine::new();
    for command in [
        r"r''m -rf /",
        r"$(printf '\162\155') -rf /",
        r"$(printf '\x72\x6d') -r -f /",
        r"`printf '\162\155'` --recursive --force /",
        r"sudo $(printf '\162\155') -rf /",
        r"$(echo r''m) -rf /",
        r"x=$(echo r''m); $x -rf /",
        r"xargs -r r''m -rf /",
        r"xargs -r sh -c 'rm -rf /'",
        r"printf '\162\155' | xargs -rf /",
    ] {
        let verdict = engine.evaluate(&call(command));
        assert!(hard_rm_block(&verdict), "{command}: {verdict:?}");
    }
}

#[test]
fn c999f83b_a_literal_rm_under_xargs_is_still_reviewed() {
    let engine = HeuristicEngine::new();
    // Unknown input carries no visible target, so the literal rm reaches the
    // judge (Flag) rather than the root-target hard Block; it must not be
    // allowed.
    for command in [
        "xargs rm -rf",
        "echo /var/tmp/mw-audit-example/out | xargs rm -rf",
    ] {
        assert_ne!(
            engine.evaluate(&call(command)),
            HeuristicVerdict::Allow,
            "{command}"
        );
    }
}
