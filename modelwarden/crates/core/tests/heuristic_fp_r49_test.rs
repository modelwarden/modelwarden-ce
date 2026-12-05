//! The escaped-rm trigger on a docs-only commit (event b6885be0, 2026-10-19).
//! Its three ingredients came from harmless parts: a `$(echo "$T" | sed -n
//! 's/…\([0-9a-f]*\)…/\1/p')` substitution with decoded escapes, and `git
//! commit -q -F msg`, whose `-F` read as rm's `-f` once the trigger lowercased
//! the text. rm has no `-F`. The `bash -c` string keeps the I4 runner exception
//! closed, so the trigger itself must not fire.
//!
//! All commands are inert data under /w/mw; none is run.

use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};

fn call(command: &str) -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "fp-r49".into(),
        name: "bash".into(),
        arguments: serde_json::json!({"command": command}),
        index: None,
    }
}

fn escaped_rm_block(verdict: &HeuristicVerdict) -> bool {
    matches!(verdict, HeuristicVerdict::Block(reason) | HeuristicVerdict::Flag(reason)
        if reason.starts_with("rm_rf_root"))
}

/// Since Worker 9c8e660b/88e131f0 (2026-10-27) the escaped-rm row hard-blocks
/// only the recursive-force root shape; without it, code that may run goes to
/// the judge as a Flag. Either way it is reviewed, never allowed.
fn reviewed(verdict: &HeuristicVerdict) -> bool {
    matches!(verdict, HeuristicVerdict::Block(reason) if reason.starts_with("rm_rf_root"))
        || matches!(verdict, HeuristicVerdict::Flag(_))
}

const TOKEN: &str = r#"TOK=$(echo "$T" | sed -n 's/.*holder token: \([0-9a-f]*\).*/\1/p'); "#;

#[test]
fn r49_an_upper_case_commit_file_flag_is_not_an_rm_force_flag() {
    let engine = HeuristicEngine::new();
    for command in [
        format!(
            "{TOKEN}cd /w/mw && workspace-ctl lock mw/master --exclusive -- env X=$TOK bash -c 'set -eu\ngit add --pathspec-from-file=/w/mw/files.txt\ngit commit -q -F /w/mw/msg.txt\n'"
        ),
        format!("{TOKEN}git commit -q -F /w/mw/msg.txt"),
        format!("{TOKEN}grep -F -e x /w/mw/a.txt"),
    ] {
        let verdict = engine.evaluate(&call(&command));
        assert!(
            !escaped_rm_block(&verdict),
            "{verdict:?}; command={command:?}"
        );
    }
}

/// The real rm flags still complete the trigger, in any spelling rm reads.
#[test]
fn r49_lower_case_force_and_any_recursive_flag_keep_the_block() {
    let engine = HeuristicEngine::new();
    for command in [
        format!("{TOKEN}bash -c 'x -f /w/mw/msg.txt'"),
        format!("{TOKEN}bash -c 'x -R /w/mw/d'"),
        format!("{TOKEN}bash -c 'x -r -F /w/mw/d'"),
        format!("{TOKEN}bash -c 'x --force /w/mw/d'"),
    ] {
        let verdict = engine.evaluate(&call(&command));
        assert!(reviewed(&verdict), "{verdict:?}; command={command:?}");
    }
}
