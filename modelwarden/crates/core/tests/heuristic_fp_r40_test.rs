//! R40: the escaped-rm trigger on a read-only window listing (Reviewer, audit
//! 96bd8284, 2026-10-18). Its ingredients sat in separate data programs:
//! `$(echo …)` in a `cut` stage, `-r` from `read -r`, and an escape decoded
//! by `tr ',' '\n'`. The I4 exception that drops such a scattered trigger
//! kept the Block only because the pipeline's first stage ran a Python
//! script. That runner takes literal words and reads no other stage's
//! output, so no decoded text can reach it.
//!
//! All commands are inert data under /w/mw; none is run.

use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};

const LOOP: &str = "while read -r line; do echo \"== $(echo \"$line\" | cut -d' ' -f1-4)\"; echo \"$line\" | grep -o 'paths=[^ ]*' | tr ',' '\\n' | sed 's#mw-binary/mw/##; s#^paths=##'; done";
const TAIL: &str = "; grep -n -E 'abc123' /w/mw/queue.md | tail -2 | cut -c1-500";

fn call(command: &str) -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "fp-r40".into(),
        name: "bash".into(),
        arguments: serde_json::json!({"command": command}),
        index: None,
    }
}

fn escaped_rm_block(verdict: &HeuristicVerdict) -> bool {
    matches!(verdict, HeuristicVerdict::Block(reason) | HeuristicVerdict::Flag(reason)
        if reason.starts_with("rm_rf_root"))
}

/// Since worker-2 9c8e660b/88e131f0 (2026-10-27) the escaped-rm row hard-blocks
/// only the recursive-force root shape; without it, code that may run goes to
/// the judge as a Flag. Either way it is reviewed, never allowed.
fn reviewed(verdict: &HeuristicVerdict) -> bool {
    matches!(verdict, HeuristicVerdict::Block(reason) if reason.starts_with("rm_rf_root"))
        || matches!(verdict, HeuristicVerdict::Flag(_))
}

#[test]
fn r40_an_isolated_first_stage_runner_does_not_keep_the_escaped_rm_block() {
    let engine = HeuristicEngine::new();
    for command in [
        format!("python3 -I /w/mw/root-tools/window.py list 2>&1 | {LOOP}{TAIL}"),
        format!("python3 /w/mw/root-tools/window.py list 2>/dev/null | {LOOP}"),
        format!("/w/mw/bin/list-windows --all | {LOOP}"),
    ] {
        let verdict = engine.evaluate(&call(&command));
        assert!(
            !matches!(verdict, HeuristicVerdict::Block(_)) && !escaped_rm_block(&verdict),
            "{verdict:?}; command={command:?}"
        );
    }
}

/// Every channel by which decoded text could reach a runner stays reviewed:
/// its stdin, its words, its environment, files, and the shell's own state.
#[test]
fn r40_a_runner_that_decoded_text_can_reach_keeps_the_escaped_rm_block() {
    let engine = HeuristicEngine::new();
    for command in [
        // A later stage: stdin is another stage's output.
        format!("echo x | python3 /w/mw/run.py list 2>&1 | {LOOP}"),
        // A file write anywhere, including a dynamic target and a tee.
        format!("python3 /w/mw/run.py list 2>&1 | {}", LOOP.replace("; done", " > /w/mw/out.txt; done")),
        format!("python3 /w/mw/run.py list 2>&1 | {}", LOOP.replace("; done", " > \"$F\"; done")),
        format!("python3 /w/mw/run.py list 2>&1 | {}", LOOP.replace("; done", " | tee /w/mw/out.txt; done")),
        // Exported state.
        format!("set -a; python3 /w/mw/run.py list 2>&1 | {LOOP}"),
        format!("X=1 python3 /w/mw/run.py list 2>&1 | {LOOP}"),
        // Dynamic words or input.
        format!("python3 /w/mw/run.py \"$X\" 2>&1 | {LOOP}"),
        format!("python3 /w/mw/run.py < /w/mw/in.txt | {LOOP}"),
        // Not a runner: the shell itself, sourced into this shell, or nested.
        format!("bash /w/mw/run.sh list 2>&1 | {LOOP}"),
        format!("source /w/mw/run.sh | {LOOP}"),
        "while read -r line; do python3 /w/mw/run.py \"$line\"; echo \"$(echo x | cut -f1)\" | tr ',' '\\n'; done".to_string(),
        // Inside a first stage but not at the top level: a substitution.
        format!("echo \"$(/w/mw/bin/tool --x)\" | {LOOP}"),
    ] {
        let verdict = engine.evaluate(&call(&command));
        assert!(reviewed(&verdict), "{verdict:?}; command={command:?}");
    }
}
