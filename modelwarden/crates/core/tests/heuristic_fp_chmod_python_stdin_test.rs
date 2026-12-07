//! `chmod_suid` and a python stdin script (Reviewer, event 6cae7359, 2026-10-27).
//! The blocked call was `python3 -I - <src> "$N/land.sh" <<'EOF' … EOF` then
//! `chmod 700 "$N/land.sh"`, with `2357` and `2280` in the python source. Its
//! python body held a bare `EOF` line (a commit message for an inner heredoc),
//! which ended the outer heredoc early: the rest of the python ran as shell
//! commands, so the facts were Partial and the whole-text match was right.
//! The well-formed shape is Complete and its `chmod 700` is judged by its
//! mode. These tests pin both.
//!
//! All commands, including the setuid controls, are inert data.

use mw_core::command_facts::{Completeness, Dialect, analyze};
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};

fn verdict(command: &str) -> HeuristicVerdict {
    HeuristicEngine::new().evaluate(&ToolCall {
        provider: "anthropic".into(),
        call_id: "fp-chmod-python-stdin".into(),
        name: "Bash".into(),
        arguments: serde_json::json!({ "command": command }),
        index: None,
    })
}

fn chmod_block(verdict: &HeuristicVerdict) -> bool {
    matches!(verdict, HeuristicVerdict::Block(reason) if reason.starts_with("chmod_"))
}

/// reviewer's shape on neutral paths: a quoted python stdin heredoc that edits a
/// template, then the shell's own `chmod` of the written file.
fn template_edit(body_extra: &str, chmod_mode: &str) -> String {
    format!(
        "N=/var/tmp/mwfp/evidence; python3 -I - /var/tmp/mwfp/template.sh \"$N/land.sh\" <<'EOF'\n\
         import sys\n\
         s = open(sys.argv[1]).read()\n\
         s = s.replace(\"owner item #2357\", \"owner item #2357 (1280/2280 px)\")\n\
         {body_extra}\
         open(sys.argv[2], \"w\").write(s)\n\
         print(\"written\")\n\
         EOF\n\
         chmod {chmod_mode} \"$N/land.sh\"; echo done"
    )
}

#[test]
fn a_python_stdin_template_edit_then_chmod_700_is_complete_and_not_a_setuid_block() {
    let command = template_edit("", "700");
    assert_eq!(
        analyze(Dialect::PosixShell, &command).completeness,
        Completeness::Complete
    );
    let verdict = verdict(&command);
    assert!(!chmod_block(&verdict), "{verdict:?}");
}

#[test]
fn the_same_shape_with_a_setuid_mode_still_blocks() {
    for mode in ["4755", "2750", "u+s"] {
        let verdict = verdict(&template_edit("", mode));
        assert!(chmod_block(&verdict), "{mode}: {verdict:?}");
    }
}

/// A bare `EOF` line inside the python source ends the outer heredoc there:
/// the remaining python lines run as shell commands. Those are real unknown
/// executions, so the whole-text match stays.
#[test]
fn a_premature_heredoc_terminator_keeps_the_whole_text_match() {
    let command = template_edit("msg = \"\"\"inner message\nEOF\n\"\"\" + s\n", "700");
    assert!(matches!(
        analyze(Dialect::PosixShell, &command).completeness,
        Completeness::Partial(_)
    ));
    let verdict = verdict(&command);
    assert!(chmod_block(&verdict), "{verdict:?}");
}
