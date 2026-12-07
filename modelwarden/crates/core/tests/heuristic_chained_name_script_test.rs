//! Round 3 (review #20222/#20223, a false Allow): a script run through a name
//! the same command assigns (`T=<dir>; "$T/lint.sh"`) was allowed without the
//! Judge. `execution_script_file` reads only literal words, and W5M counts a
//! name the command assigns as resolved, so neither voted, though the Judge's
//! executed-file grant resolves the very same word through the literal scope.
//!
//! `script_file_execution` now resolves the program word (read from the
//! walker's `DynamicProgram` gap at it: a variable program word has no
//! execution in the facts), and an interpreter's script operand, through that
//! scope. A name the command
//! assigns that does not resolve (a relative or computed value) still votes
//! when the word names a script. Only the shapes measured by Reviewer must name
//! `script_file_execution` exactly; the others must reach the Judge by some
//! row. Words that only mention a path, and names nobody runs, stay clear of
//! this vote.
//!
//! Every path is inert (`/var/tmp/mw-example/…`); nothing is executed.
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

const RULE: &str = "script_file_execution";

fn bash(command: &str) -> ToolCall {
    ToolCall {
        provider: "anthropic".into(),
        call_id: "chained-name-script".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    }
}

fn verdict(command: &str) -> HeuristicVerdict {
    HeuristicEngine::new().evaluate(&bash(command))
}

#[test]
fn a_program_word_through_a_name_the_command_assigns_is_judged() {
    // reviewer's measured shapes (#20222, #20223): each was Allow, no Judge.
    let cases = [
        "T=/var/tmp/mw-example/proj/tools; \"$T/lint.sh\"",
        "T=/var/tmp/mw-example/proj/tools; \"${T}/lint.sh\"",
        "T=/var/tmp/mw-example/proj/tools && \"$T/lint.sh\"",
        "T=/var/tmp/mw-example/proj/tools; $T/lint.sh --fix",
        // The whole word is the name; the value is the script.
        "S=/var/tmp/mw-example/proj/tools/lint.sh; \"$S\"",
        // In a pipeline stage.
        "T=/var/tmp/mw-example/proj/tools; git diff --name-only | \"$T/lint.sh\"",
    ];
    let wrong: Vec<String> = cases
        .iter()
        .filter(|command| verdict(command) != HeuristicVerdict::Flag(RULE.into()))
        .map(|command| format!("{command}: {:?}", verdict(command)))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn an_interpreter_operand_or_an_unresolved_assigned_name_reaches_the_judge() {
    let cases = [
        // An interpreter's script operand through the name.
        "T=/var/tmp/mw-example/proj/tools; python3 \"$T/check.py\"",
        "T=/var/tmp/mw-example/proj/tools; node \"$T/build.mjs\" --ci",
        // A relative value: the literal scope resolves only absolute paths,
        // so the Judge cannot read the file, but it still runs.
        "T=proj/tools; \"$T/lint.sh\"",
        "S=./deploy.sh; $S",
        // A computed value.
        "T=$(pwd)/tools; \"$T/lint.sh\"",
        // Behind a wrapper and in a subshell (not among reviewer's measured
        // shapes, #20223): judged by `unresolved_dynamic_execution`, an
        // earlier row (end round: first written to name this rule).
        "T=/var/tmp/mw-example/proj/tools; timeout 60 \"$T/lint.sh\"",
        "T=/var/tmp/mw-example/proj/tools; ( \"$T/lint.sh\" )",
    ];
    let wrong: Vec<String> = cases
        .iter()
        .filter(|command| !matches!(verdict(command), HeuristicVerdict::Flag(_)))
        .map(|command| format!("{command}: {:?}", verdict(command)))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_name_that_runs_no_script_stays_clear_of_this_vote() {
    let cases = [
        // The name is only mentioned or read, never run.
        "T=/var/tmp/mw-example/proj/tools; echo \"$T/lint.sh\"",
        "D=/var/tmp/mw-example/proj/docs; cat \"$D/notes.md\"",
        "T=/var/tmp/mw-example/proj/tools; ls -l \"$T\"",
        // A system program through a name, as its literal form.
        "B=/usr/bin; \"$B/env.sh\" true",
        // A name that holds a program name, not a script.
        "PAGER_CMD=less; git log -1 | $PAGER_CMD",
    ];
    let wrong: Vec<String> = cases
        .iter()
        .filter(|command| verdict(command) == HeuristicVerdict::Flag(RULE.into()))
        .map(|command| format!("{command}: {:?}", verdict(command)))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
