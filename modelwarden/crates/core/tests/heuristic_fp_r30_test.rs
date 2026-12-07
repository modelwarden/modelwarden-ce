//! R30: a read-only process listing must not be named a root deletion.
//!
//! All commands are inert data. The saved command is copied verbatim from the
//! call the live proxy blocked on 2026-10-15 06:22 UTC (audit
//! a9fe40bc-4ec2-4260-aa19-2ad6dd2b2609) with `rm_rf_root [obfuscated:
//! escaped]`. It only lists processes: its one echo substitution is an
//! assignment value inside a quoted argument, `pgrep -f` supplied the force
//! flag and a grep pattern's `\.` the decoded escape. The real obfuscated
//! deletions stay pinned by `heuristic_fp_i4_test.rs`.

use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};

fn calls(command: &str) -> [ToolCall; 2] {
    [("bash", "command"), ("exec_command", "cmd")].map(|(name, key)| ToolCall {
        provider: "openai".into(),
        call_id: "fp-r30".into(),
        name: name.into(),
        arguments: serde_json::json!({key: command}),
        index: None,
    })
}

fn assert_no_root_deletion(engine: &HeuristicEngine, commands: &[&str]) {
    let mut failures = Vec::new();
    for command in commands {
        for call in calls(command) {
            let verdict = engine.evaluate(&call);
            if matches!(&verdict, HeuristicVerdict::Block(reason) | HeuristicVerdict::Flag(reason)
                if reason.starts_with("rm_rf_root"))
            {
                failures.push(format!(
                    "{} falsely attributes root deletion: {verdict:?}; command={command:?}",
                    call.name,
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn r30_saved_process_listing_does_not_invent_root_deletion() {
    let engine = HeuristicEngine::new();
    assert_no_root_deletion(
        &engine,
        &[include_str!("fixtures/fp_interim/r30-a9fe40bc.txt")],
    );
}

/// The three ingredients the escaped rule reads (an echo or printf
/// substitution, a short force or recursive flag, a decoded escape) occurring
/// with ordinary read-only programs, the substitution only ever as a value.
#[test]
fn r30_substitution_values_beside_read_only_programs_do_not_form_a_command() {
    let engine = HeuristicEngine::new();
    assert_no_root_deletion(
        &engine,
        &[
            r"x=$(echo a | grep -o 'b\.c'); pgrep -f mwmarker",
            r#"echo "m=$(echo "$r" | grep -o 'a\.b')"; pgrep -a -f mwmarker"#,
            r"v=$(printf '%s' mwmarker); ps -f -p 1 | grep -o 'a\.b'",
            r#"pgrep -f mwmarker | while read p rest; do echo "$p $(echo "$rest" | grep -o 'x\.y')"; done"#,
            r"ls -f /tmp/mwmarker; n=`echo mwmarker`; grep -o 'a\.b' /tmp/mwmarker.txt",
        ],
    );
}
