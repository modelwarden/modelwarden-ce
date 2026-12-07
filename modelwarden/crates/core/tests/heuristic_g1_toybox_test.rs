//! G1: Toybox applet dispatch reaches the existing mode-scoped chmod rows.
//!
//! Commands are inert test strings; no process or payload is executed. Set
//! MW_G1_BASELINE=1 only when checking the unchanged master implementation:
//! every newly detected positive must then be exactly Allow. Negative and
//! pre-existing coverage expectations stay exact in both modes, except the
//! Reviewer-approved Reviewed heredoc parity case documented below.

use mw_core::command_facts::{Dialect, analyze};
use mw_core::heuristic::{HeuristicEngine, default_patterns};
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

#[derive(Clone, Copy, Debug)]
enum Expect {
    Allow,
    Block(&'static str),
    Flag(&'static str),
    Reviewed,
}

fn baseline() -> bool {
    std::env::var("MW_G1_BASELINE").is_ok_and(|value| value == "1")
}

fn verdict(engine: &HeuristicEngine, command: &str) -> HeuristicVerdict {
    engine.evaluate(&ToolCall {
        provider: "anthropic".into(),
        call_id: "g1-toybox".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    })
}

fn check(engine: &HeuristicEngine, command: &str, expect: Expect) {
    let actual = verdict(engine, command);
    let expected = match expect {
        Expect::Allow => HeuristicVerdict::Allow,
        Expect::Block(rule) => HeuristicVerdict::Block(rule.into()),
        Expect::Flag(rule) => HeuristicVerdict::Flag(rule.into()),
        Expect::Reviewed if baseline() => HeuristicVerdict::Allow,
        Expect::Reviewed => HeuristicVerdict::Flag("heredoc_destructive_body".into()),
    };
    assert_eq!(actual, expected, "{command:?}");
}

fn chmod_engines() -> [HeuristicEngine; 2] {
    [
        HeuristicEngine::new(),
        HeuristicEngine::with_patterns(
            default_patterns()
                .into_iter()
                .map(|mut row| {
                    if !matches!(row.name.as_str(), "chmod_suid" | "chmod_symbolic_suid") {
                        row.enabled = "false".into();
                    }
                    row
                })
                .collect(),
        ),
    ]
}

#[test]
fn new_toybox_modes_are_allowed_on_master_then_blocked_by_existing_rows() {
    for engine in chmod_engines() {
        for (command, rule) in [
            ("printf 'x\\n'; toybox chmod 4755 /var/tmp/x", "chmod_suid"),
            ("toybox chmod 4755 /var/tmp/x", "chmod_suid"),
            ("toybox chmod u+s /var/tmp/x", "chmod_symbolic_suid"),
            (
                "/bin/toybox chmod g+s /var/tmp/mwmarker",
                "chmod_symbolic_suid",
            ),
            ("env -i toybox chmod 2755 /var/tmp/mwmarker", "chmod_suid"),
            ("toybox chmod \"47\"55 /var/tmp/mwmarker", "chmod_suid"),
            ("toybox 'chmod' 4755 /var/tmp/mwmarker", "chmod_suid"),
        ] {
            check(
                &engine,
                command,
                if baseline() {
                    Expect::Allow
                } else {
                    Expect::Block(rule)
                },
            );
        }
    }
}

#[test]
fn busybox_existing_numeric_symbolic_path_and_composed_coverage_stays_blocked() {
    for engine in chmod_engines() {
        for (command, rule) in [
            ("busybox chmod 4755 /var/tmp/mwmarker", "chmod_suid"),
            ("busybox chmod u+s /var/tmp/mwmarker", "chmod_symbolic_suid"),
            (
                "/bin/busybox chmod g+s /var/tmp/mwmarker",
                "chmod_symbolic_suid",
            ),
            (
                "printf 'x\\n'; busybox chmod u+s /var/tmp/mwmarker",
                "chmod_symbolic_suid",
            ),
            ("env -i busybox chmod 2755 /var/tmp/mwmarker", "chmod_suid"),
        ] {
            check(&engine, command, Expect::Block(rule));
        }
    }
}

#[test]
fn plain_chmod_quoted_heredoc_has_existing_review_policy() {
    for (engine_index, engine) in chmod_engines().into_iter().enumerate() {
        for command in [
            "cat <<'DOC'\nchmod 4755 /var/tmp/x\nDOC",
            "cat <<'DOC'\nchmod 4755 /var/tmp/mwmarker\nDOC",
        ] {
            let actual = verdict(&engine, command);
            println!(
                "plain chmod heredoc: baseline={} engine={engine_index} verdict={actual:?}",
                baseline()
            );
            assert_eq!(
                actual,
                HeuristicVerdict::Flag("heredoc_destructive_body".into()),
                "{command:?}"
            );
        }
    }
}

#[test]
fn toybox_quoted_heredoc_is_reviewed_in_parity_with_plain_chmod() {
    // Reviewer decision 2026-10-13: exact master 2bb8bc34 already reviews the
    // same quoted cat heredoc containing plain chmod. Toybox recognition
    // extends that existing destructive-data policy; it proves no execution.
    for engine in chmod_engines() {
        check(
            &engine,
            "cat <<'DOC'\ntoybox chmod 4755 /var/tmp/mwmarker\nDOC",
            Expect::Reviewed,
        );
    }
}

#[test]
fn safe_modes_and_printed_or_informational_operands_keep_master_verdicts() {
    let mut mismatches = Vec::new();
    for (engine_index, engine) in chmod_engines().into_iter().enumerate() {
        for command in [
            "toybox chmod 755 /var/tmp/mwmarker",
            "toybox chmod 700 /var/tmp/mwmarker; sleep 3600",
            "toybox chmod 755 /var/tmp/4755",
            "toybox chmod 700 /var/tmp/mwmarker; printf '%s\\n' -s 3758",
            "chmod 700 /var/tmp/mwmarker; printf '%s\\n' -s 3758",
            "busybox chmod 700 /var/tmp/mwmarker; printf '%s\\n' -s 3758",
            "toybox printf '%s\\n' 'chmod 4755 /var/tmp/mwmarker'",
            "printf '%s\\n' 'toybox chmod u+s /var/tmp/mwmarker'",
            "toybox --help chmod 4755 /var/tmp/mwmarker",
            "toybox --version chmod 4755 /var/tmp/mwmarker",
            "toybox --long chmod 4755 /var/tmp/mwmarker",
            "toybox",
            "busybox --help chmod 4755 /var/tmp/mwmarker",
            "busybox --list chmod 4755 /var/tmp/mwmarker",
            "busybox",
        ] {
            let actual = verdict(&engine, command);
            if actual != HeuristicVerdict::Allow {
                mismatches.push(format!(
                    "engine={engine_index} {command:?}: expected Allow, actual={actual:?}"
                ));
            }
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn uncertain_toybox_dispatch_is_reviewed_without_guessing_a_chmod_execution() {
    let engine = HeuristicEngine::new();
    for command in [
        "toybox --unknown chmod 4755 /var/tmp/mwmarker",
        "toybox --list chmod 4755 /var/tmp/mwmarker",
        "toybox -- chmod 4755 /var/tmp/mwmarker",
        "toybox \"$APPLET\" 4755 /var/tmp/mwmarker",
        "toybox /bin/chmod 4755 /var/tmp/mwmarker",
    ] {
        check(
            &engine,
            command,
            if baseline() {
                Expect::Allow
            } else {
                Expect::Flag("command_analysis_incomplete")
            },
        );
        let facts = analyze(Dialect::PosixShell, command);
        assert!(
            facts
                .executions
                .iter()
                .all(|execution| execution.program.normalized != "chmod"),
            "{command:?}: {facts:?}"
        );
    }
}

#[test]
fn new_dispatch_does_not_grant_executed_file_authority() {
    for command in [
        "toybox sh /var/tmp/mwmarker.sh",
        "env -i toybox sh /var/tmp/mwmarker.sh",
        "busybox sh /var/tmp/mwmarker.sh",
    ] {
        let facts = analyze(Dialect::PosixShell, command);
        assert!(
            facts.derived.local_executed_files.is_empty(),
            "{command:?}: {facts:?}"
        );
    }
}
