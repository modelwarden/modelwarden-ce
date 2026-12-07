//! R6 (2026-10-13, reviewer's own e2d053bd): a note appended with `printf` that
//! quoted a command sketch naming `chmod 700` beside `curl -s` and the port
//! 3758 was hard-blocked as a SUID chmod although nothing in the command
//! ran a `chmod`. When every execution of a complete shell text is a local,
//! literal program that never runs another program or text as code
//! (`echo`, `printf`, `cat`, `tee`, `grep`, `head`, `tail`, `cut`, …), no
//! `chmod` can run and the built-in chmod rows' match can only be data.
//! Shells, interpreters, argument-command runners, wrappers, arithmetic
//! expansion and command substitutions in unquoted heredoc bodies keep the
//! old match.
//!
//! Every command is inert data with marker paths; nothing is executed.
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

fn verdict(command: &str) -> HeuristicVerdict {
    HeuristicEngine::new().evaluate(&ToolCall {
        provider: "anthropic".into(),
        call_id: "chmod-data-programs".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    })
}

#[derive(Clone, Copy, Debug)]
enum Expect {
    /// No chmod block.
    Cleared,
    /// A chmod block.
    Blocked,
    /// Anything but Allow (reviewed by another rule).
    Reviewed,
}

fn check(cases: &[(&str, Expect)]) {
    let mut wrong = Vec::new();
    for (command, expect) in cases {
        let verdict = verdict(command);
        let chmod_block =
            matches!(&verdict, HeuristicVerdict::Block(rule) if rule.starts_with("chmod"));
        let ok = match expect {
            Expect::Cleared => !chmod_block,
            Expect::Blocked => chmod_block,
            Expect::Reviewed => !matches!(verdict, HeuristicVerdict::Allow),
        };
        if !ok {
            wrong.push(format!("{expect:?} {command}: {verdict:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn printed_notes_that_name_chmod_are_data() {
    check(&[
        // The shape of e2d053bd: a note quoting a command sketch (backticks,
        // `;`, a subshell, `'"'"'`) appended with printf, then shown.
        (
            "printf '\\n- Shape: `W=$(mktemp -d …); chmod 700 $W; (umask 077; env -i HOME=$W/home … & curl -s 127.0.0.1:3758)`; env'\"'\"'s program.\\n' >> /var/tmp/mwdir/fp.md && tail -n 2 /var/tmp/mwdir/fp.md | cut -c1-100",
            Expect::Cleared,
        ),
        (
            "printf '\\n- %s note: `chmod 700 $W; curl -s 127.0.0.1:3758` (env'\"'\"'s)\\n' \"$(date -u +%Y-%m-%dT%H:%M:%S+00:00)\" >> /var/tmp/mwdir/queue.md",
            Expect::Cleared,
        ),
    ]);
}

#[test]
fn a_runner_shell_or_real_chmod_keeps_the_match() {
    check(&[
        // Printed text that a shell then runs.
        ("printf 'chmod 4755 /var/tmp/x\\n' | sh", Expect::Blocked),
        (
            "printf 'chmod u+s /var/tmp/x\\n' > /var/tmp/mwdir/a.sh; bash /var/tmp/mwdir/a.sh",
            Expect::Reviewed,
        ),
        // An argument-command runner.
        ("printf '/var/tmp/x\\n' | xargs chmod 4755", Expect::Blocked),
        // A command substitution in an unquoted heredoc body runs.
        (
            "cat > /var/tmp/mwdir/n.md <<EOF\n$(chmod 4755 /var/tmp/x)\nEOF",
            Expect::Blocked,
        ),
        // A real setuid chmod beside a printed note.
        ("chmod u+s /var/tmp/x; printf 'note\\n'", Expect::Blocked),
        (
            "printf 'note: curl -s\\n'; chmod 4755 /var/tmp/x",
            Expect::Blocked,
        ),
        // The note shape, but printed into a shell.
        (
            "printf '`chmod 700 $W; curl -s 127.0.0.1:3758`\\n' | bash",
            Expect::Blocked,
        ),
    ]);
}
