//! R9 (2026-10-13; reviewer's dd0a4de1 and 3a227862, reviewer's bd8999b3 and
//! 0630a8d9): the built-in `rm_rf_root` row ran its regex over the whole
//! command text, and the regex crosses `;`, `&&` and `|`, so an ordinary
//! `rm -rf <dir>` followed by a free-space check (`df -h /`) was
//! hard-blocked as a root deletion, and so was a note that only quoted such
//! a command. With complete facts the row now reads each `rm` execution's
//! own words; a data-only command clears entirely. A root target in any
//! `rm`'s own words, an expansion that could become one, a runner that could
//! hide another `rm`, and a partial analysis keep the Block.
//!
//! Every command is inert data with marker paths; nothing is executed.
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

fn verdict(command: &str) -> HeuristicVerdict {
    HeuristicEngine::new().evaluate(&ToolCall {
        provider: "anthropic".into(),
        call_id: "rm-root-scope".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    })
}

#[derive(Clone, Copy, Debug)]
enum Expect {
    /// No rm_rf_root block.
    Cleared,
    /// An rm_rf_root block (any variant label).
    Blocked,
    /// Anything but Allow (reviewed by another rule).
    Reviewed,
}

fn check(cases: &[(&str, Expect)]) {
    let mut wrong = Vec::new();
    for (command, expect) in cases {
        let verdict = verdict(command);
        let root_block =
            matches!(&verdict, HeuristicVerdict::Block(rule) if rule.starts_with("rm_rf_root"));
        let ok = match expect {
            Expect::Cleared => !root_block,
            Expect::Blocked => root_block,
            Expect::Reviewed => !matches!(verdict, HeuristicVerdict::Allow),
        };
        if !ok {
            wrong.push(format!("{expect:?} {command}: {verdict:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_root_operand_of_another_command_is_not_an_rm_target() {
    check(&[
        // The shape of 3a227862.
        (
            "rm -rf --one-file-system -- /var/tmp/mwdir/cache/mozilla /var/tmp/mwdir/gemini/tmp; echo \"rm exit=$?\"; /usr/bin/mkdir -p /var/tmp/mwdir/gemini/tmp; df -B1 --output=avail / | tail -n 1 | /usr/bin/numfmt --to=iec",
            Expect::Cleared,
        ),
        // The shape of dd0a4de1 (shortened list of exact paths).
        (
            "rm -rf --one-file-system -- /var/tmp/mwdir/runtimes/install-0B6q /var/tmp/mwdir/runtimes/install-6gU3 /var/tmp/mwdir/venvs/archivist-py2F; echo \"rm exit=$?\"; df -B1 --output=avail / | tail -n 1",
            Expect::Cleared,
        ),
        // The shape of bd8999b3.
        (
            "rm -rf /var/tmp/mwdir/.cargo-target-wt-n2 && echo \"n2 cargo target removed\"; df -h / | tail -1",
            Expect::Cleared,
        ),
    ]);
}

#[test]
fn a_note_that_quotes_the_command_is_data() {
    check(&[
        // The shape of 0630a8d9.
        (
            "printf '\\n## rm_rf_root hard block, event bd8999b3\\n- Shape: `rm -rf /var/tmp/mwdir/target && echo \"…\"; df -h / | tail -1`\\n' >> /var/tmp/mwdir/fp.md; echo logged",
            Expect::Cleared,
        ),
    ]);
}

#[test]
fn a_root_target_an_unknown_word_or_a_hidden_rm_keeps_the_block() {
    check(&[
        ("rm -rf /", Expect::Blocked),
        ("rm -rf / ; df -h /", Expect::Blocked),
        ("df -h /; rm -rf /", Expect::Blocked),
        ("rm -rf --no-preserve-root /", Expect::Blocked),
        ("rm -rf /*", Expect::Blocked),
        ("rm -rf \"/\"", Expect::Blocked),
        ("rm -rf /var/tmp/mwdir/x; rm -rf /", Expect::Blocked),
        ("sudo rm -rf /", Expect::Blocked),
        ("echo \"$(rm -rf /)\"", Expect::Blocked),
        (
            "rm -rf /var/tmp/mwdir/x; bash -c 'rm -rf /'",
            Expect::Blocked,
        ),
        // A runner the facts do not know could run the quoted rm.
        (
            "rm -rf /var/tmp/mwdir/x; mw-unknown-runner \"rm -rf /\"",
            Expect::Blocked,
        ),
        // A word an expansion decides.
        ("rm -rf \"$TARGET\"; df -h /", Expect::Reviewed),
        // A relative operand: a `cd` or HOME elsewhere decides what it names.
        ("cd /; rm -rf ./build; df -h /", Expect::Reviewed),
    ]);
}

/// FP d7139f55 (2026-10-26): `rm -rf /<deep path>` contains the text
/// `-rf /`, and `$?` supplies the `$`, so the shell-syntax variant row
/// (`[obfuscated: shell_syntax]`) fired. Its proof that every expansion is
/// outside every `rm` counted the `rm` that `echo` only prints as a second,
/// hidden one. It now takes R9's data-word discount, as the scope proof
/// above does. A program word an expansion builds, an `rm` a runner could
/// run, and an expansion inside an `rm` keep the block.
/// Every target is a marker path; the row reads `-rf /` as the prefix of any
/// absolute path, so none of these needs a root target.
#[test]
fn a_printed_rm_word_after_a_literal_delete_is_not_a_shell_syntax_rm() {
    check(&[
        (
            "rm -rf /var/tmp/mwdir/.cargo-store/wt-n8; echo \"rm exit=$?\" > /var/tmp/mwdir/rm.txt; ls -d /var/tmp/mwdir/.cargo-store/wt-n8 >> /var/tmp/mwdir/rm.txt 2>&1; df -h /var/tmp/mwdir/.cargo-store | tail -1 >> /var/tmp/mwdir/rm.txt",
            Expect::Cleared,
        ),
        (
            "rm -rf /var/tmp/mwdir/a; echo \"rm exit=$?\"; ${R}m -rf /var/tmp/mwdir/b",
            Expect::Blocked,
        ),
        (
            "c=rm; $c -rf /var/tmp/mwdir/b; echo \"rm exit=$?\"",
            Expect::Blocked,
        ),
        (
            "rm -rf /var/tmp/mwdir/a; mw-unknown-runner \"rm -rf /var/tmp/mwdir/$X\"",
            Expect::Blocked,
        ),
        (
            "rm -rf /var/tmp/mwdir/a; echo \"rm exit=$?\"; rm -rf /var/tmp/mwdir/$X",
            Expect::Blocked,
        ),
    ]);
}
