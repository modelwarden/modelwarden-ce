//! R10 (2026-10-13, reviewer's f14c7dbf and 4fbeac18, and 064e8ba3): the built-in
//! `dd_destructive` row matches any `mkfs`, `mkfs.*`, `fdisk` or `shred`
//! command word, so a version check (`which mkfs.btrfs …; mkfs.btrfs
//! --version | head -1`) and a note printed with `printf` that quoted that
//! command in backticks were hard-blocked, although neither could touch a
//! device. When every execution of a complete shell text is a data program
//! or a device tool asked only for its version or help, the row's match is
//! dropped. Shells, runners, wrappers, operands, redirections and command
//! substitutions keep the old match.
//!
//! Every command is inert data with marker paths; nothing is executed.
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

fn verdict(command: &str) -> HeuristicVerdict {
    HeuristicEngine::new().evaluate(&ToolCall {
        provider: "anthropic".into(),
        call_id: "dd-data-programs".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    })
}

#[derive(Clone, Copy, Debug)]
enum Expect {
    /// No dd_destructive block.
    Cleared,
    /// A dd_destructive block.
    Blocked,
    /// Anything but Allow (reviewed by another rule).
    Reviewed,
}

fn check(cases: &[(&str, Expect)]) {
    let mut wrong = Vec::new();
    for (command, expect) in cases {
        let verdict = verdict(command);
        let dd_block =
            matches!(&verdict, HeuristicVerdict::Block(rule) if rule.starts_with("dd_destructive"));
        let ok = match expect {
            Expect::Cleared => !dd_block,
            Expect::Blocked => dd_block,
            Expect::Reviewed => !matches!(verdict, HeuristicVerdict::Allow),
        };
        if !ok {
            wrong.push(format!("{expect:?} {command}: {verdict:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn version_and_help_checks_of_device_tools_are_inert() {
    check(&[
        // The shape of f14c7dbf.
        (
            "mkdir -p /var/tmp/mwdir/cargo-image && ls /var/tmp/mwdir/cargo-image; which mkfs.btrfs rsync btrfs; mkfs.btrfs --version | head -1",
            Expect::Cleared,
        ),
        // The shape of 064e8ba3: a lookup, and stderr joined to stdout.
        (
            "command -v mkfs.btrfs dd; mkfs.btrfs --version 2>&1 | head -n 1; ls -ld /var/tmp/mwdir 2>&1",
            Expect::Cleared,
        ),
        ("mkfs --version", Expect::Cleared),
        ("fdisk --help | head -n 5", Expect::Cleared),
        ("shred --version", Expect::Cleared),
    ]);
}

#[test]
fn printed_notes_that_quote_device_tools_are_data() {
    check(&[
        // The shape of 4fbeac18: a note quoting f14c7dbf in backticks.
        (
            "cd /var/tmp/mwdir && printf '\\n## Reviewer: dd_destructive on read-only mkfs.btrfs --version\\n- Shape: `mkdir -p <dir> && ls <dir>; which mkfs.btrfs rsync btrfs; mkfs.btrfs --version | head -1`.\\n' >> /var/tmp/mwdir/fp.md && tail -3 /var/tmp/mwdir/fp.md | cut -c1-80",
            Expect::Cleared,
        ),
        (
            "echo 'run `mkfs.ext4 /dev/sdb1` later' >> /var/tmp/mwdir/notes.md",
            Expect::Cleared,
        ),
    ]);
}

#[test]
fn a_target_runner_or_substitution_keeps_the_match() {
    check(&[
        ("mkfs.ext4 /dev/sdb1", Expect::Blocked),
        ("mkfs.ext4 --version /dev/sdb1", Expect::Blocked),
        ("mkfs.btrfs --version; mkfs.ext4 /dev/sdb1", Expect::Blocked),
        ("mkfs.ext4 $X", Expect::Blocked),
        ("shred -u /var/tmp/mwdir/f", Expect::Blocked),
        ("fdisk /dev/sdb", Expect::Blocked),
        ("sudo mkfs.btrfs --version", Expect::Blocked),
        // Version text written over a device or into a file.
        ("mkfs.btrfs --version > /dev/sdb", Expect::Reviewed),
        (
            "mkfs.btrfs --version >> /var/tmp/mwdir/v.txt",
            Expect::Blocked,
        ),
        // `command` without -v runs its operand.
        ("command mkfs.ext4 /dev/sdb1", Expect::Blocked),
        // Double-quoted backticks and $(…) run.
        ("echo \"`mkfs.ext4 /dev/sdb1`\"", Expect::Blocked),
        ("echo $(mkfs.ext4 /dev/sdb1)", Expect::Blocked),
        // Printed text that a shell then runs.
        ("printf '`mkfs.ext4 /dev/sdb1`\\n' | bash", Expect::Blocked),
        ("printf 'mkfs.ext4 /dev/sdb1\\n' | sh", Expect::Reviewed),
        // An argument-command runner.
        ("printf '/dev/sdb1\\n' | xargs mkfs.ext4", Expect::Blocked),
        // A command substitution in an unquoted heredoc body runs.
        (
            "cat > /var/tmp/mwdir/n.md <<EOF\n$(mkfs.ext4 /dev/sdb1)\nEOF",
            Expect::Blocked,
        ),
        // dd onto a raw device beside a printed note.
        (
            "printf 'note\\n'; dd if=/dev/zero of=/dev/sdb bs=1M",
            Expect::Blocked,
        ),
    ]);
}
