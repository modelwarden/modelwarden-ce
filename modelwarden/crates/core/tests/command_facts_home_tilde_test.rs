//! A `~/` program word of this shell is read as the path it names, so its
//! executions and wrapper rows are seen. A `~/` word whose home folder is not
//! known here is an `UnknownHome` gap (the incomplete-analysis flag), and
//! `~user`, `~+`, `~-` stay dynamic programs. Pure syntax fixtures with inert
//! names; nothing is run.
use mw_core::command_facts::model::INCOMPLETE_FLAG_KINDS;
use mw_core::command_facts::{Completeness, Dialect, GapKind, analyze};

fn programs(command: &str) -> Vec<(String, bool)> {
    analyze(Dialect::PosixShell, command)
        .executions
        .iter()
        .map(|execution| {
            (
                execution.program.normalized.clone(),
                execution.program.literal,
            )
        })
        .collect()
}

fn gap_kinds(command: &str) -> Vec<GapKind> {
    match analyze(Dialect::PosixShell, command).completeness {
        Completeness::Complete => Vec::new(),
        Completeness::Partial(gaps) => gaps.iter().map(|gap| gap.kind).collect(),
    }
}

fn has_program(command: &str, name: &str) -> bool {
    programs(command)
        .iter()
        .any(|(program, literal)| program == name && *literal)
}

#[test]
fn a_home_program_of_this_shell_is_an_execution() {
    for command in [
        "~/bin/example-tool --version",
        "cd /var/tmp/mwfp && ~/bin/example-tool --version",
        "X=1 ~/bin/example-tool --version",
        "nohup ~/bin/example-tool --version",
        "timeout 60 ~/bin/example-tool --version",
        "echo \"$HOME\"; ~/bin/example-tool --version",
        "find /var/tmp/mwfp -name example -exec ~/bin/example-tool {} \\;",
        "x=$(~/bin/example-tool --version)",
    ] {
        assert!(
            has_program(command, "example-tool"),
            "{command}: {:?}",
            programs(command)
        );
        assert!(
            !gap_kinds(command)
                .iter()
                .any(|kind| matches!(kind, GapKind::UnknownHome | GapKind::DynamicProgram)),
            "{command}: {:?}",
            gap_kinds(command)
        );
    }
}

/// A `~/` program of this shell reads exactly like the same command with an
/// absolute folder in its place: the same executions and the same gaps.
#[test]
fn a_home_program_reads_like_its_absolute_twin() {
    for command in [
        "~/.local/opt/workspace/bin/workspace-ctl lock example/lock -- zsh /var/tmp/mwfp/run.sh",
        "nohup ~/bin/workspace-ctl lock example/lock -- bash -c 'true'",
        "~/bin/example-tool bash /var/tmp/mwfp/run.sh",
        "timeout 60 ~/bin/sudo bash /var/tmp/mwfp/run.sh",
        "~/bin/env A=1 ~/bin/example-tool --version",
        "cd /var/tmp/mwfp && ~/bin/example-tool cat ~/.ssh/example",
    ] {
        let twin = command
            .replace("~/bin/", "/fixture/home/bin/")
            .replace("~/.local/", "/fixture/home/.local/");
        assert_eq!(programs(command), programs(&twin), "{command}");
        assert_eq!(gap_kinds(command), gap_kinds(&twin), "{command}");
    }
}

#[test]
fn a_home_program_whose_home_is_not_known_is_an_unknown_home_gap() {
    for command in [
        "HOME=/var/tmp/mwfp ~/bin/example-tool --version",
        "export HOME=/var/tmp/mwfp; ~/bin/example-tool --version",
        "env HOME=/var/tmp/mwfp ~/bin/example-tool --version",
        "read HOME < /var/tmp/mwfp/h; ~/bin/example-tool --version",
        "unset HOME; ~/bin/example-tool --version",
        "printf -v HOME %s /var/tmp/mwfp; ~/bin/example-tool --version",
        "declare -n ref=HOME; ref=/var/tmp/mwfp; ~/bin/example-tool --version",
        "eval true; ~/bin/example-tool --version",
        "bash -c '~/bin/example-tool --version'",
        "f() { ~/bin/example-tool --version; }; f",
    ] {
        assert!(
            !has_program(command, "example-tool"),
            "{command}: {:?}",
            programs(command)
        );
        // `UnknownHome`, or the wrapper's own incomplete gap (`env HOME=…
        // ~/x` stops `env` at its non-literal program word): either way the
        // incomplete-analysis flag fires.
        let kinds = gap_kinds(command);
        assert!(
            kinds
                .iter()
                .any(|kind| INCOMPLETE_FLAG_KINDS.contains(kind)),
            "{command}: {kinds:?}"
        );
    }
}

#[test]
fn other_tilde_forms_and_quoted_tildes_keep_their_reading() {
    // `~user`, `~+` (PWD), `~-` (OLDPWD) and `~N` stay dynamic programs.
    for command in [
        "~example/bin/example-tool --version",
        "~+/bin/example-tool --version",
        "~-/bin/example-tool --version",
        "~1/bin/example-tool --version",
        "~/bin/$TOOL --version",
    ] {
        assert!(
            !has_program(command, "example-tool"),
            "{command}: {:?}",
            programs(command)
        );
        assert!(
            gap_kinds(command).contains(&GapKind::DynamicProgram),
            "{command}: {:?}",
            gap_kinds(command)
        );
    }
    // A quoted or escaped `~` is a literal folder named `~`, as before.
    for command in [
        "\"~/bin/example-tool\" --version",
        "\\~/bin/example-tool --version",
    ] {
        assert!(
            has_program(command, "example-tool"),
            "{command}: {:?}",
            programs(command)
        );
        assert!(
            !gap_kinds(command).contains(&GapKind::UnknownHome),
            "{command}"
        );
    }
}

#[test]
fn home_operands_and_option_values_are_unchanged() {
    let operand = analyze(Dialect::PosixShell, "cat ~/bin/example-tool");
    assert_eq!(operand.executions.len(), 1);
    assert_eq!(operand.executions[0].argv, ["~/bin/example-tool"]);
    assert!(!gap_kinds("cat ~/bin/example-tool").contains(&GapKind::UnknownHome));
    // `env -C` with a `~/` folder still stops the wrapper as a non-literal
    // option value: only program words are read as home paths.
    assert!(
        !has_program("env -C ~/example make", "make"),
        "{:?}",
        programs("env -C ~/example make")
    );
}
