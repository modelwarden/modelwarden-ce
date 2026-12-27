//! Wrapper registry (shared-command-parser plan T2.2). Commands use harmless
//! placeholders only.

use mw_core::command_facts::analyze;
use mw_core::command_facts::model::{Completeness, Dialect, ExecContext, GapKind};
use mw_core::command_facts::syntax::{Budget, FactsCommand, FactsWord, parse_tolerant};
use mw_core::command_facts::wrappers::{
    HopKind, Payload, REGISTRY, Resolution, Rule, WordView, lookup, resolve,
};

/// Words of the first simple command of `command`, program first.
fn words(command: &str) -> Vec<FactsWord> {
    let mut budget = Budget::for_input(command.len());
    let parse = parse_tolerant(command, &mut budget);
    assert!(parse.gaps.is_empty(), "{command:?}: {:?}", parse.gaps);
    let Some(FactsCommand::Simple(simple)) = parse
        .list
        .pipelines
        .first()
        .and_then(|pipeline| pipeline.commands.first())
    else {
        panic!("{command:?}: no simple command");
    };
    simple.program.iter().chain(&simple.args).cloned().collect()
}

fn resolve_text(command: &str) -> (Vec<FactsWord>, Resolution) {
    let words = words(command);
    let views: Vec<WordView> = words.iter().map(WordView::from).collect();
    let resolution = resolve(&views);
    (words, resolution)
}

fn hop_names(resolution: &Resolution) -> Vec<&str> {
    resolution.hops.iter().map(|hop| hop.wrapper).collect()
}

fn command_for(name: &str, minimal: &str, tail: &str) -> String {
    [name, minimal, tail]
        .iter()
        .filter(|part| !part.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join(" ")
}

fn marker_index(words: &[FactsWord]) -> usize {
    words
        .iter()
        .position(|word| word.value == "mwmarkercmd")
        .expect("marker word")
}

/// A per-row expectation over the resolved words.
type Check = Box<dyn Fn(&[FactsWord], &Resolution) -> bool>;

#[test]
fn every_row_resolves_its_minimal_form() {
    let mut failures = Vec::new();
    let mut checked = 0;
    for spec in REGISTRY {
        let name = if spec.name == "." { "." } else { spec.name };
        let (command, check): (String, Check) = match spec.rule {
            Rule::Argv { .. }
            | Rule::Env
            | Rule::Rtk
            | Rule::Tkr
            | Rule::Sudo
            | Rule::Nice
            | Rule::Exec
            | Rule::Command
            | Rule::Xargs
            | Rule::Runuser
            | Rule::Busybox
            | Rule::Toybox
            | Rule::Gdb
            | Rule::Flock
            | Rule::Repeat
            | Rule::Nsenter
            | Rule::Bwrap => (
                command_for(name, spec.minimal, "mwmarkercmd --go"),
                Box::new(|words, resolution| {
                    resolution.payload == Payload::Program(marker_index(words))
                }),
            ),
            Rule::Shell | Rule::SuLike => (
                command_for(name, spec.minimal, "'mwmarkercmd --go'"),
                Box::new(|words, resolution| {
                    resolution.payload
                        == Payload::CommandString {
                            index: words.len() - 1,
                            joined: false,
                            context: ExecContext::ShellCString,
                        }
                }),
            ),
            Rule::Script => (
                command_for(name, spec.minimal, "'mwmarkercmd --go'"),
                Box::new(
                    |words, resolution| matches!(resolution.payload, Payload::CommandString { index, joined: false, .. } if index == words.len() - 1),
                ),
            ),
            Rule::Watch | Rule::Eval => (
                command_for(name, spec.minimal, "mwmarkercmd --go"),
                Box::new(
                    |words, resolution| matches!(resolution.payload, Payload::CommandString { index, joined: true, .. } if index == marker_index(words)),
                ),
            ),
            Rule::Trap => (
                command_for(name, spec.minimal, "'mwmarkercmd --go' EXIT"),
                Box::new(|_, resolution| {
                    matches!(
                        resolution.payload,
                        Payload::CommandString {
                            index: 1,
                            joined: false,
                            ..
                        }
                    )
                }),
            ),
            Rule::Find => (
                "find . -exec mwmarkercmd {} \\;".to_string(),
                Box::new(|words, resolution| {
                    resolution.payload
                        == Payload::ExecUntil {
                            start: marker_index(words),
                            terminator: words.len() - 1,
                        }
                }),
            ),
            Rule::Source => (
                command_for(name, spec.minimal, "./mw-script.sh"),
                Box::new(|_, resolution| resolution.payload == Payload::ScriptFile(1)),
            ),
            Rule::Ssh | Rule::Container | Rule::Kubectl | Rule::Lxc => (
                command_for(name, spec.minimal, "mwmarkercmd --go"),
                Box::new(
                    |words, resolution| matches!(resolution.payload, Payload::Remote { index, .. } if index == marker_index(words)),
                ),
            ),
            Rule::Interpreter => (
                command_for(name, "-c", "'print(1)'"),
                Box::new(|_, resolution| resolution.payload == Payload::InterpreterSource),
            ),
            Rule::Informational | Rule::NoExecution => (
                command_for(name, spec.minimal, "mwmarkercmd"),
                Box::new(|_, resolution| resolution.payload == Payload::NoExecution),
            ),
            Rule::ForeignShell | Rule::Uncertain => (
                command_for(name, spec.minimal, "-c mwmarkercmd"),
                Box::new(|_, resolution| {
                    matches!(
                        resolution.payload,
                        Payload::Incomplete {
                            kind: GapKind::IncompleteWrapper,
                            ..
                        }
                    )
                }),
            ),
        };
        let (words, resolution) = resolve_text(&command);
        checked += 1;
        if resolution.hops.last().map(|hop| hop.wrapper) != Some(spec.name)
            || !check(&words, &resolution)
        {
            failures.push(format!("{command:?}: {resolution:?}"));
        }
    }
    println!(
        "registry rows: {}; minimal forms checked: {checked}",
        REGISTRY.len()
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Rules whose options this registry parses itself.
fn parses_options(rule: Rule) -> bool {
    !matches!(
        rule,
        Rule::Find
            | Rule::Trap
            | Rule::Eval
            | Rule::Source
            | Rule::Interpreter
            | Rule::Informational
            | Rule::NoExecution
            | Rule::ForeignShell
            | Rule::Uncertain
            | Rule::Gdb
            | Rule::Busybox
            | Rule::Toybox
            | Rule::Repeat
    )
}

fn is_incomplete(resolution: &Resolution) -> bool {
    matches!(
        resolution.payload,
        Payload::Incomplete {
            kind: GapKind::IncompleteWrapper,
            ..
        }
    )
}

#[test]
fn a_missing_option_value_is_incomplete() {
    let mut failures = Vec::new();
    for spec in REGISTRY.iter().filter(|spec| parses_options(spec.rule)) {
        let Some(option) = spec
            .value_options
            .iter()
            .find(|option| !spec.informational.contains(option))
        else {
            continue;
        };
        let prefix = match spec.rule {
            Rule::Container | Rule::Kubectl | Rule::Lxc => "exec",
            _ => "",
        };
        let command = command_for(spec.name, prefix, option);
        let (_, resolution) = resolve_text(&command);
        if !is_incomplete(&resolution) {
            failures.push(format!("{command:?}: {resolution:?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn an_unknown_option_is_incomplete() {
    let mut failures = Vec::new();
    for spec in REGISTRY.iter().filter(|spec| parses_options(spec.rule)) {
        let option = if spec.rule == Rule::Rtk {
            "proxy --mw-unknown-option"
        } else {
            "--mw-unknown-option"
        };
        let command = command_for(spec.name, option, "mwmarkercmd");
        let (_, resolution) = resolve_text(&command);
        if !is_incomplete(&resolution) {
            failures.push(format!("{command:?}: {resolution:?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn informational_forms_run_nothing() {
    let mut failures = Vec::new();
    for spec in REGISTRY {
        let Some(option) = spec.informational.first() else {
            continue;
        };
        let command = command_for(spec.name, option, "mwmarkercmd");
        let (_, resolution) = resolve_text(&command);
        if resolution.payload != Payload::NoExecution {
            failures.push(format!("{command:?}: {resolution:?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Command-wrapper names in the legacy tables, copied with citations where
/// the table is private or encoded in a function.
const LEGACY_COPIES: &[(&str, &[&str])] = &[
    (
        "parser_differential.rs:30 wrapper_value_options",
        &[
            "sudo", "doas", "env", "nohup", "setsid", "builtin", "time", "unbuffer", "command",
            "exec", "nice", "ionice", "timeout", "stdbuf", "chroot", "nsenter", "unshare", "xargs",
            "watch", "strace", "ltrace", "flock",
        ],
    ),
    (
        "heuristic::strip_running_prefix (heuristic.rs:5092)",
        &["command", "builtin", "exec", "chroot", "nsenter", "unshare"],
    ),
    (
        "heuristic::effective_command_name (heuristic.rs:4432)",
        &["env"],
    ),
    (
        "tool_chains.rs:558 TRANSPARENT_PREFIXES",
        &[
            "sudo", "doas", "env", "nohup", "timeout", "nice", "ionice", "exec", "command",
            "builtin", "time", "xargs", "stdbuf", "setsid", "chrt", "taskset", "strace", "watch",
            "unbuffer", "chroot", "runuser", "flock",
        ],
    ),
    (
        "allocations::matching payload functions (executable_index)",
        &[
            "env", "nohup", "busybox", "timeout", "stdbuf", "xargs", "exec", "sudo",
        ],
    ),
];

#[test]
fn registry_covers_all_legacy_tables() {
    let mut missing = Vec::new();
    for name in mw_core::wrapper_tools::PRIVESC_TOOLS {
        if lookup(name).is_none() {
            missing.push(format!("{name} (wrapper_tools::PRIVESC_TOOLS)"));
        }
    }
    // review #17520, review #17522: the walker hops every shared precommand
    // word, and zsh's `repeat`, so the readers can't drift apart again.
    for name in mw_core::wrapper_tools::SHELL_PRECOMMAND_WORDS
        .iter()
        .chain(&["repeat"])
    {
        if lookup(name).is_none() {
            missing.push(format!("{name} (wrapper_tools::SHELL_PRECOMMAND_WORDS)"));
        }
    }
    for (source, names) in LEGACY_COPIES {
        for name in *names {
            if lookup(name).is_none() {
                missing.push(format!("{name} ({source})"));
            }
        }
    }
    println!("registry rows: {}", REGISTRY.len());
    assert!(missing.is_empty(), "missing: {missing:?}");
    for spec in REGISTRY {
        assert!(!spec.source.is_empty(), "{} cites no source", spec.name);
    }
}

fn payload(command: &str) -> Payload {
    resolve_text(command).1.payload
}

#[test]
fn pinned_env_split_string_is_split_argv() {
    // The separate form names the payload word; the attached forms carry a
    // byte offset into the option word (D4, rev 2.8).
    assert_eq!(
        payload("env -S 'mwmarkercmd --go'"),
        Payload::SplitArgv {
            index: 2,
            offset: 0
        }
    );
    assert_eq!(
        payload("env -Smwmarkercmd"),
        Payload::SplitArgv {
            index: 1,
            offset: 2
        }
    );
    assert_eq!(
        payload("env --split-string=x mwmarkercmd"),
        Payload::SplitArgv {
            index: 1,
            offset: "--split-string=".len()
        }
    );
    // Clustered `-S` options and valued options before `-S` resolve to SplitArgv (Bug 10).
    assert_eq!(
        payload("env -iS 'mwmarkercmd'"),
        Payload::SplitArgv {
            index: 2,
            offset: 0
        }
    );
    assert_eq!(
        payload("env -vS'mwmarkercmd'"),
        Payload::SplitArgv {
            index: 1,
            offset: 3
        }
    );
    // Not modelled: a dynamic payload or a missing operand.
    for command in ["env -S \"$MWX\"", "env -S\"$MWX\"", "env -S"] {
        assert!(
            matches!(
                payload(command),
                Payload::Incomplete {
                    kind: GapKind::IncompleteWrapper,
                    ..
                }
            ),
            "{command:?}"
        );
    }
}

/// (program, argv, via, context, local) for each execution, in order.
type ExecSummary = (String, Vec<String>, Vec<String>, Vec<ExecContext>, bool);

fn executions(command: &str) -> (Vec<ExecSummary>, bool) {
    let facts = analyze(Dialect::PosixShell, command);
    let summary = facts
        .executions
        .iter()
        .map(|execution| {
            (
                execution.program.normalized.clone(),
                execution.argv.clone(),
                execution
                    .via
                    .iter()
                    .map(|hop| hop.wrapper.clone())
                    .collect(),
                execution.context.clone(),
                execution.local,
            )
        })
        .collect();
    (summary, facts.completeness == Completeness::Complete)
}

#[test]
fn env_split_string_runs_as_the_spliced_env_invocation() {
    // `env -S 'W1 W2' R` runs as `env W1 W2 R`: the same executions, apart
    // from the argv of the hops up to and including `env`, which still hold
    // the option.
    for (split, spliced) in [
        ("env -S 'mwmarkercmd --tag'", "env mwmarkercmd --tag"),
        ("env --split-string='mwmarkercmd'", "env mwmarkercmd"),
        ("env -S'mwmarkercmd'", "env mwmarkercmd"),
        ("env -S 'MWX=1 mwmarkercmd'", "env MWX=1 mwmarkercmd"),
        ("env -S '-i mwmarkercmd'", "env -i mwmarkercmd"),
        ("env -i -S 'mwmarkercmd --tag'", "env -i mwmarkercmd --tag"),
        ("env -S 'mwmarkercmd' --tag", "env mwmarkercmd --tag"),
        (
            "env -S 'mwtool | mwmarkercmd'",
            "env mwtool '|' mwmarkercmd",
        ),
        (
            "env -S \"sh -c 'mwtool && mwmarkercmd'\"",
            "env sh -c 'mwtool && mwmarkercmd'",
        ),
        ("sudo env -S 'mwmarkercmd'", "sudo env mwmarkercmd"),
    ] {
        let (mut split_facts, split_complete) = executions(split);
        let (mut spliced_facts, spliced_complete) = executions(spliced);
        assert!(split_complete && spliced_complete, "{split:?}");
        for summary in split_facts.iter_mut().chain(spliced_facts.iter_mut()) {
            if matches!(summary.0.as_str(), "env" | "sudo") {
                summary.1.clear();
            }
        }
        assert_eq!(split_facts, spliced_facts, "{split:?}");
    }

    let (facts, _) = executions("env -S 'mwmarkercmd --tag'");
    assert!(facts.contains(&(
        "mwmarkercmd".into(),
        vec!["--tag".into()],
        vec!["env".into()],
        vec![ExecContext::TopLevel],
        true,
    )));
    // `env` runs no shell: an operator inside the payload is an argument.
    let (facts, _) = executions("env -S 'mwtool | mwmarkercmd'");
    assert!(facts.iter().all(|summary| summary.0 != "mwmarkercmd"));
}

#[test]
fn env_split_string_that_cannot_be_modelled_exactly_is_incomplete() {
    for command in [
        "env -S \"$MWX\"",
        "env -S\"$MWX\"",
        "env -S",
        "env -S ''",
        "env -S \"''\"",
        "env -S 'mwtool\\_mwmarkercmd'",
        "env -S 'mwtool #mwmarkercmd'",
        "env -S \"mwtool 'mwmarkercmd\"",
        "env -S '-S mwmarkercmd'",
    ] {
        let facts = analyze(Dialect::PosixShell, command);
        let Completeness::Partial(gaps) = &facts.completeness else {
            panic!("{command:?} should be partial");
        };
        assert!(
            gaps.iter()
                .any(|gap| gap.kind == GapKind::IncompleteWrapper),
            "{command:?}"
        );
        assert!(
            facts
                .executions
                .iter()
                .all(|execution| execution.program.normalized == "env"),
            "{command:?}"
        );
    }
    // Plain `env` options are unchanged.
    let (facts, complete) = executions("env -i mwmarkercmd");
    assert!(complete);
    assert_eq!(facts.len(), 2);
}

#[test]
fn pinned_watch_joins_unless_exec() {
    let (words, resolution) = resolve_text("watch -n 1 mwmarkercmd --go");
    assert_eq!(
        resolution.payload,
        Payload::CommandString {
            index: marker_index(&words),
            joined: true,
            context: ExecContext::ArgumentCommand("watch".into()),
        }
    );
    let (words, resolution) = resolve_text("watch -x mwmarkercmd --go");
    assert_eq!(resolution.payload, Payload::Program(marker_index(&words)));
}

#[test]
fn pinned_find_exec_forms() {
    for action in ["-exec", "-execdir", "-ok", "-okdir"] {
        for terminator in ["\\;", "+"] {
            let command = format!("find . -name x {action} mwmarkercmd {{}} {terminator}");
            let (words, resolution) = resolve_text(&command);
            assert_eq!(
                resolution.payload,
                Payload::ExecUntil {
                    start: marker_index(&words),
                    terminator: words.len() - 1
                },
                "{command:?}"
            );
        }
    }
    let (_, resolution) = resolve_text("find . -exec mwmarkercmd \\; -exec mwmarkertwo +");
    assert_eq!(resolution.more.len(), 1);
    assert!(is_incomplete(&resolve_text("find . -exec mwmarkercmd").1));
}

#[test]
fn pinned_trap_ignore_and_reset_run_nothing() {
    assert_eq!(payload("trap '' INT"), Payload::NoExecution);
    assert_eq!(payload("trap - INT"), Payload::NoExecution);
    assert!(matches!(
        payload("trap 'mwmarkercmd' EXIT"),
        Payload::CommandString { index: 1, .. }
    ));
}

#[test]
fn pinned_sudo_shell_modes() {
    assert_eq!(payload("sudo -s"), Payload::StdinScript);
    assert_eq!(payload("sudo -i"), Payload::StdinScript);
    assert_eq!(
        payload("sudo -s mwmarkercmd --go"),
        Payload::CommandString {
            index: 2,
            joined: true,
            context: ExecContext::ShellCString
        }
    );
}

#[test]
fn pinned_sudo_edit_runs_nothing() {
    assert_eq!(payload("sudo -e /tmp/mw-file"), Payload::NoExecution);
    assert_eq!(payload("sudoedit /tmp/mw-file"), Payload::NoExecution);
}

#[test]
fn pinned_nice_timeout_ionice_forms() {
    for command in [
        "nice -10 mwmarkercmd",
        "nice -n 5 mwmarkercmd",
        "timeout 5s mwmarkercmd",
        "timeout 2m mwmarkercmd",
        "timeout --preserve-status 5 mwmarkercmd",
        "timeout -k 3 5 mwmarkercmd",
        "ionice -c3 mwmarkercmd",
        "ionice -c 2 -n 7 mwmarkercmd",
    ] {
        let (words, resolution) = resolve_text(command);
        assert_eq!(
            resolution.payload,
            Payload::Program(marker_index(&words)),
            "{command:?}"
        );
    }
}

#[test]
fn pinned_exec_with_redirections_only_runs_nothing() {
    // Redirections are not words, so `exec >/tmp/mw-out` resolves `exec` alone.
    assert_eq!(payload("exec >/tmp/mw-out"), Payload::NoExecution);
    assert_eq!(payload("exec -a mwname mwmarkercmd"), Payload::Program(3));
}

#[test]
fn pinned_informational_commands() {
    for command in [
        "type mwmarkercmd",
        "which mwmarkercmd",
        "hash mwmarkercmd",
        "command -v mwmarkercmd",
        "command -V mwmarkercmd",
    ] {
        assert_eq!(payload(command), Payload::NoExecution, "{command:?}");
    }
    assert_eq!(payload("command mwmarkercmd"), Payload::Program(1));
}

#[test]
fn pinned_interpreters_are_opaque() {
    for command in [
        "python -c 'print(1)'",
        "python3 -c 'print(1)'",
        "node -e '1'",
        "perl -e '1'",
        "python3.12 x.py",
    ] {
        assert_eq!(payload(command), Payload::InterpreterSource, "{command:?}");
    }
}

#[test]
fn pinned_c_carriers() {
    for shell in ["sh", "bash", "zsh", "dash", "ksh", "mksh", "ash"] {
        let command = format!("{shell} -c 'mwmarkercmd --go'");
        assert_eq!(
            payload(&command),
            Payload::CommandString {
                index: 2,
                joined: false,
                context: ExecContext::ShellCString
            },
            "{command:?}"
        );
    }
    let (_, resolution) = resolve_text("busybox sh -c 'mwmarkercmd --go'");
    assert_eq!(hop_names(&resolution), ["busybox", "sh"]);
    assert!(matches!(
        resolution.payload,
        Payload::CommandString { index: 3, .. }
    ));
    assert_eq!(
        payload("bash -lc 'mwmarkercmd'"),
        Payload::CommandString {
            index: 2,
            joined: false,
            context: ExecContext::ShellCString
        }
    );
    assert_eq!(payload("bash ./mw-script.sh"), Payload::ScriptFile(1));
    assert_eq!(payload("bash"), Payload::StdinScript);
    assert_eq!(payload("bash -s mwarg"), Payload::StdinScript);
    assert!(matches!(
        payload("bash -c"),
        Payload::Incomplete {
            kind: GapKind::UnresolvedCommandString,
            ..
        }
    ));
}

#[test]
fn pinned_su_and_sg_resolve_only_command_strings() {
    assert!(matches!(
        payload("su mwuser -c 'mwmarkercmd'"),
        Payload::CommandString { index: 3, .. }
    ));
    assert!(matches!(
        payload("sg mwgroup -c 'mwmarkercmd'"),
        Payload::CommandString { index: 3, .. }
    ));
    assert!(is_incomplete(&resolve_text("su mwuser").1));
    assert!(is_incomplete(&resolve_text("sg mwgroup mwmarkercmd").1));
}

#[test]
fn pinned_remote_rows() {
    for (command, wrapper) in [
        ("ssh mwhost mwmarkercmd", "ssh"),
        ("ssh -p 2222 mwhost mwmarkercmd", "ssh"),
        ("docker exec -it mwbox mwmarkercmd", "docker"),
        ("docker run --rm img mwmarkercmd", "docker"),
        ("podman exec mwbox mwmarkercmd", "podman"),
        ("kubectl exec mwpod -- mwmarkercmd", "kubectl"),
        (
            "kubectl -n mwns exec mwpod -c mwc -- mwmarkercmd",
            "kubectl",
        ),
        ("lxc exec mwbox -- mwmarkercmd", "lxc"),
    ] {
        let (words, resolution) = resolve_text(command);
        assert_eq!(
            resolution.payload,
            Payload::Remote {
                wrapper,
                index: marker_index(&words)
            },
            "{command:?}"
        );
        assert_eq!(
            resolution.hops.last().map(|hop| hop.kind),
            Some(HopKind::Remote)
        );
    }
    assert_eq!(payload("docker run img"), Payload::NoExecution);
    assert_eq!(payload("ssh mwhost"), Payload::NoExecution);
    assert!(is_incomplete(
        &resolve_text("docker run --entrypoint mwmarkercmd img").1
    ));
    assert!(is_incomplete(
        &resolve_text("kubectl exec mwpod mwmarkercmd").1
    ));
}

#[test]
fn marker_report_wrapper_chains_resolve_in_order() {
    // raw/marker-report.txt lines 4–7 (parser-differential evidence).
    for (command, expected_hops) in [
        (
            "sudo -u root env A=1 timeout 5 nohup mwmarkercmd --go",
            vec!["sudo", "env", "timeout", "nohup"],
        ),
        ("nice -n 10 mwmarkercmd --go", vec!["nice"]),
        (
            "nice -n 10 ionice -c3 mwmarkercmd --go",
            vec!["nice", "ionice"],
        ),
        ("timeout 5s mwmarkercmd --go", vec!["timeout"]),
    ] {
        let (words, resolution) = resolve_text(command);
        assert_eq!(hop_names(&resolution), expected_hops, "{command:?}");
        assert_eq!(
            resolution.payload,
            Payload::Program(marker_index(&words)),
            "{command:?}"
        );
    }
}

#[test]
fn a_non_literal_option_word_is_incomplete() {
    for command in [
        "sudo \"$MWOPT\" mwmarkercmd",
        "env $MWOPT mwmarkercmd",
        "timeout $MWT mwmarkercmd",
    ] {
        assert!(is_incomplete(&resolve_text(command).1), "{command:?}");
    }
}

#[test]
fn plain_and_dynamic_programs_are_not_wrappers() {
    let (_, resolution) = resolve_text("mwmarkercmd --go");
    assert!(resolution.hops.is_empty());
    assert_eq!(resolution.payload, Payload::Program(0));
    let (_, resolution) = resolve_text("$MWPROG --go");
    assert_eq!(resolution.payload, Payload::Program(0));
    let (_, resolution) = resolve_text("/usr/bin/sudo mwmarkercmd");
    assert_eq!(hop_names(&resolution), ["sudo"]);
}

#[test]
fn env_unset_before_split_string_resolves_inner_command() {
    // Bug 10: valued `env` options (`-u`, `-C`, `--unset`, etc.) and short
    // clusters (`-iS`, `-vS`) advance to `-S` so inner executions are visible.
    for command in [
        "env -u MWV -S 'mwmarkercmd --go'",
        "env -iS 'mwmarkercmd --go'",
        "env -vS'mwmarkercmd --go'",
    ] {
        let facts = analyze(Dialect::PosixShell, command);
        assert!(
            facts
                .executions
                .iter()
                .any(|e| e.program.normalized == "mwmarkercmd"),
            "{command}: {:?}",
            facts.executions
        );
    }
}

#[test]
fn sudo_assignments_are_not_the_program() {
    // Wave F (blind review MAJOR 1): `sudo VAR=value PROGRAM` runs PROGRAM.
    let facts = analyze(
        Dialect::PosixShell,
        "sudo MWV=1 mwmarkercmd --go; sudo -u mwuser MWV=1 MWW=2 mwmarkertwo",
    );
    let programs: Vec<&str> = facts
        .executions
        .iter()
        .map(|execution| execution.program.normalized.as_str())
        .collect();
    assert_eq!(programs, ["sudo", "mwmarkercmd", "sudo", "mwmarkertwo"]);
}

#[test]
fn f1b_wrapper_arity_tables_and_find_predicate_skip() {
    for (command, expected_leaf) in [
        ("firejail --private mwmarkercmd", "mwmarkercmd"),
        ("firejail --seccomp mwmarkercmd", "mwmarkercmd"),
        (
            "firejail --noprofile --whitelist=/tmp mwmarkercmd",
            "mwmarkercmd",
        ),
        ("proot --kill-on-exit mwmarkercmd", "mwmarkercmd"),
        ("proot -S /mnt mwmarkercmd", "mwmarkercmd"),
        ("proot -R /mnt mwmarkercmd", "mwmarkercmd"),
        ("ltrace -S mwmarkercmd", "mwmarkercmd"),
        ("ltrace -b mwmarkercmd", "mwmarkercmd"),
        (
            "ltrace -x malloc -F /etc/ltrace.conf -w 3 -D 1 mwmarkercmd",
            "mwmarkercmd",
        ),
        ("rlwrap -X mwmarkercmd", "mwmarkercmd"),
        ("prlimit --nofile mwmarkercmd", "mwmarkercmd"),
        ("prlimit -n mwmarkercmd", "mwmarkercmd"),
        ("prlimit -n1024 mwmarkercmd", "mwmarkercmd"),
        ("prlimit -n=1024:4096 mwmarkercmd", "mwmarkercmd"),
        ("prlimit -v mwmarkercmd", "mwmarkercmd"),
        ("xargs -J {} mwmarkercmd", "mwmarkercmd"),
        ("xargs -R 2 mwmarkercmd", "mwmarkercmd"),
        ("xargs -S 512 mwmarkercmd", "mwmarkercmd"),
        (
            "find . -name -exec -exec sh -c 'mwmarkercmd' \\;",
            "mwmarkercmd",
        ),
    ] {
        let facts = analyze(Dialect::PosixShell, command);
        assert!(
            facts
                .executions
                .iter()
                .any(|e| e.program.normalized == expected_leaf),
            "expected leaf {expected_leaf:?} in {command:?}, got {:#?}",
            facts.executions
        );
    }

    // H844-05: `screen -S s -X exec ...` must be Incomplete, never Complete + NoExecution.
    let screen_facts = analyze(Dialect::PosixShell, "screen -S s -X exec mwmarkercmd");
    assert!(
        matches!(
            screen_facts.completeness,
            mw_core::command_facts::Completeness::Partial(_)
        ),
        "screen -X must fail closed as Partial, got {screen_facts:#?}"
    );
}
