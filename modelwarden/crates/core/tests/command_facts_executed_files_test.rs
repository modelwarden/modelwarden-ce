//! Exact executable-file provenance; pure syntax fixtures, no filesystem access.
use mw_core::command_facts::{CdBase, Completeness, Dialect, GapKind, ScriptRun, analyze};

fn files(command: &str) -> Vec<String> {
    analyze(Dialect::PosixShell, command)
        .derived
        .local_executed_files
}

#[test]
fn explicit_program_shell_source_and_interpreter_paths_are_executed_files() {
    for command in [
        "../../tools/run",
        "sh ../../tools/run",
        "bash ../../tools/run",
        "source ../../tools/run",
        ". ../../tools/run",
        "python3 ../../tools/run",
        "node ../../tools/run",
        "ruby ../../tools/run",
        "perl ../../tools/run",
        "rtk bash ../../tools/run",
        "rtk proxy env FIXTURE=1 ../../tools/run",
        "TMPDIR=/fixture/tmp CARGO_TARGET_DIR=/fixture/target rtk proxy env FIXTURE=1 ../../tools/run",
        // Round 3 (review #15556): the same file in the same root and
        // folder, in a new session.
        "setsid python3 ../../tools/run",
    ] {
        assert_eq!(files(command), ["../../tools/run"], "{command}");
    }
    // Round 3 (review #15555): a wrapper that starts the program in another
    // root or folder counts no file.
    for command in [
        "chroot /fixture/j python3 /fixture/a/x.py",
        "unshare -R /fixture/j python3 /fixture/a/x.py",
        "sudo -R /fixture/j python3 /fixture/a/x.py",
        // A known interpreter whose own option starts it in another folder:
        // its script is not recognized after an option it does not know
        // (`exact_interpreter_script`), and the root/folder test refuses it
        // as well.
        "ruby -C /fixture/j /fixture/a/x.rb",
    ] {
        assert!(files(command).is_empty(), "{command}: {:?}", files(command));
    }
    assert_eq!(files("'/fixture/interpreter'"), ["/fixture/interpreter"]);
    assert_eq!(
        files("/fixture/python3 ../../tools/run"),
        ["/fixture/python3", "../../tools/run"]
    );
    assert_eq!(files("cd ../../tools && ./run"), ["../../tools/run"]);
}

/// Round 3, A (review #15564): each local file records how it starts: the
/// run, the interpreter word that runs it, and the folder it starts in.
#[test]
fn each_local_file_records_how_it_starts() {
    let starts = |command: &str| -> Vec<(String, ScriptRun, Option<String>, CdBase)> {
        analyze(Dialect::PosixShell, command)
            .derived
            .local_executed_starts
            .into_iter()
            .map(|start| (start.path, start.run, start.interpreter, start.base))
            .collect()
    };
    let proved = |dir: &str| CdBase::Proved(dir.to_string());
    assert_eq!(
        starts("cd /fixture/a && python3 -I x.py run"),
        [(
            "/fixture/a/x.py".to_string(),
            ScriptRun::Interpreter,
            Some("python3".to_string()),
            proved("/fixture/a"),
        )]
    );
    assert_eq!(
        starts("/usr/bin/python3 /fixture/a/x.py; bash /fixture/a/x.sh; /fixture/a/run"),
        [
            // The program word with a slash is itself a file run directly.
            (
                "/usr/bin/python3".to_string(),
                ScriptRun::Direct,
                None,
                CdBase::Start,
            ),
            (
                "/fixture/a/x.py".to_string(),
                ScriptRun::Interpreter,
                Some("python3".to_string()),
                CdBase::Start,
            ),
            (
                "/fixture/a/x.sh".to_string(),
                ScriptRun::Shell,
                None,
                CdBase::Start,
            ),
            (
                "/fixture/a/run".to_string(),
                ScriptRun::Direct,
                None,
                CdBase::Start,
            ),
        ]
    );
    // Behind a known wrapper, the payload's interpreter.
    assert_eq!(
        starts("cd /fixture/a && env -i HOME=/fixture/h timeout 5 node /fixture/a/x.js"),
        [(
            "/fixture/a/x.js".to_string(),
            ScriptRun::Interpreter,
            Some("node".to_string()),
            proved("/fixture/a"),
        )]
    );
    // A file the walker does not count records no start.
    assert!(starts("if true; then python3 /fixture/a/x.py; fi").is_empty());
    // Every start equals a run the walker records, and every run has one.
    let facts = analyze(
        Dialect::PosixShell,
        "cd /fixture/a && python3 x.py; bash x.py; ( ./x.py )",
    );
    let mut from_starts: Vec<(String, ScriptRun)> = facts
        .derived
        .local_executed_starts
        .iter()
        .map(|start| (start.path.clone(), start.run))
        .collect();
    from_starts.dedup();
    assert_eq!(from_starts, facts.derived.local_executed_runs);
}

/// Round 3 (review #15560, review #15561): a brace group runs its body once,
/// in this shell, when its link runs, so a literal file there counts as in
/// a subshell. A loop, a branch or a function body still counts none.
#[test]
fn a_brace_group_counts_its_files_like_a_subshell() {
    for command in [
        "{ python3 /fixture/a/x.py; }",
        "( python3 /fixture/a/x.py )",
        "{ python3 /fixture/a/x.py; } | cat",
        "{ python3 /fixture/a/x.py; } &",
        "true && { python3 /fixture/a/x.py; }",
        "{ { python3 /fixture/a/x.py; }; } 2>&1",
        "( { python3 /fixture/a/x.py; } )",
        // Row 5's own shape (#15556).
        "cd /fixture/top && { env -i HOME=/fixture/top python3 -I /fixture/a/x.py run; }",
    ] {
        assert_eq!(files(command), ["/fixture/a/x.py"], "{command}");
    }
    for command in [
        "if true; then bash /fixture/a/x.sh; fi",
        "{ if true; then bash /fixture/a/x.sh; fi; }",
        "for i in 1; do bash /fixture/a/x.sh; done",
        "while false; do bash /fixture/a/x.sh; done",
        "case x in x) bash /fixture/a/x.sh ;; esac",
        "f() { bash /fixture/a/x.sh; }; true",
        "{ f() { bash /fixture/a/x.sh; }; }; true",
        "{ chroot /fixture/j python3 /fixture/a/x.py; }",
        "{ ssh fixture-host bash /fixture/a/x.sh; }",
        // A compound that may set a variable ends the walker's path
        // variables (#15496's rows). Batch item 2 (a): one that sets none
        // keeps them, so `S=/fixture/a; { bash $S/x.sh; }` moved to
        // `a_compound_that_sets_no_variable_keeps_the_path_variables`.
        "{ S=/fixture/a; } | cat; bash $S/x.sh",
        "{ S=/fixture/a; }; bash $S/x.sh",
    ] {
        assert!(files(command).is_empty(), "{command}: {:?}", files(command));
    }
}

#[test]
fn interpreter_options_are_not_executable_file_operands() {
    for command in [
        "python3 -c 'print(1)' ../../data.py",
        "python3 -m fixture ../../data.py",
        "python3 -cprint(1) ../../data.py",
        "python3 -W ../../data.py",
        "python3 -X ../../data.py",
        "node --eval=1 ../../data.js",
        "node --require ../../data.js",
        "node --unknown ../../data.js",
    ] {
        assert!(files(command).is_empty(), "{command}: {:?}", files(command));
    }
    for command in [
        "python3 -W ignore -X dev ../../tools/run",
        "node --require fixture-module ../../tools/run",
    ] {
        assert_eq!(files(command), ["../../tools/run"], "{command}");
    }
}

#[test]
fn data_definitions_remote_and_ambiguous_contexts_grant_no_local_file() {
    for command in [
        "cat ../../data.sh",
        "echo 'bash ../../data.sh'",
        "echo ../../data.sh",
        "f() { bash ../../data.sh; }; true",
        "ssh fixture-host 'bash ../../data.sh'",
        "cd \"$DEST\"; bash ../../data.sh",
        "false && cd ../../elsewhere; bash ./data.sh",
        "env -C ../../elsewhere bash ./data.sh",
        "sudo -D ../../elsewhere bash ./data.sh",
        "chroot ../../elsewhere /bin/sh /data.sh",
        "find . -execdir sh ../../data.sh \\;",
        "bash --unknown ../../data.sh",
        "rtk env FIXTURE=1 ../../data.sh",
        "rtk proxy --unknown ../../data.sh",
        "cd ../../elsewhere && true; bash ./data.sh",
        "cd ../../elsewhere && true || bash ./data.sh",
        "pushd ../../elsewhere; bash ./data.sh",
        "popd; bash ./data.sh",
        "f() { cd ../../elsewhere; }; f; bash ./data.sh",
        "CDPATH=../../elsewhere cd .hidden && bash ./data.sh",
        "cd ./link && cd .. && ./data.sh",
        "bash() { cat \"$@\"; }; bash /fixture/data",
        "cd /fixture/link/../other && bash ./data",
        "cd ./link/../other && bash ./data",
        "PATH=/fixture/fakebin bash /fixture/data",
        "env PATH=/fixture/fakebin bash /fixture/data",
        "BASH_ENV=/fixture/startup bash /fixture/data",
        "env ENV=/fixture/startup sh /fixture/data",
        "sudo BASH_ENV=/fixture/startup bash /fixture/data",
        "sudo PATH=/fixture/fakebin bash /fixture/data",
        "PATH=/fixture/fakebin; bash /fixture/data",
        "export PATH=/fixture/fakebin; bash /fixture/data",
        "command export PATH=/fixture/fakebin; bash /fixture/data",
        "builtin export PATH=/fixture/fakebin; bash /fixture/data",
        "command readonly ENV=/fixture/startup; sh /fixture/data",
        "typeset PATH=/fixture/fakebin; bash /fixture/data",
        "declare PATH=/fixture/fakebin; bash /fixture/data",
        "local PATH=/fixture/fakebin; bash /fixture/data",
        "unset PATH; bash /fixture/data",
        "env -S 'TMPDIR=/fixture/tmp PATH=/fixture/fakebin bash /fixture/data'",
        "env --split-string='bash /fixture/data'",
        "alias bash=cat; bash /fixture/data",
        "SHELLOPTS=xtrace PS4=x bash /fixture/data",
        "env 'BASH_FUNC_cat%%=() { true; }' bash /fixture/data",
        "LD_AUDIT=/fixture/lib.so bash /fixture/data",
        "export GCONV_PATH=/fixture/gconv; bash /fixture/data",
        "NODE_PATH=/fixture/mods node /fixture/data.js",
        "PERL5LIB=/fixture/lib perl /fixture/data.pl",
        "RUBYLIB=/fixture/lib ruby /fixture/data.rb",
    ] {
        assert!(files(command).is_empty(), "{command}: {:?}", files(command));
    }
}

#[test]
fn rtk_bash_reports_the_script_rtk_env_reports_nothing() {
    let facts = analyze(Dialect::PosixShell, "rtk bash scripts/fetch-blobs.sh");
    assert_eq!(facts.completeness, Completeness::Complete);
    assert_eq!(
        facts.executions.last().expect("payload").program.raw,
        "bash"
    );
    assert_eq!(
        facts.derived.script_files_executed,
        ["scripts/fetch-blobs.sh"]
    );
    assert_eq!(
        facts.derived.local_executed_files,
        ["scripts/fetch-blobs.sh"]
    );

    let facts = analyze(Dialect::PosixShell, "rtk env FIXTURE=1 ./a.sh");
    assert_eq!(facts.completeness, Completeness::Complete);
    assert_eq!(facts.executions.len(), 1);
    assert_eq!(facts.executions[0].program.raw, "rtk");
    assert!(facts.derived.script_files_executed.is_empty());
    assert!(facts.derived.local_executed_files.is_empty());
}

#[test]
fn rtk_joined_strings_execute_the_script_like_sh_c() {
    let facts = analyze(Dialect::PosixShell, "rtk test bash scripts/fetch-blobs.sh");
    assert_eq!(facts.completeness, Completeness::Complete);
    assert_eq!(
        facts.derived.script_files_executed,
        ["scripts/fetch-blobs.sh"]
    );
    assert_eq!(
        facts.derived.local_executed_files,
        ["scripts/fetch-blobs.sh"]
    );
    let sh = analyze(Dialect::PosixShell, "sh -c 'bash scripts/fetch-blobs.sh'");
    assert_eq!(
        facts.derived.script_files_executed,
        sh.derived.script_files_executed
    );
    assert_eq!(
        facts.derived.local_executed_files,
        sh.derived.local_executed_files
    );
}

#[test]
fn rtk_joined_and_command_strings_reach_the_nested_program() {
    let joined = analyze(Dialect::PosixShell, "rtk test echo 'ok;' sudo -n -v");
    assert!(
        joined
            .executions
            .iter()
            .any(|execution| execution.program.raw == "sudo")
    );
    let single = analyze(Dialect::PosixShell, "rtk run -c 'sudo -n -v'");
    assert!(
        single
            .executions
            .iter()
            .any(|execution| execution.program.raw == "sudo")
    );
}

#[test]
fn rtk_passthroughs_name_the_program_and_builtins_stay_rtk() {
    for (command, program) in [
        ("rtk git status", "git"),
        ("rtk cargo test", "cargo"),
        ("rtk ls ../../data.sh", "ls"),
    ] {
        let facts = analyze(Dialect::PosixShell, command);
        assert_eq!(facts.completeness, Completeness::Complete, "{command}");
        let last = facts.executions.last().expect("payload execution");
        assert_eq!(last.program.raw, program, "{command}");
        assert_eq!(
            last.via
                .iter()
                .map(|hop| hop.wrapper.as_str())
                .collect::<Vec<_>>(),
            ["rtk"],
            "{command}"
        );
        assert!(facts.derived.script_files_executed.is_empty(), "{command}");
        assert!(facts.derived.local_executed_files.is_empty(), "{command}");
    }
    let facts = analyze(Dialect::PosixShell, "rtk env FIXTURE=1 ../../data.sh");
    assert_eq!(facts.completeness, Completeness::Complete);
    assert_eq!(facts.executions.len(), 1);
    assert_eq!(facts.executions[0].program.raw, "rtk");
    assert!(facts.executions[0].via.is_empty());
    assert!(facts.derived.script_files_executed.is_empty());
    assert!(facts.derived.local_executed_files.is_empty());
}

/// F5 (Reviewer, reviewer's expired ask f4ba3d81): a leading assignment of a literal
/// absolute path resolves a `$NAME/…` or `${NAME}/…` executed path, so the
/// judge can read a scratchpad script that an agent runs through a variable.
#[test]
fn a_leading_literal_path_variable_resolves_an_executed_path() {
    assert_eq!(
        files("S=/fixture/dir; bash $S/run.sh"),
        ["/fixture/dir/run.sh"]
    );
    assert_eq!(
        files("S=/fixture/dir && bash \"$S/run.sh\""),
        ["/fixture/dir/run.sh"]
    );
    assert_eq!(
        files("S=/fixture/dir; python3 ${S}/run.py"),
        ["/fixture/dir/run.py"]
    );
    // A prefix assignment on an ordinary command changes only that command.
    assert_eq!(
        files("S=/fixture/dir; TMPDIR=/fixture/tmp bash $S/run.sh"),
        ["/fixture/dir/run.sh"]
    );
    // The proxy reads executed files only from a complete parse.
    let analysed = analyze(Dialect::PosixShell, "S=/fixture/dir; bash $S/run.sh");
    assert_eq!(analysed.completeness, Completeness::Complete);
    assert_eq!(
        files("S=/fixture/dir; T=/fixture/other; timeout 900 bash $T/run.sh > $S/out.txt"),
        ["/fixture/other/run.sh"]
    );
    // review #15050: no executed file under a wrapper that starts its child
    // in another folder or root, relative or absolute.
    for command in [
        "env -C /fixture/q ./run.sh",
        "env -C /fixture/q bash run.sh",
        "sudo -i /fixture/dir/run.sh",
        "chroot /fixture/q /fixture/dir/run.sh",
        "S=/fixture/dir; env -C /fixture/q bash $S/run.sh",
    ] {
        assert!(files(command).is_empty(), "{command}: {:?}", files(command));
    }
    assert_eq!(files("env -i ./run.sh"), ["./run.sh"]);
    // r9's gate: what still resolves (a plain printf, a plain wait).
    assert_eq!(
        files("S=/fixture/dir; printf '%s' x; wait; bash $S/run.sh"),
        ["/fixture/dir/run.sh"]
    );
    // The parent shell expands a word in its own text, a pipeline stage or a
    // subshell, so those keep resolving.
    assert_eq!(
        files("S=/fixture/dir; bash $S/run.sh | tail -n 1"),
        ["/fixture/dir/run.sh"]
    );
    // Commit cf2189950 (`walk.rs` `resolve_word` quote-split tracking): a
    // literal variable concatenated with a quoted suffix deterministically
    // resolves the executed script path.
    assert_eq!(
        files("S=/fixture/a; bash $S'/run.sh'"),
        ["/fixture/a/run.sh"]
    );
}

/// Anything that could change or hide the variable's value at run time keeps
/// the path unresolved: the capability is withheld, never guessed.
#[test]
fn a_variable_that_may_change_or_is_unknown_resolves_nothing() {
    assert_eq!(
        files("S=/fixture/a; export S=/fixture/b; bash $S/run.sh"),
        ["/fixture/b/run.sh"]
    );
    assert_eq!(
        files("true; S=/fixture/a; bash $S/run.sh"),
        ["/fixture/a/run.sh"]
    );
    for command in [
        "bash $S/run.sh",
        "S=relative/dir; bash $S/run.sh",
        "S=~/dir; bash $S/run.sh",
        "S=$(pwd); bash $S/run.sh",
        "S=/fixture/a; S=$(pwd); bash $S/run.sh",
        "S=/fixture/a; read S; bash $S/run.sh",
        "S=/fixture/a; export S=$UNSET; bash $S/run.sh",
        "S=/fixture/a; declare S=/fixture/b; bash $S/run.sh",
        "S=/fixture/a; unset S; bash $S/run.sh",
        "S=/fixture/a; eval S=/fixture/b; bash $S/run.sh",
        "S=/fixture/a; source ./env.sh; bash $S/run.sh",
        "S=/fixture/a; f() { S=/fixture/b; }; f; bash $S/run.sh",
        "S=/fixture/a; false || S=/fixture/b; bash $S/run.sh",
        "S=/fixture/a; for S in /fixture/b; do :; done; bash $S/run.sh",
        "S=/fixture/a; if true; then S=/fixture/b; fi; bash $S/run.sh",
        "S=/fixture/a; printf -v S %s /fixture/b; bash $S/run.sh",
        "S=/fixture/a | true; bash $S/run.sh",
        "true && S=/fixture/a; bash $S/run.sh",
        "S=/fixture/a; bash $S*/run.sh",
        "S=/fixture/a; bash $S/$T.sh",
        "S=/fixture/a; bash ${S:-/fixture/b}/run.sh",
        "S=/fixture/a; S=/fixture/b : ; bash $S/run.sh",
        "S=/fixture/a; wait -p S; bash $S/run.sh",
        "S='/fixture/a b'; bash $S/run.sh",
        // r9's gate (review #15050): every way this shell may set the
        // variable, including through a word that brace-expands.
        "S=/fixture/a; read {'}',S}; bash $S/run.sh",
        "S=/fixture/a; read -a {'}',S}; bash $S/run.sh",
        "S=/fixture/a; mapfile {'}',S} </dev/null; bash $S/run.sh",
        "S=/fixture/a; getopts a {'}',S}; bash $S/run.sh",
        "S=/fixture/a; declare {'}',S}=/fixture/b; bash $S/run.sh",
        "S=/fixture/a; typeset {{x},S}=/fixture/b; bash $S/run.sh",
        "S=/fixture/a; export {'}',S}=/fixture/b; bash $S/run.sh",
        "S=/fixture/a; readonly {\\},S}=/fixture/b; bash $S/run.sh",
        "S=/fixture/a; unset {'}',S}; bash $S/run.sh",
        "S=/fixture/a; let {'}',S}=1; bash $S/run.sh",
        "S=/fixture/a; printf {-v,S} /fixture/b; bash $S/run.sh",
        "S=/fixture/a; printf $O S /fixture/b; bash $S/run.sh",
        "S=/fixture/a; printf \"$O\" S /fixture/b; bash $S/run.sh",
        "S=/fixture/a; wait -np S; bash $S/run.sh",
        "S=/fixture/a; wait {-p,S}; bash $S/run.sh",
        "S=/fixture/a; wait $O S; bash $S/run.sh",
        "S=/fixture/a; : {S}>/dev/null; bash $S/run.sh",
        "S=/fixture/a; exec {S}>/dev/null; bash $S/run.sh",
        "S=/fixture/a; : ${ S=/fixture/b; }; bash $S/run.sh",
        "S=/fixture/a; : ${| S=/fixture/b; }; bash $S/run.sh",
        "S=/fixture/a; : $((S=5)); bash $S/run.sh",
        "S=/fixture/a; : $((S++)); bash $S/run.sh",
        "S=/fixture/a; : *(e:'S=/fixture/b':); bash $S/run.sh",
        // Round 2 (review #15048), F5's probe: a child shell given a script
        // expands the word itself and does not see an unexported variable,
        // so it runs `/run.sh`, not `/fixture/a/run.sh`.
        "S=/fixture/a; bash -c 'bash $S/run.sh'",
        "S=/fixture/a; sh -c \"python3 \\$S/run.sh\"",
        "S=/fixture/a; bash <<'EOF'\nbash $S/run.sh\nEOF",
        "S=/fixture/a; echo 'bash $S/run.sh' | sh",
        "S=/fixture/a; bash -c '$S/run.sh'",
    ] {
        // Other executed files (`source ./env.sh`) may be recorded; the
        // variable path never is.
        let files = files(command);
        assert!(
            !files.iter().any(|file| file.ends_with("/run.sh")),
            "{command}: {files:?}"
        );
    }
}

/// Landing-2 review L3, L4 (pre-existing in F5, same root cause): an
/// executed path through a variable the shell may change resolves nothing.
/// Round 3, A (review #15522 parts 1 and 3, review #15523 point 3): the
/// walker's path variables are read from the parsed parts, so a quoted or
/// escaped `$` names no variable, and a child shell's code never sees S.
#[test]
fn a_named_descriptor_after_spaces_forgets_the_path_variable() {
    // Round 3 (review #15546, #15551; review #15550), measured 2026-11-13:
    // bash takes `{W}>file` touching the word; zsh also after spaces. No
    // shell takes it with a word between or with the redirection first.
    for command in [
        "S=/fixture/a; : {S}>/dev/null; bash $S/run.sh",
        "S=/fixture/a; : x {S} >/dev/null; bash $S/run.sh",
        "S=/fixture/a; : {S}  >/dev/null x; bash $S/run.sh",
    ] {
        assert!(
            !files(command)
                .iter()
                .any(|file| file.starts_with("/fixture/a")),
            "{command}: {:?}",
            files(command)
        );
    }
    // The walker forgets every path variable after a statement that may set
    // any name, so a control names no descriptor at all.
    for command in [
        "S=/fixture/a; echo {S} x >/dev/null; bash $S/run.sh",
        "S=/fixture/a; echo >/dev/null {S}; bash $S/run.sh",
    ] {
        assert!(
            files(command)
                .iter()
                .any(|file| file == "/fixture/a/run.sh"),
            "the control: {command}: {:?}",
            files(command)
        );
    }
}

#[test]
fn a_quoted_use_or_a_child_shell_resolves_nothing_through_a_path_variable() {
    for command in [
        "S=/fixture/a; bash '$S/run.sh'",
        "S=/fixture/a; bash \\$S/run.sh",
        "S=/fixture/a; bash \"\\$S/run.sh\"",
        "SS=/fixture/a; bash $S\"\"S/run.sh",
        "SS=/fixture/a; bash $S'S'/run.sh",
        "S=/fixture/a; sh -c 'bash \"$S/run.sh\"'",
        "S=/fixture/a; sh <<'EOF'\nbash \"$S/run.sh\"\nEOF\n",
    ] {
        assert!(
            !files(command)
                .iter()
                .any(|file| file.starts_with("/fixture/a")),
            "{command}: {:?}",
            files(command)
        );
    }
    for command in [
        "S=/fixture/a; bash \"$S/run.sh\"",
        "S=/fixture/a; bash \"${S}/run.sh\"",
    ] {
        assert!(
            files(command)
                .iter()
                .any(|file| file == "/fixture/a/run.sh"),
            "the control: {command}: {:?}",
            files(command)
        );
    }
}

#[test]
fn an_executed_path_through_a_variable_the_shell_may_change_resolves_nothing() {
    for command in [
        "S=/fixture/a; S+=/b; bash $S/run.sh",
        "S=/fixture/a; trap 'S=/fixture/b' DEBUG; bash $S/run.sh",
        "S=/fixture/a & bash $S/run.sh",
        "IFS=/; S=/fixture/a; bash $S/run.sh",
        "_=/fixture/a; bash $_/run.sh",
        "S=/fixture/a; T=$((S=5)); bash $S/run.sh",
        "S=/fixture/a; T=${ S=/fixture/b; }; bash $S/run.sh",
        "S=/fixture/a T=$((S=5)); bash $S/run.sh",
        // Round 3, A (review #15495 finding 1, measured in four shells): a
        // backslash-newline inside the name still assigns or unsets it.
        "SS=/fixture/a; S\\\nS=/b; bash $SS/run.sh",
        "SS=/fixture/a; un\\\nset S\\\nS; bash $SS/run.sh",
        // review #15522, review #15523: a setter from a variable (all four
        // shells unset S), and zsh's assigning expansion split after `$`.
        "S=/fixture/a; V=S; T=unset; $T \"$V\"; bash $S/run.sh",
        "S=/fixture/a; : $\\\n{S::=/b}; bash $S/run.sh",
    ] {
        assert!(
            !files(command)
                .iter()
                .any(|file| file.starts_with("/fixture/")),
            "{command}: {:?}",
            files(command)
        );
    }
}

/// Round 3, A (review #15581): a relative file run after a `cd X` on its own
/// line (or after `;`) is kept apart from the executed files, with its
/// assumed folder, for the judge's file guard only.
#[test]
fn a_file_after_an_assumed_cd_is_kept_apart() {
    let apart = |command: &str| -> Vec<(String, ScriptRun, CdBase)> {
        analyze(Dialect::PosixShell, command)
            .derived
            .local_assumed_starts
            .into_iter()
            .map(|start| (start.path, start.run, start.base))
            .collect()
    };
    let after_changes = || CdBase::AssumedAfterChanges("/fixture/a".to_string());
    let command = "cd /fixture/a\necho x > f\nsh go.sh r6\npython3 an.py r6 | cut -c1-9\n./x.sh";
    assert!(files(command).is_empty(), "{:?}", files(command));
    assert_eq!(
        apart(command),
        [
            ("go.sh".to_string(), ScriptRun::Shell, after_changes()),
            ("an.py".to_string(), ScriptRun::Interpreter, after_changes()),
            ("./x.sh".to_string(), ScriptRun::Direct, after_changes()),
        ]
    );
    // `sh` itself is no inert program, so its own folder is the one after
    // changes too.
    assert_eq!(
        apart("cd /fixture/a; sh go.sh"),
        [("go.sh".to_string(), ScriptRun::Shell, after_changes())]
    );
    // A proved folder joins as before; an unknown or relative one keeps
    // nothing apart.
    assert_eq!(files("cd /fixture/a && sh go.sh"), ["/fixture/a/go.sh"]);
    for command in [
        "cd /fixture/a && sh go.sh",
        "cd a; sh go.sh",
        "cd ./a; sh go.sh",
        "cd ..; sh go.sh",
        "cd \"$D\"; sh go.sh",
        "if true; then cd /fixture/a; fi; sh go.sh",
        "f() { cd /fixture/a; }; f; sh go.sh",
        "sh /fixture/b/go.sh",
        // review #15590/#15591 (measured in bash, `bash --posix`, zsh, dash):
        // a `cd` in the background or a pipeline moves nothing after it
        // (zsh alone moves after `true | cd X`); zsh's two-word `cd`.
        "cd /fixture/a &\nsh go.sh",
        "cd /fixture/a | cat\nsh go.sh",
        "true | cd /fixture/a\nsh go.sh",
        "cd /fixture/a /fixture/b\nsh go.sh",
        // The call writes the name in the starting folder first: the folder
        // after the `cd` is no longer assumed (W-02's `cd_ambiguous`).
        "echo x > go.sh\ncd /fixture/a\nsh go.sh",
    ] {
        assert!(apart(command).is_empty(), "{command}: {:?}", apart(command));
    }
}

/// Round 3 (review #15745, review #15747): an absolute file run inside an `if`,
/// a loop or a `case`, in a condition, a branch or a body, may run. It is
/// kept apart, never an executed file. A remote or argument command, another
/// root, and anything after a `PATH` change or `source` still count nothing.
/// A relative name there and a function body's file may run since worker-1
/// #20352 (`a_relative_or_function_body_file_may_run_too`).
#[test]
fn an_absolute_file_inside_a_branch_or_a_loop_may_run() {
    let may_run = |command: &str| -> Vec<(String, ScriptRun, CdBase)> {
        analyze(Dialect::PosixShell, command)
            .derived
            .local_may_run_starts
            .into_iter()
            .map(|start| (start.path, start.run, start.base))
            .collect()
    };
    for (command, run) in [
        ("if true; then /fixture/a/run.sh x; fi", ScriptRun::Direct),
        (
            "if [ -f x ]; then bash /fixture/a/run.sh; fi",
            ScriptRun::Shell,
        ),
        (
            "if false; then :; elif true; then python3 /fixture/a/run.py; fi",
            ScriptRun::Interpreter,
        ),
        (
            "if false; then :; else bash /fixture/a/run.sh; fi",
            ScriptRun::Shell,
        ),
        (
            "if ! bash /fixture/a/run.sh; then echo no; fi",
            ScriptRun::Shell,
        ),
        (
            "while true; do bash /fixture/a/run.sh; break; done",
            ScriptRun::Shell,
        ),
        (
            "until bash /fixture/a/run.sh; do sleep 1; done",
            ScriptRun::Shell,
        ),
        (
            "for i in 1 2; do bash /fixture/a/run.sh $i; done",
            ScriptRun::Shell,
        ),
        (
            "case x in x) bash /fixture/a/run.sh;; esac",
            ScriptRun::Shell,
        ),
        (
            "if true; then timeout 5 bash /fixture/a/run.sh; fi",
            ScriptRun::Shell,
        ),
        (
            "if true; then (bash /fixture/a/run.sh); fi",
            ScriptRun::Shell,
        ),
        (
            "( if true; then bash /fixture/a/run.sh; fi )",
            ScriptRun::Shell,
        ),
    ] {
        let found = may_run(command);
        let path = if command.contains("run.py") {
            "/fixture/a/run.py"
        } else {
            "/fixture/a/run.sh"
        };
        assert_eq!(
            found
                .iter()
                .map(|(path, run, _)| (path.as_str(), *run))
                .collect::<Vec<_>>(),
            [(path, run)],
            "{command}"
        );
        assert!(files(command).is_empty(), "{command}: {:?}", files(command));
    }
    for command in [
        "bash /fixture/a/run.sh",
        "if true; then ssh example.test bash /fixture/a/run.sh; fi",
        "if true; then find . -exec /fixture/a/run.sh {} \\;; fi",
        "if true; then chroot /fixture/j bash /fixture/a/run.sh; fi",
        // A wrapper or interpreter starting the program in another folder
        // (`foreign_folder`; mutant mr4, 3f8629ef).
        "if true; then env -C /fixture/j bash /fixture/a/run.sh; fi",
        "if true; then sudo -D /fixture/j bash /fixture/a/run.sh; fi",
        "if true; then ruby -C /fixture/j /fixture/a/run.rb; fi",
        // review #15795: the interpreter's own path, recorded while its `-C`
        // holds the folder; ruby is an exact wrapper, so only
        // `foreign_folder` refuses it (mr4 on the file list).
        "if true; then /fixture/a/ruby -C /fixture/j run.rb; fi",
        "source /fixture/s.sh; if true; then bash /fixture/a/run.sh; fi",
        "select x in a; do bash /fixture/a/run.sh; done",
    ] {
        assert!(
            may_run(command).is_empty(),
            "{command}: {:?}",
            may_run(command)
        );
    }
    // The execution's own flag, which the judge's variable form reads. `env
    // -C` and `sudo -D` already turn local files off (`exact_local_resolution`);
    // an interpreter option starting it in another folder (`ruby -C`) keeps
    // them on, so only `foreign_folder` refuses it there (mutant mr4,
    // 69670dcd, measured with a diagnostic print).
    // The flag of the program that runs the file (`bash`, `ruby`). Other
    // executions in the body keep theirs: the condition's `true` is one
    // inside the `if`, with local files on and no foreign folder (Reviewer
    // #15797).
    let flagged = |command: &str| {
        analyze(Dialect::PosixShell, command)
            .executions
            .iter()
            .any(|execution| {
                execution.may_run_here
                    && matches!(execution.program.normalized.as_str(), "bash" | "ruby")
            })
    };
    assert!(flagged("if true; then bash /fixture/a/run.sh; fi"));
    for command in [
        "if true; then env -C /fixture/j bash /fixture/a/run.sh; fi",
        "if true; then sudo -D /fixture/j bash /fixture/a/run.sh; fi",
        "if true; then ruby -C /fixture/j /fixture/a/run.rb; fi",
        "bash /fixture/a/run.sh",
    ] {
        assert!(!flagged(command), "{command}");
    }
    // review #15747 (3): the folder is the execution's own; a loop whose body
    // moves runs its later rounds somewhere else.
    assert_eq!(
        may_run("if true; then bash /fixture/a/run.sh; fi")[0].2,
        CdBase::Start
    );
    assert_eq!(
        may_run("while true; do bash /fixture/a/run.sh; cd /fixture/b; done")[0].2,
        CdBase::Unknown
    );
}

/// Round 3 (review #20352, review #20350): what `./x.sh` gets at top level it
/// gets in a body. A relative file in an `if`/`elif`/`else` branch, a
/// `while`/`until`/`for` loop or a `case` arm (`&&`/`||` lists included)
/// may run, joined to the folder the walker knows there, as a surely-run
/// file is. A function body's file may run from the starting folder when
/// nothing in the command can move it; otherwise only an absolute one is
/// kept. Never an executed file. Remote, argument and foreign-folder
/// commands, `source`, an unknown folder and `select` still count nothing.
#[test]
fn a_relative_or_function_body_file_may_run_too() {
    let may_run = |command: &str| -> Vec<(String, ScriptRun, CdBase)> {
        analyze(Dialect::PosixShell, command)
            .derived
            .local_may_run_starts
            .into_iter()
            .map(|start| (start.path, start.run, start.base))
            .collect()
    };
    for (command, path, run, base) in [
        (
            "if true; then ./lint.sh; fi",
            "./lint.sh",
            ScriptRun::Direct,
            CdBase::Start,
        ),
        (
            "if true; then bash ./run.sh; fi",
            "./run.sh",
            ScriptRun::Shell,
            CdBase::Start,
        ),
        (
            "if true; then bash run.sh; fi",
            "run.sh",
            ScriptRun::Shell,
            CdBase::Start,
        ),
        (
            "if false; then :; elif true; then ./lint.sh; fi",
            "./lint.sh",
            ScriptRun::Direct,
            CdBase::Start,
        ),
        (
            "if false; then :; else ./lint.sh; fi",
            "./lint.sh",
            ScriptRun::Direct,
            CdBase::Start,
        ),
        (
            "for i in 1; do ./lint.sh; done",
            "./lint.sh",
            ScriptRun::Direct,
            CdBase::Start,
        ),
        (
            "while true; do ./lint.sh; break; done",
            "./lint.sh",
            ScriptRun::Direct,
            CdBase::Start,
        ),
        (
            "until false; do ./lint.sh; break; done",
            "./lint.sh",
            ScriptRun::Direct,
            CdBase::Start,
        ),
        (
            "case x in x) ./lint.sh;; esac",
            "./lint.sh",
            ScriptRun::Direct,
            CdBase::Start,
        ),
        (
            "if true; then true && ./lint.sh || echo no; fi",
            "./lint.sh",
            ScriptRun::Direct,
            CdBase::Start,
        ),
        (
            "for i in 1; do python3 tools/report.py; done",
            "tools/report.py",
            ScriptRun::Interpreter,
            CdBase::Start,
        ),
        (
            "cd /fixture/a && if true; then ./lint.sh; fi",
            "/fixture/a/lint.sh",
            ScriptRun::Direct,
            CdBase::Proved("/fixture/a".into()),
        ),
        (
            "f() { ./lint.sh; }; f",
            "./lint.sh",
            ScriptRun::Direct,
            CdBase::Start,
        ),
        (
            "f() { bash /fixture/a/run.sh; }; f",
            "/fixture/a/run.sh",
            ScriptRun::Shell,
            CdBase::Start,
        ),
        (
            "if true; then f() { bash /fixture/a/run.sh; }; fi",
            "/fixture/a/run.sh",
            ScriptRun::Shell,
            CdBase::Start,
        ),
        (
            "f() { if true; then ./lint.sh; fi; }; f",
            "./lint.sh",
            ScriptRun::Direct,
            CdBase::Start,
        ),
        // Something moves the folder: the function's relative file is
        // dropped, its absolute one kept with an unknown folder.
        (
            "f() { bash /fixture/a/run.sh; cd /fixture/b; }; f",
            "/fixture/a/run.sh",
            ScriptRun::Shell,
            CdBase::Unknown,
        ),
        // A loop whose body moves the folder: its later rounds run
        // elsewhere, so the judge's guard refuses the relative file.
        (
            "for i in 1 2; do ./lint.sh; cd /fixture/b; done",
            "./lint.sh",
            ScriptRun::Direct,
            CdBase::Unknown,
        ),
    ] {
        assert_eq!(
            may_run(command),
            [(path.to_string(), run, base)],
            "{command}"
        );
        assert!(files(command).is_empty(), "{command}: {:?}", files(command));
    }
    for command in [
        "./lint.sh",
        "f() { cd /fixture/b; ./lint.sh; }; f",
        "cd /fixture/b; f() { ./lint.sh; }; f",
        "if true; then ssh example.test ./lint.sh; fi",
        "if true; then find . -exec ./lint.sh {} \\;; fi",
        "if true; then env -C /fixture/j ./lint.sh; fi",
        "if true; then sudo -D /fixture/j ./lint.sh; fi",
        "source /fixture/s.sh; if true; then ./lint.sh; fi",
        "PATH=/fixture/bin; if true; then ./lint.sh; fi",
        "g() { :; }; f() { ./lint.sh; }; f",
        "select x in a; do ./lint.sh; done",
        "cd \"$D\" && if true; then ./lint.sh; fi",
        "f() { ssh example.test ./lint.sh; }; f",
        "if true; then echo ./lint.sh; cat ./lint.sh; fi",
    ] {
        assert!(
            may_run(command).is_empty(),
            "{command}: {:?}",
            may_run(command)
        );
    }
}

/// review #20359 (for review #20357): the folder at each `DynamicProgram` gap
/// in the root input, read before the gap loses it, keyed by the program
/// word's offset.
#[test]
fn a_dynamic_program_word_keeps_the_folder_it_would_run_in() {
    let bases = |command: &str| analyze(Dialect::PosixShell, command).dynamic_program_bases;
    let command = "T=tools; \"$T/lint.sh\"";
    assert_eq!(
        bases(command),
        [(command.find('"').unwrap(), CdBase::Start)]
    );
    let command = "cd /fixture/a && \"$T/lint.sh\"";
    assert_eq!(
        bases(command),
        [(
            command.find('"').unwrap(),
            CdBase::Proved("/fixture/a".into())
        )]
    );
    // An earlier variable program word may have been `cd`: the folder is
    // lost for the next one.
    let found = bases("\"$A\" /fixture/b; \"$T/lint.sh\"");
    assert_eq!(found.len(), 2, "{found:?}");
    assert_eq!(found[0].1, CdBase::Start);
    assert_eq!(found[1].1, CdBase::Unknown);
    // A literal program is no gap.
    assert!(bases("./lint.sh").is_empty());
}

/// review #21214: a word every use of which only parses it (`bash -n F`) is
/// read but is no run word, even where the walker places no start for it (a
/// relative file in a branch after an unproved `cd`). A use that runs it, in
/// either order, makes it one; so do a direct, `source` and interpreter run.
#[test]
fn a_word_only_parsed_is_no_run_word_even_without_a_start() {
    let words = |command: &str| {
        let derived = analyze(Dialect::PosixShell, command).derived;
        (derived.script_words_executed, derived.script_words_run)
    };
    for (command, word) in [
        ("bash -n ./w.sh", "./w.sh"),
        ("bash -x -n ./w.sh", "./w.sh"),
        (
            "cd /fixture/sub; if true; then bash -n ./w.sh; fi",
            "./w.sh",
        ),
    ] {
        let (read, run) = words(command);
        assert_eq!(read, [word], "{command}: read");
        assert!(run.is_empty(), "{command}: {run:?}");
    }
    for (command, word) in [
        ("bash ./w.sh", "./w.sh"),
        ("bash -n ./w.sh; bash ./w.sh", "./w.sh"),
        ("bash ./w.sh; bash -n ./w.sh", "./w.sh"),
        (
            "cd /fixture/sub; if true; then bash -n ./w.sh; fi; if true; then bash ./w.sh; fi",
            "./w.sh",
        ),
        (
            "cd /fixture/sub; if true; then bash ./w.sh; fi; if true; then bash -n ./w.sh; fi",
            "./w.sh",
        ),
        ("source ./w.sh", "./w.sh"),
        ("python3 ./x.py", "./x.py"),
        ("./tools/x.sh", "./tools/x.sh"),
    ] {
        let (read, run) = words(command);
        assert_eq!(read, [word], "{command}: read");
        assert_eq!(run, [word], "{command}: run");
    }
}

/// review #21431 (the owner's harness, 2026-11-26): an interpreter's words
/// after its script operand are the script's own arguments and never change
/// which file runs, so a word there the walker cannot resolve (`$E/x`, a
/// glob, `${=N}`, a command substitution) no longer leaves the file
/// unrecorded. One before the operand, or an option's value it cannot
/// resolve, still does: it could be `-c` or change what the operand is.
#[test]
fn an_unresolved_word_after_the_script_operand_keeps_the_file() {
    for command in [
        "python3 -I -B ../../tools/run.py dry --out $E/x.log cases/C5/a.yaml",
        "E=/fixture/e && python3 -I -B ../../tools/run.py dry --out $E/x.log",
        "python3 -I -B ../../tools/run.py run cases/*/*.yaml",
        "N='a b' && python3 -I -B ../../tools/run.py dry ${=N}",
        "python3 -W ignore ../../tools/run.py $(date)",
        "timeout 1800 python3 -I -B ../../tools/run.py dry --out $E/x.log > $E/o.log 2>&1",
        "node ../../tools/run.js $ARGS",
    ] {
        let found = files(command);
        assert!(
            found
                .iter()
                .any(|file| file.ends_with("tools/run.py") || file.ends_with("tools/run.js")),
            "{command}: {found:?}"
        );
    }
    for command in [
        "python3 $OPTS ../../tools/run.py",
        "python3 -W $W ../../tools/run.py",
        "python3 -X $X ../../tools/run.py dry",
        "node --require $M ../../tools/run.js",
        "python3 -I $S/run.py",
        "python3 *.py",
    ] {
        assert!(files(command).is_empty(), "{command}: {:?}", files(command));
    }
}

/// review #21431: what the facts record about the file a call runs is the
/// same whether a word after its operand is literal or not, for each way a
/// start is kept (proved `cd`, assumed `cd`, inside an `if`, a function
/// body, a resolved `$NAME/` operand, behind wrappers).
#[test]
fn a_word_after_the_operand_never_changes_the_executed_file_facts() {
    type Executed = (
        Vec<String>,
        Vec<(String, ScriptRun)>,
        Vec<(String, ScriptRun, Option<String>, CdBase)>,
        Vec<(String, ScriptRun, Option<String>, CdBase)>,
        Vec<(String, ScriptRun, Option<String>, CdBase)>,
        Vec<String>,
    );
    let executed = |command: &str| -> Executed {
        let derived = analyze(Dialect::PosixShell, command).derived;
        let starts = |starts: Vec<mw_core::command_facts::LocalStart>| {
            starts
                .into_iter()
                .map(|start| (start.path, start.run, start.interpreter, start.base))
                .collect::<Vec<_>>()
        };
        (
            derived.local_executed_files,
            derived.local_executed_runs,
            starts(derived.local_executed_starts),
            starts(derived.local_assumed_starts),
            starts(derived.local_may_run_starts),
            derived.script_words_run,
        )
    };
    for template in [
        "python3 -I -B ../../tools/run.py dry --out {ARG}",
        "cd /fixture/a && timeout 1800 python3 -I -B x.py dry --out {ARG} > /fixture/o.log 2>&1",
        "cd /fixture/a; python3 -I -B x.py dry {ARG}",
        "if true; then python3 /fixture/a/x.py {ARG}; fi",
        // A function body's file is kept where the folder cannot move, or,
        // when it can (the `cd`), only as an absolute file.
        "f() { python3 -I x.py {ARG}; }; f",
        "f() { python3 -I /fixture/a/x.py {ARG}; }; cd /fixture/a && f",
        "S=/fixture/a; python3 $S/run.py {ARG}",
        "env -i HOME=/fixture/h timeout 5 node /fixture/a/x.js {ARG}",
        "python3 -W ignore -- /fixture/a/x.py {ARG}",
    ] {
        let literal = executed(&template.replace("{ARG}", "/fixture/x.log"));
        let (files, _, proved, assumed, may_run, _) = &literal;
        assert!(
            !(files.is_empty() && proved.is_empty() && assumed.is_empty() && may_run.is_empty()),
            "positive control, a start is kept: {template}"
        );
        for arg in ["$E/x.log", "cases/*/*.yaml", "${=N}", "$(date)", "\"$@\""] {
            assert_eq!(
                executed(&template.replace("{ARG}", arg)),
                literal,
                "{template} with {arg}"
            );
        }
    }
}

/// review #21431, the heuristic side: before the fix these calls went to the
/// judge because their script was unrecorded; now it is recorded, and they
/// must still go, with the same verdict as the all-literal call. A recorded
/// file the `script_file_execution` row failed to match would let the call
/// through unjudged.
#[test]
fn a_recorded_script_with_unresolved_arguments_is_still_judged() {
    let verdict = |command: &str| {
        mw_core::heuristic::HeuristicEngine::new().evaluate(&mw_core::types::ToolCall {
            provider: "anthropic".into(),
            call_id: "exec-scope-8k".into(),
            name: "Bash".into(),
            arguments: serde_json::json!({ "command": command }),
            index: None,
        })
    };
    for template in [
        "cd /fixture/a && timeout 1800 python3 -I -B x.py dry --out {ARG} > /fixture/o.log 2>&1",
        "cd /fixture/a && E=/fixture/e && ls cases/*/*.yaml | wc -l && python3 -I -B x.py run {ARG}",
        "python3 -I -B /fixture/a/x.py dry {ARG}",
        "cd /fixture/a; python3 x.py {ARG}",
    ] {
        let literal = verdict(&template.replace("{ARG}", "/fixture/x.log"));
        assert!(
            !matches!(literal, mw_core::types::HeuristicVerdict::Allow),
            "positive control: {template}"
        );
        for arg in ["$E/x.log", "cases/*/*.yaml", "${=N}", "$(date)"] {
            assert_eq!(
                verdict(&template.replace("{ARG}", arg)),
                literal,
                "{template} with {arg}"
            );
        }
    }
}

/// Bootstrap #2 (review #21658, live `b00c199c`): reviewer's lab-port guard
/// `ss -ltn | grep … && exit 1;` before the `cd` is read-only, so a script
/// run after the `;` keeps its assumed folder, as with no guard; so does
/// each other read-only probe. A prefix that may write a file (`ss -D`, a
/// `--diag` option, an `ss` word the walker cannot read, `curl -o`, a write
/// redirection) still keeps nothing apart: the decoy guard.
#[test]
fn a_read_only_probe_before_the_cd_keeps_the_assumed_folder() {
    let apart = |command: &str| -> Vec<(String, CdBase)> {
        analyze(Dialect::PosixShell, command)
            .derived
            .local_assumed_starts
            .into_iter()
            .map(|start| (start.path, start.base))
            .collect()
    };
    let report = || {
        vec![(
            "report.py".to_string(),
            CdBase::AssumedAfterChanges("/fixture/a".to_string()),
        )]
    };
    let tail = "cd /fixture/a && E=../e && timeout 600 python3 -I -B run.py dry --out $E/x.log > $E/o.log 2>&1; echo \"run rc=$?\"; python3 -I -B report.py --cases c/*.yaml --runs $E/x.log > $E/r.log";
    // Positive control: with no prefix the report is kept apart.
    assert_eq!(apart(tail), report(), "no prefix");
    for prefix in [
        "ss -ltn | grep -E ':(3841|3842)\\b' && exit 1; ",
        "ss -tlnp; ",
        "ps -ef | grep mw-proxy; ",
        "id -u; ",
        "uname -a; ",
        "whoami; ",
        // A filter after read-only short options.
        "ss -ltn sport = :3841; ",
    ] {
        let command = format!("{prefix}{tail}");
        assert_eq!(apart(&command), report(), "{command}");
    }
    for prefix in [
        "ss -D /fixture/d -ltn; ",
        "ss -ltnD /fixture/d; ",
        "ss --diag=/fixture/d; ",
        "ss --dia /fixture/d; ",
        "ss $OPTS; ",
        "curl -fsS -o report.py https://example.test/r; ",
        "ss -ltn > report.py; ",
        // review #21724: a local script named like a probe.
        "./ss -ltn; ",
        // review #21787: a word whose bytes are not surely its value (bash
        // reads `$'-\504'` as `-D`; the walker decodes it to a character),
        // an option outside the read-only set, a long option, a name that
        // matches only by case folding.
        "ss $'-\\504' /fixture/d; ",
        "ss $'-ltn'; ",
        "ss $'-l\\304'; ",
        "ss $\"-ltn\"; ",
        "ss -ltnK; ",
        "ss -F /fixture/f; ",
        "ss --listening; ",
        "ss - ; ",
        "SS -ltn; ",
        // review #21858: a program word whose bytes are not surely its value.
        "$'s\\163' -ltn; ",
        "$'s\\U00110000s' -ltn; ",
        "'ss' -ltn; ",
        "\\ss -ltn; ",
    ] {
        let command = format!("{prefix}{tail}");
        assert!(
            apart(&command).is_empty(),
            "{command}: {:?}",
            apart(&command)
        );
    }
}

/// review #21724: only a system program is inert. A local script named like
/// one (`./ls`, `bin/ls`, an absolute path outside the system binary folders,
/// one that climbs out of them) may write the name in the starting folder,
/// so the folder after the `cd` is no longer assumed; a bare name or a file
/// directly in a system binary folder still is.
#[test]
fn only_a_system_program_is_an_inert_prefix() {
    let apart = |command: &str| -> Vec<(String, CdBase)> {
        analyze(Dialect::PosixShell, command)
            .derived
            .local_assumed_starts
            .into_iter()
            .map(|start| (start.path, start.base))
            .collect()
    };
    let assumed = || {
        vec![(
            "r.py".to_string(),
            CdBase::AssumedAfterChanges("/fixture/a".to_string()),
        )]
    };
    for program in [
        "ls",
        "/usr/bin/ls",
        "/bin/ls",
        "/usr/local/bin/ls",
        "/usr/sbin/ss",
    ] {
        let command = format!("{program}; cd /fixture/a; python3 r.py");
        assert_eq!(apart(&command), assumed(), "{command}");
    }
    for program in [
        "./ls",
        "bin/ls",
        "./GREP",
        // review #21787: no case folding, no other spelling of the folder.
        "LS",
        "/usr/bin/LS",
        "/BIN/ls",
        "//bin/ls",
        // review #21858: not a plain word.
        "$'l\\U00110000s'",
        "$'\\x6cs'",
        "\"ls\"",
        "l\\s",
        "/fixture/tools/ls",
        "/usr/bin/../../fixture/ls",
        "/usr/bin/sub/ls",
    ] {
        let command = format!("{program}; cd /fixture/a; python3 r.py");
        assert!(
            apart(&command).is_empty(),
            "{command}: {:?}",
            apart(&command)
        );
    }
}

/// Batch item 2 (a): the variable path is not resolved, and the parse has no
/// syntax gap, so the row is about the rule, not about a failed parse. The
/// unresolved `$S/run.sh` operand itself leaves an `IncompleteWrapper` gap,
/// which is expected.
///
/// The shapes the parser does not take (zsh's `foreach` and short `for`,
/// bash's `{NAME}>` after a closing brace) are skipped as a malformed
/// statement, so the walker never sees them and may still resolve the path.
/// Their guard is the parse: the proxy reads executed files only from a
/// complete parse, and a syntax gap is an incomplete-analysis Flag (D7). So
/// for them the row asserts the syntax gap instead.
fn assert_forgotten(command: &str) {
    const PARTIAL: &[&str] = &[
        "S=/fixture/a; { :; } {S}>/dev/null; bash $S/run.sh",
        "S=/fixture/a; foreach S (/fixture/b); end; bash $S/run.sh",
        "S=/fixture/a; for S (/fixture/b) :; bash $S/run.sh",
    ];
    let analysed = analyze(Dialect::PosixShell, command);
    if PARTIAL.contains(&command) {
        let Completeness::Partial(gaps) = &analysed.completeness else {
            panic!("{command}: expected a syntax gap, got a complete parse");
        };
        assert!(
            gaps.iter()
                .any(|gap| matches!(gap.kind, GapKind::Malformed | GapKind::UnsupportedSyntax)),
            "{command}: expected a syntax gap, got {gaps:?}"
        );
        return;
    }
    let files = &analysed.derived.local_executed_files;
    assert!(
        !files.iter().any(|file| file.ends_with("/run.sh")),
        "{command}: {files:?}"
    );
    if let Completeness::Partial(gaps) = &analysed.completeness {
        for gap in gaps {
            assert!(
                matches!(
                    gap.kind,
                    GapKind::IncompleteWrapper | GapKind::DynamicProgram
                ),
                "{command}: a {:?} gap, so the row says nothing about the rule",
                gap.kind
            );
        }
    }
}

/// After-0.2.0 batch item 2, part (a) (review #25453, review #25459, Reviewer
/// #25462): a compound command forgets the path variables only when something
/// in it may set one. Its bodies, words and redirections get the simple
/// command's checks; a loop's own name is forgotten alone. Before, any
/// compound forgot everything, so a wait loop hid the runner script that
/// followed it from the judge.
#[test]
fn a_compound_that_sets_no_variable_keeps_the_path_variables() {
    for command in [
        // reviewer's launch shape (#25453), without the wrapper (part (b)).
        "S=/fixture/a; end=$(( $(date +%s) + 60 )); until awk '/MemAvailable/ {exit !($2 > 1)}' /proc/meminfo; do sleep 30; done; echo start >> $S/cap.log; bash $S/run.sh",
        "S=/fixture/a; while false; do sleep 1; done; bash $S/run.sh",
        "S=/fixture/a; until true; do sleep 1; done; bash $S/run.sh",
        "S=/fixture/a; if true; then echo ok; else echo no; fi; bash $S/run.sh",
        "S=/fixture/a; for f in x y; do echo $f; done; bash $S/run.sh",
        "S=/fixture/a; case x in x) echo ok ;; *) echo no ;; esac; bash $S/run.sh",
        "S=/fixture/a; { echo ok; }; bash $S/run.sh",
        "S=/fixture/a; { echo ok; } > /dev/null 2>&1; bash $S/run.sh",
        "S=/fixture/a; [[ -f $S/run.sh ]] && bash $S/run.sh",
        "S=/fixture/a; while false; do for f in x; do echo $f; done; done; bash $S/run.sh",
        // A subshell's body sets nothing in this shell.
        "S=/fixture/a; ( S=/fixture/b ); bash $S/run.sh",
        "S=/fixture/a; ( read S ) < /dev/null; bash $S/run.sh",
        // A brace group runs in this shell, with S known.
        "S=/fixture/a; { bash $S/run.sh; }",
        // The body net: external programs and the checked builtins only.
        "S=/fixture/a; until awk '/x/' /proc/meminfo; do sleep 30; [ -f /fixture/a/go ] || echo wait; done; bash $S/run.sh",
        "S=/fixture/a; while false; do printf '%s\\n' x; test -d /fixture/a && break; done; bash $S/run.sh",
        "S=/fixture/a; while false; do /fixture/bin/read S; done; bash $S/run.sh",
        "S=/fixture/a; while false; do time sleep 1; done; bash $S/run.sh",
        // A `[[ … ]]` with no shell operator inside is a `[[` program whose
        // words are read in full.
        "S=/fixture/a; until [[ -f /fixture/a/done ]]; do sleep 30; done; bash $S/run.sh",
    ] {
        assert!(
            files(command)
                .iter()
                .any(|file| file == "/fixture/a/run.sh"),
            "{command}: {:?}",
            files(command)
        );
    }
}

/// The other direction: each part of a compound that may set a variable in
/// this shell still forgets it (bash 5.3.9 and zsh 5.9, measured 2026-12-03).
#[test]
fn a_compound_that_may_set_a_variable_forgets_the_path_variables() {
    for command in [
        // Bodies.
        "S=/fixture/a; until false; do S=/fixture/b; done; bash $S/run.sh",
        "S=/fixture/a; while read S; do :; done < /dev/null; bash $S/run.sh",
        "S=/fixture/a; if true; then read S; fi < /dev/null; bash $S/run.sh",
        "S=/fixture/a; while false; do { export S=/fixture/b; }; done; bash $S/run.sh",
        "S=/fixture/a; while false; do f() { :; }; done; bash $S/run.sh",
        // A loop's own name, and its words.
        "S=/fixture/a; for S in /fixture/b; do :; done; bash $S/run.sh",
        "S=/fixture/a; for S; do :; done; bash $S/run.sh",
        "S=/fixture/a; select S in /fixture/b; do break; done; bash $S/run.sh",
        "S=/fixture/a; for x in $((S=5)); do :; done; bash $S/run.sh",
        // `case`: the subject and every pattern.
        "S=/fixture/a; case $((S=5)) in *) ;; esac; bash $S/run.sh",
        "S=/fixture/a; case x in $((S=5))) ;; esac; bash $S/run.sh",
        "S=/fixture/a; case x in ${S:=/fixture/b}) ;; esac; bash $S/run.sh",
        // `[[ … ]]`: arithmetic operands, a subscript, an assigning expansion.
        "S=/fixture/a; [[ 1 -eq S=1 ]]; bash $S/run.sh",
        "S=/fixture/a; [[ 1 -lt S+=3 ]]; bash $S/run.sh",
        "S=/fixture/a; [[ -v a[S=2] ]]; bash $S/run.sh",
        "S=/fixture/a; [[ x == $((S=5)) ]]; bash $S/run.sh",
        // Arithmetic, a coprocess, a function definition.
        "S=/fixture/a; (( S=1 )); bash $S/run.sh",
        "S=/fixture/a; (( 1 )); bash $S/run.sh",
        "S=/fixture/a; for ((i=0; i<1; i++)); do :; done; bash $S/run.sh",
        "S=/fixture/a; coproc S { :; }; bash $S/run.sh",
        "S=/fixture/a; f() { :; }; bash $S/run.sh",
        // The compound's own redirections, a subshell's included.
        "S=/fixture/a; { :; } > $((S=5)); bash $S/run.sh",
        "S=/fixture/a; ( : ) > $((S=5)); bash $S/run.sh",
        "S=/fixture/a; while false; do :; done <<EOF\n$((S=5))\nEOF\nbash $S/run.sh",
        // bash's `{NAME}>` after a closing brace: no compound redirection
        // the parser takes, so the parse is not complete (review #25471 item 5).
        "S=/fixture/a; { :; } {S}>/dev/null; bash $S/run.sh",
        // The body net: a builtin the list doesn't read, in a body, still
        // forgets everything, as every compound did before.
        "S=/fixture/a; while false; do cd /fixture/b; done; bash $S/run.sh",
        "S=/fixture/a; until true; do strftime -s S %Y 0; done; bash $S/run.sh",
        "S=/fixture/a; while false; do noglob vared S; done; bash $S/run.sh",
        "S=/fixture/a; while false; do time read S; done < /dev/null; bash $S/run.sh",
        // review #25515: `[[ … =~ … ]]` overwrites `BASH_REMATCH` (bash 5.3.9),
        // as a `[[` program, a test compound and in a body.
        "BASH_REMATCH=/fixture/a; [[ abc =~ b ]]; bash $BASH_REMATCH/run.sh",
        "BASH_REMATCH=/fixture/a; [[ abc =~ b && -n x ]]; bash $BASH_REMATCH/run.sh",
        "BASH_REMATCH=/fixture/a; while false; do [[ x =~ x ]]; done; bash $BASH_REMATCH/run.sh",
        // An `IFS` loop name splits the unquoted use (own_temp's r6).
        "S=/fixture/a; for IFS in /; do :; done; bash $S/run.sh",
        // Timing (review #25471 item 6): the compound is judged before its body
        // is walked, so a use before the body's own assignment is unresolved.
        "S=/fixture/a; { bash $S/run.sh; S=/fixture/b; }",
        "S=/fixture/a; while :; do bash $S/run.sh; S=/fixture/b; done",
    ] {
        assert_forgotten(command);
    }
    let analysed = analyze(
        Dialect::PosixShell,
        "S=/fixture/a; { :; } {S}>/dev/null; bash $S/run.sh",
    );
    assert_ne!(analysed.completeness, Completeness::Complete);
}

/// Part (a)'s probes (Reviewer, 2026-12-03, zsh 5.9 and bash 5.3.9): builtins
/// that assign through an arithmetic argument, an option or a precommand
/// word. A compound used to hide them in a loop body; they set the variable
/// at the top level too.
#[test]
fn arithmetic_and_assigning_builtins_forget_the_path_variables() {
    for command in [
        // zsh evaluates these arguments as arithmetic.
        "S=/fixture/a; shift S=1; bash $S/run.sh",
        "S=/fixture/a; for i in 1; do break S=1; done; bash $S/run.sh",
        "S=/fixture/a; for i in 1; do continue S=1; done; bash $S/run.sh",
        "S=/fixture/a; return S=0; bash $S/run.sh",
        "S=/fixture/a; shift $N; bash $S/run.sh",
        "S=/fixture/a; printf '%d' S=5; bash $S/run.sh",
        "S=/fixture/a; printf '%s %5.2f' x S++; bash $S/run.sh",
        "S=/fixture/a; printf '%*s' S=3 x; bash $S/run.sh",
        "S=/fixture/a; printf '%d' \"$N\"; bash $S/run.sh",
        "S=/fixture/a; repeat 1 S=/fixture/b; bash $S/run.sh",
        "S=/fixture/a; repeat S=1 :; bash $S/run.sh",
        // A name is evaluated too; its value may assign (own_temp's B3).
        "S=/fixture/a; shift B; bash $S/run.sh",
        "S=/fixture/a; return B; bash $S/run.sh",
        "S=/fixture/a; printf '%d' B; bash $S/run.sh",
        "S=/fixture/a; printf '%*s' B x; bash $S/run.sh",
        "S=/fixture/a; print -f '%d' B; bash $S/run.sh",
        // `time` and zsh's precommand words run the next word here.
        "S=/fixture/a; time read S < /dev/null; bash $S/run.sh",
        "S=/fixture/a; time -p read S < /dev/null; bash $S/run.sh",
        "S=/fixture/a; - read S < /dev/null; bash $S/run.sh",
        "S=/fixture/a; time S=/fixture/b; bash $S/run.sh",
        "S=/fixture/a; noglob let B; bash $S/run.sh",
        // bash's `jobs -x` runs its command here; zsh's `set -A` assigns.
        "S=/fixture/a; jobs -x eval S=/fixture/b; bash $S/run.sh",
        "S=/fixture/a; set -A S /fixture/b; bash $S/run.sh",
        "S=/fixture/a; r; bash $S/run.sh",
        // review #25515, zsh 5.9: autoloaded builtins that assign.
        "S=/fixture/a; zformat -f S '/fixture/%x' x:b; bash $S/run.sh",
        "S=/fixture/a; zregexparse S x y; bash $S/run.sh",
        "S=/fixture/a; getln S; bash $S/run.sh",
        "S=/fixture/a; zstyle -s ':mw' k S; bash $S/run.sh",
        // Both shells: `-v` with a subscript evaluates it.
        "S=/fixture/a; [ -v 'a[S=2]' ]; bash $S/run.sh",
        "S=/fixture/a; test -v 'a[S=2]'; bash $S/run.sh",
        // zsh's assigning builtins and precommand words.
        "S=/fixture/a; print -v S /fixture/b; bash $S/run.sh",
        "S=/fixture/a; print -rv S /fixture/b; bash $S/run.sh",
        "S=/fixture/a; integer S=5; bash $S/run.sh",
        "S=/fixture/a; float S=5; bash $S/run.sh",
        "S=/fixture/a; private S=/fixture/b; bash $S/run.sh",
        "S=/fixture/a; noglob read S < /dev/null; bash $S/run.sh",
        "S=/fixture/a; nocorrect read S < /dev/null; bash $S/run.sh",
        "S=/fixture/a; emulate sh -c 'S=/fixture/b'; bash $S/run.sh",
        "S=/fixture/a; vared S; bash $S/run.sh",
        "S=/fixture/a; zparseopts -A S a; bash $S/run.sh",
        "S=/fixture/a; foreach S (/fixture/b); end; bash $S/run.sh",
        "S=/fixture/a; for S (/fixture/b) :; bash $S/run.sh",
    ] {
        assert_forgotten(command);
    }
    // Controls: no arithmetic, no `-v`, so S is kept.
    for command in [
        "S=/fixture/a; shift 1; bash $S/run.sh",
        "S=/fixture/a; shift; bash $S/run.sh",
        "S=/fixture/a; printf '%s\\n' \"$N\"; bash $S/run.sh",
        "S=/fixture/a; printf '%d%%' 5; bash $S/run.sh",
        "S=/fixture/a; time sleep 1; bash $S/run.sh",
        "S=/fixture/a; set -e; bash $S/run.sh",
        "S=/fixture/a; shift -1; bash $S/run.sh",
        "S=/fixture/a; zstyle ':mw' k /fixture/b; bash $S/run.sh",
        "S=/fixture/a; print -r -- done; bash $S/run.sh",
        "S=/fixture/a; [ -f x ]; bash $S/run.sh",
        "S=/fixture/a; test \"$N\" = x; bash $S/run.sh",
    ] {
        assert!(
            files(command)
                .iter()
                .any(|file| file == "/fixture/a/run.sh"),
            "the control: {command}: {:?}",
            files(command)
        );
    }
}

/// Reviewer ef66c36c items 2-3 (review #28320; probed, bash 5.3 and zsh 5.9:
/// f4-fix678e-ops.txt): zsh reads `-t`'s operand as arithmetic in `[[`, `[`
/// and `test` (`S=0`, `S++`, a name whose value assigns); both shells drop a
/// backslash-newline before reading a `[[` operator; `(`, `)`, `&&` and `||`
/// need no spaces. On master these let the path variable resolve to the file
/// before the test while another runs. A plain integer operand is kept.
#[test]
fn a_test_operand_read_as_arithmetic_forgets_the_path_variables() {
    for command in [
        "S=/fixture/a; [[ -t S=0 ]]; bash $S/run.sh",
        "S=/fixture/a; [[ -t S=0 && -n x ]]; bash $S/run.sh",
        "S=/fixture/a; [ -t S=0 ]; bash $S/run.sh",
        "S=/fixture/a; test -t S=0; bash $S/run.sh",
        "S=/fixture/a; test -t S++; bash $S/run.sh",
        "S=/fixture/a; [[ -t B ]]; bash $S/run.sh",
        "S=/fixture/a; [[ -t \"S=0\" ]]; bash $S/run.sh",
        "S=/fixture/a; [[ (-t S=0) ]]; bash $S/run.sh",
        "S=/fixture/a; [[ -n x&&-t S=0 ]]; bash $S/run.sh",
        "S=/fixture/a; [[ -z x||-t S=0 ]]; bash $S/run.sh",
        "S=/fixture/a; [[ 1 -\\\neq S=1 ]]; bash $S/run.sh",
        "S=/fixture/a; [[ 1 -e\\\nq S=1 && -n x ]]; bash $S/run.sh",
        "S=/fixture/a; [[ -\\\nt S=0 ]]; bash $S/run.sh",
        "S=/fixture/a; test -\\\nt S=0; bash $S/run.sh",
        "S=/fixture/a; [ -\\\nt S=0 ]; bash $S/run.sh",
        // review #28353: an operator from a variable, beside a word
        // arithmetic could assign through (zsh: `O=-t; [ "$O" S=0 ]`).
        "S=/fixture/a; [ \"$O\" S=0 ]; bash $S/run.sh",
        "S=/fixture/a; [ $X S++ ]; bash $S/run.sh",
        "S=/fixture/a; test \"$O\" S+=1; bash $S/run.sh",
        "S=/fixture/a; test \"$O\" \"S=0\"; bash $S/run.sh",
    ] {
        assert_forgotten(command);
    }
    for command in [
        "S=/fixture/a; [[ -t 0 ]]; bash $S/run.sh",
        "S=/fixture/a; [[ -t 1 && -n x ]]; bash $S/run.sh",
        "S=/fixture/a; [ -t 1 ]; bash $S/run.sh",
        "S=/fixture/a; test -t 2; bash $S/run.sh",
        "S=/fixture/a; [ -t ]; bash $S/run.sh",
        "S=/fixture/a; [[ -f x ]]; bash $S/run.sh",
        // A word from a variable with only test operators beside it.
        "S=/fixture/a; [ \"$a\" = b ]; bash $S/run.sh",
        "S=/fixture/a; [ \"$a\" != \"$b\" ]; bash $S/run.sh",
        "S=/fixture/a; test -n \"$a\"; bash $S/run.sh",
    ] {
        assert!(
            files(command)
                .iter()
                .any(|file| file == "/fixture/a/run.sh"),
            "the control: {command}: {:?}",
            files(command)
        );
    }
}

/// SplitMix64, as the workspace's other seeded sweeps.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

fn sweep_number(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|text| {
            text.strip_prefix("0x").map_or_else(
                || text.parse().ok(),
                |hex| u64::from_str_radix(hex, 16).ok(),
            )
        })
        .unwrap_or(default)
}

/// Seeded sweep (`MW_SWEEP_SEED`, `MW_SWEEP_CASES`; Reviewer ef66c36c items
/// 2-3) over the probed table (f4-fix678e-ops.txt): a test in `[[`, `[` or
/// `test` with one operator and an operand, `[[` ones glued or grouped
/// (`(…)`, `x&&…`, `x||…`, `! …`), a backslash-newline inside the operator
/// now and then (where the shell drops it: `[[`, and zsh's simple commands).
/// Invariant: every shape a shell assigns in (`[[` arithmetic comparisons,
/// `-t` with any operand but a plain integer, `-v` with a subscript) forgets
/// the path variable. Shapes no shell assigns in, with operators this check
/// does not flag, must still keep it sometimes, so the check is not "always
/// forget". Prints the seed and every failing case.
#[test]
fn seeded_sweep_every_assigning_test_shape_forgets_the_path_variables() {
    const ARITH: &[&str] = &["-eq", "-ne", "-lt", "-le", "-gt", "-ge"];
    const PLAIN: &[&str] = &["-f", "-d", "-e", "-n", "-z", "-r", "-s", "-x"];
    const ASSIGNING: &[&str] = &["S=0", "S++", "B", "\"S=0\"", "S+=1"];
    const INTEGERS: &[&str] = &["0", "1", "2", "-1", "+3"];
    let seed = sweep_number("MW_SWEEP_SEED", 0xEF66_C36C_5EED_0023);
    let cases = sweep_number("MW_SWEEP_CASES", 240);
    let mut rng = SplitMix64(seed);
    let (mut forgotten, mut kept) = (0, 0);
    let mut failures = Vec::new();
    for case in 0..cases {
        let form = ["[[", "[", "test"][rng.below(3)];
        let continuation = rng.below(4) == 0;
        // (operator, operand, a shell assigns, this check may flag it)
        let (operator, operand, assigns, flagged) = match rng.below(6) {
            // review #28353: in `[` and `test` an operator from a variable
            // (`O=-t` in zsh) with an operand arithmetic assigns through. A
            // bare name (`B`) behind it is a stated limit, so not drawn.
            5 if form != "[[" => (
                "\"$O\"",
                ["S=0", "S++", "\"S=0\"", "S+=1"][rng.below(4)],
                true,
                true,
            ),
            0 => {
                let operator = ARITH[rng.below(ARITH.len())];
                // Only `[[` reads them as arithmetic (`[` and `test` do not).
                let assigns = form == "[[";
                (
                    operator,
                    ASSIGNING[rng.below(ASSIGNING.len())],
                    assigns,
                    true,
                )
            }
            1 => ("-t", ASSIGNING[rng.below(ASSIGNING.len())], true, true),
            2 => ("-t", INTEGERS[rng.below(INTEGERS.len())], false, false),
            3 => ("-v", "a[S=2]", true, true),
            _ => (
                PLAIN[rng.below(PLAIN.len())],
                ["x", "main.c", "/fixture/b"][rng.below(3)],
                false,
                false,
            ),
        };
        // A backslash-newline after the dash: `[[` drops it in both shells;
        // in `[` and `test` zsh does (for `-t`); bash keeps the word.
        let operator = if continuation && operator.starts_with('-') {
            format!("-\\\n{}", &operator[1..])
        } else {
            operator.to_string()
        };
        let binary = ARITH.iter().any(|arith| operator.ends_with(&arith[1..]));
        let expression = if binary {
            format!("1 {operator} {operand}")
        } else {
            format!("{operator} {operand}")
        };
        let expression = if operand.contains('[') && form != "[[" {
            // Quoted for `[` and `test`, so the subscript is no glob.
            expression.replace("a[S=2]", "'a[S=2]'")
        } else {
            expression
        };
        // A `( … )` group inside `[[` is also read by an older, broader rule
        // (a parenthesized word may be zsh glob-qualifier code), so a group
        // is held to the first half of the invariant only.
        let mut grouped = false;
        let test = match form {
            "[[" => {
                let glued = match rng.below(5) {
                    0 => {
                        grouped = true;
                        format!("({expression})")
                    }
                    1 => format!("-n x&&{expression}"),
                    2 => format!("-z x||{expression}"),
                    3 => format!("! {expression}"),
                    _ => expression,
                };
                format!("[[ {glued} ]]")
            }
            "[" => format!("[ {expression} ]"),
            _ => format!("test {expression}"),
        };
        let command = format!("S=/fixture/a; {test}; bash $S/run.sh");
        let resolved = files(&command)
            .iter()
            .any(|file| file == "/fixture/a/run.sh");
        // An operator a backslash-newline splits in `[` or `test` reaches
        // bash as other text, but zsh drops it: the shape may assign.
        if assigns && resolved {
            failures.push(format!(
                "case {case}: `{command}` kept S, but it may assign"
            ));
        } else if !flagged && !continuation && !grouped && !resolved {
            failures.push(format!(
                "case {case}: `{command}` forgot S, but no shell assigns"
            ));
        }
        if resolved {
            kept += 1;
        } else {
            forgotten += 1;
        }
    }
    assert!(
        failures.is_empty(),
        "seed {seed:#x}: {} wrong:\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert!(
        forgotten > 0 && kept > 0,
        "seed {seed:#x}: {forgotten} forgot S, {kept} kept it"
    );
}
