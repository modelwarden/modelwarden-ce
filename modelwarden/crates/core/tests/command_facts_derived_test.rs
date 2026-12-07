//! Derived facts (shared-command-parser T7.1): scripts executed (cd-aware),
//! files read, redirect targets and network programs. Harmless placeholder
//! commands only.

use mw_core::command_ast::RedirectionKind;
use mw_core::command_facts::analyze;
use mw_core::command_facts::model::{DerivedFacts, Dialect, RedirectTarget};

fn derived(command: &str) -> DerivedFacts {
    analyze(Dialect::PosixShell, command).derived
}

fn scripts(command: &str) -> Vec<String> {
    derived(command).script_files_executed
}

fn files(command: &str) -> Vec<String> {
    derived(command).files_read
}

#[test]
fn scripts_follow_a_literal_cd_in_the_same_list_only() {
    assert_eq!(scripts("cd sub && ./run.sh"), ["sub/run.sh"]);
    assert_eq!(scripts("cd sub; bash run.sh"), ["sub/run.sh"]);
    assert_eq!(
        scripts("cd /tmp/mw-dir && ./run.sh"),
        ["/tmp/mw-dir/run.sh"]
    );
    // Absolute scripts ignore the directory.
    assert_eq!(scripts("cd sub && /tmp/mw-a.sh"), ["/tmp/mw-a.sh"]);
    // No leak out of a subshell, a pipeline stage or a re-parsed text.
    assert_eq!(scripts("(cd sub); ./run.sh"), ["./run.sh"]);
    assert_eq!(scripts("cd sub | true; ./run.sh"), ["./run.sh"]);
    assert_eq!(
        scripts("sh -c 'cd sub && ./run.sh'; ./run.sh"),
        ["sub/run.sh", "./run.sh"]
    );
    // An unknown directory resets it.
    assert_eq!(scripts("cd sub; cd \"$MWD\"; ./run.sh"), ["./run.sh"]);
}

#[test]
fn executed_scripts_cover_the_legacy_hydration_forms() {
    for (command, expected) in [
        ("bash ./deploy.sh", vec!["./deploy.sh"]),
        ("sh ./scripts/install.sh", vec!["./scripts/install.sh"]),
        ("python3 /tmp/mw-x.py", vec!["/tmp/mw-x.py"]),
        ("./mw-x.sh", vec!["./mw-x.sh"]),
        ("source ./mw-env.sh", vec!["./mw-env.sh"]),
        (". ./mw-env.sh", vec!["./mw-env.sh"]),
        ("sudo bash ./mw-a.sh", vec!["./mw-a.sh"]),
        ("if true; then bash ./mw-a.sh; fi", vec!["./mw-a.sh"]),
        // Mentioned, not executed.
        ("echo mw-x.sh", vec![]),
        ("python3 -c 'print(1)' mw-x.py", vec![]),
        ("cat ./mw-x.sh", vec![]),
    ] {
        assert_eq!(scripts(command), expected, "{command}");
    }
}

#[test]
fn files_read_are_a_superset_of_the_legacy_judge_context_table() {
    // `judge_context::read_commands_reference_their_literal_file_operands`.
    for (command, legacy) in [
        ("cat ./notes.txt # mw-case", vec!["./notes.txt"]),
        ("head -n 5 a.txt b.txt", vec!["a.txt", "b.txt"]),
        ("cd sub && tail -f log.txt", vec!["log.txt"]),
        ("sort < data.csv", vec!["data.csv"]),
        ("FOO=1 sudo cat /etc/hosts", vec!["/etc/hosts"]),
        (
            "/usr/bin/cat 'quoted name.txt' 'single.txt'",
            vec!["single.txt"],
        ),
        ("cat $HOME/secret", vec![]),
        ("cat *.log", vec![]),
        ("echo hi > out.txt", vec![]),
        ("cargo test", vec![]),
    ] {
        let facts = files(command);
        for file in &legacy {
            assert!(facts.iter().any(|read| read == file), "{command}: {file}");
        }
        if legacy.is_empty() {
            assert!(facts.is_empty(), "{command}: {facts:?}");
        }
    }
    // Facts also read the quoted name the legacy tokenizer drops.
    assert_eq!(
        files("/usr/bin/cat 'quoted name.txt' 'single.txt'"),
        ["quoted name.txt", "single.txt"]
    );
}

#[test]
fn files_read_are_only_the_files_a_program_reads() {
    // Wave F (F2 M1): copiers read their sources, not their destination;
    // `tee` writes its operands; `tr` and `read` take no file operands.
    assert_eq!(files("cp /tmp/mw-a /tmp/mw-b"), ["/tmp/mw-a"]);
    assert_eq!(
        files("mv /tmp/mw-a /tmp/mw-b /tmp/mw-dir"),
        ["/tmp/mw-a", "/tmp/mw-b"]
    );
    assert_eq!(files("cp -t /tmp/mw-dir /tmp/mw-a"), ["/tmp/mw-a"]);
    assert_eq!(files("cp /tmp/mw-a"), Vec::<String>::new());
    assert_eq!(
        files("dd if=/tmp/mw-in of=/tmp/mw-out bs=1"),
        ["/tmp/mw-in"]
    );
    assert_eq!(files("echo mw | tee /tmp/mw-out"), Vec::<String>::new());
    assert_eq!(files("tr a-z A-Z"), Vec::<String>::new());
    assert_eq!(files("read mwvar"), Vec::<String>::new());
    // Wave F (F2 re-check): archivers may write an operand, so they are not
    // readers. `openssl` reads `-in`/operand files (J3-5).
    assert_eq!(
        files("tar -cf /tmp/mw-out.tar /tmp/mw-src"),
        Vec::<String>::new()
    );
    assert_eq!(
        files("zip -r /tmp/mw-out.zip /tmp/mw-src"),
        Vec::<String>::new()
    );
    assert_eq!(
        files("openssl enc -in /tmp/mw-a -out /tmp/mw-b"),
        ["/tmp/mw-a"]
    );
    assert_eq!(files("openssl pkey -in /tmp/mw-a"), ["/tmp/mw-a"]);
    assert_eq!(files("openssl dgst /tmp/mw-a"), ["/tmp/mw-a"]);
    assert_eq!(files("xxd /tmp/mw-a"), ["/tmp/mw-a"]);
    assert_eq!(files("strings /tmp/mw-a"), ["/tmp/mw-a"]);
    // `-o FILE` is an output (sort, base64).
    assert_eq!(files("sort -o /tmp/mw-out /tmp/mw-in"), ["/tmp/mw-in"]);
    assert_eq!(files("base64 -o /tmp/mw-out /tmp/mw-in"), ["/tmp/mw-in"]);
    // A short-option cluster ending in `t` names the target directory.
    assert_eq!(files("cp -rt /tmp/mw-dir /tmp/mw-a"), ["/tmp/mw-a"]);
}

#[test]
fn files_read_skip_patterns_dynamic_words_and_quoted_text() {
    assert_eq!(files("grep mwpattern mw-file.txt"), ["mw-file.txt"]);
    assert_eq!(files("grep -e mwpattern mw-file.txt"), ["mw-file.txt"]);
    assert_eq!(files("cat \"$MWF\""), Vec::<String>::new());
    // A quoted separator is data, not a second command.
    assert_eq!(files("echo 'a; cat b'"), Vec::<String>::new());
    // Readers inside compounds and behind wrappers count.
    assert_eq!(
        files("for f in a; do cat /tmp/mw-a.txt; done"),
        ["/tmp/mw-a.txt"]
    );
}

/// Round 2 (review #15034, R4r5 (a)): a reader's `$NAME/…` operand reads
/// the literal path a leading assignment gave it, chained assignments
/// included, where this shell's variables apply.
#[test]
fn a_reader_through_a_recorded_path_variable_reads_that_path() {
    assert_eq!(files("D=/tmp/mw-d; cat $D/a.txt"), ["/tmp/mw-d/a.txt"]);
    assert_eq!(
        files("D=/tmp/mw-d; head -n 5 \"${D}/a.txt\""),
        ["/tmp/mw-d/a.txt"]
    );
    // R4r5's row: a chained assignment, a changing part, then the read.
    assert_eq!(
        files("SP=/tmp/mw-t/gen; R=$SP/sub; python3 -c 'print(1)'; cat $R/match.py"),
        ["/tmp/mw-t/gen/sub/match.py"]
    );
    // In order inside one statement too.
    assert_eq!(
        files("A=/tmp/mw-a B=$A/b; cat $B/c.txt"),
        ["/tmp/mw-a/b/c.txt"]
    );
    // A pipeline stage sees the same variables.
    assert_eq!(
        files("D=/tmp/mw-d; cat $D/a.txt | wc -l"),
        ["/tmp/mw-d/a.txt"]
    );
}

/// Round 2: never a value the walker can't be sure of.
#[test]
fn a_reader_through_an_unsure_variable_reads_nothing() {
    for command in [
        // From the environment, or set after something that may change it.
        "cat $D/a.txt",
        "D=/tmp/mw-d; read D; cat $D/a.txt",
        "D=/tmp/mw-d; export D=/tmp/mw-e; cat $D/a.txt",
        "D=/tmp/mw-d; for D in x; do :; done; cat $D/a.txt",
        "D=/tmp/mw-d; source ./env.sh; cat $D/a.txt",
        // Not a leading assignment.
        "true; D=/tmp/mw-d; cat $D/a.txt",
        // A relative or unresolved value, or a chain through an unknown name.
        "D=mw-rel; cat $D/a.txt",
        "D=$HOME/x; cat $D/a.txt",
        "R=$UNSET/sub; cat $R/a.txt",
        // Another shell, a later call, a loop or branch body.
        "D=/tmp/mw-d; bash -c 'cat $D/a.txt'",
        "D=/tmp/mw-d; bash <<'EOF'\ncat $D/a.txt\nEOF",
        "D=/tmp/mw-d; echo 'cat $D/a.txt' | sh",
        "D=/tmp/mw-d; f() { cat $D/a.txt; }; f",
        "D=/tmp/mw-d; ssh example.test cat $D/a.txt",
        "D=/tmp/mw-d; if true; then cat $D/a.txt; fi",
        // A glob or a further expansion in the tail.
        "D=/tmp/mw-d; cat $D/*.txt",
        "D=/tmp/mw-d; cat $D/$F",
    ] {
        assert!(
            !files(command)
                .iter()
                .any(|file| file.starts_with("/tmp/mw-")),
            "{command}: {:?}",
            files(command)
        );
    }
}

#[test]
fn redirect_targets_are_literal_file_targets() {
    assert_eq!(
        derived("echo hi > /tmp/mw-out.txt").redirect_targets,
        [RedirectTarget {
            kind: RedirectionKind::Output,
            target: "/tmp/mw-out.txt".into(),
        }]
    );
    let sorted = derived("sort < data.csv");
    assert_eq!(
        sorted.redirect_targets,
        [RedirectTarget {
            kind: RedirectionKind::Input,
            target: "data.csv".into(),
        }]
    );
    // A descriptor duplication and a dynamic target are not files.
    assert!(derived("echo hi 2>&1").redirect_targets.is_empty());
    assert!(derived("echo hi > \"$MWF\"").redirect_targets.is_empty());
}

#[test]
fn network_programs_come_from_local_executions() {
    assert_eq!(
        derived("curl -s http://127.0.0.1:9/mw | sh").network_programs,
        ["curl"]
    );
    assert_eq!(
        derived("if true; then wget http://127.0.0.1:9/mw; fi").network_programs,
        ["wget"]
    );
    assert!(derived("echo curl").network_programs.is_empty());
}

/// review #15061: unquoted zsh glob-qualifier code (`*(e:…:)`, `*(+fn)`,
/// any separator) is not parsed into executions, so the facts mark it for
/// the judge. Quoted text, arithmetic, substitutions and arrays are not it.
#[test]
fn unquoted_zsh_glob_code_is_marked_unparsed() {
    for command in [
        "ls *(e:'cd /x':)",
        "ls *(eXtrueX)",
        "ls *(+fn)",
        "ls x*(#qe:true:)",
        "cat \"$(echo 'a\"b')\"*(e:'true':)",
        "bash -c 'ls *(e:true:)'",
        "A=(*(e:true:)); echo",
    ] {
        assert!(derived(command).unparsed_zsh_qualifier, "{command}");
    }
    for command in [
        "ls '*(e:x:)'",
        "ls \"*(e:x:)\"",
        "git commit -m \"fix (see the edge)\"",
        "A=(one two); echo",
        "echo $(( (a+b) ))",
        "cat <<EOF\n(see the edge)\nEOF",
        "ls *.rs",
        "ls *(.)",
        "ls *(om[1])",
        "echo \"pid: $(python3 -c \"print(open('x').read())\")\"",
        // A subshell inside backticks is the substitution's own command, not
        // a qualifier (the word scan masks the parsed expansion spans).
        "echo `(exit 1)`",
        "D=`(cd /fixture/q && pwd)`; echo $D",
    ] {
        assert!(!derived(command).unparsed_zsh_qualifier, "{command}");
    }
}

/// Landing-2 review L10's measure: an expansion that only reads keeps the
/// path variable (a comparison in arithmetic, zsh's split flag, a default);
/// one that assigns, nested or in a subscript, drops it.
#[test]
fn only_an_assigning_expansion_drops_the_path_variable() {
    for command in [
        "D=/tmp/mw-d; echo $(( a == b )); cat $D/a.txt",
        "D=/tmp/mw-d; echo $(( a <= b )); cat $D/a.txt",
        "D=/tmp/mw-d; echo $(( a != b )); cat $D/a.txt",
        "D=/tmp/mw-d; echo ${=c}; cat $D/a.txt",
        "D=/tmp/mw-d; echo ${c:-x=y}; cat $D/a.txt",
        "D=/tmp/mw-d; echo ${#c}; cat $D/a.txt",
        "D=/tmp/mw-d; echo ${c/a/b=c}; cat $D/a.txt",
    ] {
        assert_eq!(files(command), ["/tmp/mw-d/a.txt"], "{command}");
    }
    for command in [
        "D=/tmp/mw-d; : $((x<<=1)); cat $D/a.txt",
        "D=/tmp/mw-d; : $((x+=1)); cat $D/a.txt",
        "D=/tmp/mw-d; : $[x=1]; cat $D/a.txt",
        "D=/tmp/mw-d; : ${A[D=1]}; cat $D/a.txt",
        "D=/tmp/mw-d; : ${A[i++]}; cat $D/a.txt",
        "D=/tmp/mw-d; : ${X:-${D:=/tmp/mw-e}}; cat $D/a.txt",
        "D=/tmp/mw-d; : ${(A)D=/tmp/mw-e}; cat $D/a.txt",
        "D=/tmp/mw-d; : \"${D:=/tmp/mw-e}\"; cat $D/a.txt",
    ] {
        assert!(
            !files(command)
                .iter()
                .any(|file| file.starts_with("/tmp/mw-")),
            "{command}: {:?}",
            files(command)
        );
    }
}

/// Landing-2 review L1 (variables): a builtin's heredoc body is expanded in
/// this shell, so an unquoted body that may assign drops the path
/// variables; a quoted delimiter expands nothing.
#[test]
fn a_heredoc_body_that_may_assign_drops_the_path_variables() {
    for command in [
        "D=/tmp/mw-d; : <<EOF\n${ D=/tmp/mw-e; }\nEOF\ncat $D/a.txt",
        "D=/tmp/mw-d; : <<EOF\n$((D=7))\nEOF\ncat $D/a.txt",
        "D=/tmp/mw-d; : <<EOF\n${D:=/tmp/mw-e}\nEOF\ncat $D/a.txt",
    ] {
        assert!(
            !files(command)
                .iter()
                .any(|file| file.starts_with("/tmp/mw-")),
            "{command}: {:?}",
            files(command)
        );
    }
    assert_eq!(
        files("D=/tmp/mw-d; : <<'EOF'\n${ D=/tmp/mw-e; }\nEOF\ncat $D/a.txt"),
        ["/tmp/mw-d/a.txt"]
    );
}

/// Landing-2 review L3, L4: a reader through a variable the shell may
/// change, or one the shell manages itself, reads nothing (probe results in
/// REVIEW-landing2). Also the leading assignments' own values, which the
/// recording branch never checked.
#[test]
fn a_reader_through_a_variable_this_shell_may_change_reads_nothing() {
    for command in [
        "D=/tmp/mw-d; D+=/sub; cat $D/a.txt",
        "D=/tmp/mw-d; trap 'D=/tmp/mw-e' DEBUG; cat $D/a.txt",
        "D=/tmp/mw-d; : $((D=7)); cat $D/a.txt",
        "D=/tmp/mw-d; : ${ D=/tmp/mw-e; }; cat $D/a.txt",
        "D=/tmp/mw-d; : ${| D=/tmp/mw-e; }; cat $D/a.txt",
        "D=/tmp/mw-d; : ${D::=/tmp/mw-e}; cat $D/a.txt",
        "D=/tmp/mw-d & cat $D/a.txt",
        "PWD=/tmp/mw-d; cd ./sub; cat $PWD/a.txt",
        "OLDPWD=/tmp/mw-d; cd ./sub; cat $OLDPWD/a.txt",
        "_=/tmp/mw-d; cat $_/a.txt",
        "LINENO=/tmp/mw-d; cat $LINENO/a.txt",
        "SECONDS=/tmp/mw-d; cat $SECONDS/a.txt",
        "RANDOM=/tmp/mw-d; cat $RANDOM/a.txt",
        "BASH_REMATCH=/tmp/mw-d; cat $BASH_REMATCH/a.txt",
        "REPLY=/tmp/mw-d; cat $REPLY/a.txt",
        "IFS=-; D=/tmp/mw-d; cat $D/a.txt",
        "D=/tmp/mw-d; IFS=.; cat $D/a.txt",
        "SP=/tmp/mw-t; SP+=/x; R=$SP/sub; cat $R/a.txt",
        "D=/tmp/mw-d; D[1]=/tmp/mw-e; cat $D/a.txt",
        "D=/tmp/mw-d; T=$((D=7)); cat $D/a.txt",
        "D=/tmp/mw-d T=${ D=/tmp/mw-e; }; cat $D/a.txt",
        "D=/tmp/mw-d; T=${D:=/tmp/mw-e}; cat $D/a.txt",
        "D=/tmp/mw-d; : $((x<<=1)); cat $D/a.txt",
        "D=/tmp/mw-d; : ${X:-${D:=/tmp/mw-e}}; cat $D/a.txt",
    ] {
        assert!(
            !files(command)
                .iter()
                .any(|file| file.starts_with("/tmp/mw-")),
            "{command}: {:?}",
            files(command)
        );
    }
    // A cd changes only PWD and OLDPWD, which are never recorded.
    assert_eq!(
        files("D=/tmp/mw-d; cd /tmp; cat $D/a.txt"),
        ["/tmp/mw-d/a.txt"]
    );
}

/// Round 3, A (review #15333 row 12): each executed file records how it runs.
/// The interpreter word decides, not the name: `python3 x.sh` runs Python
/// and `bash y.py` runs shell; the program word itself is run directly.
#[test]
fn executed_files_record_how_they_run() {
    use mw_core::command_facts::ScriptRun;
    let runs = derived(
        "python3 /tmp/mw-r/x.sh; bash /tmp/mw-r/y.py; /tmp/mw-r/z.sh; . /tmp/mw-r/w.sh; \
         node /tmp/mw-r/x.sh",
    )
    .local_executed_runs;
    assert_eq!(
        runs,
        [
            ("/tmp/mw-r/x.sh".to_string(), ScriptRun::Interpreter),
            ("/tmp/mw-r/y.py".to_string(), ScriptRun::Shell),
            ("/tmp/mw-r/z.sh".to_string(), ScriptRun::Direct),
            ("/tmp/mw-r/w.sh".to_string(), ScriptRun::Shell),
        ]
    );
    // A shell's operand named through this shell's variable (before any
    // `source`, which may change it).
    assert_eq!(
        derived("D=/tmp/mw-r; sh $D/v.sh").local_executed_runs,
        [("/tmp/mw-r/v.sh".to_string(), ScriptRun::Shell)]
    );
    // Every recorded file is in the existing list, once.
    let files = derived("python3 /tmp/mw-r/x.sh; bash /tmp/mw-r/x.sh").local_executed_files;
    assert_eq!(files, ["/tmp/mw-r/x.sh"]);
}
