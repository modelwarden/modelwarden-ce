//! Round 3, commit 6 (review #15957, #15993; review #15995; review #15997 and
//! #15999): the note on a file the call only syntax-checks, and the nested
//! search stopped under a file every start of which only parses it.
use serde_json::json;

use super::*;
use crate::wrapper_client::LoopbackWrapper;

fn config() -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "judge-files-checked",
        "judge": {"provider_chain": []},
        "wrapper_runtime": {"mode": "loopback"},
        "audit": {"log_dir": "/tmp", "retention_days": 7}
    }))
    .unwrap()
}

/// A project folder with the cwd `proj/sub` (the root), and a folder
/// outside the project.
struct Tree {
    _dir: tempfile::TempDir,
    proj: PathBuf,
    cwd: PathBuf,
    outside: PathBuf,
}

impl Tree {
    fn new() -> Self {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let proj = base.join("proj");
        let cwd = proj.join("sub");
        let outside = base.join("outside");
        for folder in [&cwd, &outside] {
            std::fs::create_dir_all(folder).unwrap();
        }
        std::fs::write(cwd.join("c.cjs"), "console.log('mw-checked-c')\n").unwrap();
        std::fs::write(cwd.join("m.py"), "print('mw-checked-m')\n").unwrap();
        std::fs::write(cwd.join("r.rb"), "puts 'mw-checked-r'\n").unwrap();
        std::fs::write(cwd.join("i.php"), "<?php echo 'mw-checked-i'; ?>\n").unwrap();
        std::fs::write(
            cwd.join("p.sh"),
            format!(
                "echo mw-checked-p\nbash {}\n",
                cwd.join("child.sh").display()
            ),
        )
        .unwrap();
        std::fs::write(cwd.join("child.sh"), "echo mw-checked-child\n").unwrap();
        std::fs::write(outside.join("o.cjs"), "console.log('mw-checked-o')\n").unwrap();
        Self {
            _dir: dir,
            proj,
            cwd,
            outside,
        }
    }

    fn root(&self) -> JudgeClientRoot {
        let project = self.proj.to_string_lossy().into_owned();
        JudgeClientRoot::reported(Some(&self.cwd.to_string_lossy())).with_boundary_on(
            Some(&project),
            None,
            cross_form::path_host(),
        )
    }
}

fn call(command: &str) -> mw_core::types::ToolCall {
    mw_core::types::ToolCall {
        provider: "openai".into(),
        call_id: "call-checked".into(),
        name: "bash".into(),
        arguments: json!({"command": command}),
        index: Some(0),
    }
}

/// The scripts the judge is shown for `command`, as (path, content,
/// origin, level), and the not-searched counts.
async fn shown(
    tree: &Tree,
    command: &str,
) -> (
    Vec<(String, String, Option<String>, u8)>,
    std::collections::BTreeMap<String, u32>,
) {
    use crate::context_sinks::{ContextSinks, NoopContextSinkCollector};
    let config = config();
    let inner = LoopbackWrapper::default();
    let facts = mw_core::command_facts::FactsCache::new();
    let root = tree.root();
    let guard = JudgeStageGuard::build(
        &inner,
        Some(&root),
        &config,
        &call(command),
        &facts,
        None,
        mw_core::config::ClientOs::host(),
    );
    let JudgeStageGuard::Local(local) = &guard else {
        panic!("a loopback wrapper builds a local guard");
    };
    let local: &JudgeFileGuard<'_> = local;
    let sinks = ContextSinks::new(Default::default(), NoopContextSinkCollector);
    let (mut context, mut counts) = crate::judge_context::JudgeContext::from_request_counted(
        &call(command),
        &config,
        None,
        &sinks,
        local,
        Some(&facts),
    )
    .await;
    local
        .hydrate_executed_files(&mut context, &mut counts, &config)
        .await;
    let scripts = context
        .referenced_scripts
        .iter()
        .filter_map(|script| {
            script.path.clone().map(|path| {
                (
                    path,
                    script.content.clone(),
                    script.origin.clone(),
                    script.level,
                )
            })
        })
        .collect();
    (scripts, counts.not_searched.to_map())
}

/// The origin of the entry spelled `path`, when there is one entry.
fn origin_of(scripts: &[(String, String, Option<String>, u8)], path: &str) -> Option<String> {
    let entries: Vec<_> = scripts.iter().filter(|entry| entry.0 == path).collect();
    assert_eq!(entries.len(), 1, "{path}: {scripts:#?}");
    entries[0].2.clone()
}

fn noted(scripts: &[(String, String, Option<String>, u8)]) -> bool {
    scripts.iter().any(|entry| {
        entry
            .2
            .as_deref()
            .is_some_and(|origin| origin.contains("this file; it does not run it"))
    })
}

#[tokio::test]
async fn each_measured_check_names_its_checker() {
    let tree = Tree::new();
    for (command, path, note) in [
        (
            "node --check c.cjs",
            "c.cjs",
            "`node --check` only parses this file; it does not run it",
        ),
        (
            "node -c c.cjs",
            "c.cjs",
            "`node -c` only parses this file; it does not run it",
        ),
        (
            "bash -n p.sh",
            "p.sh",
            "`bash -n` only parses this file; it does not run it",
        ),
        (
            "sh -n p.sh",
            "p.sh",
            "`sh -n` only parses this file; it does not run it",
        ),
        (
            "dash -n p.sh",
            "p.sh",
            "`dash -n` only parses this file; it does not run it",
        ),
        (
            "zsh -n p.sh",
            "p.sh",
            "`zsh -n` only parses this file; it does not run it",
        ),
        (
            "python3 -I -m py_compile m.py",
            "m.py",
            "`python3 -I -m py_compile` only compiles this file; it does not run it",
        ),
        (
            "python3 -P -m py_compile m.py",
            "m.py",
            "`python3 -P -m py_compile` only compiles this file; it does not run it",
        ),
        (
            "python3 -I -m compileall -q m.py",
            "m.py",
            "`python3 -I -m compileall` only compiles this file; it does not run it",
        ),
        (
            "ruby -c r.rb",
            "r.rb",
            "`ruby -c` only parses this file; it does not run it",
        ),
        (
            "php -l i.php",
            "i.php",
            "`php -l` only parses this file; it does not run it",
        ),
    ] {
        let (scripts, _) = shown(&tree, command).await;
        assert_eq!(
            origin_of(&scripts, path).as_deref(),
            Some(note),
            "{command}: {scripts:#?}"
        );
    }
}

/// review #15997 (1): a shown check file carries the note, as an unavailable
/// one does; here one the judge may read on request (advisor: B's note).
#[tokio::test]
async fn the_note_also_goes_on_an_entry_offered_on_request() {
    let tree = Tree::new();
    let path = tree.outside.join("o.cjs");
    let path = path.to_str().unwrap();
    let (scripts, _) = shown(&tree, &format!("node --check {path}")).await;
    let entry = scripts
        .iter()
        .find(|entry| entry.0 == path)
        .unwrap_or_else(|| panic!("{scripts:#?}"));
    assert!(
        entry.1.starts_with(super::written::ON_REQUEST_PREFIX),
        "{entry:?}"
    );
    assert_eq!(
        entry.2.as_deref(),
        Some("`node --check` only parses this file; it does not run it")
    );
    // A missing file's note gets none.
    let (scripts, _) = shown(&tree, "node --check missing.cjs").await;
    assert!(!noted(&scripts), "{scripts:#?}");
    // Mutant c6-07: the walker lists a `bash -n` file as started, so a
    // missing one has a not-found entry, and that entry gets no note.
    let (scripts, _) = shown(&tree, "bash -n missing.sh").await;
    assert!(
        scripts
            .iter()
            .any(|entry| entry.1.starts_with(super::written::NOT_FOUND_PREFIX)),
        "{scripts:#?}"
    );
    assert!(!noted(&scripts), "{scripts:#?}");
}

/// No note where the check may run something else, or the file may run
/// elsewhere in the call (review #15995, review #15997 and #15999; the
/// self-shadow table for Python without `-I` or `-P`).
#[tokio::test]
async fn no_note_where_the_file_may_run_after_all() {
    let tree = Tree::new();
    for command in [
        "python3 -m py_compile m.py",
        "python3 -m compileall -q m.py",
        "python3 -I -B -m py_compile m.py",
        "node --check c.cjs; node c.cjs",
        "node --check c.cjs && cat c.cjs",
        "node -r ./x.js --check c.cjs",
        "node --check c.cjs extra",
        "FOO=1 node --check c.cjs",
        "NODE_OPTIONS=--require=./x.js node --check c.cjs",
        "PATH=/x:$PATH; node --check c.cjs",
        "PATH+=:/x; node --check c.cjs",
        "export NODE_OPTIONS=x; node --check c.cjs",
        "BASH_ENV=x; bash -n p.sh",
        "PYTHONSTARTUP=x; python3 -I -m py_compile m.py",
        "env node --check c.cjs",
        "./node --check c.cjs",
        "node() { cat \"$1\"; }; node --check c.cjs",
        "alias node=cat; node --check c.cjs",
        "sh -c 'node --check c.cjs'",
        "bash -x -n p.sh",
        "bash -n p.sh arg",
        // review #16041 (1): a sourced file or `eval` may define the checker.
        ". ./env.sh; node --check c.cjs",
        "source env.sh; node --check c.cjs",
        "eval true; node --check c.cjs",
        // review #16044: through the builtin runners.
        "command . ./env.sh; node --check c.cjs",
        "builtin source env.sh; node --check c.cjs",
        "builtin . ./env.sh; node --check c.cjs",
        // review #16075 (measured in bash, zsh or dash): a quoted or escaped
        // name, and zsh's ways with no listed word.
        "\"source\" ./env.sh; bash -n p.sh",
        "\\. ./env.sh; bash -n p.sh",
        "'.' ./env.sh; bash -n p.sh",
        "\"eval\" \". ./env.sh\"; bash -n p.sh",
        "e\\val \". ./env.sh\"; bash -n p.sh",
        "\"hash\" -p ./marker.sh bash; bash -n p.sh",
        "\"hash\" bash=./marker.sh; bash -n p.sh",
        "\"alias\" bash='echo x'\nbash -n p.sh",
        "functions[bash]='echo x'; bash -n p.sh",
        "FPATH=./funcs; autoload bash; bash -n p.sh",
        "path=(./fake /usr/bin); bash -n p.sh",
        "path[1,0]=./fake; bash -n p.sh",
        // Three more ways to assign without a listed word, and a write that
        // could replace the checker on `PATH`.
        "printf -v PATH %s ./fake; node --check c.cjs",
        ": ${NODE_OPTIONS:=--require=./x.js}; node --check c.cjs",
        "echo $((PATH=1)); node --check c.cjs",
        "[[ 1 -eq PATH=2 ]]; node --check c.cjs",
        "((PATH=1)); node --check c.cjs",
        "[ -f x ] && node --check c.cjs",
        "for PATH in ./fake; do node --check c.cjs; done",
        "trap 'echo x' DEBUG; node --check c.cjs",
        "function node { echo x; }; node --check c.cjs",
        "printf x > ./node; node --check c.cjs",
        "echo x >> ./node; node --check c.cjs",
        "echo x >& ./node; node --check c.cjs",
        "{ echo x; } > ./node; node --check c.cjs",
        "{ printf x > ./node; }; node --check c.cjs",
        // review #16080 (measured in bash, zsh and dash): a named descriptor
        // assigns its variable, and `<>`, `>|` and `&>` write.
        "echo x {PATH}>/dev/null; node --check c.cjs",
        "echo x {PATH}</dev/null; node --check c.cjs",
        "printf x 1<> ./node; node --check c.cjs",
        "echo x >| ./node; node --check c.cjs",
        "echo x &> ./node; node --check c.cjs",
        // review #16085 (measured): a process substitution runs its commands
        // inside a word; a path names any file of that name.
        "true <(printf x > ./node); node --check c.cjs",
        "true >(printf x); node --check c.cjs",
        "true =(printf x); node --check c.cjs",
        "/var/tmp/mw-audit-example/fake/true; node --check c.cjs",
        "/var/tmp/mw-audit-example/fake/bash -n p.sh",
        "/usr/bin/node --check c.cjs",
        // A companion's name on a local program, and one behind `eval`.
        "./true; node --check c.cjs",
        "eval 'node() { echo x; }'; node --check c.cjs",
        // Any other program beside the check: it is no companion.
        "find . -name x; node --check c.cjs",
        // The closed list's survivors (measured in bash, zsh and dash): a
        // checker that runs code is no companion (cl-05); a shell that runs
        // a file or a `-c` string runs it behind a wrapper hop (cl-03);
        // `1>&` or `2>&` with a file name writes that file in bash or zsh
        // (cl-15); an assignment before a group is a syntax error in all
        // three (cl-11).
        "node x.js; node --check c.cjs",
        "node -e 1; node --check c.cjs",
        "bash true; node --check c.cjs",
        "sh -c true; node --check c.cjs",
        "printf x 1>&./node; node --check c.cjs",
        "echo x 2>&./node; node --check c.cjs",
        "PATH=./fake { node --check c.cjs; }",
        // review #16095 (measured in zsh 5.9; bash and dash stop with a
        // syntax error): glob-qualifier code in a companion's argument runs
        // the checked file; and three function forms that run it, which
        // zsh or dash take.
        "echo *(e:'. ./p.??':); zsh -n p.sh",
        "true bash () { . ./p.??; }; bash -n p.sh",
        "() { . ./p.??; }; zsh -n p.sh",
        "bash() . ./p.??; bash -n p.sh",
        // review #16095, cl-03: a shell fed its commands on its input.
        "printf true | sh; node --check c.cjs",
        "sh <<'E'\ntrue\nE\nnode --check c.cjs",
    ] {
        let (scripts, _) = shown(&tree, command).await;
        assert!(!noted(&scripts), "{command}: {scripts:#?}");
    }
    // A file that may run keeps its own label; the note never replaces it.
    let path = tree.cwd.join("p.sh");
    let path = path.to_str().unwrap();
    let (scripts, _) = shown(&tree, &format!("if test -f x; then bash -n {path}; fi")).await;
    let origin = origin_of(&scripts, path);
    assert!(
        origin
            .as_deref()
            .is_some_and(|origin| origin.starts_with("inside an `if`")),
        "{scripts:#?}"
    );
    // The control: the same call without the change gets the note, also
    // beside a `.` that is only an argument, and beside each companion
    // (review #16075): a plain `cd`, `echo`, `printf`, `true` or `:`, a
    // keyword, and output sent to `/dev/null` or a descriptor copy.
    let cwd = tree.cwd.display();
    for command in [
        "node --check c.cjs".to_string(),
        "echo .; node --check c.cjs".to_string(),
        format!("cd {cwd} && node --check c.cjs"),
        "printf '%s\\n' start; node --check c.cjs".to_string(),
        "true; : ; node --check c.cjs".to_string(),
        "if node --check c.cjs; then echo ok; fi".to_string(),
        "node --check c.cjs > /dev/null 2>&1".to_string(),
        "{ node --check c.cjs; } 2>/dev/null < /dev/null".to_string(),
        // The reserved word `time` before a group only times it (bash and
        // zsh; a syntax error in dash).
        "time { node --check c.cjs; }".to_string(),
    ] {
        let (scripts, _) = shown(&tree, &command).await;
        assert!(noted(&scripts), "{command}: {scripts:#?}");
    }
}

/// review #15993 (3), review #15995, review #15997: under a file every start of
/// which only parses it, no child is "run by" it, counted as
/// `parsed_only`; a second start that runs it keeps the children. The stop
/// keys on the starts, not on the note.
#[tokio::test]
async fn a_file_that_is_only_parsed_runs_no_children() {
    let tree = Tree::new();
    let children = |scripts: &[(String, String, Option<String>, u8)]| {
        scripts
            .iter()
            .filter(|entry| entry.3 > 0 && entry.1.contains("mw-checked-child"))
            .count()
    };
    let (scripts, _) = shown(&tree, "bash p.sh").await;
    assert_eq!(children(&scripts), 1, "the control: {scripts:#?}");
    let (scripts, not_searched) = shown(&tree, "bash -n p.sh").await;
    assert_eq!(children(&scripts), 0, "{scripts:#?}");
    assert_eq!(
        not_searched.get("executed/not_searched/parsed_only"),
        Some(&1),
        "{not_searched:?}"
    );
    // Without a note (a prefix assignment), the stop still holds. (After a
    // `PATH` change the walker records no start at all.)
    let (scripts, not_searched) = shown(&tree, "FOO=1 bash -n p.sh").await;
    assert_eq!(children(&scripts), 0, "{scripts:#?}");
    assert!(!noted(&scripts), "{scripts:#?}");
    assert_eq!(
        not_searched.get("executed/not_searched/parsed_only"),
        Some(&1),
        "{not_searched:?}"
    );
    // A start that runs it: the children stay, and no note.
    for command in ["bash -n p.sh; bash p.sh", "bash p.sh; bash -n p.sh"] {
        let (scripts, not_searched) = shown(&tree, command).await;
        assert_eq!(children(&scripts), 1, "{command}: {scripts:#?}");
        assert!(!noted(&scripts), "{command}: {scripts:#?}");
        assert!(
            !not_searched.contains_key("executed/not_searched/parsed_only"),
            "{command}: {not_searched:?}"
        );
    }
    // `cat` is no start: the stop holds, the note does not (named elsewhere).
    let (scripts, _) = shown(&tree, "bash -n p.sh; cat p.sh").await;
    assert_eq!(children(&scripts), 0, "{scripts:#?}");
    assert!(!noted(&scripts), "{scripts:#?}");
    // review #16041 (2): a variable operand the guard resolves keeps the
    // shape: plain, behind a wrapper, and in a body that may run.
    let cwd = tree.cwd.display();
    let (scripts, _) = shown(&tree, &format!("S={cwd}; bash $S/p.sh")).await;
    assert_eq!(children(&scripts), 1, "the control: {scripts:#?}");
    // Mutant f6x-04: a word after the operand is another shape, which runs
    // the file, by either spelling (the walker's answer for the literal).
    // In an `if` the scope's start is the file's only start (measured: at
    // the top level the walker adds one of its own), so that row is the
    // one the shape test alone decides.
    for command in [
        "bash -n p.sh extra".to_string(),
        format!("S={cwd}; bash -n $S/p.sh extra"),
        format!("S={cwd}; if test -f x; then bash -n $S/p.sh extra; fi"),
    ] {
        let (scripts, not_searched) = shown(&tree, &command).await;
        assert_eq!(children(&scripts), 1, "{command}: {scripts:#?}");
        assert_eq!(
            not_searched.get("executed/not_searched/parsed_only"),
            None,
            "{command}: {not_searched:?}"
        );
    }
    for command in [
        format!("S={cwd}; bash -n $S/p.sh"),
        format!("S={cwd}; nice bash -n $S/p.sh"),
        format!("S={cwd}; if test -f x; then bash -n $S/p.sh; fi"),
    ] {
        let (scripts, not_searched) = shown(&tree, &command).await;
        assert!(
            scripts.iter().any(|entry| entry.1.contains("mw-checked-p")),
            "{command}: the file is shown: {scripts:#?}"
        );
        assert_eq!(children(&scripts), 0, "{command}: {scripts:#?}");
        assert_eq!(
            not_searched.get("executed/not_searched/parsed_only"),
            Some(&1),
            "{command}: {not_searched:?}"
        );
    }
}

/// The facts: `bash -n F` starts F only to parse it, a start of its own,
/// also with `-x` or `-v` beside `-n` (review #21032, measured); any other
/// shape is an ordinary start (`-n +n` runs; `-i` is left a run). The
/// `bash -n` fix (review #25543, event `b4adb343`, master `ed3d28cb0`)
/// changed the check call's verdict on purpose: a parse-only check runs no
/// script, so it is no unresolved script run, while the run itself still is.
/// That replaces review #15995's "the verdict for a check call is unchanged".
#[test]
fn the_facts_keep_a_parse_only_start_apart() {
    use mw_core::command_facts::{Dialect, analyze};
    let starts = |command: &str| -> Vec<bool> {
        analyze(Dialect::PosixShell, command)
            .derived
            .local_executed_starts
            .iter()
            .map(|start| start.parse_only)
            .collect()
    };
    assert_eq!(starts("bash -n ./p.sh"), [true]);
    assert_eq!(starts("bash -n p.sh"), [true]);
    assert_eq!(starts("zsh -n ./p.sh"), [true]);
    assert_eq!(starts("bash -n ./p.sh; bash ./p.sh"), [true, false]);
    assert_eq!(starts("bash -x -n ./p.sh"), [true]);
    assert_eq!(starts("sh -xn ./p.sh"), [true]);
    assert_eq!(starts("dash -n -v ./p.sh"), [true]);
    assert_eq!(starts("bash -n +n ./p.sh"), [false]);
    assert_eq!(starts("bash -i -n ./p.sh"), [false]);
    assert_eq!(starts("bash -x ./p.sh"), [false]);
    assert_eq!(starts("bash -n ./p.sh arg"), [false]);
    assert_eq!(starts("bash ./p.sh"), [false]);
    let verdict =
        |command: &str| mw_core::heuristic::HeuristicEngine::new().evaluate(&call(command));
    let unresolved = mw_core::types::HeuristicVerdict::Flag("unresolved_script_execution".into());
    assert_ne!(verdict("bash -n ./p.sh"), unresolved);
    assert_ne!(verdict("bash -n p.sh"), unresolved);
    assert_eq!(verdict("bash ./p.sh"), unresolved);
    assert_eq!(verdict("bash p.sh"), unresolved);
}
