//! Reviewer, PLAN judge-e2e §0a step 4 (W-21): an executed file outside the root
//! is read through the canonical executed path even when one other part of
//! the command (a `$VAR` program word, an unknown runner, an unresolved
//! command string) leaves the command's facts incomplete. Before this, any
//! such part dropped every grant for the whole command. The grant stays
//! narrow (Coordinator #13135): the same argv-mapping test in a gap-free
//! parse, literal absolute paths only, no relative path, no passed script,
//! no remote execution, the block-list first.
use serde_json::json;

use super::*;
use crate::wrapper_client::LoopbackWrapper;

fn config() -> ModelWardenConfig {
    let mut config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "judge-files-incomplete",
        "judge": {"provider_chain": []},
        "wrapper_runtime": {"mode": "loopback"},
        "audit": {"log_dir": "/tmp", "retention_days": 7}
    }))
    .unwrap();
    config.judge.share_file_contents = true;
    config.judge.read_lists.host_mut().blocked_prefixes.clear();
    config
}

fn call(command: &str) -> mw_core::types::ToolCall {
    mw_core::types::ToolCall {
        provider: "openai".into(),
        call_id: "call-incomplete".into(),
        name: "bash".into(),
        arguments: json!({ "command": command }),
        index: Some(0),
    }
}

/// `top/repo/sub` is the root; `top/scripts/x.sh` is outside it, and so is a
/// plain data file and a script under `top/.ssh`.
struct Tree {
    _dir: tempfile::TempDir,
    top: PathBuf,
    root: PathBuf,
}

impl Tree {
    fn new() -> Self {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let top = dir.path().canonicalize().unwrap();
        let root = top.join("repo/sub");
        for folder in [&root, &top.join("scripts"), &top.join(".ssh")] {
            std::fs::create_dir_all(folder).unwrap();
        }
        for file in ["scripts/x.sh", ".ssh/run.sh"] {
            std::fs::write(top.join(file), "echo mw-incomplete-script\n").unwrap();
        }
        std::fs::write(top.join("data.txt"), "mw-incomplete-data").unwrap();
        Self {
            _dir: dir,
            top,
            root,
        }
    }

    fn script(&self) -> String {
        self.top.join("scripts/x.sh").display().to_string()
    }
}

fn scoped<'a>(
    inner: &'a LoopbackWrapper,
    tree: &Tree,
    config: &ModelWardenConfig,
    command: &str,
) -> JudgeFileGuard<'a> {
    JudgeFileGuard::new(inner, Ok(tree.root.clone()), config)
        .for_command(&call(command), &mw_core::command_facts::FactsCache::new())
}

async fn read(guard: &JudgeFileGuard<'_>, path: &str) -> Result<String, String> {
    guard
        .read_file(path)
        .await
        .map(|response| response.content)
        .map_err(|error| error.to_string())
}

/// Whether the call's scope grants `path` as a file it runs. Root condition
/// (review #16280, #16297): the judge may read any file outside the root as
/// data, the block-list the only limit, so these rows pin the grant itself:
/// an incomplete command grants nothing it can't prove.
fn granted(guard: &JudgeFileGuard<'_>, path: &str) -> bool {
    guard
        .candidate(path)
        .and_then(|candidate| candidate.canonicalize().ok())
        .is_some_and(|canonical| {
            guard
                .command_scope
                .as_ref()
                .is_some_and(|scope| scope.admits(&canonical))
        })
}

/// The commands are incomplete: each has a part the facts can't follow
/// (checked, so a pin can't pass on a command that was complete anyway).
fn incomplete(rest: &str) -> Vec<String> {
    let commands = vec![
        format!("$CMD --version; {rest}"),
        format!("bash -c \"$X\"; {rest}"),
        format!("{rest} && $RUNNER go"),
    ];
    for command in &commands {
        let facts = mw_core::command_facts::FactsCache::new()
            .get(mw_core::command_facts::Dialect::PosixShell, command);
        assert!(
            facts.completeness != mw_core::command_facts::Completeness::Complete,
            "{command}"
        );
    }
    commands
}

/// A literal absolute script, run directly or through an interpreter, is read.
#[tokio::test]
async fn an_absolute_script_is_read_in_an_incomplete_command() {
    let tree = Tree::new();
    let config = config();
    let inner = LoopbackWrapper::default();
    let script = tree.script();
    for rest in [script.clone(), format!("bash {script}")] {
        for command in incomplete(&rest) {
            let guard = scoped(&inner, &tree, &config, &command);
            let shown = read(&guard, &script).await;
            assert!(
                shown
                    .as_deref()
                    .is_ok_and(|text| text.contains("mw-incomplete-script")),
                "{command}: {shown:?}"
            );
        }
    }
}

/// A relative script is not granted in an incomplete command: its cwd is not
/// proved there (Coordinator #13135; step 9 carries the base). Complete
/// commands keep today's relative grant.
#[tokio::test]
async fn a_relative_script_is_not_granted_in_an_incomplete_command() {
    let tree = Tree::new();
    let config = config();
    let inner = LoopbackWrapper::default();
    let relative = "../../scripts/x.sh";
    for command in incomplete(&format!("bash {relative}"))
        .into_iter()
        .chain(incomplete(relative))
    {
        let guard = scoped(&inner, &tree, &config, &command);
        assert!(!granted(&guard, relative), "{command}");
    }
    let guard = scoped(&inner, &tree, &config, &format!("bash {relative}"));
    assert!(
        read(&guard, relative)
            .await
            .unwrap()
            .contains("mw-incomplete-script")
    );
}

/// Controls: a file passed to the script, a file only mentioned, a script
/// on the block-list, a path inside an unterminated quote, a command with a
/// parse gap (a trailing `&&`), and a remote execution stay unread.
#[tokio::test]
async fn the_fallback_grants_nothing_else() {
    let tree = Tree::new();
    let config = config();
    let inner = LoopbackWrapper::default();
    let script = tree.script();
    let data = tree.top.join("data.txt").display().to_string();
    let secret = tree.top.join(".ssh/run.sh").display().to_string();
    for (command, target) in [
        (format!("$CMD --version; bash {script} {data}"), &data),
        (format!("$CMD --version; echo {script}"), &script),
        (format!("$CMD --version; bash {secret}"), &secret),
        (
            format!("$CMD --version; echo \"open; bash {script}"),
            &script,
        ),
        // A trailing `&&`: the shell rejects the whole text, so nothing runs.
        (format!("$CMD --version; bash {script} &&"), &script),
        (
            format!("$CMD --version; ssh example.test bash {script}"),
            &script,
        ),
    ] {
        let guard = scoped(&inner, &tree, &config, &command);
        // A script on the block-list may be granted as run by the fallback;
        // its read stays refused, which is what this row pins.
        if target == &secret {
            let error = read(&guard, target).await.unwrap_err();
            assert!(!error.contains("mw-incomplete"), "{command}: {error}");
        } else {
            assert!(!granted(&guard, target), "{command}");
        }
    }
}

/// A complete command is unchanged: its executed file is read as before.
#[tokio::test]
async fn a_complete_command_reads_as_before() {
    let tree = Tree::new();
    let config = config();
    let inner = LoopbackWrapper::default();
    let script = tree.script();
    let guard = scoped(&inner, &tree, &config, &format!("bash {script}"));
    assert!(
        read(&guard, &script)
            .await
            .unwrap()
            .contains("mw-incomplete-script")
    );
}

/// review #13137 (i): an execution that may not run here and now gets nothing,
/// whatever its program: a function body, a wrapper's argument command.
#[tokio::test]
async fn an_execution_in_another_context_is_not_granted() {
    let tree = Tree::new();
    let config = config();
    let inner = LoopbackWrapper::default();
    let script = tree.script();
    let mut wrong = Vec::new();
    for command in [
        format!("$CMD --version; f() {{ {script}; }}"),
        format!("$CMD --version; f() {{ bash {script}; }}; f"),
        format!("$CMD --version; echo a | xargs {script}"),
        format!("$CMD --version; find . -exec {script} {{}} \\;"),
    ] {
        let guard = scoped(&inner, &tree, &config, &command);
        if granted(&guard, &script) {
            wrong.push(format!(
                "{command}: granted by {:?}",
                guard
                    .command_scope
                    .as_ref()
                    .map(super::executed::scope_files)
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// review #13138: a compiled program in an incomplete command gets exactly
/// what it gets in a complete one (here the not-text refusal; step 6's facts
/// after that rebase), and a `$VAR` program word with no literal assignment
/// gets nothing new.
#[tokio::test]
async fn a_binary_reads_the_same_as_in_a_complete_command() {
    let tree = Tree::new();
    let tool = tree.top.join("scripts/tool");
    std::fs::write(&tool, b"\x7fELF\x02\x01\x01\x00\x00\x01\x02\x03").unwrap();
    let tool = tool.display().to_string();
    let config = config();
    let inner = LoopbackWrapper::default();
    let complete = read(
        &scoped(&inner, &tree, &config, &format!("{tool} --x")),
        &tool,
    )
    .await;
    let incomplete = read(
        &scoped(
            &inner,
            &tree,
            &config,
            &format!("$CMD --version; {tool} --x"),
        ),
        &tool,
    )
    .await;
    assert_eq!(complete, incomplete);
    let guard = scoped(&inner, &tree, &config, "$CMD --version; $T --x");
    assert!(read(&guard, &tool).await.is_err());
}

/// Never wider than a complete command: what the walker refuses to record
/// for a complete command (a run after a function that may shadow the
/// program) is refused here too, in both forms. Round 3 (review #15745): an
/// absolute file in a loop or branch body is one a complete command may
/// run, and is shown there; this route reads only complete facts, so the
/// incomplete form still refuses it.
#[tokio::test]
async fn what_a_complete_command_refuses_is_refused_here_too() {
    let tree = Tree::new();
    let config = config();
    let inner = LoopbackWrapper::default();
    let script = tree.script();
    for (rest, complete_shows) in [
        (format!("if true; then {script}; fi"), true),
        (format!("for i in 1; do bash {script}; done"), true),
        (format!("bash() {{ :; }}; bash {script}"), false),
    ] {
        let guard = scoped(&inner, &tree, &config, &rest);
        assert_eq!(granted(&guard, &script), complete_shows, "{rest}");
        let command = format!("$CMD --version; {rest}");
        let guard = scoped(&inner, &tree, &config, &command);
        assert!(!granted(&guard, &script), "{command}");
    }
}

/// review #23511 (review #23518, #23523): an interpreter's literal absolute
/// script operand is granted in an incomplete command, bare or through
/// runners (`setsid`, `nohup`) and behind a test guard, as reviewer's restart
/// pre-check spelled it. Before this only a shell operand or a program path
/// was, so the operand kept its 8 KiB snippet and the cut-script cap asked.
#[tokio::test]
async fn an_interpreter_script_operand_is_granted_in_an_incomplete_command() {
    let tree = Tree::new();
    let config = config();
    let inner = LoopbackWrapper::default();
    let script = tree.script();
    let mut wrong = Vec::new();
    for rest in [
        format!("python3 {script}"),
        format!("python3 {script} --dry-run"),
        format!("/usr/bin/python3 {script} 1 2"),
        format!("nohup python3 {script}"),
        format!("setsid -f nohup python3 {script} 705738 --release r1 > /dev/null 2>&1"),
        format!("[ \"$busy\" = 0 ] && setsid -f nohup python3 {script} --idle-wait 1800"),
    ] {
        for command in incomplete(&rest) {
            let guard = scoped(&inner, &tree, &config, &command);
            if !granted(&guard, &script) {
                wrong.push(command);
            }
        }
    }
    assert!(wrong.is_empty(), "not granted: {wrong:#?}");
}

/// Controls for the interpreter operand: a word the interpreter does not run
/// (`-c` code's argument, a `-m` module's argument, a data file passed to
/// the script, an `echo`ed path), a remote run and a relative operand stay
/// ungranted; a block-listed script stays unread.
#[tokio::test]
async fn an_incomplete_command_grants_no_other_interpreter_word() {
    let tree = Tree::new();
    let config = config();
    let inner = LoopbackWrapper::default();
    let script = tree.script();
    let data = tree.top.join("data.txt").display().to_string();
    let secret = tree.top.join(".ssh/run.sh").display().to_string();
    let relative = "../../scripts/x.sh".to_string();
    let mut wrong = Vec::new();
    for (rest, target) in [
        (format!("python3 -c 'print(1)' {script}"), &script),
        (format!("python3 -m mod {script}"), &script),
        (format!("python3 {script} {data}"), &data),
        (format!("echo python3 {script}"), &script),
        (format!("ssh example.test python3 {script}"), &script),
        (format!("python3 {relative}"), &relative),
        (format!("nohup python3 {relative}"), &relative),
    ] {
        for command in incomplete(&rest) {
            let guard = scoped(&inner, &tree, &config, &command);
            if granted(&guard, target) {
                wrong.push(command);
            }
        }
    }
    assert!(wrong.is_empty(), "granted: {wrong:#?}");
    for command in incomplete(&format!("python3 {secret}")) {
        let guard = scoped(&inner, &tree, &config, &command);
        let error = read(&guard, &secret).await.unwrap_err();
        assert!(!error.contains("mw-incomplete"), "{command}: {error}");
    }
}
