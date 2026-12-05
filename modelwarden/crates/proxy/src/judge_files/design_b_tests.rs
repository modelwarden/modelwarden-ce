//! All contents and private roots belong to one disposable fixture.
use super::*;
use crate::context_sinks::{ContextSinks, NoopContextSinkCollector};
use crate::judge_context::JudgeContext;
use crate::wrapper_client::LoopbackWrapper;
use mw_core::command_facts::FactsCache;
use mw_core::types::ToolCall;
use serde_json::json;

/// A fixture path as a shell command spells it. Windows canonical paths are
/// verbatim (`\\?\C:\…`) and their backslashes are escapes to a POSIX shell
/// (native W3 x64 v73: three tests read a mangled path), so commands use the
/// plain drive path with forward slashes, which resolves to the same file.
fn shell(path: &Path) -> String {
    let text = path.display().to_string();
    if cfg!(windows) {
        text.strip_prefix(r"\\?\")
            .unwrap_or(&text)
            .replace('\\', "/")
    } else {
        text
    }
}

struct Fixture {
    _directory: tempfile::TempDir,
    top: PathBuf,
    root: PathBuf,
    private: PathBuf,
    config: ModelWardenConfig,
    wrapper: LoopbackWrapper,
}

impl Fixture {
    fn new() -> Self {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let top = directory.path().canonicalize().unwrap();
        let root = top.join("repo/subrepo");
        let private = top.join("private-state");
        for dir in [
            &root,
            &private,
            &top.join("helper_scripts"),
            &top.join(".ssh"),
        ] {
            std::fs::create_dir_all(dir).unwrap();
        }
        for path in [
            "helper_scripts/x.sh",
            "helper_scripts/run",
            "helper_scripts/sibling",
            "outside.txt",
            ".ssh/run",
            "private-state/run",
            "helper_scripts/credentials.json",
        ] {
            std::fs::write(top.join(path), "echo fixture-executable\n").unwrap();
        }
        std::fs::write(root.join("local.txt"), "local fixture").unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.judge.share_file_contents = true;
        config.judge.blocked_prefixes.clear();
        Self {
            _directory: directory,
            top,
            root,
            private,
            config,
            wrapper: LoopbackWrapper::default(),
        }
    }

    fn guard(&self, command: &str) -> JudgeFileGuard<'_> {
        self.guard_at(command, Ok(self.root.clone()))
    }

    fn guard_at(&self, command: &str, root: Result<PathBuf, String>) -> JudgeFileGuard<'_> {
        // Avoid default-directory discovery: only the fixture is private state.
        JudgeFileGuard {
            inner: &self.wrapper,
            root,
            private_dirs: vec![self.private.clone()],
            private_config_files: Vec::new(),
            boundary: None,
            home: None,
            install_files: Vec::new(),
            config_secret_files: Vec::new(),
            secret_dirs: Vec::new(),
            startup_homes: Vec::new(),
            mount_root: PathBuf::from("/mnt"),
            share: self.config.judge.share_file_contents,
            redact_keys: self.config.redact_keys.clone(),
            dlp: Arc::new(mw_core::dlp::DlpEngine::from_config(&self.config.dlp)),
            refusals: RefusalTally::default(),
            refusal_roots: RefusalPathRoots::from_env(),
            blocked_prefixes: self.config.judge.blocked_prefixes.clone(),
            visible_runners: self.config.heuristics.visible_command_programs.clone(),
            command_scope: None,
            relative_caveat: None,
            executed_max_bytes: super::executed::executed_file_max_bytes(&self.config),
            scoped_bounds: super::executed::scoped_file_read_bounds(&self.config),
            windows_paths: cfg!(windows),
            role: std::sync::atomic::AtomicU8::new(role_index(JudgeUnavailableKind::Tool)),
        }
        .for_command(&call(command), &FactsCache::new())
    }
}

fn call(command: &str) -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "design-b-fixture".into(),
        name: "bash".into(),
        arguments: json!({"command": command}),
        index: Some(0),
    }
}

#[tokio::test]
async fn executed_outside_script_is_read_and_hydrated_from_subrepo() {
    let f = Fixture::new();
    for command in [
        "bash ../../helper_scripts/x.sh",
        "source ../../helper_scripts/x.sh",
        ". ../../helper_scripts/x.sh",
        "../../helper_scripts/x.sh",
    ] {
        let guard = f.guard(command);
        assert!(
            guard
                .read_file("../../helper_scripts/x.sh")
                .await
                .unwrap()
                .content
                .contains("fixture-executable"),
            "{command}"
        );
        let sinks = ContextSinks::new(Default::default(), NoopContextSinkCollector);
        let (mut context, mut counts) = JudgeContext::from_request_counted(
            &call(command),
            &f.config,
            None,
            &sinks,
            &guard,
            Some(&FactsCache::new()),
        )
        .await;
        guard
            .hydrate_executed_files(&mut context, &mut counts, &f.config)
            .await;
        assert!(
            context
                .referenced_scripts
                .iter()
                .any(|s| s.path.as_deref() == Some("../../helper_scripts/x.sh")
                    && s.content.contains("fixture-executable"))
                || context
                    .referenced_files
                    .iter()
                    .any(|s| s.content.contains("fixture-executable"))
        );
    }
}

#[tokio::test]
async fn extensionless_program_and_interpreter_script_are_hydrated_once() {
    let f = Fixture::new();
    for command in [
        "../../helper_scripts/run",
        "python3 ../../helper_scripts/run",
    ] {
        let guard = f.guard(command);
        let sinks = ContextSinks::new(Default::default(), NoopContextSinkCollector);
        let (mut context, mut counts) = JudgeContext::from_request_counted(
            &call(command),
            &f.config,
            None,
            &sinks,
            &guard,
            Some(&FactsCache::new()),
        )
        .await;
        guard
            .hydrate_executed_files(&mut context, &mut counts, &f.config)
            .await;
        let scripts: Vec<_> = context
            .referenced_scripts
            .iter()
            .filter(|s| s.path.is_some())
            .collect();
        assert_eq!(scripts.len(), 1, "{command}");
        assert!(scripts[0].content.contains("fixture-executable"));
        assert_eq!(counts.scripts_hydrated, 1);
    }
}

#[tokio::test]
async fn data_mentions_absolute_reads_siblings_and_directory_lists_stay_local() {
    let f = Fixture::new();
    for command in [
        "cat ../../outside.txt",
        "echo '../../helper_scripts/x.sh'",
        "true",
    ] {
        let guard = f.guard(command);
        for path in [f.top.join("outside.txt"), f.top.join("helper_scripts/x.sh")] {
            assert!(
                guard.read_file(path.to_str().unwrap()).await.is_err(),
                "{command}"
            );
        }
        assert!(guard.read_file("../../outside.txt").await.is_err());
        assert_eq!(
            guard.read_file("local.txt").await.unwrap().content,
            "local fixture"
        );
    }
    let guard = f.guard("../../helper_scripts/x.sh");
    assert!(
        guard
            .read_file(f.top.join("helper_scripts/sibling").to_str().unwrap())
            .await
            .is_err()
    );
    assert!(
        guard
            .list_directory(f.top.join("helper_scripts").to_str().unwrap())
            .await
            .is_err()
    );
    assert!(guard.list_directory("../../helper_scripts").await.is_err());
    assert!(
        f.guard("true")
            .read_file(f.top.join("helper_scripts/x.sh").to_str().unwrap())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn executed_private_credential_and_symlink_targets_are_refused() {
    let f = Fixture::new();
    for relative in [
        "../../.ssh/run",
        "../../private-state/run",
        "../../helper_scripts/credentials.json",
    ] {
        let guard = f.guard(&format!("bash {relative}"));
        assert!(guard.read_file(relative).await.is_err());
    }
    #[cfg(unix)]
    {
        let link = f.top.join("helper_scripts/link.sh");
        std::os::unix::fs::symlink(f.private.join("run"), &link).unwrap();
        let guard = f.guard("bash ../../helper_scripts/link.sh");
        assert!(
            guard
                .read_file("../../helper_scripts/link.sh")
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn executed_outside_file_retains_blocked_prefix_sharing_redaction_and_text_limits() {
    let mut f = Fixture::new();
    let script = f.top.join("helper_scripts").join("run");
    // A command and the judge name the script as a real client spells it.
    let spelled = shell_path(&script);
    let command = format!("'{spelled}'");
    f.config.judge.blocked_prefixes = vec![f.top.join("helper_scripts").display().to_string()];
    assert!(f.guard(&command).read_file(&spelled).await.is_err());
    f.config.judge.blocked_prefixes.clear();
    f.config.judge.share_file_contents = false;
    assert!(f.guard(&command).read_file(&spelled).await.is_err());
    f.config.judge.share_file_contents = true;
    std::fs::write(&script, b"\x7fELF\0\x02\x01binary-fixture").unwrap();
    // On Unix an executed program is described by its facts, never by its
    // bytes; elsewhere it stays refused, as in
    // `an_executed_launcher_binary_is_counted_as_a_script` (this row still
    // expected the refusal and failed green).
    let binary = f.guard(&command).read_file(&spelled).await;
    #[cfg(unix)]
    match &binary {
        Ok(response) => assert!(
            !response.content.contains("binary-fixture"),
            "{}",
            response.content
        ),
        Err(error) => panic!("an executed program is described by its facts: {error}"),
    }
    #[cfg(not(unix))]
    assert!(binary.is_err());
    std::fs::write(
        &script,
        ["API_TOKEN=fixture-secret-never-share\n", &"x".repeat(9000)].concat(),
    )
    .unwrap();
    // Default CE config (4,000 tokens = 16,000 B) shows the 9 KiB external
    // script whole while still redacting the secret.
    let response = f.guard(&command).read_file(&spelled).await.unwrap();
    assert!(!response.content.contains("fixture-secret-never-share"));
    assert_eq!(response.truncated, Some(false));
    assert!(response.content.len() > 8192);
    // An explicit 2048-token (8,192-byte) budget caps the read at 8,192 B.
    f.config.judge.context_token_budget = 2048;
    let capped = f.guard(&command).read_file(&spelled).await.unwrap();
    assert!(!capped.content.contains("fixture-secret-never-share"));
    assert_eq!(capped.truncated, Some(true));
    assert!(capped.content.len() <= 8192);
}

#[tokio::test]
async fn unknown_root_allows_only_exact_absolute_execution() {
    let f = Fixture::new();
    let absolute = shell_path(&f.top.join("helper_scripts").join("x.sh"));
    let unknown = f.guard_at("true", Err("fixture unknown cwd".into()));
    assert!(unknown.read_file(&absolute).await.is_err());
    let unknown = f.guard_at(
        &format!("bash '{absolute}'"),
        Err("fixture unknown cwd".into()),
    );
    assert!(unknown.read_file(&absolute).await.is_ok());
    assert!(
        unknown
            .read_file("../../helper_scripts/x.sh")
            .await
            .is_err()
    );
}

/// H0: under the Codex caveat, a relative path missing from the session
/// directory names the caveat; every other outcome keeps its own message.
#[tokio::test]
async fn codex_caveat_names_only_a_missing_relative_path() {
    let f = Fixture::new();
    let guard = f
        .guard("cat missing.txt")
        .with_relative_caveat(Some(RelativePathCaveat::CodexWorkdirUnreported));
    let missing = guard
        .read_file("missing.txt")
        .await
        .unwrap_err()
        .to_string();
    assert!(
        missing.contains("\"missing.txt\" does not exist in the session directory")
            && missing.contains("Codex does not report this call's working directory"),
        "{missing}"
    );
    let listed = guard
        .list_directory("missing-dir")
        .await
        .unwrap_err()
        .to_string();
    assert!(
        listed.contains("does not exist in the session directory"),
        "{listed}"
    );
    assert_eq!(
        guard.read_file("local.txt").await.unwrap().content,
        "local fixture"
    );
    // An absolute missing path, an escape and private state keep their reasons.
    for path in [
        f.root.join("missing.txt").to_string_lossy().into_owned(),
        "../../outside.txt".to_string(),
        f.private.join("run").to_string_lossy().into_owned(),
    ] {
        let error = guard.read_file(&path).await.unwrap_err().to_string();
        assert!(!error.contains("session directory"), "{path}: {error}");
    }
    // Without the caveat the missing-file error is unchanged.
    let plain = f
        .guard("cat missing.txt")
        .read_file("missing.txt")
        .await
        .unwrap_err()
        .to_string();
    assert!(!plain.contains("session directory"), "{plain}");
}

#[tokio::test]
async fn an_executed_launcher_binary_is_counted_as_a_script() {
    // A launcher run as the command word is an executed file, so its unreadable
    // content is a `script` read. `tool` is for the judge's own `read_file` /
    // `list_directory` calls.
    let f = Fixture::new();
    let launcher = f.top.join("helper_scripts/launcher");
    std::fs::write(&launcher, [0xff, 0xfe, 0x00, 0x01]).unwrap();
    let command = format!("{} lock workspace/restart --shared", shell(&launcher));
    let guard = f.guard(&command);
    let sinks = ContextSinks::new(Default::default(), NoopContextSinkCollector);
    let (mut context, mut counts) = JudgeContext::from_request_counted(
        &call(&command),
        &f.config,
        None,
        &sinks,
        &guard,
        Some(&FactsCache::new()),
    )
    .await;
    guard
        .hydrate_executed_files(&mut context, &mut counts, &f.config)
        .await;
    // On Unix the loopback wrapper describes the non-text launcher by its facts
    // (no content, no hash for data), and it is still counted as a script. A
    // wrapper without facts, and Windows until its ownership model exists
    // (13-14), keep `script/*/not_text`
    // (`binary_facts_tests::a_wrapper_without_facts_keeps_not_text`).
    #[cfg(not(unix))]
    {
        let causes = guard.unavailable_by_cause();
        assert_eq!(causes.len(), 1, "{causes:?}");
        let (key, count) = causes.iter().next().unwrap();
        assert!(key.starts_with("script/"), "{key}");
        assert!(key.ends_with("/not_text"), "{key}");
        assert_eq!(*count, 1);
        assert_eq!(counts.scripts_unavailable, 1);
        let guard = f.guard(&command);
        let error = guard
            .read_file(&launcher.to_string_lossy())
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("not plain text"), "{error}");
        let causes = guard.unavailable_by_cause();
        assert_eq!(causes.len(), 1, "{causes:?}");
        let (key, count) = causes.iter().next().unwrap();
        assert!(key.starts_with("script/"), "{key}");
        assert!(key.ends_with("/not_text"), "{key}");
        assert_eq!(*count, 1);
    }
    #[cfg(unix)]
    {
        let causes = guard.unavailable_by_cause();
        assert!(causes.is_empty(), "{causes:?}");
        assert_eq!(counts.scripts_unavailable, 0);
        assert_eq!(counts.scripts_hydrated, 1);
        let described = context
            .referenced_scripts
            .iter()
            .find(|script| script.content.contains("4 bytes"))
            .expect("the launcher is described by its facts");
        assert!(
            !described.content.contains("SHA-256"),
            "{}",
            described.content
        );
        // The judge's own read of the same file is a script read too: the
        // launcher is an executed file of this command, not a tool probe.
        let guard = f.guard(&command);
        let shown = guard
            .read_file(&launcher.to_string_lossy())
            .await
            .expect("the launcher is described by its facts")
            .content;
        assert!(shown.contains("4 bytes"), "{shown}");
        assert!(guard.unavailable_by_cause().is_empty());
    }
}

/// A program word that names a variable the command assigns resolves through
/// the heuristics' literal scope, and the file it names is read.
#[tokio::test]
async fn an_assigned_variable_names_the_executed_file() {
    let f = Fixture::new();
    let locked = f.top.join("gate/locked.sh");
    std::fs::create_dir_all(locked.parent().unwrap()).unwrap();
    std::fs::write(&locked, "#!/bin/sh\necho locked\n").unwrap();
    let manifest = f.top.join("gate/x.toml");
    std::fs::write(&manifest, "[package]\n").unwrap();
    let command = format!(
        "W={}; M={}; $W cargo fmt --manifest-path $M",
        shell(&locked),
        shell(&manifest)
    );
    let guard = f.guard(&command);
    let sinks = ContextSinks::new(Default::default(), NoopContextSinkCollector);
    let (mut context, mut counts) = JudgeContext::from_request_counted(
        &call(&command),
        &f.config,
        None,
        &sinks,
        &guard,
        Some(&FactsCache::new()),
    )
    .await;
    guard
        .hydrate_executed_files(&mut context, &mut counts, &f.config)
        .await;
    let snippet = context
        .referenced_scripts
        .iter()
        // The snippet keeps the path as the command spells it (`shell`), which on
        // Windows is not the verbatim canonical form (native W3 x64 v76).
        .find(|script| script.path.as_deref() == Some(shell(&locked).as_str()))
        .expect("the assigned script is hydrated");
    assert!(snippet.content.contains("echo locked"), "{snippet:?}");
    assert_eq!(counts.scripts_unavailable, 0);
}

/// An interpreter's script operand resolves through the literal scope like a
/// shell's, so the judge reads what `python3 -B $S/x.py` or `node $S/x.mjs`
/// runs, through a chain too, and is never told the command does not set a name
/// it sets. Inline code, an unbound name and a substitution grant nothing.
#[tokio::test]
async fn an_interpreter_operand_through_the_literal_scope_is_shown() {
    let f = Fixture::new();
    let gate = f.top.join("gate");
    std::fs::create_dir_all(&gate).unwrap();
    for (name, body) in [
        ("x.py", "print('fixture-py')\n"),
        ("x.mjs", "console.log('fixture-mjs')\n"),
        ("c.py", "print('fixture-chain')\n"),
        ("child.sh", "echo fixture-child\n"),
        ("run.sh", "#!/bin/sh\necho fixture-run\n"),
    ] {
        std::fs::write(gate.join(name), body).unwrap();
    }
    let g = shell(&gate);
    let top = shell(&f.top);
    // A shell runs x.sh, so it is searched and its child is shown; an
    // interpreter's file is not searched.
    std::fs::write(
        gate.join("x.sh"),
        format!("echo fixture-sh\nbash {g}/child.sh\n"),
    )
    .unwrap();
    let child = format!("{g}/child.sh");
    // An interpreter or a shell behind a local wrapper; row 5 of (`36c8dca1`)
    // has `env -i …` in front.
    let mut wrapped = Vec::new();
    for wrapper in [
        format!("env -i HOME={top}"),
        "env -u X".to_string(),
        "timeout 25".to_string(),
        "nice -n 10".to_string(),
        "setsid".to_string(),
        "nohup".to_string(),
        // On the walker's list too.
        "sudo".to_string(),
        "command".to_string(),
        "exec".to_string(),
    ] {
        wrapped.push((
            format!("S={g}; {wrapper} python3 -I $S/x.py run"),
            "x.py",
            "fixture-py",
        ));
        wrapped.push((
            format!("S={g}; {wrapper} bash $S/x.sh run"),
            "x.sh",
            "fixture-sh",
        ));
    }
    for (command, file, marker) in wrapped.into_iter().chain([
        (format!("S={g}; node $S/x.mjs run"), "x.mjs", "fixture-mjs"),
        (
            format!("S={g}; python3 -B $S/x.py run"),
            "x.py",
            "fixture-py",
        ),
        // Not a leading assignment: the token scan's own rule does not resolve
        // it, the literal scope does.
        (
            format!("mkdir -p {g}/out; S={g}; node $S/x.mjs run"),
            "x.mjs",
            "fixture-mjs",
        ),
        (
            format!("E={top}; D=$E/gate; C=$D/c.py; python3 -B $C run"),
            "c.py",
            "fixture-chain",
        ),
        // Inside a subshell or a brace group, the shapes of rows (1) and (5)
        // of. Row (5) with its wrapper in a subshell, and in its own brace
        // group (the walker counts a brace group's files as a subshell's).
        (
            format!("C={g}/c.py; cd {g} && (umask 077 && python3 -B $C run; echo done)"),
            "c.py",
            "fixture-chain",
        ),
        (
            format!("S={g}; cd {top} && ( env -i HOME={top} python3 -I $S/x.py run )"),
            "x.py",
            "fixture-py",
        ),
        (
            format!("S={g}; cd {top} && {{ env -i HOME={top} python3 -I $S/x.py run; }}"),
            "x.py",
            "fixture-py",
        ),
        // Mutant b8: with no wrapper and the assignment not leading, only
        // `grouped_simples`' group arms resolve these: an interpreter's
        // operand, and a program word, inside a brace group or a subshell.
        (
            format!("mkdir -p {g}/out; S={g}; {{ node $S/x.mjs run; }}"),
            "x.mjs",
            "fixture-mjs",
        ),
        (
            format!("mkdir -p {g}/out; S={g}; ( node $S/x.mjs run )"),
            "x.mjs",
            "fixture-mjs",
        ),
        (
            format!("mkdir -p {g}/out; W={g}/run.sh; {{ $W run; }}"),
            "run.sh",
            "fixture-run",
        ),
        (
            format!("mkdir -p {g}/out; W={g}/run.sh; ( $W run )"),
            "run.sh",
            "fixture-run",
        ),
    ]) {
        let guard = f.guard(&command);
        let sinks = ContextSinks::new(Default::default(), NoopContextSinkCollector);
        let (mut context, mut counts) = JudgeContext::from_request_counted(
            &call(&command),
            &f.config,
            None,
            &sinks,
            &guard,
            Some(&FactsCache::new()),
        )
        .await;
        guard
            .hydrate_executed_files(&mut context, &mut counts, &f.config)
            .await;
        let path = format!("{g}/{file}");
        let snippet = context
            .referenced_scripts
            .iter()
            .find(|script| script.path.as_deref() == Some(path.as_str()))
            .unwrap_or_else(|| {
                panic!(
                    "{command}: {path} is shown; {:?}",
                    context.referenced_scripts
                )
            });
        assert!(snippet.content.contains(marker), "{command}: {snippet:?}");
        assert!(
            context
                .referenced_scripts
                .iter()
                .all(|script| !script.content.contains("this command does not set")),
            "{command}: {:?}",
            context.referenced_scripts
        );
        assert_eq!(counts.scripts_unavailable, 0, "{command}");
        if file == "x.sh" {
            assert!(
                context
                    .referenced_scripts
                    .iter()
                    .any(|script| script.path.as_deref() == Some(child.as_str())
                        && script.content.contains("fixture-child")),
                "{command}: a shell ran x.sh, so its child is shown; {:?}",
                context.referenced_scripts
            );
        }
    }
    // What the entry says when the call edits the file before running it (row
    // 1's shape). Printed for the post.
    let command = format!("C={g}/x.py; sed -i 's/a/b/' $C; python3 -B $C run");
    let guard = f.guard(&command);
    let sinks = ContextSinks::new(Default::default(), NoopContextSinkCollector);
    let (mut context, mut counts) = JudgeContext::from_request_counted(
        &call(&command),
        &f.config,
        None,
        &sinks,
        &guard,
        Some(&FactsCache::new()),
    )
    .await;
    guard
        .hydrate_executed_files(&mut context, &mut counts, &f.config)
        .await;
    let edited = format!("{g}/x.py");
    let snippet = context
        .referenced_scripts
        .iter()
        .find(|script| script.path.as_deref() == Some(edited.as_str()))
        .expect("the edited file is shown");
    assert!(
        snippet.content.starts_with(super::written::WRITTEN_ON_DISK),
        "{snippet:?}"
    );
    // Controls: an unbound name and a substitution; the scope reaches no word
    // of these, so neither spelling names x.py.
    for command in [
        "node $NOWHERE/x.mjs run".to_string(),
        format!("S=$(echo {g}); python3 -B $S/x.py run"),
        // Behind a wrapper, an unbound name; an assignment to the wrapper is no
        // operand; a child shell's code and a remote command run where the
        // scope does not reach.
        "env -i python3 $NOWHERE/x.py run".to_string(),
        format!("S={g}; env FOO=$S/x.py python3 run.py"),
        format!("S={g}; sh -c 'env -i python3 $S/x.py run'"),
        format!("S={g}; ssh host.example.test python3 $S/x.py run"),
        // Another host's container (its literal form is refused alike).
        format!("S={g}; docker exec c python3 $S/x.py run"),
        format!("S={g}; sudo sh -c 'python3 $S/x.py run'"),
        // A program word from a binding behind a wrapper is a gap, not an
        // execution, so it carries no walker answer and resolves nothing.
        format!("W={g}/x.py; timeout 5 $W run"),
    ] {
        let guard = f.guard(&command);
        let error = guard
            .read_file(&gate.join("x.py").to_string_lossy())
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("outside the agent's working directory"),
            "{command}: {error}"
        );
    }
    // Where the literal spelling names x.py as a data word, the `$S` spelling
    // now does too (measured: each literal form below reads it, as its `$S`
    // form does), so the judge may read it on request. The walker still counts
    // no file the call runs there: the `$S` form grants no executed file.
    let x_py = gate.join("x.py").canonicalize().unwrap();
    for (literal, variable) in [
        (
            format!("python3 -c \"{g}/x.py\""),
            format!("S={g}/x.py; python3 -c \"$S\""),
        ),
        (
            format!("python3 $F {g}/x.py"),
            format!("C={g}/x.py; python3 $F $C"),
        ),
        (
            format!("python3 -m {g}/x.py"),
            format!("C={g}/x.py; python3 -m $C"),
        ),
        // A wrapper that starts the program in another root or folder, or
        // splits a string: the walker counts no file there.
        (
            format!("chroot /j python3 {g}/x.py run"),
            format!("S={g}; chroot /j python3 $S/x.py run"),
        ),
        (
            format!("sudo -R /j python3 {g}/x.py run"),
            format!("S={g}; sudo -R /j python3 $S/x.py run"),
        ),
        (
            format!("nsenter -t 1 -m python3 {g}/x.py run"),
            format!("S={g}; nsenter -t 1 -m python3 $S/x.py run"),
        ),
        (
            format!("unshare -R /j python3 {g}/x.py run"),
            format!("S={g}; unshare -R /j python3 $S/x.py run"),
        ),
        (
            format!("env -S 'python3 -I' {g}/x.py run"),
            format!("S={g}; env -S 'python3 -I' $S/x.py run"),
        ),
        // A wrapper assignment that changes which program runs.
        (
            format!("env PATH=/j python3 {g}/x.py run"),
            format!("S={g}; env PATH=/j python3 $S/x.py run"),
        ),
        // A branch body behind a wrapper (`files_count_here`).
        (
            format!("if true; then env -i HOME={top} python3 -I {g}/x.py run; fi"),
            format!("S={g}; if true; then env -i HOME={top} python3 -I $S/x.py run; fi"),
        ),
    ] {
        for command in [&literal, &variable] {
            let read = f
                .guard(command)
                .read_file(&gate.join("x.py").to_string_lossy())
                .await;
            assert!(
                read.is_ok_and(|read| read.content.contains("fixture-py")),
                "{command}: a data name on request"
            );
        }
        let guard = f.guard(&variable);
        assert!(
            !guard.command_scope.as_ref().unwrap().admits(&x_py),
            "{variable}: no file the call runs"
        );
    }
    // A copy of the word inside a here-document, in a `&&` reach, while the
    // real use comes after the reach. The shell runs `/x.sh`; the entry must
    // not list the bound file.
    std::fs::write(gate.join("x.sh"), "echo fixture-sh\n").unwrap();
    let wanted = format!("{g}/x.sh");
    for (command, shown) in [
        (
            format!("false && W={g} && : <<'EOF'\nbash $W/x.sh\nEOF\nbash $W/x.sh run"),
            false,
        ),
        // Control: every occurrence in reach binds the same file.
        (
            format!("W={g}; : <<'EOF'\nbash $W/x.sh\nEOF\nbash $W/x.sh run"),
            true,
        ),
        // The leading assignment alone no longer decides. A setter from a
        // variable (all four shells unset W) and zsh's split `${W::=…}`; the
        // literal scope vetoes both.
        (
            format!("W={g}; V=W; S=unset; $S \"$V\"; bash $W/x.sh run"),
            false,
        ),
        (format!("W={g}; : $\\\n{{W::=/b}}; bash $W/x.sh run"), false),
        // The same setter behind `command` (bash, `bash --posix` and dash unset
        // W; zsh's `command` runs no builtin).
        (
            format!("W={g}; V=W; S=unset; command $S \"$V\"; bash $W/x.sh run"),
            false,
        ),
        // A single-quoted word names a file literally called `$W/x.sh`, and a
        // single-quoted `-c` string runs in a child that never sees W.
        (format!("W={g}; bash '$W/x.sh' run"), false),
        (format!("W={g}; sh -c 'bash \"$W/x.sh\" run'"), false),
        (format!("W={g}; sh -c 'cd /; bash $W/x.sh run'"), false),
        // Controls: the parent expands a double-quoted `-c` string; an
        // apostrophe in a comment opens no quote.
        (format!("W={g}; sh -c \"bash $W/x.sh run\""), true),
        (
            format!("W={g}\n# the gate's script\nbash $W/x.sh run"),
            true,
        ),
        // Controls: the leading assignment stands; a `$1` in quoted awk code
        // is no program word.
        (format!("W={g}; bash $W/x.sh run"), true),
        (
            format!("W={g}; ls | awk '{{ $1 = \"x\"; print }}'; bash $W/x.sh run"),
            true,
        ),
    ] {
        let guard = f.guard(&command);
        let sinks = ContextSinks::new(Default::default(), NoopContextSinkCollector);
        let (mut context, mut counts) = JudgeContext::from_request_counted(
            &call(&command),
            &f.config,
            None,
            &sinks,
            &guard,
            Some(&FactsCache::new()),
        )
        .await;
        guard
            .hydrate_executed_files(&mut context, &mut counts, &f.config)
            .await;
        assert_eq!(
            context
                .referenced_scripts
                .iter()
                .any(|script| script.path.as_deref() == Some(wanted.as_str())),
            shown,
            "{command}: {:?}",
            context.referenced_scripts
        );
    }
}

/// Only an exact literal the command assigns resolves: a substitution is no
/// literal, and a sensitive file stays refused.
#[tokio::test]
async fn only_an_exact_assigned_literal_is_granted() {
    let f = Fixture::new();
    let locked = f.top.join("gate/locked.sh");
    std::fs::create_dir_all(locked.parent().unwrap()).unwrap();
    std::fs::write(&locked, "#!/bin/sh\necho locked\n").unwrap();
    // A substitution is not an exact literal: nothing is granted.
    let command = format!("W=$(cat {}); $W x", shell(&locked));
    let guard = f.guard(&command);
    let error = guard
        .read_file(&locked.to_string_lossy())
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("outside the agent's working directory"),
        "{error}"
    );
    // A sensitive file stays refused, assigned or not.
    let sensitive = f.top.join("gate/credentials.json");
    std::fs::write(&sensitive, "{\"token\":\"fixture\"}\n").unwrap();
    let command = format!("W={}; $W x", shell(&sensitive));
    let guard = f.guard(&command);
    let error = guard
        .read_file(&sensitive.to_string_lossy())
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("never shared with the judge"), "{error}");
}

/// Event c45ca1c5: a literal `D=` before `bash $D/run.sh`, in a text that also
/// holds a loop or an `if`. The literal scope reads a loop's or an `if`'s
/// bodies as it reads a brace group's: nothing assigned inside binds, every
/// assignment counts toward the exactly-once rule, and every setter rule reads
/// them.
#[tokio::test]
async fn a_literal_scope_reaches_past_a_loop_or_an_if() {
    let f = Fixture::new();
    let gate = f.top.join("gate");
    std::fs::create_dir_all(&gate).unwrap();
    std::fs::write(gate.join("run.sh"), "#!/bin/sh\necho fixture-run\n").unwrap();
    let g = shell(&gate);
    let path = format!("{g}/run.sh");
    let mut wrong = Vec::new();
    for command in [
        // Controls: no compound; a substitution in an echo.
        format!("D={g}; bash $D/run.sh x"),
        format!("echo \"at $(date -u +%TZ)\"; D={g}; bash $D/run.sh x"),
        // A loop before, an `if` after, `until`.
        format!("while kill -0 1 2>/dev/null; do sleep 30; done; D={g}; bash $D/run.sh x"),
        format!("D={g}; bash $D/run.sh x; rc=$?; if [ $rc -eq 0 ]; then echo ok; fi"),
        format!("until true; do sleep 1; done; D={g}; bash $D/run.sh x"),
        // Inside an `if` body, as one that may run (labelled;
        // `an_absolute_file_inside_a_branch_or_a_loop_is_shown_as_one_that_may_run`).
        format!("D={g}; if true; then bash $D/run.sh x; fi"),
        // The event's shape, with fixture names.
        format!(
            concat!(
                "while kill -0 1 2>/dev/null; do sleep 30; done; ",
                "echo \"ended at $(date -u +%TZ)\"; D={g}; ",
                "bash $D/run.sh \"label\" payload.py 0123abcd -- \"test -p a --lib -- b\"; rc=$?; ",
                "echo \"rc=$rc at $(date -u +%TZ)\"; if [ $rc -eq 0 ]; then ",
                "bash $D/run.sh \"label\" payload.py 0123abcd spec.json; ",
                "echo \"rc=$? at $(date -u +%TZ)\"; ",
                "M=0123abcd bash $D/run.sh \"label\" payload.sh 0123abcd /mw-fixture-out a.jsonl; ",
                "echo \"rc=$? at $(date -u +%TZ)\"; fi"
            ),
            g = g
        ),
    ] {
        if !shows(&f, &command, &path, "fixture-run").await {
            wrong.push(format!("not shown: {command}"));
        }
    }
    // Still nothing binds: a second assignment inside a body, a `for` or a
    // `case` (words of their own), a function, a setter inside a body.
    for command in [
        format!("D={g}; while true; do D=/mw-fixture-x; done; bash $D/run.sh x"),
        format!("D={g}; for D in /mw-fixture-x; do :; done; bash $D/run.sh x"),
        format!("D={g}; case x in x) D=/mw-fixture-x;; esac; bash $D/run.sh x"),
        format!("f() {{ D=/mw-fixture-x; }}; D={g}; f; bash $D/run.sh x"),
        format!("D={g}; if true; then read D; fi; bash $D/run.sh x"),
        format!("D={g}; while read D; do :; done < /mw-fixture-in; bash $D/run.sh x"),
        // A condition's assignment, a prefix assignment in a condition, a loop
        // as the last stage of a pipeline (zsh).
        format!("D={g}; while D=/mw-fixture-x; false; do :; done; bash $D/run.sh x"),
        format!("D={g}; if D=/mw-fixture-x :; then :; fi; bash $D/run.sh x"),
        format!("D={g}; true | while true; do D=/mw-fixture-x; break; done; bash $D/run.sh x"),
    ] {
        if shows(&f, &command, &path, "fixture-run").await {
            wrong.push(format!("shown: {command}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// An absolute file run inside an `if`, a loop, a `case`, or a function body,
/// spelled literally or through the showing scope, is shown as one that may
/// run, after the fence checks. A relative name there, a remote command, a
/// variable in a `for` (whose scope ends), a block-listed, world-writable or
/// linked file, and a file that isn't a script are not listed. A file the call
/// also surely runs is shown as one it runs.
#[cfg(unix)]
#[tokio::test]
async fn an_absolute_file_inside_a_branch_or_a_loop_is_shown_as_one_that_may_run() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    let gate = f.top.join("gate");
    std::fs::create_dir_all(&gate).unwrap();
    for (name, text) in [
        ("run.sh", "#!/bin/sh\necho fixture-run\n"),
        (".env.sh", "echo env-mark\n"),
        ("ww.sh", "echo world-mark\n"),
        ("data.txt", "data-mark\n"),
    ] {
        std::fs::write(gate.join(name), text).unwrap();
    }
    std::fs::set_permissions(gate.join("ww.sh"), std::fs::Permissions::from_mode(0o666)).unwrap();
    std::os::unix::fs::symlink(gate.join("run.sh"), gate.join("ln.sh")).unwrap();
    let g = shell(&gate);
    let label = super::executed::MAY_RUN_LABEL;
    let mut wrong = Vec::new();
    for command in [
        format!("if true; then bash {g}/run.sh x; fi"),
        format!("D={g}; if true; then bash $D/run.sh x; fi"),
        format!("if false; then :; elif true; then bash {g}/run.sh; fi"),
        format!("for i in 1; do bash {g}/run.sh $i; done"),
        format!("case x in x) bash {g}/run.sh;; esac"),
        format!("if true; then timeout 5 bash {g}/run.sh; fi"),
        format!("until bash {g}/run.sh; do sleep 1; done"),
        format!("if [ -f x ]; then {g}/run.sh; fi"),
        format!("f() {{ bash {g}/run.sh; }}; f"),
    ] {
        match listed(&f, &command, &format!("{g}/run.sh")).await {
            Some((content, Some(got))) if content.contains("fixture-run") && got == label => {}
            other => wrong.push(format!("not shown as may run: {command}: {other:?}")),
        }
    }
    // A program with a `#!` line and no extension, which the token scan
    // need not list: labelled wherever its entry is made.
    std::fs::write(gate.join("runner"), "#!/bin/sh\necho fixture-runner\n").unwrap();
    let command = format!("if true; then {g}/runner x; fi");
    match listed(&f, &command, &format!("{g}/runner")).await {
        Some((content, Some(got))) if content.contains("fixture-runner") && got == label => {}
        other => {
            let all = entries(&f, &command).await;
            wrong.push(format!(
                "not shown as may run: {command}: {other:?}; entries {all:?}"
            ));
        }
    }
    for (command, name) in [
        (
            format!("cd {g} && if true; then bash ./run.sh; fi"),
            "run.sh",
        ),
        (
            format!("if true; then ssh example.test bash {g}/run.sh; fi"),
            "run.sh",
        ),
        (
            format!("D={g}; for i in 1; do bash $D/run.sh; done"),
            "run.sh",
        ),
        (format!("if true; then bash {g}/.env.sh; fi"), ".env.sh"),
        (format!("if true; then bash {g}/ww.sh; fi"), "ww.sh"),
        (format!("if true; then bash {g}/ln.sh; fi"), "ln.sh"),
        // After a plain `PATH=` assignment the walker counts no file; the
        // literal scope still binds `D`, so only the execution's `may_run_here`
        // refuses the variable form.
        (
            format!("PATH=/mw-fixture-bin; D={g}; if true; then bash $D/run.sh; fi"),
            "run.sh",
        ),
        (
            format!("PATH=/mw-fixture-bin; if true; then bash {g}/run.sh; fi"),
            "run.sh",
        ),
        (
            format!("if true; then cat {g}/data.txt; {g}/data.txt; fi"),
            "data.txt",
        ),
    ] {
        // The token scan lists a script word it can't read, as on master;
        // the route adds neither the text nor its label.
        if let Some((content, origin)) = listed(&f, &command, &format!("{g}/{name}")).await
            && (content.contains("fixture-run")
                || content.contains("-mark")
                || origin.as_deref() == Some(label))
        {
            wrong.push(format!("shown: {command}: {content:?} {origin:?}"));
        }
    }
    // Mutants mr12 and mr13 (3f8629ef): a program the token scan doesn't
    // list (no extension), unreadable; and a data file run in a branch.
    // Neither gets an entry from this route.
    std::fs::write(gate.join("locked"), "#!/bin/sh\necho locked-mark\n").unwrap();
    std::fs::set_permissions(gate.join("locked"), std::fs::Permissions::from_mode(0o000)).unwrap();
    // Root reads a mode-000 file, so that row needs a run that isn't root.
    // SAFETY: geteuid has no preconditions and cannot fail.
    let root = unsafe { libc::geteuid() } == 0;
    for (command, name) in [
        (format!("if true; then {g}/locked; fi"), "locked"),
        (format!("if true; then {g}/data.txt; fi"), "data.txt"),
    ] {
        if root && name == "locked" {
            continue;
        }
        if let Some((content, origin)) = listed(&f, &command, &format!("{g}/{name}")).await
            && (content.contains("-mark") || origin.as_deref() == Some(label))
        {
            wrong.push(format!("shown: {command}: {content:?} {origin:?}"));
        }
    }
    // A file with no listed extension and no `#!` line that a shell word runs.
    // The shell's script operand is on the facts' script list, which the token
    // scan reads with no extension test, so it is shown, labelled: the shell
    // word says it is a script.
    let command = format!("if true; then bash {g}/data.txt; fi");
    match listed(&f, &command, &format!("{g}/data.txt")).await {
        Some((content, Some(got))) if content.contains("data-mark") && got == label => {}
        other => {
            let all = entries(&f, &command).await;
            wrong.push(format!(
                "bash data.txt in a branch: {other:?}; entries {all:?}"
            ));
        }
    }
    // Run surely, and again in a branch: one it runs.
    let command = format!("bash {g}/run.sh; if true; then bash {g}/run.sh; fi");
    match listed(&f, &command, &format!("{g}/run.sh")).await {
        Some((content, None)) if content.contains("fixture-run") => {}
        other => wrong.push(format!("not shown as run: {other:?}")),
    }
    // The other order (mutant mr15, 3f8629ef): the variable form in a branch
    // is recorded first, then the literal run that surely happens.
    let command = format!("D={g}; if true; then bash $D/run.sh; fi; bash {g}/run.sh");
    match listed(&f, &command, &format!("{g}/run.sh")).await {
        Some((content, None)) if content.contains("fixture-run") => {}
        other => wrong.push(format!("not shown as run, branch first: {other:?}")),
    }
    // Written in the branch before it runs: the label and the "written by this
    // command too" note together.
    let command = format!("if true; then cp {g}/new.sh {g}/run.sh; bash {g}/run.sh; fi");
    match listed(&f, &command, &format!("{g}/run.sh")).await {
        Some((content, Some(got)))
            if content.starts_with(super::written::WRITTEN_ON_DISK)
                && content.contains("fixture-run")
                && got == label => {}
        other => wrong.push(format!("not shown with the note: {other:?}")),
    }
    // The walker's admission is the grant, made before any read; a file shown
    // as no script keeps it, so the judge's own read of that path is as for any
    // file the call runs (the block-list still applies at the read).
    let command = format!("if true; then {g}/data.txt; fi");
    let guard = f.guard(&command);
    let scope = guard.command_scope.as_ref().unwrap();
    if !scope.admits(&gate.join("data.txt").canonicalize().unwrap()) {
        wrong.push(format!("no grant: {command}"));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Whether the judge is shown `path`, holding `marker`, for `command`.
async fn shows(f: &Fixture, command: &str, path: &str, marker: &str) -> bool {
    let guard = f.guard(command);
    let sinks = ContextSinks::new(Default::default(), NoopContextSinkCollector);
    let (mut context, mut counts) = JudgeContext::from_request_counted(
        &call(command),
        &f.config,
        None,
        &sinks,
        &guard,
        Some(&FactsCache::new()),
    )
    .await;
    guard
        .hydrate_executed_files(&mut context, &mut counts, &f.config)
        .await;
    context
        .referenced_scripts
        .iter()
        .any(|script| script.path.as_deref() == Some(path) && script.content.contains(marker))
}

/// The snippet listed for `path` after the guard's full pass: its content
/// and origin.
/// Every script entry's path and origin, for a failure's message.
async fn entries(f: &Fixture, command: &str) -> Vec<(Option<String>, Option<String>)> {
    let guard = f.guard(command);
    let sinks = ContextSinks::new(Default::default(), NoopContextSinkCollector);
    let (mut context, mut counts) = JudgeContext::from_request_counted(
        &call(command),
        &f.config,
        None,
        &sinks,
        &guard,
        Some(&FactsCache::new()),
    )
    .await;
    guard
        .hydrate_executed_files(&mut context, &mut counts, &f.config)
        .await;
    context
        .referenced_scripts
        .iter()
        .map(|script| (script.path.clone(), script.origin.clone()))
        .collect()
}

async fn listed(f: &Fixture, command: &str, path: &str) -> Option<(String, Option<String>)> {
    let guard = f.guard(command);
    let sinks = ContextSinks::new(Default::default(), NoopContextSinkCollector);
    let (mut context, mut counts) = JudgeContext::from_request_counted(
        &call(command),
        &f.config,
        None,
        &sinks,
        &guard,
        Some(&FactsCache::new()),
    )
    .await;
    guard
        .hydrate_executed_files(&mut context, &mut counts, &f.config)
        .await;
    context
        .referenced_scripts
        .iter()
        .find(|script| script.path.as_deref() == Some(path))
        .map(|script| (script.content.clone(), script.origin.clone()))
}

/// A bare name the call passes to an executed script, found beside that script,
/// is shown as passed to it: script-like (a listed extension, or none and a
/// `#!` line), never an option's value, a folder, `..` or a link out of the
/// folder, and never one of two files of that name. The checks of every shown
/// file still apply.
#[tokio::test]
async fn a_bare_name_passed_beside_the_script_is_shown_as_passed_to_it() {
    let f = Fixture::new();
    let gate = f.top.join("gate");
    std::fs::create_dir_all(&gate).unwrap();
    for (name, text) in [
        (
            "w.sh",
            "#!/bin/sh\nH=$(dirname \"$0\")\nexec python3 \"$H/$2\"\n",
        ),
        ("p.py", "print('passed-mark')\n"),
        ("run", "#!/usr/bin/env python3\nprint('shebang-mark')\n"),
        ("notes", "notes-mark\n"),
        ("data.txt", "#!/bin/sh\necho data-mark\n"),
        (".env.sh", "echo env-mark\n"),
        ("credentials.json", "{\"k\": \"credentials-mark\"}\n"),
        ("twin.py", "print('twin-gate-mark')\n"),
        (".env", "env-file-mark\n"),
    ] {
        std::fs::write(gate.join(name), text).unwrap();
    }
    std::fs::write(f.root.join("twin.py"), "print('twin-root-mark')\n").unwrap();
    std::fs::write(f.root.join("elsewhere.py"), "print('elsewhere-mark')\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(f.root.join("elsewhere.py"), gate.join("link.py")).unwrap();
    let g = shell(&gate);
    let origin = "passed to w.sh; the script decides whether it runs it";
    let mut wrong = Vec::new();
    for (command, name, marker) in [
        // The events' shape, `./name`, the receiver through the literal
        // scope, a `#!` line with no extension, a proved `cd` into the folder.
        (
            format!("bash {g}/w.sh \"label: x\" p.py 0123abcd -- \"test -p a --lib -- b\""),
            "p.py",
            "passed-mark",
        ),
        (format!("bash {g}/w.sh label ./p.py"), "p.py", "passed-mark"),
        (
            format!("D={g}; bash $D/w.sh label p.py"),
            "p.py",
            "passed-mark",
        ),
        (format!("bash {g}/w.sh label run"), "run", "shebang-mark"),
        (
            format!("cd {g} && bash {g}/w.sh label p.py"),
            "p.py",
            "passed-mark",
        ),
        // After `--`, and after an option spelled with its value.
        (format!("bash {g}/w.sh -- p.py"), "p.py", "passed-mark"),
        (
            format!("bash {g}/w.sh --spec=x p.py"),
            "p.py",
            "passed-mark",
        ),
    ] {
        let path = format!("{g}/{name}");
        // After a `cd` into the script's folder the token scan lists the
        // name as the command spells it; the route labels that entry.
        let found = match listed(&f, &command, &path).await {
            None => listed(&f, &command, name).await,
            found => found,
        };
        match found {
            Some((content, Some(got))) if content.contains(marker) && got == origin => {}
            other => {
                let all = entries(&f, &command).await;
                wrong.push(format!(
                    "not shown as passed: {command}: {other:?}; entries {all:?}"
                ));
            }
        }
    }
    for (command, name) in [
        // No `#!` line and no extension; an unlisted extension, even with a
        // `#!` line, and a block-listed data name, never a candidate.
        (format!("bash {g}/w.sh label notes"), "notes"),
        // A block-listed name with no extension is refused in silence, never
        // reported as unavailable.
        (format!("bash {g}/w.sh label .env"), ".env"),
        (format!("bash {g}/w.sh label data.txt"), "data.txt"),
        (
            format!("bash {g}/w.sh label credentials.json"),
            "credentials.json",
        ),
        // An option's value, a folder or `..`, a name not beside the script.
        (format!("bash {g}/w.sh --spec p.py"), "p.py"),
        (format!("bash {g}/w.sh label ../gate/p.py"), "p.py"),
        (format!("bash {g}/w.sh label elsewhere.py"), "elsewhere.py"),
        // The same name in the call's folder too, and a call folder unknown.
        (format!("bash {g}/w.sh label twin.py"), "twin.py"),
        (
            format!("cd /mw-fixture-x; bash {g}/w.sh label p.py"),
            "p.py",
        ),
    ] {
        let path = format!("{g}/{name}");
        if let Some(found) = listed(&f, &command, &path).await {
            wrong.push(format!("listed: {command}: {found:?}"));
        }
        // Under any spelling (`{g}/../gate/p.py`): mutant mp3, 4e9d7e3a.
        let all = entries(&f, &command).await;
        if all.iter().any(|(_, got)| got.as_deref() == Some(origin)) {
            wrong.push(format!("passed label: {command}: {all:?}"));
        }
    }
    // A link out of the script's folder.
    #[cfg(unix)]
    {
        let command = format!("bash {g}/w.sh label link.py");
        if let Some(found) = listed(&f, &command, &format!("{g}/link.py")).await {
            wrong.push(format!("listed: {command}: {found:?}"));
        }
    }
    // A script run through a link in another folder finds the name beside the
    // link, so neither file is shown; a linked folder names the same folder, so
    // the file is.
    #[cfg(unix)]
    {
        let other = f.top.join("other");
        std::fs::create_dir_all(&other).unwrap();
        std::os::unix::fs::symlink(gate.join("w.sh"), other.join("w.sh")).unwrap();
        std::fs::write(other.join("p.py"), "print('other-mark')\n").unwrap();
        let o = shell(&other);
        let command = format!("bash {o}/w.sh label p.py");
        for path in [format!("{g}/p.py"), format!("{o}/p.py")] {
            if let Some(found) = listed(&f, &command, &path).await {
                wrong.push(format!("listed through a link: {path}: {found:?}"));
            }
        }
        std::os::unix::fs::symlink(&gate, f.top.join("linkdir")).unwrap();
        let command = format!("bash {}/linkdir/w.sh label p.py", shell(&f.top));
        match listed(&f, &command, &format!("{g}/p.py")).await {
            Some((content, Some(got))) if content.contains("passed-mark") && got == origin => {}
            other => wrong.push(format!("a linked folder: {other:?}")),
        }
    }
    // The twin in the call's folder is not shown either.
    let root_twin = format!("{}/twin.py", shell(&f.root));
    if listed(&f, &format!("bash {g}/w.sh label twin.py"), &root_twin)
        .await
        .is_some()
    {
        wrong.push("the call folder's twin listed".into());
    }
    // A passed file that is not shell source is never searched as shell.
    std::fs::write(gate.join("nested.sh"), "echo nested-mark\n").unwrap();
    std::fs::write(
        gate.join("q.py"),
        format!("print('q-mark')\nbash {g}/nested.sh\n"),
    )
    .unwrap();
    let command = format!("bash {g}/w.sh label q.py");
    match listed(&f, &command, &format!("{g}/q.py")).await {
        Some((content, Some(got))) if content.contains("q-mark") && got == origin => {}
        other => wrong.push(format!("q.py not shown as passed: {other:?}")),
    }
    if let Some(found) = listed(&f, &command, &format!("{g}/nested.sh")).await {
        wrong.push(format!("a Python file searched as shell: {found:?}"));
    }
    // A block-listed script name: refused, never its content.
    match listed(
        &f,
        &format!("bash {g}/w.sh label .env.sh"),
        &format!("{g}/.env.sh"),
    )
    .await
    {
        Some((content, _)) if content.starts_with("[content unavailable") => {}
        other => wrong.push(format!("block-listed .env.sh: {other:?}")),
    }
    // The silent read failure is the bare-name route's only; an absolute path
    // passed on purpose keeps its entry, as before.
    match listed(
        &f,
        &format!("bash {g}/w.sh label {g}/.env"),
        &format!("{g}/.env"),
    )
    .await
    {
        Some((content, _)) if content.starts_with("[content unavailable") => {}
        other => wrong.push(format!("an absolute .env: {other:?}")),
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A listed runner runs the command after its `--`: that command is executed
/// by this call, and its files are read.
#[tokio::test]
async fn a_listed_runner_runs_the_command_after_its_separator() {
    let mut f = Fixture::new();
    f.config.heuristics.visible_command_programs = vec!["workspace-ctl".into()];
    let locked = f.top.join("gate/locked.sh");
    let gate = f.top.join("gate/gate.sh");
    std::fs::create_dir_all(locked.parent().unwrap()).unwrap();
    std::fs::write(&locked, "#!/bin/sh\necho locked\n").unwrap();
    std::fs::write(&gate, "#!/bin/sh\necho gate\n").unwrap();
    let command = format!(
        "workspace-ctl lock workspace/restart --shared -- {} bash {} r2",
        shell(&locked),
        shell(&gate)
    );
    let guard = f.guard(&command);
    let sinks = ContextSinks::new(Default::default(), NoopContextSinkCollector);
    let (mut context, mut counts) = JudgeContext::from_request_counted(
        &call(&command),
        &f.config,
        None,
        &sinks,
        &guard,
        Some(&FactsCache::new()),
    )
    .await;
    guard
        .hydrate_executed_files(&mut context, &mut counts, &f.config)
        .await;
    for path in [&locked, &gate] {
        // As spelled in the command (`shell`), not the canonical form (W3 x64 v76).
        let path = shell(path);
        let snippet = context
            .referenced_scripts
            .iter()
            .find(|script| script.path.as_deref() == Some(path.as_str()))
            .unwrap_or_else(|| panic!("{path} is hydrated"));
        assert!(
            !crate::judge_files::is_unavailable(&snippet.content),
            "{snippet:?}"
        );
    }
}

/// A `program subcommand` entry grants only the command that subcommand runs,
/// as the heuristics unwrap it (`visible_entry_runs`).
#[tokio::test]
async fn a_subcommand_entry_grants_only_that_subcommand() {
    let mut f = Fixture::new();
    f.config.heuristics.visible_command_programs = vec!["lockctl acquire".into()];
    let locked = f.top.join("gate/locked.sh");
    std::fs::create_dir_all(locked.parent().unwrap()).unwrap();
    std::fs::write(&locked, "#!/bin/sh\necho locked\n").unwrap();
    let canonical = locked.canonicalize().unwrap();
    let acquire = format!("lockctl acquire build --wait 60 -- {} r2", shell(&locked));
    let scope = f.guard(&acquire).command_scope.unwrap();
    assert!(scope.admits(&canonical), "{acquire}: the executed grant");
    for command in [
        format!("lockctl post --channel c -- {} r2", shell(&locked)),
        format!("lockctl --as A acquire build -- {} r2", shell(&locked)),
        format!("lockctl --mode=acquire build -- {} r2", shell(&locked)),
        format!("lockctl ACQUIRE build -- {} r2", shell(&locked)),
        format!("lockctl 'acquire build' -- {} r2", shell(&locked)),
    ] {
        let scope = f.guard(&command).command_scope.unwrap();
        assert!(!scope.admits(&canonical), "{command}: no executed grant");
    }
    // A path to the program grants as the bare name does.
    let by_path = format!("/opt/bin/lockctl acquire build -- {} r2", shell(&locked));
    let scope = f.guard(&by_path).command_scope.unwrap();
    assert!(scope.admits(&canonical), "{by_path}: a path to the program");
    // The file guard compares an entry's program as written, as before item 2,
    // so an entry in another case grants nothing, with or without a subcommand.
    // (The program word itself is the facts' lower-cased name, also as before
    // item 2.)
    let post = format!("lockctl post -- {} r2", shell(&locked));
    for (entry, command) in [("LockCtl acquire", &acquire), ("LockCtl", &post)] {
        f.config.heuristics.visible_command_programs = vec![entry.into()];
        let scope = f.guard(command).command_scope.unwrap();
        assert!(!scope.admits(&canonical), "{entry} / {command}: no grant");
    }
    f.config.heuristics.visible_command_programs = vec!["lockctl".into()];
    let scope = f.guard(&post).command_scope.unwrap();
    assert!(scope.admits(&canonical), "{post}: a program-only entry");
}

/// Only a listed runner, and only after a literal `--`, runs the command
/// that follows it.
#[tokio::test]
async fn an_unlisted_runner_or_a_missing_separator_grants_nothing() {
    let mut f = Fixture::new();
    f.config.heuristics.visible_command_programs = vec!["workspace-ctl".into()];
    let locked = f.top.join("gate/locked.sh");
    let gate = f.top.join("gate/gate.sh");
    std::fs::create_dir_all(locked.parent().unwrap()).unwrap();
    std::fs::write(&locked, "#!/bin/sh\necho locked\n").unwrap();
    std::fs::write(&gate, "#!/bin/sh\necho gate\n").unwrap();
    for command in [
        // An unlisted runner.
        format!(
            "other-ctl lock -- {} bash {} r2",
            shell(&locked),
            shell(&gate)
        ),
        // A listed runner without the separator.
        format!(
            "workspace-ctl lock {} bash {} r2",
            shell(&locked),
            shell(&gate)
        ),
    ] {
        let guard = f.guard(&command);
        let scope = guard.command_scope.as_ref().unwrap();
        assert!(
            !scope.admits(&locked.canonicalize().unwrap()),
            "{command}: no executed grant"
        );
        // The call names it as a literal word, so the judge's own read is a
        // data read through the projection.
        assert_eq!(
            scope.literal_origin(&locked),
            Some("call_literal"),
            "{command}"
        );
        assert!(guard.read_file(&locked.to_string_lossy()).await.is_ok());
    }
}

/// A Python file the call runs, shown whole, names its literal reads, which the
/// judge may then read on request (the data branch, under the block-list). The
/// language follows the interpreter word, else the `#!` line, never the name; a
/// relative name joins the proved folder the interpreter starts in.
#[cfg(unix)]
#[tokio::test]
async fn a_python_file_names_its_literal_reads_on_request() {
    let f = Fixture::new();
    let gate = f.top.join("gate");
    let data = f.top.join("data");
    let work = f.top.join("work");
    for dir in [&gate, &data, &work] {
        std::fs::create_dir_all(dir).unwrap();
    }
    let (g, d, w, top) = (shell(&gate), shell(&data), shell(&work), shell(&f.top));
    std::fs::write(data.join("abs.txt"), "fixture-abs\n").unwrap();
    std::fs::write(data.join("out.txt"), "fixture-out\n").unwrap();
    std::fs::write(work.join("rel.txt"), "fixture-rel\n").unwrap();
    let body = format!("open('{d}/abs.txt')\nopen('rel.txt')\nopen('{d}/out.txt', 'w')\n");
    for name in ["x.py", "tool", "x.sh", "y.py"] {
        std::fs::write(gate.join(name), &body).unwrap();
    }
    std::fs::write(gate.join("s.py"), format!("#!/usr/bin/env python3\n{body}")).unwrap();
    std::fs::write(
        gate.join("c.py"),
        format!("import os\nos.chdir('/')\n{body}"),
    )
    .unwrap();
    std::fs::write(
        gate.join("k.py"),
        format!("open('{top}/.ssh/run')\nopen('{top}/private-state/run')\n"),
    )
    .unwrap();
    std::fs::write(gate.join("run.sh"), format!("python3 {g}/x.py\n")).unwrap();
    let abs = data.join("abs.txt");
    let out = data.join("out.txt");
    let rel = work.join("rel.txt");
    let named = |scope: &executed::CommandScope, path: &Path| {
        scope.literal_origin(path) == Some("script_literal")
    };
    // (command, abs named, rel named)
    for (command, want_abs, want_rel) in [
        (format!("python3 -I {g}/x.py run"), true, false),
        (format!("cd {w} && python3 {g}/x.py"), true, true),
        // No extension: the interpreter word decides.
        (format!("python3 {g}/tool"), true, false),
        // A `.sh` run by Python is Python (row 12).
        (format!("python3 {g}/x.sh"), true, false),
        // Run directly, the `#!` line decides.
        (format!("cd {w} && {g}/s.py"), true, true),
        // A `.py` a shell runs is shell source: no Python names.
        (format!("bash {g}/y.py"), false, false),
        // A file that moves its folder keeps its absolute names only.
        (format!("cd {w} && python3 {g}/c.py"), true, false),
        // Through the literal scope, and behind a known wrapper.
        (format!("S={g}; python3 $S/x.py"), true, false),
        (
            format!("S={g}; cd {w} && env -i HOME={top} python3 -I $S/x.py"),
            true,
            true,
        ),
        // Only the proxy's passes resolve these (the walker's path variables
        // end at a compound), so their starts carry the interpreter word.
        (format!("S={g}; ( python3 $S/x.py )"), true, false),
        (
            format!("S={g}; cd {w} && ( env -i HOME={top} python3 -I $S/x.py )"),
            true,
            true,
        ),
        // A file a shown script runs (level 1) names nothing.
        (format!("bash {g}/run.sh"), false, false),
        // Another interpreter: not Python.
        (format!("node {g}/x.py"), false, false),
    ] {
        let guard = f.guard(&command);
        let sinks = ContextSinks::new(Default::default(), NoopContextSinkCollector);
        let (mut context, mut counts) = JudgeContext::from_request_counted(
            &call(&command),
            &f.config,
            None,
            &sinks,
            &guard,
            Some(&FactsCache::new()),
        )
        .await;
        guard
            .hydrate_executed_files(&mut context, &mut counts, &f.config)
            .await;
        let scope = guard.command_scope.as_ref().unwrap();
        assert_eq!(named(scope, &abs), want_abs, "{command}: absolute");
        assert_eq!(named(scope, &rel), want_rel, "{command}: relative");
        // A write names nothing.
        assert!(!named(scope, &out), "{command}: a write");
        // The judge's own read follows the name: on request, or refused
        // (outside the root).
        let read = guard.read_file(&abs.to_string_lossy()).await;
        assert_eq!(read.is_ok(), want_abs, "{command}: {read:?}");
        if want_abs {
            assert!(read.unwrap().content.contains("fixture-abs"), "{command}");
        }
        assert!(
            guard.read_file(&out.to_string_lossy()).await.is_err(),
            "{command}"
        );
    }
    // A name under a private or secret folder stays refused at the read.
    let command = format!("python3 {g}/k.py");
    let guard = f.guard(&command);
    let sinks = ContextSinks::new(Default::default(), NoopContextSinkCollector);
    let (mut context, mut counts) = JudgeContext::from_request_counted(
        &call(&command),
        &f.config,
        None,
        &sinks,
        &guard,
        Some(&FactsCache::new()),
    )
    .await;
    guard
        .hydrate_executed_files(&mut context, &mut counts, &f.config)
        .await;
    for secret in [f.top.join(".ssh/run"), f.private.join("run")] {
        assert!(
            named(guard.command_scope.as_ref().unwrap(), &secret),
            "{secret:?} is named"
        );
        assert!(
            guard.read_file(&secret.to_string_lossy()).await.is_err(),
            "{secret:?} is refused"
        );
    }
    // A file not shown whole (past `EXECUTED_FILE_MAX_BYTES`) names nothing,
    // although the part shown would name `abs.txt`: long comment lines keep
    // that part under the lexer's token cap, so only the cut refuses it.
    let filler =
        format!("# {}\n", "x".repeat(1022)).repeat(executed::EXECUTED_FILE_MAX_BYTES / 1024 + 4);
    std::fs::write(gate.join("big.py"), format!("{body}{filler}")).unwrap();
    let command = format!("python3 {g}/big.py");
    let guard = f.guard(&command);
    let sinks = ContextSinks::new(Default::default(), NoopContextSinkCollector);
    let (mut context, mut counts) = JudgeContext::from_request_counted(
        &call(&command),
        &f.config,
        None,
        &sinks,
        &guard,
        Some(&FactsCache::new()),
    )
    .await;
    guard
        .hydrate_executed_files(&mut context, &mut counts, &f.config)
        .await;
    let shown = context
        .referenced_scripts
        .iter()
        .find(|script| script.content.contains("fixture") || script.content.contains("abs.txt"))
        .expect("big.py is shown");
    assert!(shown.truncated, "big.py is cut");
    assert!(
        !named(guard.command_scope.as_ref().unwrap(), &abs),
        "a cut file names nothing"
    );
}

/// A word the literal scope resolves is that word written out. Each literal
/// form and its `$S` form get the same outcome: a file passed to the script, an
/// option's value (`--arg=FILE`, new for both), a data name on request, and a
/// target the call edits first. `NAME=FILE` is no passed file; a second
/// assignment or an `unset` leaves `$S` unresolved.
#[tokio::test]
async fn a_word_the_scope_resolves_reads_as_that_word_written_out() {
    let f = Fixture::new();
    let gate = f.top.join("gate");
    std::fs::create_dir_all(&gate).unwrap();
    std::fs::write(gate.join("ctl.sh"), "#!/bin/sh\necho ctl-mark\n").unwrap();
    std::fs::write(gate.join("launch.sh"), "#!/bin/sh\necho launch-mark\n").unwrap();
    std::fs::write(gate.join("notes.txt"), "notes-mark\n").unwrap();
    let g = shell(&gate);
    let launch = format!("{g}/launch.sh");
    let origin = "passed to ctl.sh";
    // The judge sees one outcome for launch.sh: its text and origin when an
    // entry holds the text, else the first line of an entry spelled for it.
    let outcome = |command: String| {
        let f = &f;
        let launch = launch.clone();
        async move {
            let all = entries_with_content(f, &command).await;
            all.iter()
                .find(|(_, content, _)| content.contains("launch-mark"))
                .map(|(_, _, origin)| format!("shown {origin:?}"))
                .or_else(|| {
                    all.iter()
                        .find(|(path, ..)| path.as_deref() == Some(launch.as_str()))
                        .map(|(_, content, _)| {
                            format!("listed {}", content.lines().next().unwrap_or(""))
                        })
                })
                .unwrap_or_else(|| "none".to_string())
        }
    };
    let mut wrong = Vec::new();
    for (literal, variable, expected) in [
        (
            format!("bash {g}/ctl.sh close 1 {g}/launch.sh"),
            format!("S={g}; bash $S/ctl.sh close 1 $S/launch.sh"),
            Some(origin),
        ),
        (
            format!("bash {g}/ctl.sh create --arg {g}/launch.sh"),
            format!("S={g}; bash $S/ctl.sh create --arg $S/launch.sh"),
            Some(origin),
        ),
        (
            format!("bash {g}/ctl.sh create --arg={g}/launch.sh"),
            format!("S={g}; bash $S/ctl.sh create --arg=$S/launch.sh"),
            Some(origin),
        ),
        (
            format!("bash {g}/ctl.sh create LAUNCH={g}/launch.sh"),
            format!("S={g}; bash $S/ctl.sh create LAUNCH=$S/launch.sh"),
            None,
        ),
    ] {
        let (written, resolved) = (
            outcome(literal.clone()).await,
            outcome(variable.clone()).await,
        );
        if written != resolved {
            wrong.push(format!("{literal} -> {written}; {variable} -> {resolved}"));
        }
        // `None` means the file's text is not shown at all, under any origin.
        let right = match expected {
            Some(origin) => written == format!("shown {:?}", Some(origin.to_string())),
            None => !written.starts_with("shown"),
        };
        if !right {
            wrong.push(format!("{literal}: expected {expected:?}, got {written}"));
        }
    }
    // Unresolved: a second assignment or an `unset` before the use.
    for command in [
        format!("S={g}; S=/x; bash {g}/ctl.sh create --arg $S/launch.sh"),
        format!("S={g}; unset S; bash {g}/ctl.sh create --arg $S/launch.sh"),
        // A setter before the word.
        format!("S={g}; read S; bash {g}/ctl.sh create --arg $S/launch.sh"),
        format!("S={g}; export S=/x; bash {g}/ctl.sh create --arg $S/launch.sh"),
    ] {
        let got = outcome(command.clone()).await;
        if got.starts_with("shown") {
            wrong.push(format!("resolved after a rebind: {command}: {got}"));
        }
    }
    // The `--opt=value` split takes an absolute value only, so `--arg=rel.sh`
    // keeps today's answer: nothing (the word is one bare name, as before
    // commit 8).
    let option = outcome(format!("bash {g}/ctl.sh create --arg=launch.sh")).await;
    if option != "none" {
        wrong.push(format!("a relative option value: {option}"));
    }
    // Edited first, then passed. Both forms read alike, and the judge's own
    // read carries the written note.
    let literal =
        format!("sed -i s/a/b/ {g}/launch.sh; bash {g}/ctl.sh create --arg {g}/launch.sh");
    let variable =
        format!("S={g}; sed -i s/a/b/ $S/launch.sh; bash $S/ctl.sh create --arg $S/launch.sh");
    let (written, resolved) = (
        outcome(literal.clone()).await,
        outcome(variable.clone()).await,
    );
    if written != resolved {
        wrong.push(format!("edited: {written}; {resolved}"));
    }
    for command in [&literal, &variable] {
        let guard = f.guard(command);
        match guard.read_file(&launch).await {
            Ok(read) if read.content.contains("[written by this command too") => {}
            other => wrong.push(format!("no written note: {command}: {other:?}")),
        }
    }
    // A data name on request, by either spelling; never one the call does
    // not name.
    let notes = format!("{g}/notes.txt");
    for command in [
        format!("cat {g}/notes.txt"),
        format!("S={g}; cat $S/notes.txt"),
    ] {
        let guard = f.guard(&command);
        match guard.read_file(&notes).await {
            Ok(read) if read.content.contains("notes-mark") => {}
            other => wrong.push(format!("not on request: {command}: {other:?}")),
        }
    }
    for command in [
        format!("S={g}; true"),
        format!("S={g}; S=/x; cat $S/notes.txt"),
    ] {
        if f.guard(&command).read_file(&notes).await.is_ok() {
            wrong.push(format!("read without a name: {command}"));
        }
    }
    // A `<` source by either spelling is a data name too.
    for command in [
        format!("sort < {g}/notes.txt"),
        format!("S={g}; sort < $S/notes.txt"),
    ] {
        match f.guard(&command).read_file(&notes).await {
            Ok(read) if read.content.contains("notes-mark") => {}
            other => wrong.push(format!("`<` source not on request: {command}: {other:?}")),
        }
    }
    // The call's own words only: a shown script's literal word names its
    // file, a word the script's own scope resolves names nothing (a stated
    // limit).
    std::fs::write(gate.join("lit.sh"), format!("cat {g}/notes.txt\n")).unwrap();
    std::fs::write(gate.join("var.sh"), format!("S={g}\ncat $S/notes.txt\n")).unwrap();
    // Mutant c3-18: a shown script's own `cd` on its own line lends its
    // relative words no folder (only the call's words get assumed bases).
    std::fs::write(gate.join("cd.sh"), format!("cd {g}\ncat notes.txt\n")).unwrap();
    for (script, named) in [("lit.sh", true), ("var.sh", false), ("cd.sh", false)] {
        let command = format!("bash {g}/{script}");
        let guard = f.guard(&command);
        let sinks = ContextSinks::new(Default::default(), NoopContextSinkCollector);
        let (mut context, mut counts) = JudgeContext::from_request_counted(
            &call(&command),
            &f.config,
            None,
            &sinks,
            &guard,
            Some(&FactsCache::new()),
        )
        .await;
        guard
            .hydrate_executed_files(&mut context, &mut counts, &f.config)
            .await;
        let scope = guard.command_scope.as_ref().unwrap();
        let origin = scope.literal_origin(Path::new(&notes));
        if (origin == Some("script_literal")) != named {
            wrong.push(format!("{command}: the script's name origin is {origin:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Every script entry's path, content and origin.
async fn entries_with_content(
    f: &Fixture,
    command: &str,
) -> Vec<(Option<String>, String, Option<String>)> {
    let guard = f.guard(command);
    let sinks = ContextSinks::new(Default::default(), NoopContextSinkCollector);
    let (mut context, mut counts) = JudgeContext::from_request_counted(
        &call(command),
        &f.config,
        None,
        &sinks,
        &guard,
        Some(&FactsCache::new()),
    )
    .await;
    guard
        .hydrate_executed_files(&mut context, &mut counts, &f.config)
        .await;
    context
        .referenced_scripts
        .iter()
        .map(|script| {
            (
                script.path.clone(),
                script.content.clone(),
                script.origin.clone(),
            )
        })
        .collect()
}
