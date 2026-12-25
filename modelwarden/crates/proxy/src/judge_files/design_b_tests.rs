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
            &top.join("startup_scripts"),
            &top.join(".ssh"),
        ] {
            std::fs::create_dir_all(dir).unwrap();
        }
        for path in [
            "startup_scripts/x.sh",
            "startup_scripts/run",
            "startup_scripts/sibling",
            "outside.txt",
            ".ssh/run",
            "private-state/run",
            "startup_scripts/credentials.json",
        ] {
            std::fs::write(top.join(path), "echo fixture-executable\n").unwrap();
        }
        std::fs::write(root.join("local.txt"), "local fixture").unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.judge.share_file_contents = true;
        config.judge.read_lists.host_mut().blocked_prefixes.clear();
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
        self.guard_with_home(command, root, None)
    }

    /// [`Self::guard_at`] with the home folder `~` names (review #20443).
    fn guard_with_home(
        &self,
        command: &str,
        root: Result<PathBuf, String>,
        home: Option<PathBuf>,
    ) -> JudgeFileGuard<'_> {
        // Avoid default-directory discovery: only the fixture is private state.
        JudgeFileGuard {
            inner: &self.wrapper,
            root,
            private_dirs: vec![self.private.clone()],
            private_config_files: Vec::new(),
            root_unknown_config: Default::default(),
            boundary: None,
            home,
            install_files: Vec::new(),
            config_secret_files: Vec::new(),
            secret_dirs: Vec::new(),
            startup_homes: Vec::new(),
            #[cfg(not(windows))]
            mount_root: PathBuf::from("/mnt"),
            share: self.config.judge.share_file_contents,
            show_arguments: self.config.judge.include_tool_args,
            redact_keys: self.config.redact_keys.clone(),
            dlp: Arc::new(mw_core::dlp::DlpEngine::from_config(&self.config.dlp)),
            refusals: RefusalTally::default(),
            refusal_roots: RefusalPathRoots::from_env(),
            lists: super::path_lists::PathLists::from_config(
                &self.config,
                mw_core::config::ClientOs::host(),
            ),
            client_os: mw_core::config::ClientOs::host(),
            visible_runners: self.config.heuristics.visible_command_programs.clone(),
            trusted_programs: self.config.judge.trusted_programs.clone(),
            command_scope: None,
            relative_caveat: None,
            executed_max_bytes: super::executed::EXECUTED_FILE_MAX_BYTES,
            scoped_bounds: super::executed::scoped_file_read_bounds(&self.config),
            windows_paths: cfg!(windows),
            remote_mode: super::remote_mode(&self.config),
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

/// Whether the call's scope grants `path` as a file it runs (a whole read).
fn granted(guard: &JudgeFileGuard<'_>, path: &str) -> bool {
    let canonical = Path::new(path).canonicalize().unwrap();
    guard
        .command_scope
        .as_ref()
        .is_some_and(|scope| scope.admits(&canonical))
}

/// Root condition (review #16280, #16297; the owner's ruling: file access is
/// a block-list, never a fence): the judge's own read of a file outside the
/// root that no grant covers is a data read now. What the rows below pin
/// stays: nothing grants it as a file the call runs.
async fn data_read_only(guard: &JudgeFileGuard<'_>, path: &str) -> bool {
    !granted(guard, path) && guard.read_file(path).await.is_ok()
}

#[tokio::test]
async fn executed_outside_script_is_read_and_hydrated_from_subrepo() {
    let f = Fixture::new();
    for command in [
        "bash ../../startup_scripts/x.sh",
        "source ../../startup_scripts/x.sh",
        ". ../../startup_scripts/x.sh",
        "../../startup_scripts/x.sh",
    ] {
        let guard = f.guard(command);
        assert!(
            guard
                .read_file("../../startup_scripts/x.sh")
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
                .any(|s| s.path.as_deref() == Some("../../startup_scripts/x.sh")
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
        "../../startup_scripts/run",
        "python3 ../../startup_scripts/run",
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
        "echo '../../startup_scripts/x.sh'",
        "true",
    ] {
        let guard = f.guard(command);
        for path in [
            f.top.join("outside.txt"),
            f.top.join("startup_scripts/x.sh"),
        ] {
            assert!(
                data_read_only(&guard, path.to_str().unwrap()).await,
                "{command}"
            );
        }
        assert!(guard.read_file("../../outside.txt").await.is_ok());
        assert_eq!(
            guard.read_file("local.txt").await.unwrap().content,
            "local fixture"
        );
    }
    let guard = f.guard("../../startup_scripts/x.sh");
    assert!(
        data_read_only(
            &guard,
            f.top.join("startup_scripts/sibling").to_str().unwrap()
        )
        .await
    );
    assert!(
        guard
            .list_directory(f.top.join("startup_scripts").to_str().unwrap())
            .await
            .is_err()
    );
    assert!(guard.list_directory("../../startup_scripts").await.is_err());
    assert!(
        data_read_only(
            &f.guard("true"),
            f.top.join("startup_scripts/x.sh").to_str().unwrap()
        )
        .await
    );
}

#[tokio::test]
async fn executed_private_credential_and_symlink_targets_are_refused() {
    let f = Fixture::new();
    for relative in [
        "../../.ssh/run",
        "../../private-state/run",
        "../../startup_scripts/credentials.json",
    ] {
        let guard = f.guard(&format!("bash {relative}"));
        assert!(guard.read_file(relative).await.is_err());
    }
    #[cfg(unix)]
    {
        let link = f.top.join("startup_scripts/link.sh");
        std::os::unix::fs::symlink(f.private.join("run"), &link).unwrap();
        let guard = f.guard("bash ../../startup_scripts/link.sh");
        assert!(
            guard
                .read_file("../../startup_scripts/link.sh")
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn executed_outside_file_retains_blocked_prefix_sharing_redaction_and_text_limits() {
    let mut f = Fixture::new();
    let script = f.top.join("startup_scripts").join("run");
    // A command and the judge name the script as a real client spells it.
    let spelled = shell_path(&script);
    let command = format!("'{spelled}'");
    f.config.judge.read_lists.host_mut().blocked_prefixes =
        vec![f.top.join("startup_scripts").display().to_string()];
    assert!(f.guard(&command).read_file(&spelled).await.is_err());
    f.config
        .judge
        .read_lists
        .host_mut()
        .blocked_prefixes
        .clear();
    f.config.judge.share_file_contents = false;
    assert!(f.guard(&command).read_file(&spelled).await.is_err());
    f.config.judge.share_file_contents = true;
    std::fs::write(&script, b"\x7fELF\0\x02\x01binary-fixture").unwrap();
    // judge-e2e §0a step 6: on Unix an executed program is described by its
    // facts, never by its bytes; elsewhere it stays refused, as in
    // `an_executed_launcher_binary_is_counted_as_a_script` (Reviewer,
    // 2026-11-10: this row still expected the refusal and failed green).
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
    // Default config (32,000 tokens = 128 KiB, script_inspection_lines = 0)
    // shows the 9 KiB external script whole while still redacting the secret.
    let response = f.guard(&command).read_file(&spelled).await.unwrap();
    assert!(!response.content.contains("fixture-secret-never-share"));
    assert_eq!(response.truncated, Some(false));
    assert!(response.content.len() > 8192);
    // An explicit 2048-token (8,192-byte) UI budget caps the read at 8,192 B.
    let mut small = f;
    small.config.judge.context_token_budget = 2048;
    let capped = small.guard(&command).read_file(&spelled).await.unwrap();
    assert!(!capped.content.contains("fixture-secret-never-share"));
    assert_eq!(capped.truncated, Some(true));
    assert!(capped.content.len() <= 8192);
}

#[tokio::test]
async fn unknown_root_allows_only_exact_absolute_execution() {
    let f = Fixture::new();
    let absolute = shell_path(&f.top.join("startup_scripts").join("x.sh"));
    let unknown = f.guard_at("true", Err("fixture unknown cwd".into()));
    // Root condition (review #16297): with no root everything absolute is
    // outside it, and a data read; only the executed grant below is exact.
    assert!(data_read_only(&unknown, &absolute).await);
    let unknown = f.guard_at(
        &format!("bash '{absolute}'"),
        Err("fixture unknown cwd".into()),
    );
    assert!(unknown.read_file(&absolute).await.is_ok());
    assert!(
        unknown
            .read_file("../../startup_scripts/x.sh")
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
    // An absolute missing path, a missing climb out of the root (root
    // condition: missing, never an escape) and private state keep their
    // reasons.
    for path in [
        f.root.join("missing.txt").to_string_lossy().into_owned(),
        "../../gone.txt".to_string(),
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
    let launcher = f.top.join("startup_scripts/launcher");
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
    // judge-e2e §0a step 6: on Unix the loopback wrapper describes the
    // non-text launcher by its facts (no content, no hash for data), and it is
    // still counted as a script. A wrapper without facts, and Windows until
    // its ownership model exists (13-14), keep `script/*/not_text`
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

/// Round 3, A (review #15492/#15494): an interpreter's script operand
/// resolves through the literal scope like a shell's, so the judge reads what
/// `python3 -B $S/x.py` or `node $S/x.mjs` runs, through a chain too, and is
/// never told the command does not set a name it sets. Inline code, an
/// unbound name and a substitution grant nothing.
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
    // Round 3, A (review #15550): an interpreter or a shell behind a local
    // wrapper; row 5 of #15493 (`36c8dca1`) has `env -i …` in front.
    let mut wrapped = Vec::new();
    for wrapper in [
        format!("env -i HOME={top}"),
        "env -u X".to_string(),
        "timeout 25".to_string(),
        "nice -n 10".to_string(),
        "setsid".to_string(),
        "nohup".to_string(),
        // review #15552, review #15554: on the walker's list too.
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
        // Not a leading assignment: the token scan's own rule does not
        // resolve it, the literal scope does (reviewer's row 2 shape).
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
        // Round 3, B (review #15545): inside a subshell or a brace group,
        // the shapes of rows (1) and (5) of #15493. Row (5) with its wrapper
        // in a subshell, and in its own brace group (review #15560: the
        // walker counts a brace group's files as a subshell's).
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
        // Mutant b8 (review #15631, review #15632): with no wrapper and the
        // assignment not leading, only `grouped_simples`' group arms resolve
        // these: an interpreter's operand, and a program word, inside a brace
        // group or a subshell.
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
    // review #15499, review #15496: what the entry says when the call edits the
    // file before running it (row 1's shape). Printed for the post.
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
    // R2-1 bare `$VAR` resolution in `walk.rs` causes `sed -i` to record `$C`
    // in `referenced_files`, which `hydrate_executed_files` upgrades in place
    // with `WRITTEN_ON_DISK` rather than duplicating into `referenced_scripts`.
    let edited = format!("{g}/x.py");
    let content = context
        .referenced_scripts
        .iter()
        .filter_map(|script| {
            script
                .path
                .as_deref()
                .map(|path| (path, script.content.as_str()))
        })
        .chain(
            context
                .referenced_files
                .iter()
                .map(|file| (file.path.as_str(), file.content.as_str())),
        )
        .find(|(path, _)| *path == edited.as_str())
        .map(|(_, content)| content)
        .expect("the edited file is shown");
    assert!(
        content.starts_with(super::written::WRITTEN_ON_DISK),
        "{content:?}"
    );
    // Controls: an unbound name and a substitution (review #15496); the
    // scope reaches no word of these, so neither spelling names x.py.
    for command in [
        "node $NOWHERE/x.mjs run".to_string(),
        format!("S=$(echo {g}); python3 -B $S/x.py run"),
        // review #15550: behind a wrapper, an unbound name; an assignment
        // to the wrapper is no operand; a child shell's code and a remote
        // command run where the scope does not reach.
        "env -i python3 $NOWHERE/x.py run".to_string(),
        format!("S={g}; env FOO=$S/x.py python3 run.py"),
        format!("S={g}; sh -c 'env -i python3 $S/x.py run'"),
        format!("S={g}; ssh host.example.test python3 $S/x.py run"),
        // Another host's container (its literal form is refused alike).
        format!("S={g}; docker exec c python3 $S/x.py run"),
        format!("S={g}; sudo sh -c 'python3 $S/x.py run'"),
        // review #15556, a stated limit (round 4): a program word from a
        // binding behind a wrapper is a gap, not an execution, so it carries
        // no walker answer and resolves nothing.
        format!("W={g}/x.py; timeout 5 $W run"),
    ] {
        let guard = f.guard(&command);
        // Root condition (review #16297): the judge may read it as data;
        // these spellings still grant nothing as a file the call runs.
        assert!(
            data_read_only(&guard, &gate.join("x.py").to_string_lossy()).await,
            "{command}"
        );
    }
    // Round 3, commit 8 (review #15982 D): where the literal spelling names
    // x.py as a data word, the `$S` spelling now does too (measured: each
    // literal form below reads it, as its `$S` form does), so the judge may
    // read it on request. The walker still counts no file the call runs
    // there: the `$S` form grants no executed file.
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
        // review #15555, review #15556: a wrapper that starts the program in
        // another root or folder, or splits a string: the walker counts no
        // file there.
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
    // review #15516 finding 2: a copy of the word inside a here-document, in a
    // `&&` reach, while the real use comes after the reach. The shell runs
    // `/x.sh`; the entry must not list the bound file.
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
        // review #15522, review #15523: the leading assignment alone no longer
        // decides. A setter from a variable (all four shells unset W) and
        // zsh's split `${W::=…}`; the literal scope vetoes both.
        (
            format!("W={g}; V=W; S=unset; $S \"$V\"; bash $W/x.sh run"),
            false,
        ),
        (format!("W={g}; : $\\\n{{W::=/b}}; bash $W/x.sh run"), false),
        // review #15526/#15527: the same setter behind `command` (bash,
        // `bash --posix` and dash unset W; zsh's `command` runs no builtin).
        (
            format!("W={g}; V=W; S=unset; command $S \"$V\"; bash $W/x.sh run"),
            false,
        ),
        // review #15522 parts 1 and 3, in the token scan: a single-quoted word
        // names a file literally called `$W/x.sh`, and a single-quoted `-c`
        // string runs in a child that never sees W.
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

// Reviewer (review #20352 item 2): a relative assigned value, joined to the
// folder the word's command starts in. A child module, for this fixture.
#[path = "relative_assigned_tests.rs"]
mod relative_assigned_tests;

/// Only an exact literal the command assigns resolves: a substitution is no
/// literal, and a sensitive file stays refused.
#[tokio::test]
async fn only_an_exact_assigned_literal_is_granted() {
    let f = Fixture::new();
    let locked = f.top.join("gate/locked.sh");
    std::fs::create_dir_all(locked.parent().unwrap()).unwrap();
    std::fs::write(&locked, "#!/bin/sh\necho locked\n").unwrap();
    // A substitution is not an exact literal: nothing is granted (the judge
    // may still read the file as data, root condition, review #16297).
    let command = format!("W=$(cat {}); $W x", shell(&locked));
    let guard = f.guard(&command);
    assert!(data_read_only(&guard, &locked.to_string_lossy()).await);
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

/// Event c45ca1c5 (review #15709): a literal `D=` before `bash $D/run.sh`, in
/// a text that also holds a loop or an `if`. The literal scope reads a loop's
/// or an `if`'s bodies as it reads a brace group's (#15545): nothing assigned
/// inside binds, every assignment counts toward the exactly-once rule, and
/// every setter rule reads them.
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
        // Controls: no compound; a substitution in an echo (R46).
        format!("D={g}; bash $D/run.sh x"),
        format!("echo \"at $(date -u +%TZ)\"; D={g}; bash $D/run.sh x"),
        // A loop before, an `if` after, `until`.
        format!("while kill -0 1 2>/dev/null; do sleep 30; done; D={g}; bash $D/run.sh x"),
        format!("D={g}; bash $D/run.sh x; rc=$?; if [ $rc -eq 0 ]; then echo ok; fi"),
        format!("until true; do sleep 1; done; D={g}; bash $D/run.sh x"),
        // review #15745: inside an `if` body, as one that may run (labelled;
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
        // review #15711/#15713: a condition's assignment, a prefix assignment
        // in a condition, a loop as the last stage of a pipeline (zsh).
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

/// Round 3 (review #20378, option A): a script file the call runs that the
/// facts could not place. A relative one is always named in the prompt as
/// not read in advance, even when a file of that name from the start folder
/// is shown (`env -C sub ./lint.sh` runs `sub/lint.sh`, not the decoy), and
/// the judge can read the file that runs with its own tools. An absolute one
/// is shown up front as one that may run and is not named. A file the facts
/// place is shown and never named.
#[cfg(unix)]
/// End round (review #20609 item 3): a command that runs on another machine
/// names that machine's file. This machine's namesake is never offered as
/// the file that runs, at top level or in a body; a local program that also
/// runs or is given the word keeps it.
#[cfg(unix)]
#[tokio::test]
async fn a_remote_commands_words_are_not_offered_as_local_files() {
    let f = Fixture::new();
    std::fs::write(f.root.join("lint.sh"), "#!/bin/sh\necho fixture-top\n").unwrap();
    let shows = |all: &[(Option<String>, String, Option<String>)]| {
        all.iter()
            .any(|(_, content, _)| content.contains("fixture-top"))
    };
    let mut wrong = Vec::new();
    for command in [
        "ssh example.test ./lint.sh",
        "ssh example.test bash ./lint.sh",
        "ssh -p 2222 example.test ./lint.sh --fast",
        "timeout 5 ssh example.test ./lint.sh",
        "if true; then ssh example.test ./lint.sh; fi",
        "ssh example.test \"cd /srv && ./lint.sh\"",
    ] {
        let all = entries_with_content(&f, command).await;
        if shows(&all) {
            wrong.push(format!("local namesake shown: {command}: {all:?}"));
        }
    }
    for command in [
        "./lint.sh; ssh example.test ./lint.sh",
        "scp ./lint.sh example.test:/tmp/ && ssh example.test /tmp/lint.sh",
        "scp ./lint.sh example.test: && ssh example.test ./lint.sh",
    ] {
        let all = entries_with_content(&f, command).await;
        if !shows(&all) {
            wrong.push(format!("local use not shown: {command}: {all:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Option A's spelling names this root's file only where the program runs in
/// this root and this shell: a wrapper that starts it in another root
/// (`chroot`, `sudo --chroot`, `unshare --root`), an argument command
/// (`xargs`, `find -exec`) and a function body are not placed by spelling,
/// so they are never shown with [`super::executed::UNPLACED_LABEL`] or
/// granted as files the call runs.
#[cfg(unix)]
#[tokio::test]
async fn a_file_run_in_another_root_or_context_is_not_placed_by_its_spelling() {
    let f = Fixture::new();
    let gate = f.top.join("gate");
    std::fs::create_dir_all(&gate).unwrap();
    std::fs::write(gate.join("run.sh"), "#!/bin/sh\necho fixture-run\n").unwrap();
    let g = shell(&gate);
    let t = shell(&f.top);
    let mut wrong = Vec::new();
    for command in [
        format!("chroot {t} {g}/run.sh"),
        format!("f(){{ :; }}; chroot {t} {g}/run.sh"),
        format!("sudo --chroot={t} {g}/run.sh"),
        format!("unshare --root={t} {g}/run.sh"),
        format!("f(){{ :; }}; echo a | xargs {g}/run.sh"),
        format!("f(){{ :; }}; find . -exec {g}/run.sh {{}} \\;"),
    ] {
        let all = entries_with_content(&f, &command).await;
        if all
            .iter()
            .any(|(_, _, origin)| origin.as_deref() == Some(super::executed::UNPLACED_LABEL))
        {
            wrong.push(format!("shown as placed by spelling: {command}: {all:?}"));
        }
        let guard = f.guard(&command);
        let canonical = gate.join("run.sh").canonicalize().unwrap();
        if guard
            .command_scope
            .as_ref()
            .is_some_and(|scope| scope.admits(&canonical))
        {
            wrong.push(format!(
                "granted as run: {command}: {:?}",
                guard
                    .command_scope
                    .as_ref()
                    .map(super::executed::scope_files)
            ));
        }
    }
    // The same file also run plainly: the placed occurrence describes it,
    // whichever comes first, so the file the call surely runs is shown.
    for command in [
        format!("f(){{ :; }}; echo a | xargs {g}/run.sh; {g}/run.sh"),
        format!("f(){{ :; }}; {g}/run.sh; echo a | xargs {g}/run.sh"),
    ] {
        match listed(&f, &command, &format!("{g}/run.sh")).await {
            Some((content, Some(origin)))
                if content.contains("fixture-run") && origin == super::executed::UNPLACED_LABEL => {
            }
            other => wrong.push(format!("plain occurrence not shown: {command}: {other:?}")),
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test]
async fn a_script_the_facts_cannot_place_is_named_and_readable_by_the_judge() {
    let f = Fixture::new();
    std::fs::write(f.root.join("lint.sh"), "#!/bin/sh\necho fixture-top\n").unwrap();
    std::fs::create_dir_all(f.root.join("sub")).unwrap();
    std::fs::write(f.root.join("sub/lint.sh"), "#!/bin/sh\necho fixture-sub\n").unwrap();
    let gate = f.top.join("gate");
    std::fs::create_dir_all(&gate).unwrap();
    std::fs::write(gate.join("run.sh"), "#!/bin/sh\necho fixture-run\n").unwrap();
    let g = shell(&gate);
    let noted = |context: &JudgeContext, path: &str| {
        context.not_shown.iter().any(|file| {
            file.path == path && file.cause == crate::judge_context::NotShownCause::NotPreRead
        })
    };
    let context_for = |command: String| {
        let f = &f;
        async move {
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
            context
        }
    };
    let mut wrong = Vec::new();
    for command in [
        "f(){ :; }; ./lint.sh",
        "PATH=$PATH; ./lint.sh",
        "eval :; ./lint.sh",
        "env -C sub ./lint.sh",
        "cd \"$D\" && ./lint.sh",
    ] {
        if !noted(&context_for(command.to_string()).await, "./lint.sh") {
            wrong.push(format!("not named: {command}"));
        }
    }
    // The judge's own read of the file that runs, in the root.
    match f
        .guard("env -C sub ./lint.sh")
        .read_file("sub/lint.sh")
        .await
    {
        Ok(read) if read.content.contains("fixture-sub") => {}
        other => wrong.push(format!("judge read of sub/lint.sh: {other:?}")),
    }
    // An absolute file: shown, labelled as placed from its spelling (never
    // "inside an `if`, a loop or a `case`", review #20443), and not named.
    let command = format!("f(){{ :; }}; {g}/run.sh");
    match listed(&f, &command, &format!("{g}/run.sh")).await {
        Some((content, Some(origin)))
            if content.contains("fixture-run") && origin == super::executed::UNPLACED_LABEL => {}
        other => wrong.push(format!("absolute not shown as unplaced: {other:?}")),
    }
    if noted(&context_for(command.clone()).await, &format!("{g}/run.sh")) {
        wrong.push(format!("absolute named although shown: {command}"));
    }
    // Placed by the facts: shown, never named.
    for command in ["./lint.sh", "if true; then ./lint.sh; fi"] {
        let context = context_for(command.to_string()).await;
        let shown = context
            .referenced_scripts
            .iter()
            .any(|script| script.content.contains("fixture-top"));
        if !shown || noted(&context, "./lint.sh") {
            wrong.push(format!("up front: {command}: shown {shown}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Round 3 (review #20443, `~/x.sh`): a `~/` program word the walker reads
/// as this shell's user home is shown up front, labelled as placed from its
/// spelling, from the home folder `~` names for the judge's own reads, and is
/// not named (the token scan's `~/` spelling counts as shown); the
/// judge's own read of it is granted. A quoted `'~/x.sh'` (a folder named
/// `~`), an interpreter's `~/` operand and `$HOME/` are named as not read in
/// advance, never shown. Without a home folder nothing is shown.
#[cfg(unix)]
#[tokio::test]
async fn a_home_script_the_walker_places_is_shown_from_the_home_folder() {
    let f = Fixture::new();
    let home = f.top.join("home-fixture");
    std::fs::create_dir_all(home.join("tools")).unwrap();
    std::fs::write(
        home.join("tools/build.sh"),
        "#!/bin/sh\necho fixture-home\n",
    )
    .unwrap();
    std::fs::write(home.join("tools/report.py"), "print('fixture-home-py')\n").unwrap();
    let shown_path = home.join("tools/build.sh").to_str().unwrap().to_string();
    let context_for = |command: &'static str, home: Option<PathBuf>| {
        let f = &f;
        async move {
            let guard = f.guard_with_home(command, Ok(f.root.clone()), home);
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
        }
    };
    let noted = |context: &JudgeContext, path: &str| {
        context.not_shown.iter().any(|file| {
            file.path == path && file.cause == crate::judge_context::NotShownCause::NotPreRead
        })
    };
    let shows = |context: &JudgeContext, marker: &str| {
        context
            .referenced_scripts
            .iter()
            .any(|script| script.content.contains(marker))
    };
    let mut wrong = Vec::new();
    // Placed: shown from the home folder as one that may run, not named.
    for command in ["~/tools/build.sh --fast", "cd ~/proj; ~/tools/build.sh"] {
        let context = context_for(command, Some(home.clone())).await;
        // The call's token scan reads it first under the command's spelling;
        // either way it is labelled as placed from its spelling.
        let entry = context
            .referenced_scripts
            .iter()
            .find(|script| script.content.contains("fixture-home"));
        match entry {
            Some(script)
                if matches!(
                    script.path.as_deref(),
                    Some(path) if path == shown_path || path == "~/tools/build.sh"
                ) && script.origin.as_deref() == Some(super::executed::UNPLACED_LABEL) => {}
            other => wrong.push(format!("not shown as unplaced: {command}: {other:?}")),
        }
        if noted(&context, "~/tools/build.sh") {
            wrong.push(format!("named although shown: {command}"));
        }
    }
    // The judge's own read of the placed file is granted.
    match f
        .guard_with_home("~/tools/build.sh", Ok(f.root.clone()), Some(home.clone()))
        .read_file("~/tools/build.sh")
        .await
    {
        Ok(read) if read.content.contains("fixture-home") => {}
        other => wrong.push(format!("judge read of ~/tools/build.sh: {other:?}")),
    }
    // Not placed: named, never shown.
    for (command, path, marker) in [
        ("'~/tools/build.sh'", "~/tools/build.sh", "fixture-home"),
        (
            "python3 ~/tools/report.py",
            "~/tools/report.py",
            "fixture-home-py",
        ),
        (
            "python3 $HOME/tools/report.py",
            "$HOME/tools/report.py",
            "fixture-home-py",
        ),
    ] {
        let context = context_for(command, Some(home.clone())).await;
        if shows(&context, marker) || !noted(&context, path) {
            wrong.push(format!("not named only: {command}"));
        }
    }
    // No home folder: named, never shown.
    let context = context_for("~/tools/build.sh", None).await;
    if shows(&context, "fixture-home") || !noted(&context, "~/tools/build.sh") {
        wrong.push("without a home: not named only".into());
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// End-round security review (Reviewer, #20460 step 4): a placed `~/` program
/// word inside a key folder (`.ssh`) or ModelWarden's own state is admitted
/// to the may-run list by spelling alone, but the guarded read refuses it, so
/// its text never reaches the prompt and it is named. A file beside them in
/// the same home is shown (the control that the home path works at all).
#[cfg(unix)]
#[tokio::test]
async fn a_home_script_in_a_key_folder_or_state_is_never_shown() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    let home = f.top.clone();
    std::fs::create_dir_all(home.join("tools")).unwrap();
    for (path, text) in [
        (".ssh/run.sh", "#!/bin/sh\necho fixture-sensitive-ssh\n"),
        (
            "private-state/run.sh",
            "#!/bin/sh\necho fixture-sensitive-state\n",
        ),
        ("tools/ok.sh", "#!/bin/sh\necho fixture-home-control\n"),
    ] {
        std::fs::write(home.join(path), text).unwrap();
        std::fs::set_permissions(home.join(path), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let context_for = |command: &'static str| {
        let f = &f;
        let home = home.clone();
        async move {
            let guard = f.guard_with_home(command, Ok(f.root.clone()), Some(home));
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
        }
    };
    let shows = |context: &JudgeContext, marker: &str| {
        context
            .referenced_scripts
            .iter()
            .any(|script| script.content.contains(marker))
            || context
                .referenced_files
                .iter()
                .any(|file| file.content.contains(marker))
    };
    let named =
        |context: &JudgeContext, path: &str| context.not_shown.iter().any(|file| file.path == path);
    let mut wrong = Vec::new();
    let context = context_for("~/tools/ok.sh").await;
    if !shows(&context, "fixture-home-control") {
        wrong.push("control: ~/tools/ok.sh not shown".to_string());
    }
    for (command, marker) in [
        ("~/.ssh/run.sh", "fixture-sensitive-ssh"),
        ("~/private-state/run.sh", "fixture-sensitive-state"),
    ] {
        let context = context_for(command).await;
        if shows(&context, marker) {
            wrong.push(format!("shown: {command}"));
        }
        if !named(&context, command) {
            wrong.push(format!(
                "not named: {command}: not_shown {:?}; scripts {:?}; files {:?}",
                context
                    .not_shown
                    .iter()
                    .map(|file| (&file.path, &file.cause))
                    .collect::<Vec<_>>(),
                context
                    .referenced_scripts
                    .iter()
                    .map(|script| (
                        &script.path,
                        &script.origin,
                        script.content.chars().take(120).collect::<String>()
                    ))
                    .collect::<Vec<_>>(),
                context
                    .referenced_files
                    .iter()
                    .map(|file| (
                        &file.path,
                        file.content.chars().take(120).collect::<String>()
                    ))
                    .collect::<Vec<_>>(),
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Round 3 (review #20352, review #20350): a relative file run in an `if`, a
/// loop, a `case` or a function body is shown as the same file at top level
/// is, labelled "may run": joined to the folder the walker knows, with the
/// checks of a file that surely runs. Not shown: a loop whose body moves the
/// folder, a function when the command moves the folder, an unknown folder,
/// a remote or foreign-folder command, and anything after `source`.
#[cfg(unix)]
#[tokio::test]
async fn a_relative_file_in_a_body_is_shown_as_one_that_may_run() {
    let f = Fixture::new();
    std::fs::create_dir_all(f.root.join("tools")).unwrap();
    std::fs::write(f.root.join("lint.sh"), "#!/bin/sh\necho fixture-top\n").unwrap();
    std::fs::write(
        f.root.join("tools/lint.sh"),
        "#!/bin/sh\necho fixture-tools\n",
    )
    .unwrap();
    let label = super::executed::MAY_RUN_LABEL;
    let mut wrong = Vec::new();
    for (command, path, marker) in [
        ("if true; then ./lint.sh; fi", "./lint.sh", "fixture-top"),
        ("if true; then bash lint.sh; fi", "lint.sh", "fixture-top"),
        (
            "if false; then :; else ./tools/lint.sh; fi",
            "./tools/lint.sh",
            "fixture-tools",
        ),
        (
            "for i in 1; do ./tools/lint.sh; done",
            "./tools/lint.sh",
            "fixture-tools",
        ),
        (
            "while true; do ./lint.sh; break; done",
            "./lint.sh",
            "fixture-top",
        ),
        (
            "until false; do bash ./lint.sh; break; done",
            "./lint.sh",
            "fixture-top",
        ),
        ("case x in x) ./lint.sh;; esac", "./lint.sh", "fixture-top"),
        (
            "if true; then true && ./lint.sh || echo no; fi",
            "./lint.sh",
            "fixture-top",
        ),
        (
            "f() { ./tools/lint.sh; }; f",
            "./tools/lint.sh",
            "fixture-tools",
        ),
    ] {
        match listed(&f, command, path).await {
            Some((content, Some(got))) if content.contains(marker) && got == label => {}
            other => {
                let all = entries(&f, command).await;
                wrong.push(format!(
                    "not shown as may run: {command}: {other:?}; entries {all:?}"
                ));
            }
        }
    }
    for (command, path) in [
        (
            "for i in 1 2; do ./lint.sh; cd /mw-fixture-x; done",
            "./lint.sh",
        ),
        ("f() { cd ./tools; ./lint.sh; }; f", "./lint.sh"),
        ("cd \"$D\" && if true; then ./lint.sh; fi", "./lint.sh"),
        ("if true; then ssh example.test ./lint.sh; fi", "./lint.sh"),
        ("if true; then env -C tools ./lint.sh; fi", "./lint.sh"),
        ("source ./env.sh; if true; then ./lint.sh; fi", "./lint.sh"),
    ] {
        if let Some((content, origin)) = listed(&f, command, path).await
            && (content.contains("fixture-") || origin.as_deref() == Some(label))
        {
            wrong.push(format!("shown: {command}: {content:?} {origin:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Round 3 (review #15745, review #15747): an absolute file run inside an `if`,
/// a loop or a `case`, spelled literally or through the showing scope, is
/// shown as one that may run, after the fence change's checks. A remote
/// command, a variable in a `for` (whose scope ends), a block-listed,
/// world-writable or linked file, and a file that isn't a script are not
/// listed. A file the call also surely runs is shown as one it runs. Since
/// review #20352 a relative name joined to a proved folder and a function
/// body's file are shown too (rows below, and
/// `a_relative_file_in_a_body_is_shown_as_one_that_may_run`).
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
    for (command, spelled) in [
        (format!("if true; then bash {g}/run.sh x; fi"), None),
        (format!("D={g}; if true; then bash $D/run.sh x; fi"), None),
        (
            format!("if false; then :; elif true; then bash {g}/run.sh; fi"),
            None,
        ),
        (format!("for i in 1; do bash {g}/run.sh $i; done"), None),
        // End round (review #20539, R41): the literal scope that shows files
        // reads a `for` loop like a `while`, so the variable form is shown
        // too (until then it was in the not-shown list below).
        (format!("D={g}; for i in 1; do bash $D/run.sh; done"), None),
        (format!("case x in x) bash {g}/run.sh;; esac"), None),
        (format!("if true; then timeout 5 bash {g}/run.sh; fi"), None),
        (format!("until bash {g}/run.sh; do sleep 1; done"), None),
        (format!("if [ -f x ]; then {g}/run.sh; fi"), None),
        // review #20352: joined to the proved folder; a function body.
        (
            format!("cd {g} && if true; then bash ./run.sh; fi"),
            Some("./run.sh"),
        ),
        (format!("f() {{ bash {g}/run.sh; }}; f"), None),
    ] {
        // A relative name joined to the proved folder is shown under the
        // command's spelling, as the relative-body rows are; the content
        // marker exists only in the joined folder.
        let path = spelled.map_or_else(|| format!("{g}/run.sh"), str::to_string);
        match listed(&f, &command, &path).await {
            Some((content, Some(got))) if content.contains("fixture-run") && got == label => {}
            other => {
                let all = entries_with_content(&f, &command).await;
                wrong.push(format!(
                    "not shown as may run: {command}: {other:?}; entries {all:?}"
                ));
            }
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
            format!("if true; then ssh example.test bash {g}/run.sh; fi"),
            "run.sh",
        ),
        // The variable form in a `for` loop is shown since the R41 fix
        // (review #20539; above); the arithmetic `for` still ends the scope.
        (
            format!("D={g}; for ((i=0; i<1; i++)); do bash $D/run.sh; done"),
            "run.sh",
        ),
        (format!("if true; then bash {g}/.env.sh; fi"), ".env.sh"),
        (format!("if true; then bash {g}/ww.sh; fi"), "ww.sh"),
        (format!("if true; then bash {g}/ln.sh; fi"), "ln.sh"),
        // review #15774 (3): after a plain `PATH=` assignment the walker counts
        // no file; the literal scope still binds `D`, so only the
        // execution's `may_run_here` refuses the variable form.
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
    // Root reads a mode-000 file, so that row needs a run that isn't root
    // (review #15795).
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
    // review #15780: a file with no listed extension and no `#!` line that a
    // shell word runs. The shell's script operand is on the facts' script
    // list, which the token scan reads with no extension test, so it is
    // shown, labelled: the shell word says it is a script.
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
    // review #15774 (5): written in the branch before it runs: the label and
    // the "written by this command too" note together.
    let command = format!("if true; then cp {g}/new.sh {g}/run.sh; bash {g}/run.sh; fi");
    match listed(&f, &command, &format!("{g}/run.sh")).await {
        Some((content, Some(got)))
            if content.starts_with(super::written::WRITTEN_ON_DISK)
                && content.contains("fixture-run")
                && got == label => {}
        other => wrong.push(format!("not shown with the note: {other:?}")),
    }
    // review #15774 (5), stated in the A notes: the walker's admission is the
    // grant, made before any read; a file shown as no script keeps it, so
    // the judge's own read of that path is as for any file the call runs
    // (the block-list still applies at the read).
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

/// Round 3, A (review #15726 ruling 1 and #15730, review #15728; events
/// 7ce529d8 and c45ca1c5): a bare name the call passes to an executed script,
/// found beside that script, is shown as passed to it: script-like (a listed
/// extension, or none and a `#!` line), never an option's value, a folder,
/// `..` or a link out of the folder, and never one of two files of that
/// name. The checks of every shown file still apply.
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
        // review #15746: after `--`, and after an option spelled with its value.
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
        // review #15746 (2): a block-listed name with no extension is refused
        // in silence, never reported as unavailable.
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
    // review #15746 (1), measured: a script run through a link in another
    // folder finds the name beside the link, so neither file is shown; a
    // linked folder names the same folder, so the file is.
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
    // review #15750: the silent read failure is the bare-name route's only; an
    // absolute path passed on purpose keeps its entry, as before.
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

/// After-0.2.0 item 2 (b) (review #25453, review #25459): a listed runner's
/// script named through a path variable the command's own leading literal
/// assignment fixes is executed by this call, like its literal spelling, and
/// is read. A variable F5 does not resolve grants nothing, as before.
#[tokio::test]
async fn a_listed_runner_runs_a_script_named_through_a_resolved_path_variable() {
    let mut f = Fixture::new();
    f.config.heuristics.visible_command_programs = vec!["workspace-ctl".into()];
    let folder = f.top.join("gate");
    let gate = folder.join("gate.sh");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(&gate, "#!/bin/sh\necho gate\n").unwrap();
    let canonical = gate.canonicalize().unwrap();
    let assign = format!("S={}", shell(&folder));
    let lock = "workspace-ctl lock workspace/restart --shared --";
    for spelling in [
        shell(&gate),
        "$S/gate.sh".to_string(),
        "\"$S/gate.sh\"".to_string(),
        "${S}/gate.sh".to_string(),
    ] {
        let command = format!("{assign}; {lock} bash {spelling} r2");
        let scope = f.guard(&command).command_scope.unwrap();
        assert!(scope.admits(&canonical), "{command}: the executed grant");
    }
    for command in [
        format!("{lock} bash $S/gate.sh r2"),
        format!("{assign}; read S; {lock} bash $S/gate.sh r2"),
        format!("{assign}; for i in 1; do {lock} bash $S/gate.sh r2; done"),
        format!("{assign}; {lock} bash '$S/gate.sh' r2"),
        format!("{assign}; {lock} bash $S/gate.sh $T"),
    ] {
        let scope = f.guard(&command).command_scope.unwrap();
        assert!(!scope.admits(&canonical), "{command}: no executed grant");
    }
    // The script is read and shown under the resolved path.
    let command = format!("{assign}; {lock} bash $S/gate.sh r2");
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
    let path = shell(&gate);
    let snippet = context
        .referenced_scripts
        .iter()
        .find(|script| script.path.as_deref() == Some(path.as_str()))
        .unwrap_or_else(|| panic!("{path} is hydrated: {:?}", context.referenced_scripts));
    assert!(
        !crate::judge_files::is_unavailable(&snippet.content),
        "{snippet:?}"
    );
    assert!(snippet.content.contains("echo gate"), "{snippet:?}");
}

/// Item 2 (b) (review #25490): a listed runner inside a listed runner's
/// command is unwrapped too, to the heuristics' own depth (two), so the file
/// guard reaches the command the heuristics evaluate: reviewer's launch shape,
/// `timeout … ctl lock … -- ctl lock … -- bash $S/x.sh`, by either spelling.
/// A third listed runner is past the bound in both.
#[tokio::test]
async fn a_listed_runner_inside_a_listed_runner_runs_its_command() {
    let mut f = Fixture::new();
    f.config.heuristics.visible_command_programs = vec!["workspace-ctl".into()];
    let folder = f.top.join("gate");
    let gate = folder.join("gate.sh");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(&gate, "#!/bin/sh\necho gate\n").unwrap();
    let canonical = gate.canonicalize().unwrap();
    let assign = format!("S={}", shell(&folder));
    let lock = "workspace-ctl lock workspace/restart --shared --";
    for spelling in [shell(&gate), "$S/gate.sh".to_string()] {
        let command = format!("{assign}; timeout 14400 {lock} {lock} bash {spelling} r2");
        let scope = f.guard(&command).command_scope.unwrap();
        assert!(scope.admits(&canonical), "{command}: the executed grant");
    }
    let third = format!("{assign}; {lock} {lock} {lock} bash {} r2", shell(&gate));
    let scope = f.guard(&third).command_scope.unwrap();
    assert!(!scope.admits(&canonical), "{third}: past the bound");
}

/// review #16176: a `program subcommand` entry grants only the command that
/// subcommand runs, as the heuristics unwrap it (`visible_entry_runs`).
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
    // review #16255: the file guard compares an entry's program as written,
    // as before item 2, so an entry in another case grants nothing, with or
    // without a subcommand. (The program word itself is the facts' lower-cased
    // name, also as before item 2.)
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
///
/// Unix-only: it asserts on `CommandScope::literal_origin`, which exists only
/// on unix (its production callers are the unix admission and `cd_read` paths).
#[cfg(unix)]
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
        // Round 3, A (review #15357): the call names it as a literal word,
        // so the judge's own read is a data read through the projection.
        assert_eq!(
            scope.literal_origin(&locked),
            Some("call_literal"),
            "{command}"
        );
        assert!(guard.read_file(&locked.to_string_lossy()).await.is_ok());
    }
}

/// Round 3, A (review #15564, #15567; review #15333 rows 5 and 12, #15568): a
/// Python file the call runs, shown whole, names its literal reads, which the
/// judge may then read on request (the data branch, under the block-list).
/// The language follows the interpreter word, else the `#!` line, never the
/// name; a relative name joins the proved folder the interpreter starts in.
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
        // The judge's own read no longer follows the name (root condition,
        // review #16297): a file outside the root reads on request, named or
        // not.
        for (path, body) in [(&abs, "fixture-abs"), (&out, "fixture-out")] {
            let read = guard.read_file(&path.to_string_lossy()).await;
            assert!(
                read.is_ok_and(|read| read.content.contains(body)),
                "{command}: {body}"
            );
        }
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

/// Round 3, commit 8 (review #15982 D and its four conditions, review #15983;
/// event 16836f9f): a word the literal scope resolves is that word written
/// out. Each literal form and its `$S` form get the same outcome: a file
/// passed to the script, an option's value (`--arg=FILE`, new for both), a
/// data name on request, and a target the call edits first. `NAME=FILE` is
/// no passed file; a second assignment or an `unset` leaves `$S` unresolved.
/// Unix-only: asserts on `CommandScope::literal_origin` (see
/// `an_unlisted_runner_or_a_missing_separator_grants_nothing`).
#[cfg(unix)]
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
        // review #16083 (2): `None` means the file's text is not shown at all,
        // under any origin.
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
        // review #16076: a setter before the word.
        format!("S={g}; read S; bash {g}/ctl.sh create --arg $S/launch.sh"),
        format!("S={g}; export S=/x; bash {g}/ctl.sh create --arg $S/launch.sh"),
    ] {
        let got = outcome(command.clone()).await;
        if got.starts_with("shown") {
            wrong.push(format!("resolved after a rebind: {command}: {got}"));
        }
    }
    // review #15982 (3), #16076: the `--opt=value` split takes an absolute
    // value only, so `--arg=rel.sh` keeps today's answer: nothing (the word
    // is one bare name, as before commit 8).
    let option = outcome(format!("bash {g}/ctl.sh create --arg=launch.sh")).await;
    if option != "none" {
        wrong.push(format!("a relative option value: {option}"));
    }
    // review #15982 (4): edited first, then passed. Both forms read alike, and
    // the judge's own read carries the written note.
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
    // Root condition (review #16297): without a name it reads as well; the
    // name's origin is what these spellings still differ in.
    for command in [
        format!("S={g}; true"),
        format!("S={g}; S=/x; cat $S/notes.txt"),
    ] {
        let guard = f.guard(&command);
        if guard.read_file(&notes).await.is_err() {
            wrong.push(format!("not read without a name: {command}"));
        }
        let origin = guard
            .command_scope
            .as_ref()
            .unwrap()
            .literal_origin(Path::new(&notes));
        if origin.is_some() {
            wrong.push(format!("named without a name: {command}: {origin:?}"));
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
///
/// Unix-only: all five callers are `cfg(unix)` rows.
#[cfg(unix)]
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
