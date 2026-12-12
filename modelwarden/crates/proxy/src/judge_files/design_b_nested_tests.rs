//! Design B depth 2 (2026-10-13): files an executed shell script runs or
//! passes on reach the judge through the guard's usual checks. All contents
//! belong to one disposable fixture.
use super::*;
use crate::context_sinks::{ContextSinks, NoopContextSinkCollector};
use crate::judge_context::{HydrationCounts, JudgeContext, ReferencedScriptSnippet};
use crate::wrapper_client::LoopbackWrapper;
use mw_core::command_facts::FactsCache;
use mw_core::types::ToolCall;
use serde_json::json;

struct Fixture {
    _directory: tempfile::TempDir,
    top: PathBuf,
    root: PathBuf,
    private: PathBuf,
    config: ModelWardenConfig,
    wrapper: LoopbackWrapper,
    command_override: Option<String>,
}

impl Fixture {
    /// `top/tools/run-live.sh` (outside the agent's root `top/repo`) runs
    /// whatever `body` says, with `HERE=top/tools`.
    fn new(body: &str) -> Self {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let top = directory.path().canonicalize().unwrap();
        let root = top.join("repo");
        let private = top.join("private-state");
        for dir in [&root, &private, &top.join("tools"), &top.join(".ssh")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let tools = top.join("tools");
        std::fs::write(tools.join("inner.sh"), "echo inner-mark\nbash /deeper.sh\n").unwrap();
        std::fs::write(tools.join("driver.cjs"), "console.log('driver-mark')\n").unwrap();
        std::fs::write(tools.join("unreferenced.sh"), "echo sibling-mark\n").unwrap();
        std::fs::write(tools.join("deeper.sh"), "echo deeper-mark\n").unwrap();
        std::fs::write(top.join(".ssh/run.sh"), "echo ssh-mark\n").unwrap();
        std::fs::write(private.join("run.sh"), "echo private-mark\n").unwrap();
        std::fs::write(
            tools.join("run-live.sh"),
            format!("#!/bin/bash\nset -u\nHERE={}\n{body}\n", shell_path(&tools)),
        )
        .unwrap();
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
            command_override: None,
        }
    }

    fn command(&self) -> String {
        self.command_override
            .clone()
            .unwrap_or_else(|| format!("bash {}/tools/run-live.sh", shell_path(&self.top)))
    }

    fn passed_script(name: &str, content: &str) -> Self {
        let mut fixture = Self::new("");
        let dispatcher = fixture.write_tool(
            "dispatch_detached.sh",
            "#!/bin/bash\nlauncher=$1\nbash \"$launcher\"\n",
        );
        let launcher = fixture.write_tool(name, content);
        fixture.command_override = Some(format!("bash {dispatcher} {launcher} 5"));
        fixture
    }

    fn write_tool(&self, name: &str, content: &str) -> String {
        let path = self.top.join("tools").join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, content).unwrap();
        shell_path(&path)
    }

    fn guard(&self) -> JudgeFileGuard<'_> {
        JudgeFileGuard {
            inner: &self.wrapper,
            root: Ok(self.root.clone()),
            private_dirs: vec![self.private.clone()],
            private_config_files: Vec::new(),
            root_unknown_config: Default::default(),
            boundary: None,
            home: None,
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
        .for_command(&call(&self.command()), &FactsCache::new())
    }

    async fn initial_context(&self, guard: &JudgeFileGuard<'_>) -> (JudgeContext, HydrationCounts) {
        let sinks = ContextSinks::new(Default::default(), NoopContextSinkCollector);
        JudgeContext::from_request_counted(
            &call(&self.command()),
            &self.config,
            None,
            &sinks,
            guard,
            Some(&FactsCache::new()),
        )
        .await
    }

    async fn hydrate(&self, guard: &JudgeFileGuard<'_>) -> (JudgeContext, HydrationCounts) {
        let (mut context, mut counts) = self.initial_context(guard).await;
        guard
            .hydrate_executed_files(&mut context, &mut counts, &self.config)
            .await;
        (context, counts)
    }

    /// A tool's path as commands and scripts spell it (see `shell_path`).
    fn tool(&self, name: &str) -> String {
        shell_path(&self.top.join("tools").join(name))
    }
}

fn call(command: &str) -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "design-b-nested".into(),
        name: "bash".into(),
        arguments: json!({"command": command}),
        index: Some(0),
    }
}

/// Round 3, A: whether the scope holds an executed (whole-read) grant for
/// `path`, as opposed to the data branch's read of a literal it names.
fn executed_grant(guard: &JudgeFileGuard<'_>, path: &str) -> bool {
    let canonical = Path::new(path).canonicalize().unwrap();
    guard.command_scope.as_ref().unwrap().admits(&canonical)
}

/// Root condition (review #16280, #16297; the owner's ruling: file access
/// is a block-list, never a fence): the judge's own read of a file outside
/// the root that no grant covers is a data read now. What these rows pin
/// stays: nothing grants it as a file the call runs (no whole read, never
/// searched for children).
async fn data_read_only(guard: &JudgeFileGuard<'_>, path: &str) -> bool {
    !executed_grant(guard, path) && guard.read_file(path).await.is_ok()
}

fn snippet<'a>(context: &'a JudgeContext, path: &str) -> Option<&'a ReferencedScriptSnippet> {
    context
        .referenced_scripts
        .iter()
        .find(|script| script.path.as_deref() == Some(path))
}

#[tokio::test]
async fn files_a_script_runs_or_passes_on_are_shown_with_their_origin() {
    let f = Fixture::new("bash \"$HERE/inner.sh\" \"$HERE/driver.cjs\" --port 2");
    let guard = f.guard();
    let (context, counts) = f.hydrate(&guard).await;
    let inner = snippet(&context, &f.tool("inner.sh")).expect("inner.sh is hydrated");
    assert!(inner.content.contains("inner-mark"));
    assert_eq!(inner.origin.as_deref(), Some("run by run-live.sh"));
    let driver = snippet(&context, &f.tool("driver.cjs")).expect("driver.cjs is hydrated");
    assert!(driver.content.contains("driver-mark"));
    assert_eq!(
        driver.origin.as_deref(),
        Some("passed to a program by run-live.sh")
    );
    // The parent itself carries no origin; three scripts in all.
    assert!(
        snippet(&context, &f.tool("run-live.sh"))
            .unwrap()
            .origin
            .is_none()
    );
    assert_eq!(counts.scripts_hydrated, 3);

    // The judge's own read tool now admits exactly those files as run.
    assert!(guard.read_file(&f.tool("inner.sh")).await.is_ok());
    assert!(executed_grant(&guard, &f.tool("inner.sh")));
    assert!(data_read_only(&guard, &f.tool("unreferenced.sh")).await);
}

#[tokio::test]
async fn depth_is_two_and_unresolved_words_read_nothing() {
    // inner.sh runs /deeper.sh; it is never followed (and the path differs
    // anyway). `$UNKNOWN/deeper.sh` is not exact.
    let f = Fixture::new("bash \"$HERE/inner.sh\"\nbash \"$UNKNOWN/deeper.sh\"");
    let guard = f.guard();
    let (context, _) = f.hydrate(&guard).await;
    assert!(snippet(&context, &f.tool("inner.sh")).is_some());
    assert!(
        context
            .referenced_scripts
            .iter()
            .all(|script| !script.content.contains("deeper-mark"))
    );
    assert!(data_read_only(&guard, &f.tool("deeper.sh")).await);
}

#[tokio::test]
async fn nested_private_credential_and_symlink_targets_are_refused() {
    let f = Fixture::new("");
    let ssh = f.top.join(".ssh/run.sh");
    let private = f.private.join("run.sh");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&private, f.top.join("tools/link.sh")).unwrap();
    std::fs::write(
        f.top.join("tools/run-live.sh"),
        format!(
            "#!/bin/bash\nset -u\nHERE={}\nbash {}\nbash {}\nbash \"$HERE/link.sh\"\n",
            shell_path(&f.top.join("tools")),
            shell_path(&ssh),
            shell_path(&private)
        ),
    )
    .unwrap();
    let guard = f.guard();
    let (context, counts) = f.hydrate(&guard).await;
    for mark in ["ssh-mark", "private-mark"] {
        assert!(
            context
                .referenced_scripts
                .iter()
                .all(|script| !script.content.contains(mark)),
            "{mark}: {:?}",
            context.referenced_scripts
        );
    }
    // Each refusal is shown as such, under the script that ran it.
    let refused: Vec<_> = context
        .referenced_scripts
        .iter()
        .filter(|script| script.origin.is_some())
        .collect();
    assert!(!refused.is_empty());
    assert!(
        refused
            .iter()
            .all(|script| script.content.starts_with("[content unavailable:"))
    );
    assert!(counts.scripts_unavailable >= 2);
    assert!(guard.read_file(ssh.to_str().unwrap()).await.is_err());
    assert!(guard.read_file(private.to_str().unwrap()).await.is_err());
    #[cfg(unix)]
    assert!(guard.read_file(&f.tool("link.sh")).await.is_err());
}

#[tokio::test]
async fn share_off_reads_no_nested_file() {
    let mut f = Fixture::new("bash \"$HERE/inner.sh\"");
    f.config.judge.share_file_contents = false;
    let guard = f.guard();
    let (context, _) = f.hydrate(&guard).await;
    assert!(
        context
            .referenced_scripts
            .iter()
            .all(|script| !script.content.contains("inner-mark"))
    );
}

/// §0a step 9b (review #14066, review #14166): a script the command runs by a
/// relative name after a proved `cd` is a parent like any other, so the files
/// it runs are shown. Its shown name was matched against the starting folder
/// and never found, so nothing it ran was searched.
#[cfg(unix)]
#[tokio::test]
async fn a_script_run_after_a_proved_cd_is_searched_for_the_files_it_runs() {
    let mut f = Fixture::new("");
    let bin = f.root.join("bin");
    std::fs::create_dir(&bin).unwrap();
    std::fs::write(
        bin.join("tool.sh"),
        format!("#!/bin/bash\nbash {}\n", f.tool("inner.sh")),
    )
    .unwrap();

    // Control, as before the change: named from the starting folder.
    f.command_override = Some("./bin/tool.sh".into());
    {
        let guard = f.guard();
        let (context, _) = f.hydrate(&guard).await;
        assert!(
            snippet(&context, &f.tool("inner.sh")).is_some(),
            "control: without a cd the nested script is shown"
        );
    }

    // review #14187: a decoy of the same name in the starting folder runs
    // another script. What is searched is the text of the file that runs.
    std::fs::write(
        f.root.join("tool.sh"),
        format!("#!/bin/bash\nbash {}\n", f.tool("deeper.sh")),
    )
    .unwrap();
    let shows = |context: &JudgeContext, mark: &str| {
        context
            .referenced_scripts
            .iter()
            .any(|script| script.content.contains(mark))
    };

    f.command_override = Some("cd ./bin && ./tool.sh".into());
    {
        let guard = f.guard();
        let (context, counts) = f.hydrate(&guard).await;
        let parent = context
            .referenced_scripts
            .iter()
            .find(|script| {
                script
                    .path
                    .as_deref()
                    .is_some_and(|path| path.ends_with("tool.sh"))
            })
            .expect("the parent script is shown");
        assert!(parent.content.contains("inner.sh"), "{}", parent.content);
        assert!(!parent.content.contains("deeper.sh"), "{}", parent.content);
        let inner = snippet(&context, &f.tool("inner.sh")).expect("the nested script is shown");
        assert!(inner.content.contains("inner-mark"));
        assert_eq!(inner.origin.as_deref(), Some("run by tool.sh"));
        assert!(
            !shows(&context, "deeper-mark"),
            "the decoy's script is not searched"
        );
        assert_eq!(counts.scripts_hydrated, 2);
        assert_eq!(counts.scripts_unavailable, 0);
        // Nothing else in that folder becomes readable.
        assert!(data_read_only(&guard, &f.tool("unreferenced.sh")).await);
    }

    // An assumed `cd` with both files present: the reader refuses the name as
    // ambiguous, so nothing that either of them runs is shown.
    f.command_override = Some("cd ./bin; ./tool.sh".into());
    let guard = f.guard();
    let (context, _) = f.hydrate(&guard).await;
    assert!(
        !shows(&context, "inner-mark"),
        "ambiguous: bin's is not searched"
    );
    assert!(
        !shows(&context, "deeper-mark"),
        "ambiguous: the decoy's is not searched"
    );
}

#[tokio::test]
async fn literal_cd_launch_hydrates_direct_quoted_and_double_dash_scripts() {
    let f = Fixture::new("");
    let tools = f.top.join("tools");
    std::fs::create_dir(tools.join("rel")).unwrap();
    for (path, marker) in [
        ("rel/bg_guard.py", "bg-guard-mark"),
        ("probe.py", "probe-mark"),
        ("rel/run.py", "run-mark"),
    ] {
        std::fs::write(tools.join(path), format!("# {marker}\n")).unwrap();
    }
    std::fs::write(
        tools.join("run-live.sh"),
        format!(
            "#!/usr/bin/env bash\ncd {}\n\
             exec python3 rel/bg_guard.py run --probe \"python3 {}/probe.py x\" \
             -- python3 rel/run.py\n",
            shell_path(&tools),
            shell_path(&tools)
        ),
    )
    .unwrap();

    let guard = f.guard();
    let (context, counts) = f.hydrate(&guard).await;
    for (path, marker, origin) in [
        ("rel/bg_guard.py", "bg-guard-mark", "run by run-live.sh"),
        (
            "probe.py",
            "probe-mark",
            "passed to a program by run-live.sh",
        ),
        ("rel/run.py", "run-mark", "run by run-live.sh"),
    ] {
        let path = f.tool(path);
        let script = snippet(&context, &path).expect("launch dependency is hydrated");
        assert!(script.content.contains(marker), "{path}");
        assert_eq!(script.origin.as_deref(), Some(origin), "{path}");
        assert!(guard.read_file(&path).await.is_ok(), "{path}");
    }
    assert_eq!(counts.scripts_hydrated, 4);
    assert_eq!(counts.scripts_unavailable, 0);
    assert_eq!(
        context
            .referenced_scripts
            .iter()
            .filter(|script| script.path.is_some())
            .count(),
        4
    );
    assert!(data_read_only(&guard, &f.tool("unreferenced.sh")).await);
    assert!(guard.list_directory(tools.to_str().unwrap()).await.is_err());
    assert!(guard.list_directory(&f.tool("rel")).await.is_err());
}

#[tokio::test]
async fn literal_cd_candidates_retain_private_credential_symlink_and_prefix_guards() {
    let mut f = Fixture::new("");
    std::fs::write(f.top.join("tools/blocked.py"), "# blocked-mark\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(f.private.join("run.sh"), f.top.join("tools/link.sh")).unwrap();
    std::fs::write(
        f.top.join("tools/run-live.sh"),
        format!(
            "#!/bin/bash\ncd {}\n\
             bash tools/inner.sh --probe \"bash .ssh/run.sh\" -- bash private-state/run.sh\n\
             bash tools/link.sh\npython3 tools/blocked.py\n",
            shell_path(&f.top)
        ),
    )
    .unwrap();
    f.config.judge.read_lists.host_mut().blocked_prefixes = vec![f.tool("blocked.py")];

    let guard = f.guard();
    let (context, counts) = f.hydrate(&guard).await;
    assert!(
        snippet(&context, &f.tool("inner.sh"))
            .unwrap()
            .content
            .contains("inner-mark")
    );
    for (path, marker) in [
        (f.top.join(".ssh/run.sh"), "ssh-mark"),
        (f.private.join("run.sh"), "private-mark"),
        (f.top.join("tools/blocked.py"), "blocked-mark"),
    ] {
        let path = shell_path(&path);
        let script = snippet(&context, &path).expect("guard refusal is shown to the judge");
        assert!(
            script.content.starts_with("[content unavailable:"),
            "{path}"
        );
        assert!(
            context
                .referenced_scripts
                .iter()
                .all(|script| !script.content.contains(marker)),
            "{marker}"
        );
        assert!(guard.read_file(&path).await.is_err(), "{path}");
    }
    #[cfg(unix)]
    assert!(guard.read_file(&f.tool("link.sh")).await.is_err());
    assert_eq!(counts.scripts_hydrated, 2);
    assert_eq!(counts.scripts_unavailable, 3);
}

#[tokio::test]
async fn literal_cd_hydration_keeps_the_per_parent_cap_and_shows_children_whole() {
    let mut f = Fixture::new("");
    let mut body = format!("#!/bin/bash\ncd {}\n", shell_path(&f.top.join("tools")));
    for index in 0..10 {
        let name = format!("child-{index}.py");
        let text = format!("{}# hidden-mark\n", "# shown-mark\n".repeat(12));
        std::fs::write(f.tool(&name), text).unwrap();
        body.push_str(&format!("python3 {name}\n"));
    }
    std::fs::write(f.tool("run-live.sh"), body).unwrap();
    // Round 3, A (review #15328): an executed child is shown whole, past
    // the configured line bound; a parent names at most eight children.
    f.config.judge.script_inspection_lines = 12;
    let guard = f.guard();
    let (context, counts) = f.hydrate(&guard).await;
    assert_eq!(
        counts.scripts_hydrated,
        1 + super::nested::MAX_PER_PARENT as u32
    );
    for index in 0..super::nested::MAX_PER_PARENT {
        let path = f.tool(&format!("child-{index}.py"));
        let script = snippet(&context, &path).expect("the first eight children are named");
        assert!(!script.truncated);
        assert_eq!(script.content.lines().count(), 13);
        assert!(script.content.contains("hidden-mark"));
        assert!(guard.read_file(&path).await.is_ok());
    }
    for index in super::nested::MAX_PER_PARENT..10 {
        let path = f.tool(&format!("child-{index}.py"));
        assert!(snippet(&context, &path).is_none());
        assert!(data_read_only(&guard, &path).await);
    }
}

#[tokio::test]
async fn passed_launcher_reuses_or_repairs_its_existing_context_slot() {
    for initially_readable in [false, true] {
        let mut f = Fixture::passed_script("launch.sh", "#!/bin/bash\necho launch-mark\n");
        let tools = f.top.join("tools");
        f.write_tool(
            "dispatch_detached.sh",
            "#!/bin/bash\nhere=$(dirname \"$(realpath -e \"$0\")\")\n\
             launcher=$1\npython3 -B \"$here/azure_spend_guard.py\"\nbash \"$launcher\"\n",
        );
        f.write_tool("azure_spend_guard.py", "# azure-spend-guard-mark\n");
        f.write_tool("rel/bg_guard.py", "# bg-guard-mark\n");
        let probe = f.write_tool("probe_vm.py", "# probe-vm-mark\n");
        let control = f.write_tool("control.py", "print('control-depth-three-mark')\n");
        let run = f.write_tool(
            "run_w4.py",
            &format!("# run-w4-mark\nimport subprocess\nsubprocess.run(['python3', '{control}'], check=True)\n"),
        );
        f.write_tool(
            "launch.sh",
            &format!(
                "#!/usr/bin/env bash\ncd {}\nexport FIXTURE_TELEMETRY=false\n\
                 exec python3 rel/bg_guard.py run --probe \"python3 {probe} x\" \
                 --on-timeout \"cd {}/timeout && echo timeout-mark\" \
                 -- python3 -B {run}\n",
                shell_path(&tools),
                shell_path(&tools)
            ),
        );
        if initially_readable {
            f.root = tools;
        }
        let guard = f.guard();
        let (mut context, mut counts) = f.initial_context(&guard).await;
        let launch = f.tool("launch.sh");
        let initial = snippet(&context, &launch).expect("legacy hydration has a launch slot");
        // Candidate B (review #15995): the token scan's slot for the passed
        // file outside the root says the judge may read it on request; the
        // passed loop then repairs that slot.
        assert_eq!(
            initial
                .content
                .starts_with(super::written::ON_REQUEST_PREFIX),
            !initially_readable
        );
        assert_eq!(
            counts.scripts_hydrated,
            if initially_readable { 2 } else { 1 }
        );
        assert_eq!(counts.scripts_unavailable, u32::from(!initially_readable));

        guard
            .hydrate_executed_files(&mut context, &mut counts, &f.config)
            .await;
        assert_eq!(counts.scripts_hydrated, 6);
        assert_eq!(counts.scripts_unavailable, 0);
        assert_eq!(
            context
                .referenced_scripts
                .iter()
                .filter(|s| s.path.is_some())
                .count(),
            6
        );
        for (name, marker, origin) in [
            (
                "launch.sh",
                "--on-timeout",
                "passed to dispatch_detached.sh",
            ),
            (
                "azure_spend_guard.py",
                "azure-spend-guard-mark",
                "run by dispatch_detached.sh",
            ),
            (
                "rel/bg_guard.py",
                "bg-guard-mark",
                "run by launch.sh, itself only passed on, not shown to run",
            ),
            (
                "probe_vm.py",
                "probe-vm-mark",
                "passed to a program by launch.sh, itself only passed on, not shown to run",
            ),
            (
                "run_w4.py",
                "run-w4-mark",
                "run by launch.sh, itself only passed on, not shown to run",
            ),
        ] {
            let path = f.tool(name);
            let script = snippet(&context, &path).expect("dispatch dependency is hydrated");
            assert!(script.content.contains(marker), "{name}");
            assert_eq!(script.origin.as_deref(), Some(origin), "{name}");
            assert_eq!(
                context
                    .referenced_scripts
                    .iter()
                    .filter(|s| s.path.as_deref() == Some(path.as_str()))
                    .count(),
                1,
                "{name}"
            );
            assert!(guard.read_file(&path).await.is_ok(), "{name}");
        }
        // The launch's Python child is shown but never searched: its own
        // control.py invocation is a further generation, outside this scope.
        assert!(snippet(&context, &control).is_none());
        assert!(
            context
                .referenced_scripts
                .iter()
                .all(|s| !s.content.contains("control-depth-three-mark"))
        );
        if !initially_readable {
            assert!(data_read_only(&guard, &f.tool("unreferenced.sh")).await);
            assert!(data_read_only(&guard, &control).await);
        }
    }
}

#[tokio::test]
async fn passed_extensionless_shell_shebangs_are_read_once_for_either_receiver_form() {
    for direct_receiver in [false, true] {
        let mut f = Fixture::new("");
        let dispatcher = f.write_tool("dispatch", "#!/bin/sh\nlauncher=$1\nbash \"$launcher\"\n");
        let child = f.write_tool("child.py", "# extensionless-child-mark\n");
        let launch = f.write_tool("launch", &format!("#!/usr/bin/env bash\npython3 {child}\n"));
        f.command_override = Some(format!(
            "{}{dispatcher} '{launch}' \"{}/./launch\"",
            if direct_receiver { "" } else { "bash " },
            shell_path(&f.top.join("tools"))
        ));
        let guard = f.guard();
        let (context, counts) = f.hydrate(&guard).await;
        assert_eq!(counts.scripts_hydrated, 3);
        assert_eq!(counts.scripts_unavailable, 0);
        assert_eq!(
            context
                .referenced_scripts
                .iter()
                .filter(|s| s.path.is_some())
                .count(),
            3
        );
        assert_eq!(
            snippet(&context, &launch).unwrap().origin.as_deref(),
            Some("passed to dispatch")
        );
        assert_eq!(
            snippet(&context, &child).unwrap().origin.as_deref(),
            Some("run by launch, itself only passed on, not shown to run")
        );
        assert!(guard.read_file(&launch).await.is_ok());
        assert!(guard.read_file(&child).await.is_ok());
    }
}

#[tokio::test]
async fn passed_parent_requires_a_single_literal_absolute_shell_argument() {
    for case in [
        "non-shell",
        "non-shell-extensionless",
        "relative",
        "variable",
        "multiword",
        "expansion",
    ] {
        let name = match case {
            "non-shell" => "launch.py",
            "non-shell-extensionless" => "launch",
            _ => "launch.sh",
        };
        let mut f = Fixture::passed_script(name, "");
        let child = f.write_tool("hidden-child.py", "# hidden-passed-child-mark\n");
        let shebang = if case.starts_with("non-shell") {
            "#!/usr/bin/env python3"
        } else {
            "#!/bin/bash"
        };
        let launch = f.write_tool(name, &format!("{shebang}\nbash {child}\n"));
        let argument = match case {
            "relative" => "../tools/launch.sh".to_string(),
            "variable" => "$LAUNCH".to_string(),
            "multiword" => format!("\"bash {launch}\""),
            "expansion" => format!("\"{}/tools/${{UNSET}}launch.sh\"", shell_path(&f.top)),
            _ => launch.clone(),
        };
        f.command_override = Some(format!(
            "bash {} {argument} 5",
            f.tool("dispatch_detached.sh")
        ));
        let guard = f.guard();
        let (context, _) = f.hydrate(&guard).await;
        assert!(snippet(&context, &child).is_none(), "{case}");
        assert!(data_read_only(&guard, &child).await, "{case}");
        assert!(
            !executed_grant(&guard, &launch),
            "{case}: no lasting candidate grant"
        );
        // Round 3, A (review #15357): the judge's own read of a launcher is a
        // data read. Root condition (review #16297): whether the call names it
        // as a literal word, or through a climb, a variable, a longer word or
        // an expansion, no longer matters.
        assert!(
            guard.read_file(&launch).await.is_ok(),
            "{case}: a data read"
        );
        assert!(
            context
                .referenced_scripts
                .iter()
                .all(|s| !s.content.contains("hidden-passed-child-mark")),
            "{case}"
        );
    }
}

#[tokio::test]
async fn passed_parent_requires_an_executed_shell_receiver() {
    for data_only in [false, true] {
        let mut f = Fixture::new("");
        let child = f.write_tool("hidden-child.py", "# non-shell-receiver-child-mark\n");
        let launch = f.write_tool("launch.sh", &format!("#!/bin/bash\npython3 {child}\n"));
        let receiver = f.write_tool("receiver.py", "#!/usr/bin/env python3\n# receiver-mark\n");
        f.command_override = Some(if data_only {
            format!("echo bash {} {launch}", f.tool("run-live.sh"))
        } else {
            format!("python3 {receiver} {launch}")
        });
        let guard = f.guard();
        let (context, _) = f.hydrate(&guard).await;
        assert!(snippet(&context, &child).is_none());
        assert!(!executed_grant(&guard, &launch), "{data_only}");
        // Round 3, A: the call names the launcher literally, so the judge's
        // own read of it is a data read; its child stays refused.
        assert!(guard.read_file(&launch).await.is_ok(), "{data_only}");
        assert!(data_read_only(&guard, &child).await);
    }
}

#[tokio::test]
async fn passed_parent_children_never_become_another_parent_generation() {
    let f = Fixture::passed_script("launch.sh", "");
    let deeper = f.write_tool("deeper-child.py", "# deeper-passed-mark\n");
    let helper = f.write_tool("helper.sh", &format!("#!/bin/bash\npython3 {deeper}\n"));
    f.write_tool("launch.sh", &format!("#!/bin/bash\nbash {helper}\n"));
    let guard = f.guard();
    let (context, counts) = f.hydrate(&guard).await;
    assert_eq!(counts.scripts_hydrated, 3);
    assert_eq!(
        snippet(&context, &helper).unwrap().origin.as_deref(),
        Some("run by launch.sh, itself only passed on, not shown to run")
    );
    assert!(snippet(&context, &deeper).is_none());
    assert!(data_read_only(&guard, &deeper).await);
}

#[tokio::test]
async fn passed_parents_keep_private_credential_prefix_and_symlink_refusals() {
    for case in ["private", "credential", "prefix", "symlink"] {
        if case == "symlink" && !cfg!(unix) {
            continue;
        }
        let mut f = Fixture::passed_script("launch.sh", "");
        let child = f.write_tool("protected-child.py", "# protected-passed-child-mark\n");
        let target = match case {
            "private" | "symlink" => f.private.join("run.sh"),
            "credential" => f.top.join(".ssh/run.sh"),
            _ => f.top.join("tools/launch.sh"),
        };
        std::fs::write(
            &target,
            format!("#!/bin/bash\necho protected-parent-mark\npython3 {child}\n"),
        )
        .unwrap();
        let argument = if case == "symlink" {
            let alias = f.top.join("tools/link.sh");
            #[cfg(unix)]
            std::os::unix::fs::symlink(&target, &alias).unwrap();
            alias
        } else {
            target
        };
        if case == "prefix" {
            f.config.judge.read_lists.host_mut().blocked_prefixes =
                vec![argument.display().to_string()];
        }
        f.command_override = Some(format!(
            "bash {} {} 5",
            f.tool("dispatch_detached.sh"),
            shell_path(&argument)
        ));
        let guard = f.guard();
        let (context, counts) = f.hydrate(&guard).await;
        assert_eq!(counts.scripts_hydrated, 1, "{case}");
        assert_eq!(counts.scripts_unavailable, 1, "{case}");
        assert!(
            snippet(&context, &shell_path(&argument))
                .unwrap()
                .content
                .starts_with("[content unavailable:"),
            "{case}"
        );
        assert!(
            context
                .referenced_scripts
                .iter()
                .all(|s| !s.content.contains("protected-parent-mark")),
            "{case}"
        );
        assert!(
            guard.read_file(argument.to_str().unwrap()).await.is_err(),
            "{case}"
        );
        assert!(data_read_only(&guard, &child).await, "{case}");
    }
}

#[tokio::test]
async fn passed_parent_candidates_keep_the_per_parent_cap_without_extra_read_grants() {
    let mut f = Fixture::passed_script("unused-launch", "#!/bin/bash\necho unused-mark\n");
    let mut command = format!("bash {}", f.tool("dispatch_detached.sh"));
    for index in 0..10 {
        let launch = f.write_tool(
            &format!("launch-{index}"),
            "#!/bin/bash\necho capped-parent-mark\n",
        );
        command.push_str(&format!(" {launch}"));
    }
    f.command_override = Some(command);
    let guard = f.guard();
    let (context, counts) = f.hydrate(&guard).await;
    // Round 3, A: the global cap is 32; a receiver takes at most eight
    // literal arguments as passed scripts.
    let cap = super::nested::MAX_PER_PARENT;
    assert_eq!(counts.scripts_hydrated, 1 + cap as u32);
    assert_eq!(
        context
            .referenced_scripts
            .iter()
            .filter(|s| s.path.is_some())
            .count(),
        1 + cap
    );
    for index in 0..10 {
        let path = f.tool(&format!("launch-{index}"));
        assert_eq!(snippet(&context, &path).is_some(), index < cap, "{index}");
        assert_eq!(executed_grant(&guard, &path), index < cap, "{index}");
        // Round 3, A: past the cap the call still names it, as data.
        assert!(guard.read_file(&path).await.is_ok(), "{index}");
    }
}

#[tokio::test]
async fn passed_parent_cut_by_the_shown_line_limit_is_never_searched() {
    let mut f = Fixture::passed_script("launch.sh", "");
    let visible = f.write_tool(
        "visible.py",
        "# first-mark\n# second-mark\n# third-mark\n# hidden-content-mark\n",
    );
    let hidden = f.write_tool("hidden.py", "# hidden-path-mark\n");
    f.write_tool(
        "launch.sh",
        &format!("#!/bin/bash\npython3 {visible}\necho third-line\npython3 {hidden}\n"),
    );
    f.config.judge.script_inspection_lines = 3;
    let guard = f.guard();
    let (context, counts) = f.hydrate(&guard).await;
    // Round 3, A (review #15327 (6), review #15335): "named nowhere else"
    // and "no eval" cannot be proved on part of a file, so a parent whose
    // shown text was cut names no children at all.
    assert_eq!(counts.scripts_hydrated, 2);
    let parent = snippet(&context, &f.tool("launch.sh")).unwrap();
    assert!(parent.truncated);
    for path in [&visible, &hidden] {
        assert!(snippet(&context, path).is_none(), "{path}");
        assert!(data_read_only(&guard, path).await, "{path}");
    }
}

#[tokio::test]
async fn relative_receiver_occurrence_cannot_borrow_another_executed_file_identity() {
    let mut f = Fixture::passed_script("launch.sh", "");
    let root_receiver = f.root.join("rel/dispatch");
    std::fs::create_dir_all(root_receiver.parent().unwrap()).unwrap();
    std::fs::write(&root_receiver, "#!/bin/bash\necho root-receiver-mark\n").unwrap();
    f.write_tool(
        "other/rel/dispatch",
        "#!/usr/bin/env python3\n# other-non-shell-receiver-mark\n",
    );
    let child = f.write_tool(
        "receiver-conflict-child.py",
        "# receiver-conflict-child-mark\n",
    );
    let launch = f.write_tool("launch.sh", &format!("#!/bin/bash\npython3 {child}\n"));
    f.command_override = Some(format!(
        "bash {}; cd {} && bash rel/dispatch {launch}",
        shell_path(&root_receiver),
        f.tool("other")
    ));
    let guard = f.guard();
    let (context, _) = f.hydrate(&guard).await;
    assert!(snippet(&context, &child).is_none());
    assert!(!executed_grant(&guard, &launch));
    // Round 3, A: a data read of the literal the call names; never a parent.
    assert!(guard.read_file(&launch).await.is_ok());
    assert!(data_read_only(&guard, &child).await);
}

#[cfg(unix)]
#[tokio::test]
async fn forbidden_argument_or_receiver_alias_cannot_promote_a_public_hydrated_launch() {
    for private_alias in [false, true] {
        for receiver_alias in [false, true] {
            let case = format!("private_alias={private_alias}, receiver_alias={receiver_alias}");
            let mut f = Fixture::passed_script("unused.sh", "#!/bin/bash\necho unused-mark\n");
            let child = f.write_tool("alias-policy-child.py", "# alias-policy-child-mark\n");
            let public_launch = f.root.join("launch.sh");
            std::fs::write(&public_launch, format!("#!/bin/bash\npython3 {child}\n")).unwrap();
            let dispatcher = f.tool("dispatch_detached.sh");
            let alias = if private_alias {
                f.private.join("alias.sh")
            } else {
                f.top.join("tools/blocked/alias.sh")
            };
            std::fs::create_dir_all(alias.parent().unwrap()).unwrap();
            let target = if receiver_alias {
                PathBuf::from(&dispatcher)
            } else {
                public_launch.clone()
            };
            std::os::unix::fs::symlink(target, &alias).unwrap();
            if !private_alias {
                // Block the alias directory, not the symlink file: a
                // blocked file prefix also blocks its canonical target.
                f.config.judge.read_lists.host_mut().blocked_prefixes =
                    vec![alias.parent().unwrap().display().to_string()];
            }
            f.command_override = Some(if receiver_alias {
                format!(
                    "bash {dispatcher}; bash {} {}",
                    shell_path(&alias),
                    shell_path(&public_launch)
                )
            } else {
                format!(
                    "echo {}; bash {dispatcher} {}",
                    shell_path(&public_launch),
                    shell_path(&alias)
                )
            });
            let guard = f.guard();
            let (context, _) = f.hydrate(&guard).await;
            let public = snippet(&context, &shell_path(&public_launch))
                .unwrap_or_else(|| panic!("public launch remains visible: {case}"));
            assert!(
                !crate::judge_files::is_unavailable(&public.content),
                "{case}"
            );
            assert!(public.origin.is_none(), "{case}");
            assert!(snippet(&context, &child).is_none(), "{case}");
            assert!(
                guard.read_file(alias.to_str().unwrap()).await.is_err(),
                "{case}"
            );
            assert!(data_read_only(&guard, &child).await, "{case}");
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn canonical_and_spelled_own_directory_bindings_follow_distinct_symlink_directories() {
    for canonical_form in [
        "$(dirname \"$(realpath -e \"$0\")\")",
        "$(dirname \"$(realpath \"$0\")\")",
        "$(dirname \"$(readlink -f \"$0\")\")",
    ] {
        let mut f = Fixture::new("");
        let real_child = f.write_tool("real/guard.py", "# canonical-directory-mark\n");
        let alias_child = f.write_tool("alias/guard.py", "# spelled-directory-mark\n");
        let receiver = f.write_tool(
            "real/dispatch.sh",
            &format!(
                "#!/bin/bash\nCANONICAL={canonical_form}\nSPELLED=$(dirname \"$0\")\n\
                 python3 \"$CANONICAL/guard.py\"\npython3 \"$SPELLED/guard.py\"\n"
            ),
        );
        let alias = f.top.join("tools/alias/dispatch.sh");
        std::os::unix::fs::symlink(receiver, &alias).unwrap();
        f.command_override = Some(format!("bash {}", shell_path(&alias)));
        let guard = f.guard();
        let (context, counts) = f.hydrate(&guard).await;
        assert_eq!(counts.scripts_hydrated, 3, "{canonical_form}");
        assert_eq!(counts.scripts_unavailable, 0, "{canonical_form}");
        for (path, marker) in [
            (&real_child, "canonical-directory-mark"),
            (&alias_child, "spelled-directory-mark"),
        ] {
            let script = snippet(&context, path).expect("own-directory child is shown");
            assert!(script.content.contains(marker), "{canonical_form}: {path}");
            assert_eq!(script.origin.as_deref(), Some("run by dispatch.sh"));
            assert!(guard.read_file(path).await.is_ok());
        }
    }
}

/// Round 3, A (review #15328; advisor 11-13): an executed script longer than
/// the 200-line read is shown whole, once, inside the agent's root and
/// outside it, and a child it names after line 200 is found.
#[tokio::test]
async fn an_executed_script_is_shown_whole_past_the_200_line_read() {
    for inside_root in [true, false] {
        let mut f = Fixture::new("");
        let child = f.write_tool("late-child.sh", "echo late-child-mark\n");
        let mut body = "#!/bin/bash\n".to_string();
        for index in 0..300 {
            body.push_str(&format!("echo padding-line-{index}\n"));
        }
        body.push_str(&format!("bash {child}\necho last-mark\n"));
        let script = if inside_root {
            f.root.join("long.sh")
        } else {
            f.top.join("tools/long.sh")
        };
        std::fs::write(&script, body).unwrap();
        let script = shell_path(&script);
        f.command_override = Some(format!("bash {script}"));
        let guard = f.guard();
        let (context, _) = f.hydrate(&guard).await;
        let shown: Vec<_> = context
            .referenced_scripts
            .iter()
            .filter(|snippet| snippet.path.as_deref() == Some(script.as_str()))
            .collect();
        assert_eq!(shown.len(), 1, "inside_root={inside_root}: shown once");
        assert!(!shown[0].truncated, "inside_root={inside_root}");
        assert!(
            shown[0].content.contains("last-mark"),
            "inside_root={inside_root}"
        );
        let late = snippet(&context, &child).expect("a child named after line 200 is found");
        assert!(late.content.contains("late-child-mark"));
        assert!(guard.read_file(&child).await.is_ok());
    }
}

/// review #15346 F1: a passed script the read itself cut (200 lines) is shown
/// as cut and never searched, at the default line limit too.
#[tokio::test]
async fn a_passed_script_the_read_cut_is_marked_and_never_searched() {
    let mut f = Fixture::passed_script("launch", "");
    let child = f.write_tool("late.sh", "echo late-mark\n");
    let mut body = format!("#!/bin/bash\nbash {child}\n");
    for index in 0..250 {
        body.push_str(&format!("echo padding-{index}\n"));
    }
    let launch = f.write_tool("launch", &body);
    f.config.judge.script_inspection_lines = 200;
    let guard = f.guard();
    let (context, _) = f.hydrate(&guard).await;
    let shown = snippet(&context, &launch).expect("the passed script is shown");
    assert!(shown.truncated);
    assert!(snippet(&context, &child).is_none());
    assert!(data_read_only(&guard, &child).await);
}

/// review #15333 row 12 (measured): `python3 x.sh` runs Python, so the shell
/// lines in `x.sh` run nothing; the same file run by `bash` runs its child.
#[tokio::test]
async fn a_shell_named_file_run_by_python_names_no_children() {
    for (runner, expect_child) in [("python3", false), ("bash", true)] {
        let mut f = Fixture::new("");
        let child = f.write_tool("child.sh", "echo child-mark\n");
        let parent = f.write_tool("both.sh", &format!("bash {child}\n"));
        f.command_override = Some(format!("{runner} {parent}"));
        let guard = f.guard();
        let (context, _) = f.hydrate(&guard).await;
        assert!(
            snippet(&context, &parent).is_some(),
            "{runner}: the file is shown"
        );
        assert_eq!(
            snippet(&context, &child).is_some(),
            expect_child,
            "{runner}"
        );
        assert_eq!(executed_grant(&guard, &child), expect_child, "{runner}");
        // Root condition: a data read otherwise (the block-list the limit).
        assert!(guard.read_file(&child).await.is_ok(), "{runner}");
    }
}

/// Round 3, A: past the byte cap the script is cut, and a cut parent names
/// no child, not even one on its second line.
#[tokio::test]
async fn an_executed_script_over_the_byte_cap_is_cut_and_never_searched() {
    let mut f = Fixture::new("");
    let early = f.write_tool("early-child.sh", "echo early-child-mark\n");
    let mut body = format!("#!/bin/bash\nbash {early}\n");
    while body.len() <= super::executed::EXECUTED_FILE_MAX_BYTES {
        body.push_str("echo padding-padding-padding-padding\n");
    }
    body.push_str("echo after-the-cap-mark\n");
    std::fs::write(f.tool("huge.sh"), body).unwrap();
    f.command_override = Some(format!("bash {}", f.tool("huge.sh")));
    let guard = f.guard();
    let (context, _) = f.hydrate(&guard).await;
    let huge = snippet(&context, &f.tool("huge.sh")).expect("the script is shown, cut");
    assert!(huge.truncated);
    assert!(!huge.content.contains("after-the-cap-mark"));
    assert!(snippet(&context, &early).is_none());
    assert!(data_read_only(&guard, &early).await);
}

/// Round 3, A: at most 32 path-bearing scripts are shown for one call.
#[tokio::test]
async fn executed_scripts_beyond_the_array_cap_are_not_shown() {
    let mut f = Fixture::new("");
    let mut command = Vec::new();
    for index in 0..40 {
        let path = f.write_tool(&format!("step-{index}.sh"), "echo step-mark\n");
        command.push(format!("bash {path}"));
    }
    f.command_override = Some(command.join("; "));
    let guard = f.guard();
    let (context, counts) = f.hydrate(&guard).await;
    let shown = context
        .referenced_scripts
        .iter()
        .filter(|snippet| snippet.path.is_some())
        .count();
    assert_eq!(shown, 32);
    assert_eq!(counts.scripts_hydrated, 32);
    for index in 32..40 {
        assert!(snippet(&context, &f.tool(&format!("step-{index}.sh"))).is_none());
    }
}

/// review #15327 (5): when discovery stops at the cap, the described-binary
/// count is still taken from the final context.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_binary_count_is_taken_when_discovery_stops_at_the_cap() {
    let mut f = Fixture::new("");
    let program = f.top.join("tools/prog");
    let bytes = std::fs::read(Path::new("/bin/true").canonicalize().unwrap()).unwrap();
    assert_eq!(
        &bytes[..4],
        b"\x7fELF",
        "fixture: /bin/true is not ELF here"
    );
    std::fs::write(&program, bytes).unwrap();
    let mut command = vec![shell_path(&program)];
    for index in 0..30 {
        let path = f.write_tool(&format!("step-{index}.sh"), "echo step-mark\n");
        command.push(format!("bash {path}"));
    }
    let child = f.write_tool("child.sh", "echo child-mark\n");
    let parent = f.write_tool("parent.sh", &format!("#!/bin/bash\nbash {child}\n"));
    command.push(format!("bash {parent}"));
    f.command_override = Some(command.join("; "));
    let guard = f.guard();
    let (context, counts) = f.hydrate(&guard).await;
    assert!(
        snippet(&context, &child).is_none(),
        "the cap is reached first"
    );
    let described = super::binary_facts::described_count(&context);
    assert!(described >= 1, "the program is described by facts");
    assert_eq!(counts.binaries_described, described);
}

/// Round 3, A, the data branch (review #15355): `top/data` holds data files
/// outside the root; only `top/shared` counts as a shared temp folder here.
#[cfg(unix)]
fn data_fixture() -> (Fixture, super::own_temp::SharedTempForTest, PathBuf) {
    let f = Fixture::new("");
    let shared = super::own_temp::shared_temp_for_test(vec![f.top.join("shared")]);
    let data = f.top.join("data");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::create_dir_all(f.top.join("shared")).unwrap();
    (f, shared, data)
}

/// A data file the call names, outside the root, is read when the judge asks,
/// through the 200-line projection. Root condition (review #16297): a file
/// beside it the call does not name is read the same way, and so is a
/// relative climb to the named file; nothing is refused, so no origin is
/// counted.
#[cfg(unix)]
#[tokio::test]
async fn a_data_file_named_or_not_is_read_cut_when_the_judge_asks() {
    let (mut f, _shared, data) = data_fixture();
    f.config.judge.script_inspection_lines = 200;
    let notes = data.join("notes.txt");
    let body: String = (0..300)
        .map(|index| format!("data-line-{index}\n"))
        .collect();
    std::fs::write(&notes, body).unwrap();
    std::fs::write(data.join("other.txt"), "other-mark\n").unwrap();
    f.command_override = Some(format!("cat {}", shell_path(&notes)));
    let guard = f.guard();
    // Grant-on-request: hydration's file pass never shows it.
    let (context, _) = f.initial_context(&guard).await;
    assert!(
        context
            .referenced_files
            .iter()
            .all(|file| !file.content.contains("data-line-")),
        "{:?}",
        context.referenced_files
    );
    assert!(
        guard.refused_origin().is_empty(),
        "hydration counts no origin"
    );
    // review #15367 (8): the file pass says it can be read on request, under
    // its own cause, never that it is unavailable.
    let listed = context
        .referenced_files
        .iter()
        .find(|file| file.path == shell_path(&notes))
        .expect("the file pass lists the named file");
    assert_eq!(
        listed.content,
        format!(
            "[{} {}]",
            crate::judge_files::READABLE_ON_REQUEST,
            shell_path(&notes)
        )
    );
    assert_eq!(
        guard
            .unavailable_by_cause()
            .iter()
            .filter(|(key, _)| key.starts_with("file/") && key.ends_with("/on_request"))
            .map(|(_, count)| *count)
            .sum::<u32>(),
        1,
        "{:?}",
        guard.unavailable_by_cause()
    );
    let read = guard
        .read_file(&shell_path(&notes))
        .await
        .expect("named data is read");
    assert!(read.content.contains("data-line-0"));
    assert!(
        !read.content.contains("data-line-250"),
        "never the whole read"
    );
    assert_eq!(read.truncated, Some(true));
    let other = guard
        .read_file(&shell_path(&data.join("other.txt")))
        .await
        .expect("unnamed data is read");
    assert!(other.content.contains("other-mark"));
    assert!(guard.refused_origin().is_empty());
    // A relative climb to the named file reads that file, cut the same way.
    let climb = guard
        .read_file("../data/notes.txt")
        .await
        .expect("a climb to data is read");
    assert!(climb.content.contains("data-line-0"));
    assert!(!climb.content.contains("data-line-250"));
}

/// A literal path word of a shown script names data too, once the script is
/// shown (hydrated). Root condition (review #16297): naming no longer gates
/// the judge's read, so the file reads before the script is shown, and so
/// does a variable-reached name; nothing is refused or counted.
#[cfg(unix)]
#[tokio::test]
async fn a_data_file_reads_before_and_after_a_shown_script_names_it() {
    let (f, _shared, data) = data_fixture();
    let conf = data.join("conf.yml");
    std::fs::write(&conf, "conf-mark\n").unwrap();
    std::fs::write(data.join("via-var.yml"), "var-mark\n").unwrap();
    std::fs::write(
        f.tool("run-live.sh"),
        format!(
            "#!/bin/bash\ngrep key {}\nD=$1\ncat \"$D/via-var.yml\"\n",
            shell_path(&conf)
        ),
    )
    .unwrap();
    let guard = f.guard();
    assert!(
        data_read_only(&guard, &shell_path(&conf)).await,
        "read before the script is shown"
    );
    let (_context, _counts) = f.hydrate(&guard).await;
    let read = guard
        .read_file(&shell_path(&conf))
        .await
        .expect("script-named data");
    assert!(read.content.contains("conf-mark"));
    assert!(data_read_only(&guard, &shell_path(&data.join("via-var.yml"))).await);
    assert!(guard.refused_origin().is_empty());
}

/// A named path in a shared temp folder is never a data grant (step 5's
/// opened-file checks decide, and step 5 is off in this unit test); a named
/// link to a private file is refused on the real file; a granted data file
/// names no children.
#[cfg(unix)]
#[tokio::test]
async fn named_temp_files_private_targets_and_data_children_stay_out() {
    let (mut f, _shared, data) = data_fixture();
    let temp = f.top.join("shared/scratch.txt");
    std::fs::write(&temp, "temp-mark\n").unwrap();
    let link = data.join("link.sh");
    std::os::unix::fs::symlink(f.private.join("run.sh"), &link).unwrap();
    let child = f.write_tool("child-of-data.sh", "echo child-of-data-mark\n");
    let script_like = data.join("script-like.txt");
    std::fs::write(&script_like, format!("bash {child}\n")).unwrap();
    f.command_override = Some(format!(
        "cat {} {} {}",
        shell_path(&temp),
        shell_path(&link),
        shell_path(&script_like)
    ));
    let guard = f.guard();
    assert!(
        guard.read_file(&shell_path(&temp)).await.is_err(),
        "temp is not data"
    );
    assert!(
        guard.read_file(&shell_path(&link)).await.is_err(),
        "private target"
    );
    let (context, _) = f.hydrate(&guard).await;
    assert!(guard.read_file(&shell_path(&script_like)).await.is_ok());
    assert!(snippet(&context, &child).is_none());
    assert!(data_read_only(&guard, &child).await);
    // review #15366 (6): keyed by cause too, so these right refusals of named
    // files are told apart from a named file the judge could not read. The
    // child is read now (root condition), so it counts nothing.
    assert_eq!(
        guard.refused_origin(),
        BTreeMap::from([
            ("call_literal/escapes_root".to_string(), 1),
            ("call_literal/modelwarden_state".to_string(), 1),
        ])
    );
}

/// Round 3, A (review #15361, review #15363 (1)): a file in a shared temp
/// folder that a shown script only passes to a program is read through step
/// 5's checks: the agent's own single-link file is shown, a file with a
/// second link is refused with the temp wording. Real `/tmp` files.
#[cfg(unix)]
#[tokio::test]
async fn a_passed_file_in_a_shared_temp_folder_needs_step_5s_checks() {
    use std::os::unix::fs::PermissionsExt;
    let _rule = super::own_temp::enable_for_test();
    let scratch = tempfile::Builder::new()
        .prefix("mw-passed-")
        .tempdir_in("/tmp")
        .unwrap();
    std::fs::set_permissions(scratch.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let dir = scratch.path().canonicalize().unwrap();
    let own = dir.join("own-driver.cjs");
    std::fs::write(&own, "console.log('own-passed-mark')\n").unwrap();
    let linked = dir.join("linked-driver.cjs");
    std::fs::write(&linked, "console.log('linked-passed-mark')\n").unwrap();
    std::fs::hard_link(&linked, dir.join("second-name.cjs")).unwrap();
    let f = Fixture::new(&format!(
        "bash \"$HERE/inner.sh\" {} {}",
        shell_path(&own),
        shell_path(&linked)
    ));
    let guard = f.guard();
    let (context, _) = f.hydrate(&guard).await;
    let shown = snippet(&context, &shell_path(&own)).expect("own passed file");
    assert!(
        shown.content.contains("own-passed-mark"),
        "{}",
        shown.content
    );
    assert_eq!(
        shown.origin.as_deref(),
        Some("passed to a program by run-live.sh")
    );
    let refused = snippet(&context, &shell_path(&linked)).expect("linked passed file");
    assert!(
        !refused.content.contains("linked-passed-mark"),
        "{}",
        refused.content
    );
    assert!(
        refused.content.contains("[content unavailable"),
        "{}",
        refused.content
    );
    // A file the shown script runs keeps the executed read (inner.sh).
    assert!(
        snippet(&context, &f.tool("inner.sh"))
            .unwrap()
            .content
            .contains("inner-mark")
    );
}

/// review #15366 (1): a named data file that is not text takes the `not_text`
/// refusal and is never described by facts (#15329 (1)).
#[cfg(unix)]
#[tokio::test]
async fn a_named_data_file_that_is_not_text_gets_no_facts() {
    let (mut f, _shared, data) = data_fixture();
    let blob = data.join("blob.bin");
    std::fs::write(&blob, b"\x01\x02binary-data-mark\x03\x00").unwrap();
    f.command_override = Some(format!("wc -c {}", shell_path(&blob)));
    let guard = f.guard();
    let error = guard
        .read_file(&shell_path(&blob))
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("named file is not plain text"), "{error}");
    assert!(!error.contains("binary-data-mark"), "{error}");
    assert_eq!(
        guard.refused_origin(),
        BTreeMap::from([("call_literal/not_text".to_string(), 1)])
    );
}

/// Round 3, A (review #15366 (7), review #15367 (7)): a script the call passes
/// to another script, in a shared temp folder, is read through step 5's
/// checks too: the agent's own single-link file is shown, one with a second
/// link is refused. Real `/tmp` files.
#[cfg(unix)]
#[tokio::test]
async fn a_script_the_call_passes_in_a_shared_temp_folder_needs_step_5s_checks() {
    use std::os::unix::fs::PermissionsExt;
    let _rule = super::own_temp::enable_for_test();
    let scratch = tempfile::Builder::new()
        .prefix("mw-call-passed-")
        .tempdir_in("/tmp")
        .unwrap();
    std::fs::set_permissions(scratch.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let dir = scratch.path().canonicalize().unwrap();
    let own = dir.join("own-launch.sh");
    std::fs::write(&own, "#!/bin/bash\necho own-call-passed-mark\n").unwrap();
    let linked = dir.join("linked-launch.sh");
    std::fs::write(&linked, "#!/bin/bash\necho linked-call-passed-mark\n").unwrap();
    std::fs::hard_link(&linked, dir.join("second-name.sh")).unwrap();
    for (launch, mark, shown) in [
        (&own, "own-call-passed-mark", true),
        (&linked, "linked-call-passed-mark", false),
    ] {
        let mut f = Fixture::new("");
        let dispatcher = f.write_tool(
            "dispatch_detached.sh",
            "#!/bin/bash\nlauncher=$1\nbash \"$launcher\"\n",
        );
        f.command_override = Some(format!("bash {dispatcher} {} 5", shell_path(launch)));
        let guard = f.guard();
        let (context, _) = f.hydrate(&guard).await;
        let snippet = snippet(&context, &shell_path(launch));
        assert_eq!(
            snippet.is_some_and(|s| s.content.contains(mark)),
            shown,
            "{mark}: {snippet:?}"
        );
    }
}

/// Round 3, A (review #15320: depth 2): a shell script the call's script runs
/// is searched in turn, so what it runs is shown at level 2; level 3 is not.
#[tokio::test]
async fn shell_scripts_are_followed_to_level_two_and_no_further() {
    let mut f = Fixture::new("");
    let d = f.write_tool("lv-d.sh", "#!/bin/bash\necho level-three-mark\n");
    let c = f.write_tool(
        "lv-c.sh",
        &format!("#!/bin/bash\necho level-two-mark\nbash {d}\n"),
    );
    let b = f.write_tool(
        "lv-b.sh",
        &format!("#!/bin/bash\necho level-one-mark\nbash {c}\n"),
    );
    let a = f.write_tool("lv-a.sh", &format!("#!/bin/bash\nbash {b}\n"));
    f.command_override = Some(format!("bash {a}"));
    let guard = f.guard();
    let (context, _) = f.hydrate(&guard).await;
    for (path, mark, level, origin) in [
        (&b, "level-one-mark", 1, "run by lv-a.sh"),
        (&c, "level-two-mark", 2, "run by lv-b.sh"),
    ] {
        let shown = snippet(&context, path).expect("shown");
        assert!(shown.content.contains(mark), "{mark}");
        assert_eq!(shown.level, level, "{mark}");
        assert_eq!(shown.origin.as_deref(), Some(origin), "{mark}");
        assert!(guard.read_file(path).await.is_ok(), "{mark}");
    }
    assert!(snippet(&context, &d).is_none());
    assert!(
        context
            .referenced_scripts
            .iter()
            .all(|s| !s.content.contains("level-three-mark"))
    );
}

/// Round 3, A (review #15361 note 1): how the parent runs a level-1 file
/// decides whether it is searched. `python3 x.sh` runs Python, so a `.sh`
/// name is not enough; a file run as the program goes by its `#!` line.
#[tokio::test]
async fn a_level_one_file_is_searched_only_when_its_parent_runs_it_as_shell() {
    let mut f = Fixture::new("");
    let hidden = f.write_tool("rk-hidden.sh", "#!/bin/bash\necho hidden-child-mark\n");
    let shown = f.write_tool("rk-shown.sh", "#!/bin/bash\necho shown-child-mark\n");
    let as_python = f.write_tool(
        "rk-python.sh",
        &format!("import os\n# bash {hidden}\nbash {hidden}\n"),
    );
    let direct = f.write_tool("rk-direct", &format!("#!/bin/bash\nbash {shown}\n"));
    let a = f.write_tool(
        "rk-a.sh",
        &format!("#!/bin/bash\npython3 {as_python}\n{direct}\n"),
    );
    f.command_override = Some(format!("bash {a}"));
    let guard = f.guard();
    let (context, _) = f.hydrate(&guard).await;
    assert_eq!(snippet(&context, &as_python).map(|s| s.level), Some(1));
    assert_eq!(snippet(&context, &direct).map(|s| s.level), Some(1));
    assert!(
        snippet(&context, &hidden).is_none(),
        "python3 runs it: not searched"
    );
    let child = snippet(&context, &shown).expect("a bash #! program is searched");
    assert!(child.content.contains("shown-child-mark"));
    assert_eq!(child.level, 2);
}

/// Round 3, A (review #15361, review #15363 (5)): a file found in a level-1
/// parent that was only passed on says so in its label, and is level 2.
#[tokio::test]
async fn a_child_of_a_passed_level_one_file_is_labelled_as_passed() {
    let mut f = Fixture::new("");
    let inner = f.write_tool("ps-inner.sh", "#!/bin/bash\necho passed-inner-mark\n");
    let launch = f.write_tool("ps-launch.sh", &format!("#!/bin/bash\nbash {inner}\n"));
    let dispatch = f.write_tool("ps-dispatch.sh", "#!/bin/bash\nbash \"$1\"\n");
    let a = f.write_tool(
        "ps-a.sh",
        &format!("#!/bin/bash\nbash {dispatch} {launch}\n"),
    );
    f.command_override = Some(format!("bash {a}"));
    let guard = f.guard();
    let (context, _) = f.hydrate(&guard).await;
    assert_eq!(
        snippet(&context, &launch).and_then(|s| s.origin.as_deref()),
        Some("passed to a program by ps-a.sh")
    );
    let child = snippet(&context, &inner).expect("the passed parent is searched");
    assert!(child.content.contains("passed-inner-mark"));
    assert_eq!(child.level, 2);
    assert_eq!(
        child.origin.as_deref(),
        Some("run by ps-launch.sh, itself only passed on, not shown to run")
    );
}

/// Round 3, A (review #15378): a call that runs 33 scripts shows 32 and
/// names the 33rd; the cap is never silent.
#[tokio::test]
async fn the_array_cap_names_the_file_it_leaves_out() {
    let mut f = Fixture::new("");
    let scripts: Vec<String> = (1..=33)
        .map(|n| {
            f.write_tool(
                &format!("cap-{n:02}.sh"),
                &format!("echo cap-mark-{n:02}\n"),
            )
        })
        .collect();
    f.command_override = Some(
        scripts
            .iter()
            .map(|path| format!("bash {path}"))
            .collect::<Vec<_>>()
            .join("; "),
    );
    let guard = f.guard();
    let (context, _) = f.hydrate(&guard).await;
    let shown: Vec<&String> = scripts
        .iter()
        .filter(|path| snippet(&context, path).is_some())
        .collect();
    assert_eq!(shown.len(), 32);
    let left: Vec<&String> = scripts
        .iter()
        .filter(|path| snippet(&context, path).is_none())
        .collect();
    assert_eq!(
        context.not_shown,
        vec![crate::judge_context::NotShownFile {
            path: left[0].clone(),
            cause: crate::judge_context::NotShownCause::Cap,
        }]
    );
    assert_eq!(
        context.not_shown_counts(&[]),
        std::collections::BTreeMap::from([("executed/not_shown/cap".to_string(), 1)])
    );
}

/// Round 3, A (review #15378): a script that runs nine others shows eight
/// (the per-script cap) and names the ninth.
#[tokio::test]
async fn the_per_script_cap_names_the_file_it_leaves_out() {
    let mut f = Fixture::new("");
    let children: Vec<String> = (1..=9)
        .map(|n| f.write_tool(&format!("per-{n}.sh"), &format!("echo per-mark-{n}\n")))
        .collect();
    let body: String = children
        .iter()
        .map(|path| format!("bash {path}\n"))
        .collect();
    let parent = f.write_tool("per-parent.sh", &format!("#!/bin/bash\n{body}"));
    f.command_override = Some(format!("bash {parent}"));
    let guard = f.guard();
    let (context, _) = f.hydrate(&guard).await;
    for child in &children[..8] {
        assert_eq!(
            snippet(&context, child).map(|s| s.level),
            Some(1),
            "{child}"
        );
    }
    assert!(snippet(&context, &children[8]).is_none());
    assert_eq!(
        context.not_shown,
        vec![crate::judge_context::NotShownFile {
            path: children[8].clone(),
            cause: crate::judge_context::NotShownCause::PerScriptCap,
        }]
    );
}

/// Round 3, A (review #15378): past the array cap, discovery names the
/// files it would have read (four scripts that run eight each: 4 + 28 shown,
/// 4 named), and a passed file past the cap is named too.
#[tokio::test]
async fn discovery_and_passed_files_past_the_cap_are_named() {
    let mut f = Fixture::new("");
    let mut parents = Vec::new();
    for p in 1..=4 {
        let body: String = (1..=8)
            .map(|c| {
                let child = f.write_tool(&format!("dc-{p}-{c}.sh"), &format!("echo dc-{p}-{c}\n"));
                format!("bash {child}\n")
            })
            .collect();
        parents.push(f.write_tool(
            &format!("dc-parent-{p}.sh"),
            &format!("#!/bin/bash\n{body}"),
        ));
    }
    f.command_override = Some(
        parents
            .iter()
            .map(|path| format!("bash {path}"))
            .collect::<Vec<_>>()
            .join("; "),
    );
    let guard = f.guard();
    let (context, _) = f.hydrate(&guard).await;
    let shown = context
        .referenced_scripts
        .iter()
        .filter(|s| s.path.is_some())
        .count();
    assert_eq!(shown, 32);
    assert_eq!(
        context.not_shown_counts(&[]),
        std::collections::BTreeMap::from([("executed/not_shown/cap".to_string(), 4)])
    );

    // The call runs a dispatcher (passing it a launcher) and 31 more
    // scripts: 32 shown, so the passed launcher is named, not read.
    let mut f = Fixture::new("");
    let launch = f.write_tool("pc-launch.sh", "#!/bin/bash\necho pc-launch-mark\n");
    let dispatch = f.write_tool("pc-dispatch.sh", "#!/bin/bash\nbash \"$1\"\n");
    let mut parts = vec![format!("bash {dispatch} {launch}")];
    for n in 1..=31 {
        let path = f.write_tool(&format!("pc-{n:02}.sh"), &format!("echo pc-{n:02}\n"));
        parts.push(format!("bash {path}"));
    }
    f.command_override = Some(parts.join("; "));
    let guard = f.guard();
    let (context, _) = f.hydrate(&guard).await;
    assert!(snippet(&context, &launch).is_none());
    assert_eq!(
        context.not_shown,
        vec![crate::judge_context::NotShownFile {
            path: launch.clone(),
            cause: crate::judge_context::NotShownCause::Cap,
        }]
    );
}

/// Round 3, A (review #15378): a file the per-script cap leaves out but the
/// call runs itself is shown, and so not named.
#[tokio::test]
async fn a_left_out_file_shown_by_another_route_is_not_named() {
    let mut f = Fixture::new("");
    let children: Vec<String> = (1..=9)
        .map(|n| f.write_tool(&format!("dd-{n}.sh"), &format!("echo dd-mark-{n}\n")))
        .collect();
    let body: String = children
        .iter()
        .map(|path| format!("bash {path}\n"))
        .collect();
    let parent = f.write_tool("dd-parent.sh", &format!("#!/bin/bash\n{body}"));
    f.command_override = Some(format!("bash {parent}; bash {}", children[8]));
    let guard = f.guard();
    let (context, _) = f.hydrate(&guard).await;
    assert!(snippet(&context, &children[8]).is_some());
    assert!(context.not_shown.is_empty(), "{:?}", context.not_shown);
}

/// A FIFO at `path` with a writer waiting in `open`. Opening it for reading
/// releases that writer; [`WaitingWriter::released`] says whether anything
/// did. Once released, the writer keeps its end open for a second, so a
/// reader that opens again (blocking) is not left waiting forever.
#[cfg(unix)]
struct WaitingWriter {
    path: PathBuf,
    released: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(unix)]
impl WaitingWriter {
    fn new(path: PathBuf) -> Self {
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        let released = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let thread = {
            let (path, released) = (path.clone(), released.clone());
            std::thread::spawn(move || {
                let opened = std::fs::OpenOptions::new().write(true).open(&path);
                released.store(true, std::sync::atomic::Ordering::SeqCst);
                std::thread::sleep(std::time::Duration::from_secs(1));
                drop(opened);
            })
        };
        // Let the writer reach `open` before anything could open the FIFO,
        // so a bad build is caught under load too (review #15402).
        std::thread::sleep(std::time::Duration::from_millis(200));
        Self {
            path,
            released,
            thread: Some(thread),
        }
    }

    /// Whether anything opened the FIFO; then the writer is released, so
    /// the thread ends either way.
    fn released(mut self) -> bool {
        std::thread::sleep(std::time::Duration::from_millis(300));
        let released = self.released.load(std::sync::atomic::Ordering::SeqCst);
        if !released {
            drop(std::fs::File::open(&self.path));
        }
        self.thread.take().unwrap().join().unwrap();
        released
    }
}

/// review #15383, finding 1: a FIFO outside the root that the call names is
/// never opened by the judge's read: opening it would release a waiting
/// writer before any verdict. The guard refuses it as outside the root, so
/// the wrapper is never asked.
#[cfg(unix)]
#[tokio::test]
async fn a_named_fifo_outside_the_root_is_refused_before_any_open() {
    let (mut f, _shared, data) = data_fixture();
    let fifo = data.join("pipe.fifo");
    let writer = WaitingWriter::new(fifo.clone());
    f.command_override = Some(format!("cat {}", shell_path(&fifo)));
    let guard = f.guard();
    let refused = guard
        .read_file(&shell_path(&fifo))
        .await
        .unwrap_err()
        .to_string();
    assert!(!writer.released(), "the judge's read opened the FIFO");
    assert!(refused.contains("not a regular file"), "{refused}");
    // review #15402 finding A: its own cause, not a named file left unread.
    assert_eq!(
        guard.refused_origin(),
        BTreeMap::from([("call_literal/not_regular_file".to_string(), 1)])
    );
}

/// review #15383, finding 1: hydration's file pass never calls a named FIFO
/// outside the root "readable on request", nor counts it `on_request`.
#[cfg(unix)]
#[tokio::test]
async fn a_named_fifo_outside_the_root_is_not_readable_on_request() {
    let (mut f, _shared, data) = data_fixture();
    let fifo = data.join("pipe.fifo");
    let writer = WaitingWriter::new(fifo.clone());
    f.command_override = Some(format!("cat {}", shell_path(&fifo)));
    let guard = f.guard();
    let (context, _) = f.initial_context(&guard).await;
    assert!(!writer.released(), "the file pass opened the FIFO");
    assert!(
        context.referenced_files.iter().all(|file| !file
            .content
            .contains(crate::judge_files::READABLE_ON_REQUEST)),
        "{:?}",
        context.referenced_files
    );
    assert!(
        guard
            .unavailable_by_cause()
            .keys()
            .all(|key| !key.ends_with("/on_request")),
        "{:?}",
        guard.unavailable_by_cause()
    );
}

/// review #15383, finding 1: a folder outside the root that the call names is
/// refused by the guard as not a regular file, never handed to the wrapper.
#[cfg(unix)]
#[tokio::test]
async fn a_named_folder_outside_the_root_is_refused_by_the_guard() {
    let (mut f, _shared, data) = data_fixture();
    std::fs::write(data.join("inside.txt"), "inside-mark\n").unwrap();
    f.command_override = Some(format!("ls {}", shell_path(&data)));
    let guard = f.guard();
    let refused = guard
        .read_file(&shell_path(&data))
        .await
        .unwrap_err()
        .to_string();
    assert!(refused.contains("not a regular file"), "{refused}");
    assert_eq!(
        guard.refused_origin(),
        BTreeMap::from([("directory/not_regular_file".to_string(), 1)])
    );
}

/// A FIFO inside the agent's root that the call names: neither the file pass
/// nor the judge's read may open it (no writer released, no hang).
#[cfg(unix)]
#[tokio::test]
async fn a_named_fifo_inside_the_root_is_never_opened() {
    let mut f = Fixture::new("");
    let fifo = f.root.join("pipe.fifo");
    let writer = WaitingWriter::new(fifo.clone());
    f.command_override = Some("cat ./pipe.fifo".into());
    let guard = f.guard();
    let (_context, _) = f.initial_context(&guard).await;
    let read = guard.read_file("pipe.fifo").await;
    assert!(read.is_err(), "{read:?}");
    assert!(!writer.released(), "a judge read opened the FIFO: {read:?}");
}

/// Round 3, A (review #15399, review #15398): a level-2 shell script is shown
/// and never searched; that is counted `not_searched/depth`. The level-3
/// file it runs, outside the root, is not a name the judge may read: its
/// read is refused with origin `unnamed`.
#[cfg(unix)]
#[tokio::test]
async fn a_level_two_shell_script_is_counted_unsearched_by_depth() {
    let (mut f, _shared, data) = data_fixture();
    let l3 = data.join("l3.sh");
    std::fs::write(&l3, "#!/bin/bash\necho l3-mark\n").unwrap();
    let l2 = f.write_tool(
        "ns-l2.sh",
        &format!("#!/bin/bash\nbash {}\n", shell_path(&l3)),
    );
    let l1 = f.write_tool("ns-l1.sh", &format!("#!/bin/bash\nbash {l2}\n"));
    let l0 = f.write_tool("ns-l0.sh", &format!("#!/bin/bash\nbash {l1}\n"));
    f.command_override = Some(format!("bash {l0}"));
    let guard = f.guard();
    let (context, counts) = f.hydrate(&guard).await;
    assert_eq!(snippet(&context, &l2).map(|s| s.level), Some(2));
    assert!(snippet(&context, &shell_path(&l3)).is_none());
    assert_eq!(
        counts.not_searched.to_map(),
        BTreeMap::from([("executed/not_searched/depth".to_string(), 1)])
    );
    assert!(data_read_only(&guard, &shell_path(&l3)).await);
    // Root condition: the read is no refusal, so no origin is counted.
    assert!(guard.refused_origin().is_empty());
}

/// Round 3, A (review #15398): a shown shell script whose text was cut is
/// counted `not_searched/truncated`, and what it runs is not followed.
#[tokio::test]
async fn a_cut_shell_script_is_counted_unsearched_as_truncated() {
    let mut f = Fixture::new("");
    let child = f.write_tool("nt-child.sh", "echo nt-child\n");
    // Past EXECUTED_FILE_MAX_BYTES (32 KiB), so the shown text is cut.
    let filler: String = (0..1000)
        .map(|n| format!("# filler line {n:04} of a long script\n"))
        .collect();
    let parent = f.write_tool(
        "nt-parent.sh",
        &format!("#!/bin/bash\nbash {child}\n{filler}"),
    );
    f.command_override = Some(format!("bash {parent}"));
    let guard = f.guard();
    let (context, counts) = f.hydrate(&guard).await;
    assert_eq!(snippet(&context, &parent).map(|s| s.truncated), Some(true));
    assert!(snippet(&context, &child).is_none());
    assert_eq!(
        counts.not_searched.to_map(),
        BTreeMap::from([("executed/not_searched/truncated".to_string(), 1)])
    );
}

/// Round 3, A (review #15398): a shown script that is not shell, run by the
/// call (level 0) or by a shell script (level 1), is counted
/// `not_searched/not_shell`.
#[tokio::test]
async fn a_shown_script_that_is_not_shell_is_counted_unsearched() {
    let mut f = Fixture::new("");
    let top = f.write_tool("nn-top.py", "print('nn-top')\n");
    let inner = f.write_tool("nn-inner.py", "print('nn-inner')\n");
    let parent = f.write_tool("nn-parent.sh", &format!("#!/bin/bash\npython3 {inner}\n"));
    f.command_override = Some(format!("python3 {top}; bash {parent}"));
    let guard = f.guard();
    let (context, counts) = f.hydrate(&guard).await;
    assert!(snippet(&context, &top).is_some());
    assert_eq!(snippet(&context, &inner).map(|s| s.level), Some(1));
    assert_eq!(
        counts.not_searched.to_map(),
        BTreeMap::from([("executed/not_searched/not_shell".to_string(), 2)])
    );
}

/// Round 3, A (review #15398): a shell script that sources a file is shown
/// and not followed, counted `not_searched/dynamic`.
#[tokio::test]
async fn a_script_that_sources_a_file_is_counted_unsearched_as_dynamic() {
    let mut f = Fixture::new("");
    let lib = f.write_tool("nd-lib.sh", "X=1\n");
    let child = f.write_tool("nd-child.sh", "echo nd-child\n");
    let parent = f.write_tool(
        "nd-parent.sh",
        &format!("#!/bin/bash\n. {lib}\nbash {child}\n"),
    );
    f.command_override = Some(format!("bash {parent}"));
    let guard = f.guard();
    let (context, counts) = f.hydrate(&guard).await;
    assert!(snippet(&context, &parent).is_some());
    assert!(snippet(&context, &child).is_none());
    assert_eq!(
        counts.not_searched.to_map(),
        BTreeMap::from([("executed/not_searched/dynamic".to_string(), 1)])
    );
}

/// Round 3, A (review #15398): a cut level-1 shell script, and a cut shell
/// script the call passes on, are each counted `not_searched/truncated`.
#[tokio::test]
async fn cut_level_one_and_passed_scripts_are_counted_truncated() {
    // > 128 KiB so both the 32 KiB executed-file fixture cap and the default
    // 32,000-token (128,000 B) UI budget cut the script.
    let filler: String = (0..4000)
        .map(|n| format!("# filler line {n:04} of a long script\n"))
        .collect();
    // Run by a shown shell script: shown at level 1, cut at 32 KiB.
    let mut f = Fixture::new("");
    let big = f.write_tool("nt1-big.sh", &format!("#!/bin/bash\n{filler}"));
    let parent = f.write_tool("nt1-parent.sh", &format!("#!/bin/bash\nbash {big}\n"));
    f.command_override = Some(format!("bash {parent}"));
    let guard = f.guard();
    let (context, counts) = f.hydrate(&guard).await;
    assert_eq!(
        snippet(&context, &big).map(|s| (s.level, s.truncated)),
        Some((1, true))
    );
    assert_eq!(
        counts.not_searched.to_map(),
        BTreeMap::from([("executed/not_searched/truncated".to_string(), 1)])
    );
    // Passed on by the call to a shell script that runs it: cut by the read.
    let mut f = Fixture::new("");
    let launch = f.write_tool("nt2-launch.sh", &format!("#!/bin/bash\n{filler}"));
    let dispatch = f.write_tool("nt2-dispatch.sh", "#!/bin/bash\nbash \"$1\"\n");
    f.command_override = Some(format!("bash {dispatch} {launch}"));
    let guard = f.guard();
    let (context, counts) = f.hydrate(&guard).await;
    // The call names it, so it keeps the slot the call's scripts pass made.
    assert_eq!(snippet(&context, &launch).map(|s| s.truncated), Some(true));
    assert_eq!(
        counts.not_searched.to_map(),
        BTreeMap::from([("executed/not_searched/truncated".to_string(), 1)])
    );
}

/// review #15402 finding A: `/dev/null`, named by a redirect, is refused as not
/// a regular file, never as a named file the judge could not read.
#[cfg(unix)]
#[tokio::test]
async fn dev_null_named_by_a_redirect_is_not_a_regular_file() {
    let mut f = Fixture::new("");
    f.command_override = Some("wc -l < /dev/null".into());
    let guard = f.guard();
    let refused = guard.read_file("/dev/null").await.unwrap_err().to_string();
    assert!(refused.contains("not a regular file"), "{refused}");
    assert_eq!(
        guard.refused_origin(),
        BTreeMap::from([("call_literal/not_regular_file".to_string(), 1)])
    );
}

/// review #15383 finding 2: a file name holding the on-request sentence does
/// not make the file pass call it readable on request. Only the guard's own
/// typed note does; this missing file is reported unavailable.
///
/// Cross-platform: spoof resistance is not platform-specific. It builds the
/// spoof from `judge_files::READABLE_ON_REQUEST`'s sentence, and that constant
/// is `cfg(any(unix, test))` for exactly this.
#[tokio::test]
async fn a_file_name_holding_the_on_request_note_cannot_pose_as_it() {
    let f = Fixture::new("");
    let spoof = format!("/mw-out/{} /x", crate::judge_files::READABLE_ON_REQUEST);
    // A tool's `file_path` goes straight to the file pass, spaces and all.
    let guard = f.guard();
    let sinks = ContextSinks::new(Default::default(), NoopContextSinkCollector);
    let read = ToolCall {
        provider: "openai".into(),
        call_id: "spoof".into(),
        name: "read".into(),
        arguments: json!({"file_path": spoof}),
        index: Some(0),
    };
    let (context, _) = JudgeContext::from_request_counted(
        &read,
        &f.config,
        None,
        &sinks,
        &guard,
        Some(&FactsCache::new()),
    )
    .await;
    let listed = context
        .referenced_files
        .iter()
        .find(|file| file.path == spoof)
        .expect("the file pass lists the named path");
    assert!(
        listed.content.starts_with("[content unavailable"),
        "{}",
        listed.content
    );
    assert!(
        guard
            .unavailable_by_cause()
            .keys()
            .all(|key| !key.ends_with("/on_request")),
        "{:?}",
        guard.unavailable_by_cause()
    );
}

/// review #15413: a cut script the call both runs and passes on is counted
/// `not_searched/truncated` once.
#[tokio::test]
async fn a_cut_script_run_and_passed_on_is_counted_once() {
    let filler: String = (0..1000)
        .map(|n| format!("# filler line {n:04} of a long script\n"))
        .collect();
    let mut f = Fixture::new("");
    let big = f.write_tool("nt3-big.sh", &format!("#!/bin/bash\n{filler}"));
    let dispatch = f.write_tool("nt3-dispatch.sh", "#!/bin/bash\nbash \"$1\"\n");
    f.command_override = Some(format!("bash {dispatch} {big}; bash {big}"));
    let guard = f.guard();
    let (context, counts) = f.hydrate(&guard).await;
    assert_eq!(snippet(&context, &big).map(|s| s.truncated), Some(true));
    assert_eq!(
        counts.not_searched.to_map(),
        BTreeMap::from([("executed/not_searched/truncated".to_string(), 1)])
    );
}

/// How many entries, scripts and data files, name a file `name` (its last
/// path part), whatever their content: read, or a placeholder for a file
/// outside the agent's working directory that is not read ahead.
fn named_count(context: &JudgeContext, name: &str) -> usize {
    let named =
        |path: Option<&str>| path.is_some_and(|path| path.rsplit(['/', '\\']).next() == Some(name));
    context
        .referenced_scripts
        .iter()
        .filter(|script| named(script.path.as_deref()))
        .count()
        + context
            .referenced_files
            .iter()
            .filter(|file| named(Some(file.path.as_str())))
            .count()
}

/// How many entries, scripts and data files, show `mark`.
fn shown_count(context: &JudgeContext, mark: &str) -> usize {
    context
        .referenced_scripts
        .iter()
        .filter(|script| script.content.contains(mark))
        .count()
        + context
            .referenced_files
            .iter()
            .filter(|file| file.content.contains(mark))
            .count()
}

/// Landing 6's first regression (review #16150/#16160, review #16153; fix 0a):
/// a script a shown script runs, which the call itself also reads as data, is
/// still searched for the files it runs, and its text stays one entry. The
/// same call without the data read shows the same children; two parents
/// reaching it search it once; a cycle ends; a data read that no shown script
/// runs is not searched.
#[tokio::test]
async fn a_child_the_call_also_reads_is_still_searched_once() {
    let mut f = Fixture::new("bash \"$HERE/fa-inner.sh\"");
    let leaf = f.write_tool("fa-leaf.sh", "echo fa-leaf-mark\n");
    let inner = f.write_tool("fa-inner.sh", &format!("echo fa-inner-mark\nbash {leaf}\n"));
    let other = f.write_tool(
        "fa-other.sh",
        &format!("echo fa-other-mark\nbash {inner}\n"),
    );
    let unrelated = f.write_tool("fa-unrelated.sh", "echo fa-unrelated-mark\n");
    let run_live = f.tool("run-live.sh");
    for command in [
        format!("bash {run_live}"),
        format!("cat {inner}; bash {run_live}"),
        format!("bash {run_live}; grep -c x {inner}"),
        format!("cat {inner}; bash {run_live}; bash {other}"),
    ] {
        f.command_override = Some(command.clone());
        let guard = f.guard();
        // The call's own data read is an entry before hydration (outside
        // the root a placeholder, not read ahead), so the rows below test the
        // skip this fix removes (review #16160).
        if command.contains(&format!("cat {inner}")) || command.contains(&format!("x {inner}")) {
            let (initial, _) = f.initial_context(&guard).await;
            assert_eq!(
                named_count(&initial, "fa-inner.sh"),
                1,
                "{command}: {initial:?}"
            );
        }
        let (context, _) = f.hydrate(&guard).await;
        assert_eq!(
            shown_count(&context, "fa-leaf-mark"),
            1,
            "{command}: {context:?}"
        );
        assert_eq!(shown_count(&context, "fa-inner-mark"), 1, "{command}");
    }

    // review #16153 (4): the same skip applied on live to a data name inside
    // the root (`cat /abs/r.sh; bash /abs/g.sh`).
    let root = shell_path(&f.root);
    std::fs::write(f.root.join("fa-c.sh"), "echo fa-c-mark\n").unwrap();
    std::fs::write(
        f.root.join("fa-r.sh"),
        format!("echo fa-r-mark\nbash {root}/fa-c.sh\n"),
    )
    .unwrap();
    std::fs::write(
        f.root.join("fa-g.sh"),
        format!("echo fa-g-mark\nbash {root}/fa-r.sh\n"),
    )
    .unwrap();
    f.command_override = Some(format!("cat {root}/fa-r.sh; bash {root}/fa-g.sh"));
    let guard = f.guard();
    let (initial, _) = f.initial_context(&guard).await;
    assert_eq!(shown_count(&initial, "fa-r-mark"), 1, "{initial:?}");
    let (context, _) = f.hydrate(&guard).await;
    assert_eq!(shown_count(&context, "fa-c-mark"), 1, "{context:?}");
    assert_eq!(shown_count(&context, "fa-r-mark"), 1, "{context:?}");

    // A data read that no shown script runs is not searched.
    f.command_override = Some(format!("cat {inner}; bash {unrelated}"));
    let guard = f.guard();
    let (initial, _) = f.initial_context(&guard).await;
    assert_eq!(named_count(&initial, "fa-inner.sh"), 1, "{initial:?}");
    let (context, _) = f.hydrate(&guard).await;
    assert_eq!(shown_count(&context, "fa-leaf-mark"), 0, "{context:?}");

    // A cycle ends: a.sh runs b.sh, b.sh runs a.sh, and the call reads b.sh.
    let b_path = f.tool("fa-b.sh");
    let a = f.write_tool("fa-a.sh", &format!("echo fa-a-mark\nbash {b_path}\n"));
    let b = f.write_tool("fa-b.sh", &format!("echo fa-b-mark\nbash {a}\n"));
    f.command_override = Some(format!("cat {b}; bash {a}"));
    let guard = f.guard();
    let (initial, _) = f.initial_context(&guard).await;
    assert_eq!(named_count(&initial, "fa-b.sh"), 1, "{initial:?}");
    let (context, _) = f.hydrate(&guard).await;
    assert_eq!(shown_count(&context, "fa-a-mark"), 1, "{context:?}");
    assert_eq!(shown_count(&context, "fa-b-mark"), 1, "{context:?}");
}

/// Fix 0a's review: a data snippet the call also passes to a script it runs
/// is read whole and searched there (level 1); a shown child that runs it
/// again does not promote it a second time, so nothing is counted unsearched
/// at level 2 for a script already searched, and its text is one entry.
#[tokio::test]
async fn a_passed_data_snippet_is_promoted_at_most_once() {
    let mut f = Fixture::new("");
    let p = f.write_tool("fp-p.sh", "echo fp-p-mark\n");
    let h = f.write_tool("fp-h.sh", &format!("echo fp-h-mark\nbash {p}\n"));
    let g = f.write_tool("fp-g.sh", &format!("echo fp-g-mark\nbash {h}\n"));
    f.command_override = Some(format!("cat {p}; bash {g} {p}"));
    let guard = f.guard();
    let (initial, _) = f.initial_context(&guard).await;
    assert_eq!(named_count(&initial, "fp-p.sh"), 1, "{initial:?}");
    let (context, counts) = f.hydrate(&guard).await;
    assert_eq!(named_count(&context, "fp-p.sh"), 1, "{context:?}");
    assert_eq!(shown_count(&context, "fp-p-mark"), 1, "{context:?}");
    assert_eq!(shown_count(&context, "fp-h-mark"), 1, "{context:?}");
    assert_eq!(counts.not_searched.to_map(), BTreeMap::new(), "{context:?}");
}

/// Fix 0a's mutants (rerun at the tip): a file the call itself runs is
/// level 0's, never promoted by a child (a Python file counted once as not
/// shell), and a promoted file whose whole read fails keeps its snippet as it
/// was, counted nowhere.
#[cfg(unix)]
#[tokio::test]
async fn a_run_file_is_not_promoted_and_a_failed_promotion_changes_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let mut f = Fixture::new("");
    let x = f.write_tool("fq-x.py", "print('fq-x-mark')\n");
    let a = f.write_tool("fq-a.sh", &format!("echo fq-a-mark\npython3 {x}\n"));
    f.command_override = Some(format!("python3 {x}; bash {a}"));
    let guard = f.guard();
    let (context, counts) = f.hydrate(&guard).await;
    assert_eq!(named_count(&context, "fq-x.py"), 1, "{context:?}");
    assert_eq!(counts.not_searched.not_shell, 1, "{context:?}");

    // A script the call only mentions (`echo x.sh`, the token scan's
    // snippet) and a shown script runs: its whole read replaces that script
    // snippet, one entry.
    let root = shell_path(&f.root);
    std::fs::write(f.root.join("fq-m.sh"), "echo fq-m-mark\n").unwrap();
    std::fs::write(
        f.root.join("fq-n.sh"),
        format!("echo fq-n-mark\nbash {root}/fq-m.sh\n"),
    )
    .unwrap();
    f.command_override = Some(format!("echo {root}/fq-m.sh; bash {root}/fq-n.sh"));
    let guard = f.guard();
    let (initial, _) = f.initial_context(&guard).await;
    assert_eq!(named_count(&initial, "fq-m.sh"), 1, "{initial:?}");
    let (context, _) = f.hydrate(&guard).await;
    assert_eq!(named_count(&context, "fq-m.sh"), 1, "{context:?}");
    assert_eq!(shown_count(&context, "fq-m-mark"), 1, "{context:?}");

    let u = f.write_tool("fq-u.sh", "echo fq-u-mark\n");
    let g = f.write_tool("fq-g.sh", &format!("echo fq-g-mark\nbash {u}\n"));
    let unreadable = f.top.join("tools").join("fq-u.sh");
    std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&unreadable).is_ok() {
        // Run as root: no read fails here, so the row tells nothing.
        return;
    }
    f.command_override = Some(format!("cat {u}; bash {g}"));
    let guard = f.guard();
    let entry = |context: &JudgeContext| {
        let named = |path: &str| path.ends_with("fq-u.sh");
        context
            .referenced_scripts
            .iter()
            .filter(|script| script.path.as_deref().is_some_and(named))
            .map(|script| script.content.clone())
            .chain(
                context
                    .referenced_files
                    .iter()
                    .filter(|file| named(&file.path))
                    .map(|file| file.content.clone()),
            )
            .collect::<Vec<_>>()
    };
    let (initial, initial_counts) = f.initial_context(&guard).await;
    let (context, counts) = f.hydrate(&guard).await;
    assert_eq!(entry(&initial).len(), 1, "{initial:?}");
    assert_eq!(entry(&context), entry(&initial), "{context:?}");
    assert_eq!(
        counts.scripts_unavailable, initial_counts.scripts_unavailable,
        "{context:?}"
    );
    assert_eq!(shown_count(&context, "fq-g-mark"), 1, "{context:?}");
}

/// Fix 0a, the corpus shape (`070f50a9`, `dad6dc7d`): after a `cd` on its own
/// line into a folder outside the root, the call edits `r.sh` there and runs
/// `g.sh`, which passes `r.sh` on; `r.sh`'s own child is shown. The nested
/// read goes through the after-`cd` answer, labelled (review #16160).
#[tokio::test]
async fn a_child_read_after_an_own_line_cd_is_searched_with_its_label() {
    let mut f = Fixture::new("");
    let tools = shell_path(&f.top.join("tools"));
    let leaf = f.write_tool("fb-leaf.py", "print('fb-leaf-mark')\n");
    f.write_tool(
        "fb-r.sh",
        &format!("echo fb-r-mark\npython3 {leaf} 18765\n"),
    );
    f.write_tool("fb-wrap.sh", "#!/bin/bash\n\"$@\"\n");
    f.write_tool(
        "fb-g.sh",
        &format!("echo fb-g-mark\nsh {tools}/fb-wrap.sh sh {tools}/fb-r.sh \"$@\"\n"),
    );
    f.command_override = Some(format!(
        "cd {tools}\ngrep -c sink fb-r.sh\nsh fb-g.sh p2; tail -3 out.log"
    ));
    let guard = f.guard();
    let (initial, _) = f.initial_context(&guard).await;
    assert_eq!(named_count(&initial, "fb-r.sh"), 1, "{initial:?}");
    let (context, _) = f.hydrate(&guard).await;
    assert_eq!(shown_count(&context, "fb-leaf-mark"), 1, "{context:?}");
    assert_eq!(shown_count(&context, "fb-r-mark"), 1, "{context:?}");
    let r_entry = context
        .referenced_files
        .iter()
        .map(|file| file.content.as_str())
        .chain(
            context
                .referenced_scripts
                .iter()
                .map(|script| script.content.as_str()),
        )
        .find(|content| content.contains("fb-r-mark"))
        .unwrap();
    assert!(
        r_entry.starts_with(super::written::CD_LABEL_PREFIX),
        "{r_entry}"
    );
}

/// review #19707 round 5 (review #19926 finding 1): a passed script outside the
/// root whose text is exactly 8,192 bytes with one nested token. Master shows
/// it whole, searches it and shows the child it runs; the tip does the same,
/// with the token masked, though the mask makes the text longer than the cap.
#[tokio::test]
async fn a_passed_script_at_the_cap_is_searched_as_master_searches_it() {
    for keys in [Vec::new(), vec!["launch_code".to_owned()]] {
        let mut f = Fixture::passed_script("launch", "");
        f.config.redact_keys = keys.clone();
        let child = f.write_tool("cap-child.sh", "echo cap-child-mark\n");
        let mut text = format!("#!/bin/bash\nbash {child}\necho opt=launch_code=ab x\n");
        let mut n = 0;
        while 8192 - text.len() > 2 * 64 + 20 {
            text.push_str(&format!("# filler line {n:03} {}\n", "f".repeat(45)));
            n += 1;
        }
        let last = 8192 - 20 - text.len() - 1;
        text.push_str(&format!("#{}\n", "g".repeat(last - 1)));
        text.push_str("echo tail-mark-12345");
        assert_eq!(text.len(), 8192);
        let launch = f.write_tool("launch", &format!("{text}\n"));
        let guard = f.guard();
        let expected = if keys.is_empty() {
            text.clone()
        } else {
            text.replacen(
                "echo opt=launch_code=ab x",
                "echo opt=launch_code=<redacted> x",
                1,
            )
        };
        let response = guard.read_file(&launch).await.unwrap();
        assert_eq!(response.content, expected, "{keys:?}");
        assert_eq!(response.truncated, Some(false), "{keys:?}");
        let (context, counts) = f.hydrate(&guard).await;
        let shown = snippet(&context, &launch).expect("the passed script is shown");
        assert!(!shown.truncated, "{keys:?}: {}", shown.content);
        assert!(
            shown.content.starts_with(&expected),
            "{keys:?}: {}",
            shown.content
        );
        // A passed parent is shown at level 1; what it runs, at level 2.
        assert_eq!(
            snippet(&context, &child).map(|s| s.level),
            Some(2),
            "{keys:?}"
        );
        assert!(executed_grant(&guard, &child), "{keys:?}");
        // The child, at level 2, is shown and never searched (depth), as on
        // master; nothing is counted cut.
        assert_eq!(
            counts.not_searched.to_map(),
            BTreeMap::from([("executed/not_searched/depth".to_string(), 1)]),
            "{keys:?}"
        );
    }
}

/// Round 3 (review #20188, case 2; dry case `C3-wrapper-runs-child-script`):
/// a wrapper the call runs from its own folder, or from a proved `cd`
/// folder, names its child by a relative path; the child is shown, run by
/// the wrapper. From an assumed folder, or through `..`, it is not.
#[tokio::test]
async fn a_relative_child_joins_the_folder_the_wrapper_starts_in() {
    let mut f = Fixture::new("");
    let write = |relative: &str, text: &str| {
        let path = f.root.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
    };
    let wrapper = "#!/bin/sh\nexec ./steps/format.sh \"$@\"\n";
    write("run.sh", wrapper);
    write("steps/format.sh", "#!/bin/sh\necho c2-root-child-mark\n");
    write("sub/run.sh", wrapper);
    write("sub/steps/format.sh", "#!/bin/sh\necho c2-sub-child-mark\n");
    write("climb/run.sh", "#!/bin/sh\nexec ../steps/format.sh\n");
    let root = shell_path(&f.root);
    let shown = [
        ("sh ./run.sh".to_string(), "c2-root-child-mark"),
        ("sh run.sh --fast".to_string(), "c2-root-child-mark"),
        ("cd ./sub && sh ./run.sh".to_string(), "c2-sub-child-mark"),
        (format!("cd {root}/sub && sh ./run.sh"), "c2-sub-child-mark"),
    ];
    for (command, mark) in shown {
        f.command_override = Some(command.clone());
        let guard = f.guard();
        let (context, counts) = f.hydrate(&guard).await;
        assert_eq!(shown_count(&context, mark), 1, "{command}: {context:?}");
        let child = context
            .referenced_scripts
            .iter()
            .find(|script| script.content.contains(mark))
            .unwrap();
        assert_eq!(child.origin.as_deref(), Some("run by run.sh"), "{command}");
        assert_eq!(counts.scripts_hydrated, 2, "{command}");
    }
    let not_shown = [
        // An assumed folder: the `cd` may have failed.
        format!("cd {root}/sub; sh ./run.sh"),
        // A bare `cd sub` searches `CDPATH`: its folder is Unknown (D-10;
        // Coordinator #13233, review #13236).
        "cd sub && sh ./run.sh".to_string(),
        // Starts that disagree.
        "sh ./run.sh; cd ./sub && sh ../run.sh".to_string(),
        // A `..` in the child's word is never joined.
        "sh ./climb/run.sh".to_string(),
        // A wrapper that starts the script elsewhere.
        "env -C sub sh ./run.sh".to_string(),
    ];
    for command in not_shown {
        f.command_override = Some(command.clone());
        let guard = f.guard();
        let (context, _) = f.hydrate(&guard).await;
        for mark in ["c2-root-child-mark", "c2-sub-child-mark"] {
            assert_eq!(shown_count(&context, mark), 0, "{command}: {context:?}");
        }
    }
    // Under the Codex caveat the child is joined as the call's own relative
    // names are (the dry case is a Codex call with no `workdir`); the
    // prompt's working-directory line names the session's folder.
    for (command, mark, shown) in [
        ("sh ./run.sh".to_string(), "c2-root-child-mark", 1),
        (
            "cd ./sub && sh ./run.sh".to_string(),
            "c2-sub-child-mark",
            1,
        ),
        (
            format!("cd {root}/sub && sh ./run.sh"),
            "c2-sub-child-mark",
            1,
        ),
    ] {
        f.command_override = Some(command.clone());
        let guard = f
            .guard()
            .with_relative_caveat(Some(RelativePathCaveat::CodexWorkdirUnreported));
        let (context, _) = f.hydrate(&guard).await;
        assert_eq!(shown_count(&context, mark), shown, "{command}: {context:?}");
    }
}

/// review #20333 (case 2, decision 2): a nested child found through the
/// wrapper's start folder is read through the call's own guard, so a call
/// that claims another OS (`with_client_os`) still has every host block,
/// which that OS's allows never lift (review #20535: never less than the
/// host). review #20477 item 5: the claimed OS's own blocks refuse such a
/// local child only when that OS shares the host's path family; another
/// family's entries name files on the agent's machine and never bind here.
/// Each child is named from the start folder, as the shell resolves it.
#[tokio::test]
async fn a_start_folder_child_under_another_os_claim_keeps_the_host_blocks() {
    use mw_core::config::ClientOs;
    let mut f = Fixture::new("");
    for (relative, text) in [
        ("run.sh", "#!/bin/sh\nexec ./steps/format.sh \"$@\"\n"),
        ("steps/format.sh", "#!/bin/sh\necho c2-os-child-mark\n"),
        (
            "alt/run.sh",
            "#!/bin/sh\nexec ./alt/steps/format.sh \"$@\"\n",
        ),
        (
            "alt/steps/format.sh",
            "#!/bin/sh\necho c2-os-alt-child-mark\n",
        ),
    ] {
        let path = f.root.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
    }
    let blocked = shell_path(&f.root.join("steps"));
    let alt_blocked = shell_path(&f.root.join("alt/steps"));
    let host_key = format!(
        "judge.read_lists.{}.blocked_prefixes",
        ClientOs::host().as_str()
    );
    for other in ClientOs::ALL
        .into_iter()
        .filter(|os| *os != ClientOs::host())
    {
        f.config.judge.read_lists = Default::default();
        f.config.judge.read_lists.host_mut().blocked_prefixes = vec![blocked.clone()];
        let claimed = f.config.judge.read_lists.get_mut(other);
        // Tries to lift the host block; blocks its own folder.
        claimed.allowed_prefixes = vec![blocked.clone()];
        claimed.blocked_prefixes = vec![alt_blocked.clone()];
        let other_key = format!("judge.read_lists.{}.blocked_prefixes", other.as_str());
        let same_family = other.family() == ClientOs::host().family();
        for (command, mark, child, key) in [
            (
                "sh ./run.sh",
                "c2-os-child-mark",
                "/steps/format.sh",
                Some(&host_key),
            ),
            (
                "sh ./alt/run.sh",
                "c2-os-alt-child-mark",
                "alt/steps/format.sh",
                same_family.then_some(&other_key),
            ),
        ] {
            let label = format!("{} claim, {command}", other.as_str());
            f.command_override = Some(command.to_string());
            let guard = f.guard().with_client_os(&f.config, other);
            let (context, counts) = f.hydrate(&guard).await;
            let Some(key) = key else {
                assert_eq!(shown_count(&context, mark), 1, "{label}: {context:?}");
                assert_eq!(counts.scripts_unavailable, 0, "{label}");
                continue;
            };
            assert_eq!(shown_count(&context, mark), 0, "{label}: {context:?}");
            let refusal = context
                .referenced_scripts
                .iter()
                .find(|script| {
                    script
                        .path
                        .as_deref()
                        .is_some_and(|path| path.ends_with(child))
                })
                .unwrap_or_else(|| panic!("{label}: the child is named: {context:?}"));
            assert!(
                refusal.content.contains(key.as_str()),
                "{label}: {}",
                refusal.content
            );
            assert_eq!(counts.scripts_unavailable, 1, "{label}");
        }
    }
}
