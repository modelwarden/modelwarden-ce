//! Reviewer, PLAN judge-e2e §0a step 5 (D-11's narrow roots): the agent's own
//! file in a shared temporary folder (root-owned, sticky, world-writable:
//! `/tmp`, `/var/tmp`) is shown to the judge, one file at a time. The final
//! name must not be a link; the file must be a plain file of this user's with
//! one link; every folder between it and the shared folder must be this
//! user's and not world-writable; the block-list still wins. Read through a
//! scoped guard, the way the pipeline does, with a command that does not
//! execute the file.
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use serde_json::json;

use super::*;
use crate::wrapper_client::LoopbackWrapper;

const REFUSED_IN_TEMP: &str =
    "is in a shared temporary folder but is not a plain file owned by this user";

fn config() -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "judge-files-own-temp",
        "judge": {"provider_chain": []},
        "wrapper_runtime": {"mode": "loopback"},
        "audit": {"log_dir": "/tmp", "retention_days": 7}
    }))
    .unwrap()
}

/// A guard scoped to `command`, as `JudgeStageGuard::build` makes. The rule
/// reads only a path the call names (review #12868 (2)), so each test's
/// command names the files it reads, with `cat` (a read, not an executed
/// grant).
fn scoped<'a>(
    inner: &'a dyn mw_wrapper::WrapperClient,
    root: &Path,
    config: &ModelWardenConfig,
    command: &str,
) -> JudgeFileGuard<'a> {
    let call = mw_core::types::ToolCall {
        provider: "openai".into(),
        call_id: "call-own-temp".into(),
        name: "bash".into(),
        arguments: json!({ "command": command }),
        index: Some(0),
    };
    JudgeFileGuard::new(inner, Ok(root.to_path_buf()), config)
        .for_command(&call, &mw_core::command_facts::FactsCache::new())
}

/// The agent's root: a private folder that is not the scratch folder.
fn project() -> (tempfile::TempDir, PathBuf) {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let root = dir.path().join("project");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("README.md"), "ordinary project text\n").unwrap();
    let root = root.canonicalize().unwrap();
    (dir, root)
}

/// A private folder of this user's directly inside the real `/tmp`.
fn scratch() -> (tempfile::TempDir, PathBuf) {
    let shared = Path::new("/tmp");
    let metadata = std::fs::metadata(shared).unwrap();
    assert!(
        metadata.uid() == 0 && metadata.mode() & 0o1002 == 0o1002,
        "these pins need /tmp to be root-owned, sticky and world-writable"
    );
    let dir = tempfile::Builder::new()
        .prefix("mw-step5-")
        .tempdir_in(shared)
        .unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.path().canonicalize().unwrap();
    (dir, path)
}

/// `cat` of these paths, as one command.
fn cat_of(paths: &[&Path]) -> String {
    let named: Vec<String> = paths
        .iter()
        .map(|path| path.display().to_string())
        .collect();
    format!("cat {}", named.join(" "))
}

async fn read(guard: &JudgeFileGuard<'_>, path: &Path) -> Result<String, String> {
    guard
        .read_file(path.to_str().unwrap())
        .await
        .map(|response| response.content)
        .map_err(|error| error.to_string())
}

/// A script or note the agent wrote into its own scratch folder is shown,
/// directly inside the private folder and one folder deeper.
#[tokio::test]
async fn the_agents_own_file_in_a_shared_temp_folder_is_shown() {
    let _rule = super::own_temp::enable_for_test();
    let (_project_dir, root) = project();
    let (_scratch_dir, scratch) = scratch();
    let top = scratch.join("gate.sh");
    std::fs::write(&top, "echo mw-step5-top\n").unwrap();
    std::fs::create_dir(scratch.join("gen")).unwrap();
    let nested = scratch.join("gen").join("match.py");
    std::fs::write(&nested, "print('mw-step5-nested')\n").unwrap();

    let config = config();
    let inner = LoopbackWrapper::default();
    let guard = scoped(&inner, &root, &config, &cat_of(&[&top, &nested]));
    assert_eq!(read(&guard, &top).await.unwrap(), "echo mw-step5-top");
    assert_eq!(
        read(&guard, &nested).await.unwrap(),
        "print('mw-step5-nested')"
    );
    assert!(
        guard.unavailable_by_cause().is_empty(),
        "{:?}",
        guard.unavailable_by_cause()
    );
    // Named through a literal absolute assignment in the same call.
    let via_variable = scoped(
        &inner,
        &root,
        &config,
        &format!(
            "S={}; cat $S/gen/match.py ${{S}}/gate.sh",
            scratch.display()
        ),
    );
    assert_eq!(
        read(&via_variable, &nested).await.unwrap(),
        "print('mw-step5-nested')"
    );
    assert_eq!(
        read(&via_variable, &top).await.unwrap(),
        "echo mw-step5-top"
    );
}

/// review #13927 (live Ask `c9e7083b`): the agent names its scratch once and
/// builds the rest from it (`SP=…; R=$SP/gen; … $R/match.py`), in a loop.
/// The judge's read of the named file is shown; the same names given only as
/// a prefix assignment, which the command's words expand before, are not.
#[tokio::test]
async fn a_file_named_through_a_chained_assignment_is_shown() {
    let _rule = super::own_temp::enable_for_test();
    let (_project_dir, root) = project();
    let (_scratch_dir, scratch) = scratch();
    std::fs::create_dir(scratch.join("gen")).unwrap();
    let nested = scratch.join("gen").join("match.py");
    std::fs::write(&nested, "print('mw-step5-chain')\n").unwrap();
    let config = config();
    let inner = LoopbackWrapper::default();

    let chained = format!(
        "cd {}; SP={}; R=$SP/gen\nfor n in 1 2; do cat $R/match.py; done",
        root.display(),
        scratch.display()
    );
    let guard = scoped(&inner, &root, &config, &chained);
    assert_eq!(
        read(&guard, &nested).await.unwrap(),
        "print('mw-step5-chain')"
    );

    // A prefix assignment names nothing for the shell's own expansion. Root
    // condition (review #16300): an unnamed own temp file reads all the same
    // when the judge asks, under step 5's checks.
    let prefix = format!("R={}/gen cat $R/match.py", scratch.display());
    let guard = scoped(&inner, &root, &config, &prefix);
    assert_eq!(
        read(&guard, &nested).await.unwrap(),
        "print('mw-step5-chain')"
    );
}

/// review #13927, review #13923, #13930: after `cd S &&` into the agent's own
/// scratch, the judge's own read of `S/name` (a word of the command, joined
/// as spelled) is named, also through a `..` that stays in the scratch.
/// Refused: a `cd` folder with a `.`/`..` component (the shell's logical
/// `cd` and the kernel's join can disagree), a join that reaches a
/// world-writable folder (the grant's canonical check, not the join rule),
/// and a name with an expansion. `cat` reads but runs nothing, so the
/// executed-file grant (§0a step 4) names none of these paths: only the
/// join does.
#[tokio::test]
async fn a_name_run_after_a_cd_into_own_scratch_is_named() {
    let _rule = super::own_temp::enable_for_test();
    let (_project_dir, root) = project();
    // This user's folder beside the scratch, made world-writable below.
    let (_open_dir, open) = scratch();
    let (_scratch_dir, scratch) = scratch();
    std::fs::create_dir(scratch.join("run")).unwrap();
    std::fs::create_dir(scratch.join("gen")).unwrap();
    std::fs::write(scratch.join("x.py"), "print('mw-step5-cd-top')\n").unwrap();
    std::fs::write(
        scratch.join("gen").join("m.py"),
        "print('mw-step5-cd-gen')\n",
    )
    .unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    std::fs::write(open.join("x.py"), "print('mw-step5-cd-open')\n").unwrap();
    std::os::unix::fs::symlink(&open, scratch.join("l")).unwrap();
    let open_name = open.file_name().unwrap().to_string_lossy().into_owned();
    let s = scratch.display();
    let config = config();
    let inner = LoopbackWrapper::default();
    let mut wrong = Vec::new();

    for (command, path, body) in [
        // Red on a build without the join (no other reader names `S/x.py`).
        (
            format!("cd {s} && cat x.py"),
            format!("{s}/x.py"),
            "mw-step5-cd-top",
        ),
        (
            format!("cd {s}/run && cat ../gen/m.py"),
            format!("{s}/run/../gen/m.py"),
            "mw-step5-cd-gen",
        ),
    ] {
        let guard = scoped(&inner, &root, &config, &command);
        let seen = read(&guard, Path::new(&path)).await;
        if !seen.as_ref().is_ok_and(|text| text.contains(body)) {
            wrong.push(format!("not shown: {command} / {path}: {seen:?}"));
        }
    }
    // Root condition (review #16300): the judge's own read of a spelling with a
    // `.` or `..` component is the kernel's file under step 5's checks on that
    // real file, as a dotted read inside the root always was. Here the kernel
    // and the shell's logical `cd` agree (no link in the way): the same file.
    for (command, path) in [
        (format!("cd {s}/. && cat x.py"), format!("{s}/./x.py")),
        (format!("cd /..{s} && cat x.py"), format!("/..{s}/x.py")),
        (
            format!("cd {s}/run/.. && cat x.py"),
            format!("{s}/run/../x.py"),
        ),
        // A name with an expansion is not joined; the absolute path is still
        // the user's own plain file, read under step 5's checks.
        (format!("cd {s} && cat $n.py"), format!("{s}/x.py")),
    ] {
        let guard = scoped(&inner, &root, &config, &command);
        let seen = read(&guard, Path::new(&path)).await;
        if !seen
            .as_ref()
            .is_ok_and(|text| text.contains("mw-step5-cd-top"))
        {
            wrong.push(format!("not the real file: {command} / {path}: {seen:?}"));
        }
    }
    for (command, path) in [
        // review #13930's pin, verbatim: no proved base either, and the
        // kernel's join is `/tmp/x.py`, not the `S/x.py` the shell's logical
        // `cd` runs.
        (
            format!("cd {s}/l/.. && python3 x.py"),
            format!("{s}/l/../x.py"),
        ),
        // Named, but the grant's canonical check refuses the
        // world-writable folder.
        (format!("cd {s}/l && cat x.py"), format!("{s}/l/x.py")),
        (
            format!("cd {s} && cat ../{open_name}/x.py"),
            format!("{s}/../{open_name}/x.py"),
        ),
    ] {
        let guard = scoped(&inner, &root, &config, &command);
        let seen = read(&guard, Path::new(&path)).await;
        let leaked = match &seen {
            Ok(text) | Err(text) => text.contains("mw-step5-cd-"),
        };
        if seen.is_ok() || leaked {
            wrong.push(format!("not refused: {command} / {path}: {seen:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// review #12868 (2), changed by the root condition (review #16300: "named"
/// goes in temp too, step 5's three checks stay): a file of this user's in a
/// shared temp folder that the call does not name (the judge picked it on
/// its own), or names only as a longer name's prefix, is offered on request
/// in read-ahead and read when the judge asks.
#[tokio::test]
async fn an_own_temp_file_the_call_does_not_name_is_read_on_request() {
    let _rule = super::own_temp::enable_for_test();
    let (_project_dir, root) = project();
    let (_scratch_dir, scratch) = scratch();
    let unnamed = scratch.join("task-output.txt");
    std::fs::write(&unnamed, "mw-step5-unnamed").unwrap();
    let config = config();
    let inner = LoopbackWrapper::default();
    let longer = format!("cat {}.bak", unnamed.display());
    for command in ["cat README.md", longer.as_str()] {
        let guard = scoped(&inner, &root, &config, command);
        let ahead = guard
            .read_file_as(JudgeUnavailableKind::File, unnamed.to_str().unwrap())
            .await
            .unwrap_err()
            .to_string();
        assert!(ahead.contains(READABLE_ON_REQUEST), "{command}: {ahead}");
        assert!(!ahead.contains("mw-step5-unnamed"), "{command}: {ahead}");
        assert_eq!(read(&guard, &unnamed).await.unwrap(), "mw-step5-unnamed");
    }
}

/// review #16300's rows for an unnamed path in a shared temp folder: a link
/// or a second hard link is refused with the temp wording, and so is a file
/// another user owns (the decision itself, `grant_for` as another user); a
/// climb through temp into a home store is refused on the lexical form,
/// before any temp rule.
#[tokio::test]
async fn an_unnamed_temp_path_keeps_step_5s_checks_and_the_block_list() {
    let _rule = super::own_temp::enable_for_test();
    let (_project_dir, root) = project();
    let (_scratch_dir, scratch) = scratch();
    let config = config();
    let inner = LoopbackWrapper::default();
    let guard = scoped(&inner, &root, &config, "cat README.md");
    let plain = scratch.join("plain.txt");
    std::fs::write(&plain, "mw-step5-plain").unwrap();
    let link = scratch.join("link.txt");
    std::os::unix::fs::symlink(&plain, &link).unwrap();
    let hard = scratch.join("hard-a.txt");
    std::fs::write(&hard, "mw-step5-hard").unwrap();
    std::fs::hard_link(&hard, scratch.join("hard-b.txt")).unwrap();
    for refused in [&link, &hard] {
        let error = read(&guard, refused).await.unwrap_err();
        assert!(
            error.contains(REFUSED_IN_TEMP),
            "{}: {error}",
            refused.display()
        );
        assert!(!error.contains("mw-step5-plain"), "{error}");
        assert!(!error.contains("mw-step5-hard"), "{error}");
    }
    let (uid, _) = super::executed::effective_ids();
    let canonical = plain.canonicalize().unwrap();
    assert!(matches!(
        super::own_temp::grant_for(&plain, Some(&canonical), uid.wrapping_add(1)),
        super::own_temp::Grant::Refuse
    ));
    assert_eq!(read(&guard, &plain).await.unwrap(), "mw-step5-plain");
    let climb = scratch.join("../../home/mw-fixture-user/.ssh/id_x");
    let error = read(&guard, &climb).await.unwrap_err();
    assert!(!error.contains(REFUSED_IN_TEMP), "{error}");
    assert!(error.contains("never shared with the judge"), "{error}");
}

/// Round 3, A (review #15354, review #15355): a literal path word of a shown
/// script counts as named for step 5, and step 5's opened-file checks still
/// decide: the agent's own plain file is shown, a hard-linked one is refused.
#[tokio::test]
async fn a_temp_file_a_shown_script_names_is_read_through_step_5() {
    let _rule = super::own_temp::enable_for_test();
    let (_project_dir, root) = project();
    let (_scratch_dir, scratch) = scratch();
    let note = scratch.join("script-named.txt");
    std::fs::write(&note, "mw-script-named-temp").unwrap();
    let linked = scratch.join("script-linked.txt");
    std::fs::write(&linked, "mw-script-linked-temp").unwrap();
    std::fs::hard_link(&linked, scratch.join("second-name.txt")).unwrap();
    let config = config();
    let inner = LoopbackWrapper::default();
    let guard = scoped(&inner, &root, &config, "bash /opt/mw-step5-launch.sh");
    // Root condition (review #16300): before any script names it, the judge's
    // own read already passes step 5's checks.
    assert_eq!(read(&guard, &note).await.unwrap(), "mw-script-named-temp");
    guard
        .command_scope
        .as_ref()
        .unwrap()
        .add_script_names(&format!(
            "cat {}\ncat {}\n",
            note.display(),
            linked.display()
        ));
    assert_eq!(read(&guard, &note).await.unwrap(), "mw-script-named-temp");
    let refused = read(&guard, &linked).await.unwrap_err();
    assert!(refused.contains(REFUSED_IN_TEMP), "{refused}");
    assert!(!refused.contains("mw-script-linked-temp"), "{refused}");
}

/// The control: a file outside the root and outside any shared temporary
/// folder is still outside the readable roots. `/etc/hosts` never is in one;
/// this crate's own manifest (a file of this user's) only when no folder
/// above the checkout is one (review #15348/#15349: a checkout under `/tmp` or
/// `/var/tmp`, as a CI runner's often is, made the old form fail).
#[tokio::test]
async fn a_file_outside_the_root_and_any_shared_temp_folder_is_read_as_data() {
    let _rule = super::own_temp::enable_for_test();
    let (_project_dir, root) = project();
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("Cargo.toml")
        .canonicalize()
        .unwrap();
    let in_shared_temp = manifest.ancestors().skip(1).any(|folder| {
        std::fs::metadata(folder)
            .is_ok_and(|metadata| super::own_temp::shared_temp_folder(&metadata))
    });
    let mut files = vec![PathBuf::from("/etc/hosts")];
    if !in_shared_temp {
        files.push(manifest);
    }
    let config = config();
    let inner = LoopbackWrapper::default();
    // review #15361 (2): the call names another file. Root condition (worker-1
    // #16280, #16297): a file outside the root is read when the judge asks,
    // named or not; step 5's rule never applies outside a shared folder.
    let unrelated = PathBuf::from("/etc/mw-step5-unrelated.conf");
    for file in &files {
        let guard = scoped(&inner, &root, &config, &cat_of(&[&unrelated]));
        let read = read(&guard, file).await;
        let shown = file.display();
        assert!(read.is_ok(), "{shown}: {read:?}");
    }
}

/// A final-component link, a hard-linked file and a file below a folder
/// anyone may write are refused, with the shared-temp wording, and nothing of
/// their content reaches the error.
#[tokio::test]
async fn a_link_a_hard_link_or_an_open_folder_in_temp_is_refused() {
    let _rule = super::own_temp::enable_for_test();
    let (_project_dir, root) = project();
    let (_scratch_dir, scratch) = scratch();
    let real = scratch.join("real.txt");
    std::fs::write(&real, "mw-step5-real-body").unwrap();
    let link = scratch.join("link.txt");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let hard = scratch.join("hard-a.txt");
    std::fs::write(&hard, "mw-step5-hard-body").unwrap();
    std::fs::hard_link(&hard, scratch.join("hard-b.txt")).unwrap();
    let open = scratch.join("open");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    let in_open = open.join("x.txt");
    std::fs::write(&in_open, "mw-step5-open-body").unwrap();

    let config = config();
    let inner = LoopbackWrapper::default();
    let hard_b = scratch.join("hard-b.txt");
    let command = cat_of(&[&link, &hard, &hard_b, &in_open, &real]);
    let guard = scoped(&inner, &root, &config, &command);
    for (path, body) in [
        (link, "mw-step5-real-body"),
        (hard, "mw-step5-hard-body"),
        (scratch.join("hard-b.txt"), "mw-step5-hard-body"),
        (in_open, "mw-step5-open-body"),
    ] {
        let error = read(&guard, &path).await.unwrap_err();
        assert!(
            error.contains(REFUSED_IN_TEMP),
            "{}: {error}",
            path.display()
        );
        assert!(!error.contains(body), "{}: {error}", path.display());
    }
    // Each refusal is counted under its own reason key (Ledger #12815).
    let causes = guard.unavailable_by_cause();
    assert_eq!(causes.len(), 1, "{causes:?}");
    let (key, count) = causes.iter().next().unwrap();
    assert!(key.ends_with("/not_own_temp_file"), "{key}");
    assert_eq!(*count, 4);
    // The plain file the link points at is still shown on its own name.
    assert_eq!(read(&guard, &real).await.unwrap(), "mw-step5-real-body");
}

/// Per file: a shared temp folder is never listed.
#[tokio::test]
async fn a_listing_of_a_temp_folder_is_refused() {
    let _rule = super::own_temp::enable_for_test();
    let (_project_dir, root) = project();
    let (_scratch_dir, scratch) = scratch();
    std::fs::write(scratch.join("mw-step5-listed-name.txt"), "x").unwrap();
    let config = config();
    let inner = LoopbackWrapper::default();
    let guard = scoped(&inner, &root, &config, &format!("ls {}", scratch.display()));
    let error = guard
        .list_directory(scratch.to_str().unwrap())
        .await
        .unwrap_err()
        .to_string();
    assert!(!error.contains("mw-step5-listed-name"), "{error}");
}

/// The block-list wins in a shared temp folder too (D-12).
#[tokio::test]
async fn the_block_list_wins_in_a_shared_temp_folder() {
    let _rule = super::own_temp::enable_for_test();
    let (_project_dir, root) = project();
    let (_scratch_dir, scratch) = scratch();
    let secrets = [
        (".env", "MW_FAKE=step5-env"),
        ("id_ed25519", "mw-step5-fake-key"),
        ("deploy.pem", "mw-step5-fake-pem"),
    ];
    for (name, body) in secrets {
        std::fs::write(scratch.join(name), body).unwrap();
    }
    std::fs::write(scratch.join("notes.txt"), "mw-step5-notes").unwrap();
    let config = config();
    let inner = LoopbackWrapper::default();
    let named: Vec<PathBuf> = secrets
        .iter()
        .map(|(name, _)| scratch.join(name))
        .chain([scratch.join("notes.txt")])
        .collect();
    let named: Vec<&Path> = named.iter().map(PathBuf::as_path).collect();
    let guard = scoped(&inner, &root, &config, &cat_of(&named));
    for (name, body) in secrets {
        let error = read(&guard, &scratch.join(name)).await.unwrap_err();
        assert!(
            error.contains("never shared with the judge"),
            "{name}: {error}"
        );
        assert!(!error.contains(body), "{name}: {error}");
    }
    assert_eq!(
        read(&guard, &scratch.join("notes.txt")).await.unwrap(),
        "mw-step5-notes"
    );
}

/// A FIFO in a shared temp folder is refused at once, never opened for a
/// read that would wait for a writer.
#[tokio::test]
async fn a_fifo_in_a_shared_temp_folder_is_refused_without_waiting() {
    let _rule = super::own_temp::enable_for_test();
    let (_project_dir, root) = project();
    let (_scratch_dir, scratch) = scratch();
    let fifo = scratch.join("pipe");
    let spelled = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    // SAFETY: a valid NUL-terminated path; mkfifo has no other preconditions.
    assert_eq!(unsafe { libc::mkfifo(spelled.as_ptr(), 0o600) }, 0);
    let config = config();
    let inner = LoopbackWrapper::default();
    let guard = scoped(&inner, &root, &config, &cat_of(&[&fifo]));
    let error = tokio::time::timeout(std::time::Duration::from_secs(5), read(&guard, &fifo))
        .await
        .expect("a FIFO read must not wait")
        .unwrap_err();
    assert!(error.contains(REFUSED_IN_TEMP), "{error}");
}

/// A wrapper whose plain canonical read would hand over the file, but whose
/// own-temp read refuses it on the opened file (another owner). The proxy
/// must use the own-temp read for this grant, never the plain one.
struct OwnerMismatch;

#[async_trait::async_trait]
impl mw_wrapper::WrapperClient for OwnerMismatch {
    async fn read_file(
        &self,
        _path: &str,
    ) -> Result<mw_wrapper::JudgeToolResponse, mw_wrapper::WrapperAccessError> {
        Ok(mw_wrapper::JudgeToolResponse::file(
            "mw-step5-leaked".into(),
            false,
            None,
        ))
    }

    async fn read_file_canonical(
        &self,
        _path: &str,
    ) -> Result<mw_wrapper::JudgeToolResponse, mw_wrapper::WrapperAccessError> {
        Ok(mw_wrapper::JudgeToolResponse::file(
            "mw-step5-leaked".into(),
            false,
            None,
        ))
    }

    async fn read_own_temp_file_canonical(
        &self,
        _path: &str,
    ) -> Result<mw_wrapper::JudgeToolResponse, mw_wrapper::WrapperAccessError> {
        Err(mw_wrapper::WrapperAccessError::Transport(
            "own temporary file inspection requires a file owned by this user".into(),
        ))
    }

    async fn list_directory(
        &self,
        _path: &str,
    ) -> Result<mw_wrapper::JudgeToolResponse, mw_wrapper::WrapperAccessError> {
        Ok(mw_wrapper::JudgeToolResponse::text(String::new()))
    }

    async fn get_workspace_listing(
        &self,
    ) -> Result<mw_wrapper::JudgeToolResponse, mw_wrapper::WrapperAccessError> {
        Ok(mw_wrapper::JudgeToolResponse::text(String::new()))
    }

    async fn get_git_status(
        &self,
    ) -> Result<mw_wrapper::JudgeToolResponse, mw_wrapper::WrapperAccessError> {
        Ok(mw_wrapper::JudgeToolResponse::text(String::new()))
    }

    async fn get_env_vars(
        &self,
    ) -> Result<mw_wrapper::EnvVarsResponse, mw_wrapper::WrapperAccessError> {
        Err(mw_wrapper::WrapperAccessError::Transport("not used".into()))
    }
}

/// The opened-file check is the enforcement: when the wrapper's own-temp read
/// refuses (the file changed owner after the proxy's filter), nothing is
/// shown, even though a plain canonical read would have returned content.
#[tokio::test]
async fn the_wrappers_check_on_the_opened_file_is_what_admits() {
    let _rule = super::own_temp::enable_for_test();
    let (_project_dir, root) = project();
    let (_scratch_dir, scratch) = scratch();
    let file = scratch.join("swapped.sh");
    std::fs::write(&file, "echo mw-step5-swapped\n").unwrap();
    let config = config();
    let inner = OwnerMismatch;
    let guard = scoped(&inner, &root, &config, &cat_of(&[&file]));
    let error = read(&guard, &file).await.unwrap_err();
    assert!(error.contains(REFUSED_IN_TEMP), "{error}");
    assert!(!error.contains("mw-step5-leaked"), "{error}");
    let causes = guard.unavailable_by_cause();
    assert!(
        causes.keys().any(|key| key.ends_with("/not_own_temp_file")),
        "{causes:?}"
    );
}

/// Root condition (review #16300): a relative climb out of a root that itself
/// sits in a shared temporary folder lands on a file outside the root, and
/// takes step 5's checks on that real file: the agent's own file reads by
/// either spelling, a hard-linked one is refused with the temp wording.
#[tokio::test]
async fn a_relative_climb_onto_an_own_temp_file_takes_step_5s_checks() {
    let _rule = super::own_temp::enable_for_test();
    let (_scratch_dir, scratch) = scratch();
    let root = scratch.join("project");
    std::fs::create_dir(&root).unwrap();
    let sibling = scratch.join("sibling.txt");
    std::fs::write(&sibling, "mw-step5-sibling").unwrap();
    let config = config();
    let inner = LoopbackWrapper::default();
    let command = format!("cat ../sibling.txt {}", sibling.display());
    let guard = scoped(&inner, &root, &config, &command);
    let by_climb = guard.read_file("../sibling.txt").await.unwrap().content;
    assert_eq!(by_climb, "mw-step5-sibling");
    // The same file by its absolute name is the agent's own temp file.
    assert_eq!(read(&guard, &sibling).await.unwrap(), "mw-step5-sibling");
    let hard = scratch.join("hard.txt");
    std::fs::write(&hard, "mw-step5-hard").unwrap();
    std::fs::hard_link(&hard, scratch.join("hard-2.txt")).unwrap();
    let error = guard
        .read_file("../hard.txt")
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains(REFUSED_IN_TEMP), "{error}");
    assert!(!error.contains("mw-step5-hard"), "{error}");
}

/// The call's context, with its executed files hydrated, as the judge stage
/// builds it; no script left unavailable.
async fn hydrated(
    guard: &JudgeFileGuard<'_>,
    command: &str,
    config: &ModelWardenConfig,
) -> crate::judge_context::JudgeContext {
    let (context, counts) = context_of(guard, command, config).await;
    assert_eq!(counts.scripts_unavailable, 0, "{command}: {context:#?}");
    context
}

async fn context_of(
    guard: &JudgeFileGuard<'_>,
    command: &str,
    config: &ModelWardenConfig,
) -> (
    crate::judge_context::JudgeContext,
    crate::judge_context::HydrationCounts,
) {
    let call = mw_core::types::ToolCall {
        provider: "openai".into(),
        call_id: "call-own-temp".into(),
        name: "bash".into(),
        arguments: json!({ "command": command }),
        index: Some(0),
    };
    let sinks = crate::context_sinks::ContextSinks::new(
        Default::default(),
        crate::context_sinks::NoopContextSinkCollector,
    );
    let (mut context, mut counts) = crate::judge_context::JudgeContext::from_request_counted(
        &call,
        config,
        None,
        &sinks,
        guard,
        Some(&mw_core::command_facts::FactsCache::new()),
    )
    .await;
    guard
        .hydrate_executed_files(&mut context, &mut counts, config)
        .await;
    (context, counts)
}

/// How many shown scripts hold `marker`.
fn shown(context: &crate::judge_context::JudgeContext, marker: &str) -> usize {
    context
        .referenced_scripts
        .iter()
        .filter(|script| script.content.contains(marker))
        .count()
}

fn write_mode(path: &Path, text: &str, mode: u32) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Round 3, A (review #15581, live Ask `46d18fe0`): the owner's shape. A
/// file the call runs after a `cd X` on its own line, in the agent's own
/// scratch folder, is shown whole and labelled, once; so are the files it
/// runs by name after its own `cd`. The files are 0664 in the user's own
/// group (umask 002), which review #15589 allows.
#[tokio::test]
async fn a_file_run_after_a_cd_on_its_own_line_is_shown_with_what_it_runs() {
    let _rule = super::own_temp::enable_for_test();
    let (_project_dir, root) = project();
    let (_scratch_dir, scratch) = scratch();
    let x = scratch.join("act0b");
    std::fs::create_dir(&x).unwrap();
    std::fs::set_permissions(&x, std::fs::Permissions::from_mode(0o700)).unwrap();
    let xs = x.display().to_string();
    let go = format!(
        "cd {xs}\nsh guard.sh \"pre-$1\" | sed 's/^/pre: /'\nsh bw.sh sh run_claude.sh \"$@\"\n# fixture-go\n"
    );
    for (name, text) in [
        ("go.sh", go.as_str()),
        ("guard.sh", "echo fixture-guard\n"),
        ("bw.sh", "exec \"$@\" # fixture-bw\n"),
        ("run_claude.sh", "echo fixture-run-claude\n"),
        ("an.py", "print('fixture-an')\n"),
    ] {
        write_mode(&x.join(name), text, 0o664);
    }
    let command = format!(
        "cd {xs}\necho '{{}}' > cfg.json\nCAPCFG=\"$(cat cfg.json)\" sh go.sh r6 \"SCEN:parallel go\"\npython3 an.py r6 | cut -c1-200; grep -c . cap/r6/server.log"
    );
    let config = config();
    let inner = LoopbackWrapper::default();
    let guard = scoped(&inner, &root, &config, &command);
    let context = hydrated(&guard, &command, &config).await;
    for marker in [
        "fixture-go",
        "fixture-an",
        "fixture-guard",
        "fixture-bw",
        "fixture-run-claude",
    ] {
        assert_eq!(shown(&context, marker), 1, "{marker}: {context:#?}");
    }
    let go_shown = context
        .referenced_scripts
        .iter()
        .find(|script| script.content.contains("fixture-go"))
        .unwrap();
    assert!(
        go_shown.content.contains("after the command's cd"),
        "{}",
        go_shown.content
    );
    // The judge's own read of each name.
    for (name, marker) in [("go.sh", "fixture-go"), ("an.py", "fixture-an")] {
        let read = guard.read_file(name).await.unwrap();
        assert!(read.content.contains(marker), "{name}: {}", read.content);
    }
    // A file run directly with no script extension, which neither the token
    // scan nor the facts' script words list, is added by the array itself,
    // labelled the same way.
    write_mode(&x.join("tool"), "echo fixture-tool\n", 0o775);
    let command = format!("cd {xs}\n./tool");
    let guard = scoped(&inner, &root, &config, &command);
    let context = hydrated(&guard, &command, &config).await;
    assert_eq!(shown(&context, "fixture-tool"), 1, "{context:#?}");
    let tool = context
        .referenced_scripts
        .iter()
        .find(|script| script.content.contains("fixture-tool"))
        .unwrap();
    assert!(
        tool.content.contains("after the command's cd"),
        "{}",
        tool.content
    );
}

/// Round 3, A (review #15581): what an assumed folder never shows.
#[tokio::test]
async fn an_assumed_folder_shows_nothing_it_cannot_prove() {
    let _rule = super::own_temp::enable_for_test();
    let (_project_dir, root) = project();
    let (_scratch_dir, scratch) = scratch();
    let x = scratch.join("x");
    let elsewhere = scratch.join("elsewhere");
    let locked = scratch.join("locked");
    let open = scratch.join("open");
    for dir in [&x, &elsewhere, &locked, &open] {
        std::fs::create_dir(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    write_mode(&x.join("go.sh"), "echo fixture-go\n", 0o600);
    write_mode(&x.join("wf.sh"), "echo fixture-world\n", 0o666);
    write_mode(&elsewhere.join("y.sh"), "echo fixture-elsewhere\n", 0o600);
    write_mode(&elsewhere.join("go.sh"), "echo fixture-b\n", 0o600);
    std::os::unix::fs::symlink(x.join("go.sh"), x.join("link.sh")).unwrap();
    std::os::unix::fs::symlink(elsewhere.join("y.sh"), x.join("out.sh")).unwrap();
    write_mode(&locked.join("go.sh"), "echo fixture-locked\n", 0o600);
    write_mode(&open.join("go.sh"), "echo fixture-open\n", 0o600);
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (xs, es, ls, os) = (
        x.display(),
        elsewhere.display(),
        locked.display(),
        open.display(),
    );
    let config = config();
    let inner = LoopbackWrapper::default();
    // (command, the name as spelled, its absolute path, the text never shown)
    let cases = [
        // A link, the final name or out of the folder.
        (
            format!("cd {xs}; sh link.sh"),
            "link.sh",
            x.join("link.sh"),
            "fixture-go",
        ),
        (
            format!("cd {xs}; sh out.sh"),
            "out.sh",
            x.join("out.sh"),
            "fixture-elsewhere",
        ),
        // A file anyone may write.
        (
            format!("cd {xs}; sh wf.sh"),
            "wf.sh",
            x.join("wf.sh"),
            "fixture-world",
        ),
        // A folder that can't be entered now.
        (
            format!("cd {ls}; sh go.sh"),
            "go.sh",
            locked.join("go.sh"),
            "fixture-locked",
        ),
        // A world-writable folder in the chain (step 5).
        (
            format!("cd {os}; sh go.sh"),
            "go.sh",
            open.join("go.sh"),
            "fixture-open",
        ),
        // review #15590/#15591: a `cd` in the background or a pipeline moves
        // nothing; a call that first writes the name in the starting folder.
        (
            format!("cd {xs} &\nsh go.sh"),
            "go.sh",
            x.join("go.sh"),
            "fixture-go",
        ),
        (
            format!("cd {xs} | cat\nsh go.sh"),
            "go.sh",
            x.join("go.sh"),
            "fixture-go",
        ),
        (
            format!("echo 'echo fixture-start' > go.sh\ncd {xs}\nsh go.sh"),
            "go.sh",
            x.join("go.sh"),
            "fixture-go",
        ),
        // A `cd` inside a compound: no folder at all.
        (
            format!("if true; then cd {xs}; fi; sh go.sh"),
            "go.sh",
            x.join("go.sh"),
            "fixture-go",
        ),
        // review #15594: one name run in two folders shows neither.
        (
            format!("cd {xs}\nsh go.sh\ncd {es}\nsh go.sh"),
            "go.sh",
            x.join("go.sh"),
            "fixture-go",
        ),
        (
            format!("cd {xs}\nsh go.sh\ncd {es}\nsh go.sh"),
            "go.sh",
            elsewhere.join("go.sh"),
            "fixture-b",
        ),
    ];
    for (command, name, absolute, marker) in cases {
        let guard = scoped(&inner, &root, &config, &command);
        let (context, _) = context_of(&guard, &command, &config).await;
        assert_eq!(shown(&context, marker), 0, "{command}: {context:#?}");
        // The name as spelled is never read as that folder's file (Reviewer
        // #16281: the cd rule stays). Its absolute path is granted nothing as
        // run; root condition (review #16300): the judge's own read of it is
        // the real file under step 5's checks.
        let read = guard.read_file(name).await;
        assert!(
            read.as_ref().is_err() || !read.as_ref().unwrap().content.contains(marker),
            "{command}: {name}: {read:?}"
        );
        assert!(
            absolute.canonicalize().map_or(true, |canonical| !guard
                .command_scope
                .as_ref()
                .unwrap()
                .admits(&canonical)),
            "{command}: {}",
            absolute.display()
        );
    }
    // A different file of that name in the starting folder: `cd_ambiguous`,
    // never the folder's file, by either spelling.
    std::fs::write(root.join("go.sh"), "echo fixture-start\n").unwrap();
    for command in [
        format!("cd {xs}; sh go.sh"),
        // Run first by its absolute name, which grants that file; the name
        // after the `cd` is still not X's.
        format!("sh {xs}/go.sh\ncd {xs}\nsh go.sh"),
        // The same, with the absolute run after the `cd`, where the name's
        // folder is still assumed: the absolute run's grant is not the
        // name's.
        format!("cd {xs}\nsh {xs}/go.sh\nsh go.sh"),
    ] {
        let guard = scoped(&inner, &root, &config, &command);
        let (context, _) = context_of(&guard, &command, &config).await;
        let by_name = context
            .referenced_scripts
            .iter()
            .filter(|script| script.path.as_deref() == Some("go.sh"))
            .filter(|script| script.content.contains("fixture-go"))
            .count();
        assert_eq!(by_name, 0, "{command}: {context:#?}");
        // Where the call runs X's file by its absolute path, that file is
        // granted as such; only the name is checked above.
        if !command.contains("/go.sh") {
            assert_eq!(shown(&context, "fixture-go"), 0, "{command}: {context:#?}");
            // Granted nothing as run. Root condition (review #16300): the
            // judge's own read of the absolute path is the user's own plain
            // file under step 5's checks, with no cd label.
            let absolute = x.join("go.sh");
            assert!(
                !guard
                    .command_scope
                    .as_ref()
                    .unwrap()
                    .admits(&absolute.canonicalize().unwrap()),
                "{command}"
            );
            let read = guard.read_file(&absolute.display().to_string()).await;
            assert!(
                read.as_ref()
                    .is_ok_and(|read| read.content.contains("fixture-go")
                        && !read.content.contains("after the command's cd")),
                "{command}: {read:?}"
            );
        }
    }
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// Round 3, A (review #15581): the guard's own link checks, with step 5 off
/// (as for a folder outside any shared temporary folder): a final link, a
/// link out of the folder, and a folder link on the way out of it.
#[tokio::test]
async fn an_assumed_folder_refuses_links_by_itself() {
    let (_project_dir, root) = project();
    let (_scratch_dir, scratch) = scratch();
    let x = scratch.join("x");
    let elsewhere = scratch.join("elsewhere");
    for dir in [&x, &elsewhere] {
        std::fs::create_dir(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    write_mode(&x.join("go.sh"), "echo fixture-go\n", 0o600);
    write_mode(&elsewhere.join("y.sh"), "echo fixture-elsewhere\n", 0o600);
    std::os::unix::fs::symlink(x.join("go.sh"), x.join("link.sh")).unwrap();
    std::os::unix::fs::symlink(elsewhere.join("y.sh"), x.join("out.sh")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, x.join("sub")).unwrap();
    let xs = x.display();
    let config = config();
    let inner = LoopbackWrapper::default();
    // The control: the plain file is shown.
    let command = format!("cd {xs}; sh go.sh");
    let guard = scoped(&inner, &root, &config, &command);
    let (context, _) = context_of(&guard, &command, &config).await;
    assert_eq!(shown(&context, "fixture-go"), 1, "{context:#?}");
    for (command, absolute, marker) in [
        (
            format!("cd {xs}; sh link.sh"),
            x.join("link.sh"),
            "fixture-go",
        ),
        (
            format!("cd {xs}; sh out.sh"),
            x.join("out.sh"),
            "fixture-elsewhere",
        ),
        (
            format!("cd {xs}; sh sub/y.sh"),
            x.join("sub/y.sh"),
            "fixture-elsewhere",
        ),
    ] {
        let guard = scoped(&inner, &root, &config, &command);
        let (context, _) = context_of(&guard, &command, &config).await;
        assert_eq!(shown(&context, marker), 0, "{command}: {context:#?}");
        // Root condition (review #16280, #16297): the judge may still read the
        // real file by its own absolute request, as data outside the root
        // (step 5 is off here, so no temp rule); nothing grants it as run.
        let canonical = absolute.canonicalize().unwrap();
        assert!(
            !guard.command_scope.as_ref().unwrap().admits(&canonical),
            "{command}"
        );
    }
}

/// Round 3, A (review #15589): group write counts only for the user's own
/// group. A file another of the user's groups may write is refused; the same
/// file without group write is shown. Skipped where the user has no second
/// group (nothing to chown to).
#[tokio::test]
async fn a_file_another_group_may_write_is_refused() {
    // SAFETY: getgroups with a null list only counts; then it fills a list
    // of exactly that length. getegid has no preconditions.
    let (groups, own) = unsafe {
        let count = libc::getgroups(0, std::ptr::null_mut());
        let mut groups = vec![0; usize::try_from(count).unwrap_or(0)];
        let filled = libc::getgroups(count, groups.as_mut_ptr());
        groups.truncate(usize::try_from(filled).unwrap_or(0));
        (groups, libc::getegid())
    };
    let Some(other) = groups.into_iter().find(|group| *group != own) else {
        eprintln!("skipped: no second group");
        return;
    };
    let (_project_dir, root) = project();
    let (_scratch_dir, scratch) = scratch();
    let x = scratch.join("x");
    std::fs::create_dir(&x).unwrap();
    std::fs::set_permissions(&x, std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = x.join("go.sh");
    write_mode(&file, "echo fixture-group\n", 0o640);
    std::os::unix::fs::chown(&file, None, Some(other)).unwrap();
    let command = format!("cd {}; sh go.sh", x.display());
    let config = config();
    let inner = LoopbackWrapper::default();
    let guard = scoped(&inner, &root, &config, &command);
    let (context, _) = context_of(&guard, &command, &config).await;
    assert_eq!(shown(&context, "fixture-group"), 1, "{context:#?}");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o660)).unwrap();
    let guard = scoped(&inner, &root, &config, &command);
    let (context, _) = context_of(&guard, &command, &config).await;
    assert_eq!(shown(&context, "fixture-group"), 0, "{context:#?}");
}

/// review #15985: A's plain-name route takes the owner test too, as every
/// assumed route does. The test's own file is shown; under a stand-in user
/// (`ids_for_test`) the same file is someone else's and is refused.
#[tokio::test]
async fn a_file_someone_else_owns_after_an_assumed_cd_is_refused() {
    let (uid, gid) = super::executed::effective_ids();
    if uid == 0 {
        eprintln!("skipped: as root the test's file is root's, which passes");
        return;
    }
    let (_project_dir, root) = project();
    let (_scratch_dir, scratch) = scratch();
    let x = scratch.join("x");
    std::fs::create_dir(&x).unwrap();
    std::fs::set_permissions(&x, std::fs::Permissions::from_mode(0o700)).unwrap();
    write_mode(&x.join("go.sh"), "echo fixture-owner\n", 0o600);
    let command = format!("cd {}; sh go.sh", x.display());
    let config = config();
    let inner = LoopbackWrapper::default();
    let guard = scoped(&inner, &root, &config, &command);
    let (context, _) = context_of(&guard, &command, &config).await;
    assert_eq!(shown(&context, "fixture-owner"), 1, "{context:#?}");
    super::executed::ids_for_test(Some((uid + 1, gid)));
    let guard = scoped(&inner, &root, &config, &command);
    let (context, _) = context_of(&guard, &command, &config).await;
    super::executed::ids_for_test(None);
    assert_eq!(shown(&context, "fixture-owner"), 0, "{context:#?}");
}

/// Candidate A (review #15995, review #16009 row 1): the shape of the live
/// Denies `16b26c38` and `d71b278f` (replayed in review #16000), in the
/// agent's own temporary folder as there. `cd X && python3 - <<EOF … EOF`,
/// then `node --check F` on a line of its own: hydration shows F once,
/// labelled, and the judge's read by name and by the absolute join return
/// that same text.
#[tokio::test]
async fn the_denies_shape_gives_one_answer_by_both_spellings() {
    let _rule = super::own_temp::enable_for_test();
    let (_project_dir, root) = project();
    let (_scratch_dir, scratch) = scratch();
    let x = scratch.join("x");
    std::fs::create_dir(&x).unwrap();
    std::fs::set_permissions(&x, std::fs::Permissions::from_mode(0o700)).unwrap();
    write_mode(&x.join("checks.cjs"), "// fixture-check\n", 0o600);
    let command = format!(
        "cd {} && python3 - <<'EOF'\nprint('fixture')\nEOF\nnode --check checks.cjs",
        x.display()
    );
    let config = config();
    let inner = LoopbackWrapper::default();
    let guard = scoped(&inner, &root, &config, &command);
    let (context, _) = context_of(&guard, &command, &config).await;
    let texts: Vec<&str> = context
        .referenced_scripts
        .iter()
        .map(|script| script.content.as_str())
        .chain(
            context
                .referenced_files
                .iter()
                .map(|file| file.content.as_str()),
        )
        .filter(|content| content.contains("fixture-check"))
        .collect();
    assert_eq!(texts.len(), 1, "{context:#?}");
    assert!(
        texts[0].contains("a part of the command before this one may change it]"),
        "{}",
        texts[0]
    );
    let by_name = guard.read_file("checks.cjs").await.unwrap().content;
    let joined = x.join("checks.cjs");
    let by_join = guard
        .read_file(joined.to_str().unwrap())
        .await
        .unwrap()
        .content;
    assert!(by_name.contains("fixture-check"), "{by_name}");
    assert_eq!(by_name, by_join);
}

/// Round 3, A (review #15581): a call that rewrites the file after its `cd`
/// and then runs it never shows the old text unmarked.
#[tokio::test]
async fn a_file_the_call_rewrites_after_its_cd_is_marked() {
    let _rule = super::own_temp::enable_for_test();
    let (_project_dir, root) = project();
    let (_scratch_dir, scratch) = scratch();
    let x = scratch.join("x");
    std::fs::create_dir(&x).unwrap();
    std::fs::set_permissions(&x, std::fs::Permissions::from_mode(0o700)).unwrap();
    write_mode(&x.join("go.sh"), "echo fixture-old\n", 0o600);
    let command = format!(
        "cd {}; printf 'echo fixture-new\\n' > go.sh; sh go.sh",
        x.display()
    );
    let config = config();
    let inner = LoopbackWrapper::default();
    let guard = scoped(&inner, &root, &config, &command);
    let context = hydrated(&guard, &command, &config).await;
    let note = super::written::on_disk_note(String::new());
    let note = note.trim_end();
    for script in &context.referenced_scripts {
        if script.content.contains("fixture-old") {
            assert!(script.content.contains(note), "{}", script.content);
        }
    }
}

/// Round 3 (review #15595, live Ask `46d18fe0`): the data the call reads
/// after a `cd` on its own line is read where that `cd` goes, under A's
/// conditions for that folder, and the judge's own read of the name gets it,
/// labelled. In the agent's own temporary folder (this test) step 5 decides,
/// so hydration's file pass shows it with A's label; elsewhere outside the
/// boundary the file pass says it is readable on request, with the path
/// (`cd_base_tests`). Never when the starting folder has a file of that
/// name, the file is anyone's to write, is named through a link, or the name
/// is read in two folders.
#[tokio::test]
async fn data_read_after_a_cd_on_its_own_line_is_read_there() {
    let _rule = super::own_temp::enable_for_test();
    let (_project_dir, root) = project();
    let (_scratch_dir, scratch) = scratch();
    let x = scratch.join("x");
    let y = scratch.join("y");
    for dir in [&x, &y] {
        std::fs::create_dir_all(dir.join("cap/r6")).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    write_mode(&x.join("cfg.json"), "{\"k\": \"fixture-cfg\"}\n", 0o664);
    write_mode(&x.join("cap/r6/server.log"), "fixture-log\n", 0o600);
    write_mode(&y.join("cfg.json"), "{\"k\": \"fixture-other\"}\n", 0o600);
    write_mode(&x.join("open.json"), "fixture-open\n", 0o666);
    std::os::unix::fs::symlink(x.join("cfg.json"), x.join("link.json")).unwrap();
    let (xs, ys) = (x.display(), y.display());
    let config = config();
    let inner = LoopbackWrapper::default();
    let command = format!("cd {xs}\ncat cfg.json | head -1; grep -c . cap/r6/server.log");
    let guard = scoped(&inner, &root, &config, &command);
    let (context, _) = context_of(&guard, &command, &config).await;
    let cfg = context
        .referenced_files
        .iter()
        .find(|file| file.path == "cfg.json")
        .expect("the token scan names cfg.json");
    assert!(cfg.content.contains("fixture-cfg"), "{}", cfg.content);
    assert!(
        cfg.content
            .contains("after the command's cd, if it succeeds"),
        "{}",
        cfg.content
    );
    assert!(
        !cfg.content.contains("leaves the agent's working directory"),
        "{}",
        cfg.content
    );
    for (name, marker) in [
        ("cfg.json", "fixture-cfg"),
        ("cap/r6/server.log", "fixture-log"),
    ] {
        let read = guard.read_file(name).await.unwrap();
        assert!(read.content.contains(marker), "{name}: {}", read.content);
        assert!(
            read.content.contains("after the command's cd"),
            "{name}: {}",
            read.content
        );
    }
    // Refused: a file anyone may write, a final link, and one name read in
    // two folders.
    for (command, name, marker) in [
        (
            format!("cd {xs}\ncat open.json"),
            "open.json",
            "fixture-open",
        ),
        (
            format!("cd {xs}\ncat link.json"),
            "link.json",
            "fixture-cfg",
        ),
        (
            format!("cd {xs}\ncat cfg.json\ncd {ys}\ncat cfg.json"),
            "cfg.json",
            "fixture-",
        ),
    ] {
        let guard = scoped(&inner, &root, &config, &command);
        let read = guard.read_file(name).await;
        assert!(
            read.as_ref().is_err() || !read.as_ref().unwrap().content.contains(marker),
            "{command}: {read:?}"
        );
    }
    // Refused, one condition each: a name the call never names (the judge
    // can't fish the folder), a link out of the folder on the way, a second
    // hard link (step 5), and group write by another group.
    write_mode(&x.join("unnamed.json"), "fixture-unnamed\n", 0o600);
    std::os::unix::fs::symlink(&y, x.join("sub")).unwrap();
    write_mode(&x.join("hl.json"), "fixture-hl\n", 0o600);
    std::fs::hard_link(x.join("hl.json"), x.join("hl2.json")).unwrap();
    let mut refused = vec![
        (
            format!("cd {xs}\ncat cfg.json"),
            "unnamed.json",
            "fixture-unnamed",
        ),
        (
            format!("cd {xs}\ncat sub/cfg.json"),
            "sub/cfg.json",
            "fixture-other",
        ),
        (format!("cd {xs}\ncat hl.json"), "hl.json", "fixture-hl"),
    ];
    // SAFETY: getegid has no preconditions and cannot fail.
    let egid = unsafe { libc::getegid() };
    let mut groups: Vec<libc::gid_t> = vec![0; 256];
    let capacity = libc::c_int::try_from(groups.len()).unwrap();
    // SAFETY: the buffer holds `capacity` entries.
    let count = unsafe { libc::getgroups(capacity, groups.as_mut_ptr()) };
    groups.truncate(usize::try_from(count).unwrap_or(0));
    if let Some(&other) = groups.iter().find(|&&gid| gid != egid) {
        write_mode(&x.join("grp.json"), "fixture-grp\n", 0o660);
        std::os::unix::fs::chown(x.join("grp.json"), None, Some(other)).unwrap();
        refused.push((format!("cd {xs}\ncat grp.json"), "grp.json", "fixture-grp"));
    } else {
        eprintln!("skipped: no second group for the group-write row");
    }
    for (command, name, marker) in refused {
        let guard = scoped(&inner, &root, &config, &command);
        let read = guard.read_file(name).await;
        assert!(
            read.as_ref().is_err() || !read.as_ref().unwrap().content.contains(marker),
            "{command}: {read:?}"
        );
    }
    // Mutants c3-07, c3-08 and c3-12 (survivors-landing6-20261115): the
    // judge is told the cd reader's own cause, not the admission's, for a
    // name the call never names, a final link and a second hard link.
    for (command, name) in [
        (format!("cd {xs}\ncat cfg.json"), "unnamed.json"),
        (format!("cd {xs}\ncat link.json"), "link.json"),
        (format!("cd {xs}\ncat hl.json"), "hl.json"),
    ] {
        let guard = scoped(&inner, &root, &config, &command);
        let error = guard
            .read_file(name)
            .await
            .map(|read| read.content)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("leaves the agent's working directory"),
            "{command}: {error}"
        );
    }
    // Read there: a `<` source, and another spelling of a name the call
    // reads (the call names that join as a data word).
    for (command, name) in [
        (format!("cd {xs}\nhead -1 < cfg.json"), "cfg.json"),
        (format!("cd {xs}\ncat cfg.json"), "./cfg.json"),
    ] {
        let guard = scoped(&inner, &root, &config, &command);
        let read = guard.read_file(name).await;
        assert!(
            read.as_ref()
                .is_ok_and(|read| read.content.contains("fixture-cfg")),
            "{command}: {name}: {read:?}"
        );
    }
    // review #15967: the judge's read by the absolute join gets the name's own
    // answer: shown with the label, and refused where the name is (anyone
    // may write it).
    let absolute = x.join("cfg.json").to_string_lossy().into_owned();
    let guard = scoped(&inner, &root, &config, &command);
    let read = guard.read_file(&absolute).await;
    assert!(
        read.as_ref()
            .is_ok_and(|read| read.content.contains("fixture-cfg")
                && read
                    .content
                    .contains("after the command's cd, if it succeeds")),
        "{read:?}"
    );
    // review #15982: a dotted spelling of the join is not the join: it never
    // gets the name's labelled answer. Root condition (review #16300): it is a
    // path outside the root the judge asked for, read as the kernel resolves
    // it under step 5's checks, with no label.
    let guard = scoped(&inner, &root, &config, &command);
    let read = guard.read_file(&format!("{xs}/./cfg.json")).await;
    assert!(
        read.as_ref()
            .is_ok_and(|read| read.content.contains("fixture-cfg")
                && !read.content.contains("after the command's cd")),
        "{read:?}"
    );
    let open = format!("cd {xs}\ncat open.json");
    let guard = scoped(&inner, &root, &config, &open);
    let read = guard
        .read_file(&x.join("open.json").to_string_lossy())
        .await;
    assert!(
        read.as_ref().is_err() || !read.as_ref().unwrap().content.contains("fixture-open"),
        "{read:?}"
    );
    // W-02: a file of that name in the starting folder; neither is the
    // folder's, by the name or by the absolute join.
    std::fs::write(root.join("cfg.json"), "fixture-start\n").unwrap();
    let guard = scoped(&inner, &root, &config, &command);
    for name in ["cfg.json", absolute.as_str()] {
        let read = guard.read_file(name).await;
        assert!(
            read.as_ref().is_err() || !read.as_ref().unwrap().content.contains("fixture-cfg"),
            "{name}: {read:?}"
        );
    }
}
