//! review #21030 (follow-ups, Judge quality, event `6205397b`): the judge's
//! own read of a folder is told it is one, with the paths the call names in
//! it; its read of a missing path is told the paths the call names with the
//! same file name. The case's shape: `D=$SP/x`, files `$D/x` and
//! `$D/x.service`, the judge asking for `$D` and for `$SP/x.service`.
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use serde_json::json;

use super::*;
use crate::wrapper_client::LoopbackWrapper;

const REFUSED_IN_TEMP: &str =
    "is in a shared temporary folder but is not a plain file owned by this user";
const FOLDER: &str = "is a folder, not a regular file";
const SAME_NAME: &str = "the call names the same file name as";

fn config() -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "judge-files-read-answers",
        "judge": {"provider_chain": [], "share_file_contents": true},
        "wrapper_runtime": {"mode": "loopback"},
        "audit": {"log_dir": "/tmp", "retention_days": 7}
    }))
    .unwrap()
}

fn scoped<'a>(
    inner: &'a dyn mw_wrapper::WrapperClient,
    root: &Path,
    config: &ModelWardenConfig,
    command: &str,
) -> JudgeFileGuard<'a> {
    let call = mw_core::types::ToolCall {
        provider: "openai".into(),
        call_id: "call-read-answers".into(),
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
    let root = root.canonicalize().unwrap();
    (dir, root)
}

/// A private folder of this user's directly inside the real `/tmp`, holding
/// the case's folder `x` with `x` and `x.service` (named) and `unnamed`.
fn scratch() -> (tempfile::TempDir, PathBuf) {
    let shared = Path::new("/tmp");
    let metadata = std::fs::metadata(shared).unwrap();
    assert!(
        metadata.uid() == 0 && metadata.mode() & 0o1002 == 0o1002,
        "these rows need /tmp to be root-owned, sticky and world-writable"
    );
    let dir = tempfile::Builder::new()
        .prefix("mw-answers-")
        .tempdir_in(shared)
        .unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let scratch = dir.path().canonicalize().unwrap();
    let folder = scratch.join("x");
    std::fs::create_dir(&folder).unwrap();
    std::fs::write(folder.join("x"), "mw-answers-script\n").unwrap();
    std::fs::write(folder.join("x.service"), "mw-answers-service\n").unwrap();
    std::fs::write(folder.join("unnamed"), "mw-answers-unnamed\n").unwrap();
    (dir, scratch)
}

async fn read(guard: &JudgeFileGuard<'_>, path: &Path) -> Result<String, String> {
    guard
        .read_file(path.to_str().unwrap())
        .await
        .map(|response| response.content)
        .map_err(|error| error.to_string())
}

fn quoted(path: &Path) -> String {
    format!("{:?}", path.display().to_string())
}

/// The quoted paths an answer names after `marker`.
fn named_after(answer: &str, marker: &str) -> Vec<String> {
    let (_, list) = answer.split_once(marker).expect(answer);
    list.split(", ")
        .map(|item| item.trim().trim_matches('"').to_string())
        .collect()
}

/// The case, `SP` assigned in the call: the folder is answered as one with
/// the files the call names in it (never an unnamed one, never one of a
/// folder whose name only starts the same), the count stays step 5's, and
/// the dropped-folder-level read names the real path, which then reads.
#[tokio::test]
async fn the_case_with_its_scratch_assigned_in_the_call() {
    let _rule = super::own_temp::enable_for_test();
    let (_project_dir, root) = project();
    let (_scratch_dir, scratch) = scratch();
    let folder = scratch.join("x");
    std::fs::create_dir(scratch.join("xy")).unwrap();
    std::fs::write(scratch.join("xy/x.service"), "mw-answers-other\n").unwrap();
    let config = config();
    let inner = LoopbackWrapper::default();
    let guard = scoped(
        &inner,
        &root,
        &config,
        &format!(
            "SP={}; D=$SP/x; cat $D/x \"$D\"/x.service $SP/xy/x.service",
            scratch.display()
        ),
    );

    let answer = read(&guard, &folder).await.unwrap_err();
    assert!(answer.contains(FOLDER), "{answer}");
    assert!(!answer.contains(REFUSED_IN_TEMP), "{answer}");
    assert!(answer.contains(&quoted(&folder.join("x"))), "{answer}");
    assert!(
        answer.contains(&quoted(&folder.join("x.service"))),
        "{answer}"
    );
    assert!(!answer.contains("unnamed"), "{answer}");
    assert!(!answer.contains("/xy/"), "{answer}");
    assert_eq!(
        guard.refused_origin(),
        BTreeMap::from([("directory/not_own_temp_file".to_string(), 1)])
    );

    let missing = read(&guard, &scratch.join("x.service")).await.unwrap_err();
    assert!(missing.contains("does not exist"), "{missing}");
    assert!(
        missing.contains(&quoted(&folder.join("x.service"))),
        "{missing}"
    );
    assert!(
        missing.contains(&quoted(&scratch.join("xy/x.service"))),
        "{missing}"
    );
    assert!(!missing.contains("\"/x.service\""), "{missing}");
    let first = named_after(&missing, SAME_NAME).remove(0);
    assert_eq!(first, folder.join("x.service").display().to_string());
    assert_eq!(
        read(&guard, Path::new(&first)).await.unwrap(),
        "mw-answers-service"
    );

    let nothing = read(&guard, &scratch.join("nothing.txt"))
        .await
        .unwrap_err();
    assert!(nothing.contains("does not exist"), "{nothing}");
    assert!(!nothing.contains("the call names"), "{nothing}");
}

/// The case, `SP` from outside the call: no absolute path is made up; the
/// call's words are named as it spells them.
#[tokio::test]
async fn the_case_with_its_scratch_from_outside_the_call() {
    let _rule = super::own_temp::enable_for_test();
    let (_project_dir, root) = project();
    let (_scratch_dir, scratch) = scratch();
    let folder = scratch.join("x");
    let config = config();
    let inner = LoopbackWrapper::default();
    let guard = scoped(&inner, &root, &config, "D=$SP/x; cat $D/x $D/x.service");

    let answer = read(&guard, &folder).await.unwrap_err();
    assert!(answer.contains(FOLDER), "{answer}");
    assert_eq!(
        named_after(&answer, "in a folder of this name:"),
        ["$D/x", "$D/x.service"]
    );
    let missing = read(&guard, &scratch.join("x.service")).await.unwrap_err();
    assert_eq!(named_after(&missing, SAME_NAME), ["$D/x.service"]);
}

/// The answer is lexical: the same whether or not the named file is there.
#[tokio::test]
async fn the_answer_never_looks_at_the_named_path() {
    let _rule = super::own_temp::enable_for_test();
    let (_project_dir, root) = project();
    let (_scratch_dir, scratch) = scratch();
    let folder = scratch.join("x");
    let config = config();
    let inner = LoopbackWrapper::default();
    let command = format!("D={}; cat $D/x.service", folder.display());
    let guard = scoped(&inner, &root, &config, &command);
    let before = read(&guard, &scratch.join("x.service")).await.unwrap_err();
    std::fs::remove_file(folder.join("x.service")).unwrap();
    let guard = scoped(&inner, &root, &config, &command);
    let after = read(&guard, &scratch.join("x.service")).await.unwrap_err();
    assert!(before.contains(SAME_NAME), "{before}");
    assert_eq!(before, after);
}

/// A blocked path the call names with the same file name is named (it is
/// the call's own word), and reading it is still refused by the block-list.
#[tokio::test]
async fn a_blocked_path_is_named_but_never_read() {
    let _rule = super::own_temp::enable_for_test();
    let (_project_dir, root) = project();
    let (_scratch_dir, scratch) = scratch();
    let blocked = scratch.join("blocked");
    std::fs::create_dir(&blocked).unwrap();
    std::fs::write(blocked.join("x.service"), "mw-answers-blocked\n").unwrap();
    let mut config = config();
    config.judge.read_lists.host_mut().blocked_prefixes = vec![blocked.display().to_string()];
    let inner = LoopbackWrapper::default();
    let guard = scoped(
        &inner,
        &root,
        &config,
        &format!("cat {}", blocked.join("x.service").display()),
    );
    let missing = read(&guard, &scratch.join("x.service")).await.unwrap_err();
    assert_eq!(
        named_after(&missing, SAME_NAME),
        [blocked.join("x.service").display().to_string()]
    );
    let refused = read(&guard, &blocked.join("x.service")).await.unwrap_err();
    assert!(refused.contains("blocked by prefix"), "{refused}");
    assert!(!refused.contains("mw-answers-blocked"), "{refused}");
}

/// Outside any shared temporary folder (step 5 off in this unit test), a
/// folder outside the root gets the same answer under its own count.
#[tokio::test]
async fn a_folder_outside_the_root_is_answered_as_one() {
    let (_project_dir, root) = project();
    let (_scratch_dir, scratch) = scratch();
    let folder = scratch.join("x");
    let config = config();
    let inner = LoopbackWrapper::default();
    let guard = scoped(
        &inner,
        &root,
        &config,
        &format!("cat {}/x", folder.display()),
    );
    let answer = read(&guard, &folder).await.unwrap_err();
    assert!(answer.contains(FOLDER), "{answer}");
    assert_eq!(
        named_after(&answer, "in a folder of this name:"),
        [folder.join("x").display().to_string()]
    );
    assert_eq!(
        guard.refused_origin(),
        BTreeMap::from([("directory/not_regular_file".to_string(), 1)])
    );
    // A named path deeper down is in the folder too.
    let above = read(&guard, &scratch).await.unwrap_err();
    assert_eq!(
        named_after(&above, "in a folder of this name:"),
        [folder.join("x").display().to_string()]
    );
    std::fs::create_dir(scratch.join("empty")).unwrap();
    let nothing = read(&guard, &scratch.join("empty")).await.unwrap_err();
    assert!(
        nothing.contains("the call names no path in a folder of this name"),
        "{nothing}"
    );
}

/// Only the judge's own read is told what the call names: a read ahead of a
/// missing path (a script or a file the context collects) gets the plain
/// not-found answer, the judge's read of the same path the note.
#[tokio::test]
async fn only_the_judges_own_read_is_told_the_calls_paths() {
    let (_project_dir, root) = project();
    std::fs::create_dir(root.join("sub")).unwrap();
    std::fs::write(root.join("sub/x.service"), "mw-answers-inside\n").unwrap();
    let config = config();
    let inner = LoopbackWrapper::default();
    let guard = scoped(
        &inner,
        &root,
        &config,
        &format!("cat {}", root.join("sub/x.service").display()),
    );
    // Inside the root (the scoped read), then outside it (the root
    // condition's not-found).
    let _rule = super::own_temp::enable_for_test();
    let (_scratch_dir, scratch) = scratch();
    let outside = scoped(
        &inner,
        &root,
        &config,
        &format!("cat {}", scratch.join("x/x.service").display()),
    );
    for (guard, asked) in [
        (&guard, root.join("x.service")),
        (&outside, scratch.join("x.service")),
    ] {
        for kind in [JudgeUnavailableKind::Script, JudgeUnavailableKind::File] {
            let ahead = guard
                .read_file_as(kind, asked.to_str().unwrap())
                .await
                .unwrap_err()
                .to_string();
            assert!(!ahead.contains(SAME_NAME), "{kind:?} {asked:?}: {ahead}");
        }
        let own = read(guard, &asked).await.unwrap_err();
        assert!(own.contains(SAME_NAME), "positive control {asked:?}: {own}");
    }
}

/// Inside the root, a missing path (absolute or relative) is answered with
/// the call's path of the same file name too.
#[tokio::test]
async fn a_missing_path_inside_the_root_names_the_calls_path() {
    let (_project_dir, root) = project();
    std::fs::create_dir(root.join("sub")).unwrap();
    std::fs::write(root.join("sub/x.service"), "mw-answers-inside\n").unwrap();
    let config = config();
    let inner = LoopbackWrapper::default();
    let guard = scoped(
        &inner,
        &root,
        &config,
        &format!("cat {}", root.join("sub/x.service").display()),
    );
    for asked in [root.join("x.service"), PathBuf::from("x.service")] {
        let missing = read(&guard, &asked).await.unwrap_err();
        assert_eq!(
            named_after(&missing, SAME_NAME),
            [root.join("sub/x.service").display().to_string()],
            "{missing}"
        );
    }
}

/// A guard for a call with these `arguments` (any fields, not only a
/// command).
fn scoped_arguments<'a>(
    inner: &'a dyn mw_wrapper::WrapperClient,
    root: &Path,
    config: &ModelWardenConfig,
    arguments: serde_json::Value,
) -> JudgeFileGuard<'a> {
    let call = mw_core::types::ToolCall {
        provider: "openai".into(),
        call_id: "call-read-answers".into(),
        name: "bash".into(),
        arguments,
        index: Some(0),
    };
    JudgeFileGuard::new(inner, Ok(root.to_path_buf()), config)
        .for_command(&call, &mw_core::command_facts::FactsCache::new())
}

/// The text the judge loop sends the provider for the judge's read of
/// `path`: the real dispatcher, then its rendering.
async fn dispatched(guard: &JudgeFileGuard<'_>, config: &ModelWardenConfig, path: &str) -> String {
    crate::judge_tools::rendered_judge_tool_for_test(
        &crate::wrapper_client::JudgeToolRequest::ReadFile { path: path.into() },
        config,
        guard,
    )
    .await
}

/// review #21118 (BLOCKER): a value the prompt masks (a secret-named field, a
/// secret assignment in the command) never reaches a folder or not-found
/// answer, though it is spelled like a path in that folder; the call's own
/// path still does.
#[tokio::test]
async fn a_value_the_prompt_masks_never_reaches_an_answer() {
    let _rule = super::own_temp::enable_for_test();
    let (_project_dir, root) = project();
    let (_scratch_dir, scratch) = scratch();
    let folder = scratch.join("x");
    let config = config();
    let inner = LoopbackWrapper::default();
    let secret = "Q7mw-secret-77/x/x.service";
    let command = format!("cat {}/x", folder.display());
    for arguments in [
        json!({ "command": command, "password": secret }),
        json!({ "command": format!("PASSWORD={secret} {command}") }),
    ] {
        let masked = mw_core::judge_mask::mask_judged_arguments(
            &arguments,
            &config.redact_keys,
            &mw_core::dlp::DlpEngine::from_config(&config.dlp),
        );
        assert!(
            !masked.to_string().contains("Q7mw"),
            "positive control: the prompt masks it: {masked}"
        );
        let guard = scoped_arguments(&inner, &root, &config, arguments.clone());
        let answer = dispatched(&guard, &config, folder.to_str().unwrap()).await;
        assert!(answer.contains(FOLDER), "{arguments}: {answer}");
        assert!(
            answer.contains(&quoted(&folder.join("x"))),
            "positive control {arguments}: {answer}"
        );
        assert!(!answer.contains("Q7mw"), "{arguments}: {answer}");
        let missing =
            dispatched(&guard, &config, scratch.join("x.service").to_str().unwrap()).await;
        assert!(!missing.contains("Q7mw"), "{arguments}: {missing}");
    }
}

/// review #21166, runner 5: a token the call writes in two pieces, one in a
/// variable's value and one after its use (`P=…/gh; cat ${P}p_AAAA…/…`),
/// is whole only once the hint writes the value out; the prompt's mask sees
/// the pieces. Each answer's list is redacted as it is written, so the
/// joined token never reaches the judge; the path around it still does.
#[tokio::test]
async fn a_token_joined_by_a_written_out_value_never_reaches_an_answer() {
    let _rule = super::own_temp::enable_for_test();
    let (_project_dir, root) = project();
    let (_scratch_dir, scratch) = scratch();
    let folder = scratch.join("x");
    let config = config();
    let inner = LoopbackWrapper::default();
    let head = "gh".to_string();
    let tail = format!("p_{}{}", "A".repeat(14), "B".repeat(22));
    let token = format!("{head}{tail}");
    let command = format!("P={}/{head}; cat ${{P}}{tail}/x.service", folder.display());
    let arguments = json!({ "command": command });
    let masked = mw_core::judge_mask::mask_judged_arguments(
        &arguments,
        &config.redact_keys,
        &mw_core::dlp::DlpEngine::from_config(&config.dlp),
    );
    assert!(
        masked.to_string().contains(&head) && masked.to_string().contains(&tail),
        "positive control: the mask sees only the pieces: {masked}"
    );
    let guard = scoped_arguments(&inner, &root, &config, arguments.clone());
    let answer = dispatched(&guard, &config, folder.to_str().unwrap()).await;
    assert!(answer.contains(FOLDER), "{answer}");
    let missing = dispatched(&guard, &config, scratch.join("x.service").to_str().unwrap()).await;
    for text in [&answer, &missing] {
        assert!(
            text.contains(&format!("{}/", folder.display())) && text.contains("/x.service"),
            "positive control: the joined path is named: {text}"
        );
        assert!(!text.contains(&token), "{text}");
    }
}

/// review #21227 (BLOCKER): an answer's list is redacted whole, as the judge
/// receives it, so a configured rule whose match spans two listed paths
/// still masks them; the prompt's mask never sees that shape (the rule left
/// out names both).
#[tokio::test]
async fn a_configured_rule_across_two_listed_paths_is_applied() {
    let _rule = super::own_temp::enable_for_test();
    let (_project_dir, root) = project();
    let (_scratch_dir, scratch) = scratch();
    let inner = LoopbackWrapper::default();
    let command = format!(
        "cat {}/mwq7a/x.service {}/mwq7b/x.service",
        scratch.display(),
        scratch.display()
    );
    let missing = scratch.join("x.service");
    let mut ruled = config();
    ruled.dlp.enabled = true;
    ruled.dlp.secret_patterns_extras = vec![r#"mwq7a/x\.service", "[^"]*/mwq7b"#.to_string()];
    for (config, masked) in [(config(), false), (ruled, true)] {
        let arguments = json!({ "command": command });
        let prompt = mw_core::judge_mask::mask_judged_arguments(
            &arguments,
            &config.redact_keys,
            &mw_core::dlp::DlpEngine::from_config(&config.dlp),
        );
        assert!(
            prompt.to_string().contains("mwq7a") && prompt.to_string().contains("mwq7b"),
            "positive control: the prompt shows both: {prompt}"
        );
        let guard = scoped(&inner, &root, &config, &command);
        let answer = dispatched(&guard, &config, missing.to_str().unwrap()).await;
        assert!(answer.contains(SAME_NAME), "{answer}");
        assert_eq!(
            answer.contains("mwq7a") || answer.contains("mwq7b"),
            !masked,
            "{answer}"
        );
    }
}

/// A wrapper that answers every read with a local failure of one kind (or,
/// with no kind, an untyped transport failure), so a row can tell the
/// wrapper's typed result from what the disk now holds.
struct FailingWrapper(LoopbackWrapper, Option<std::io::ErrorKind>);

#[async_trait::async_trait]
impl mw_wrapper::WrapperClient for FailingWrapper {
    async fn preflight_judge_request(
        &self,
        request: &crate::wrapper_client::JudgeToolRequest,
        workspace_hint: Option<&Path>,
        judge_blocked_prefixes: &[String],
    ) -> Result<(), WrapperAccessError> {
        self.0
            .preflight_judge_request(request, workspace_hint, judge_blocked_prefixes)
            .await
    }
    async fn read_file(&self, _path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
        Err(self.1.map_or_else(
            || WrapperAccessError::Transport("mw-untyped-failure".into()),
            |kind| WrapperAccessError::io("file read failed", std::io::Error::from(kind)),
        ))
    }
    async fn read_file_canonical(
        &self,
        path: &str,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.read_file(path).await
    }
    async fn list_directory(&self, path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.0.list_directory(path).await
    }
    async fn get_workspace_listing(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.0.get_workspace_listing().await
    }
    async fn get_git_status(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.0.get_git_status().await
    }
    async fn get_env_vars(
        &self,
    ) -> Result<crate::wrapper_client::EnvVarsResponse, WrapperAccessError> {
        self.0.get_env_vars().await
    }
}

/// review #21227 (MAJOR): a scoped read's folder and miss answers come from
/// the wrapper's typed result, never a fresh look at the path after the
/// read: a folder on disk the wrapper failed to read for another cause gets
/// neither, and the wrapper's `IsADirectory` and `NotFound` decide even when
/// the disk now holds something else.
#[tokio::test]
async fn a_scoped_read_is_labelled_by_the_wrappers_own_result() {
    let (_project_dir, root) = project();
    std::fs::create_dir(root.join("sub")).unwrap();
    std::fs::write(root.join("sub/x.service"), "mw-answers-typed\n").unwrap();
    std::fs::write(root.join("plain.service"), "mw-answers-typed\n").unwrap();
    let config = config();
    let command = "cat sub/x.service other/x.service";
    for (kind, asked, folder, miss) in [
        (std::io::ErrorKind::PermissionDenied, "sub", false, false),
        (
            std::io::ErrorKind::IsADirectory,
            "plain.service",
            true,
            false,
        ),
        (std::io::ErrorKind::NotFound, "sub/x.service", false, true),
    ] {
        let inner = FailingWrapper(LoopbackWrapper::default(), Some(kind));
        let guard = scoped(&inner, &root, &config, command);
        let answer = dispatched(&guard, &config, root.join(asked).to_str().unwrap()).await;
        assert_eq!(
            answer.contains(FOLDER),
            folder,
            "{kind:?} {asked}: {answer}"
        );
        assert_eq!(
            answer.contains(SAME_NAME),
            miss,
            "{kind:?} {asked}: {answer}"
        );
    }
}

/// review #21240 (BLOCKER): a configured rule that masks an earlier item only
/// once the next one completes it, where that mask also grows the list past
/// its bound, never leaves the earlier item's bytes in a shorter list: the
/// whole list is redacted first and only then cut. One item alone and the
/// rule left out are the controls.
#[tokio::test]
async fn a_mask_that_overflows_the_list_never_unmasks_an_earlier_item() {
    let (_project_dir, root) = project();
    std::fs::create_dir(root.join("sub")).unwrap();
    let folder = root.join("sub");
    // Two words of the call whose quoted list is 2,047 bytes.
    let base = folder.display().to_string().len() + 1;
    let total = 2047 - 2 - 2 - 2 - 2 * base - 2;
    let first = format!("{}/{}K7", folder.display(), "a".repeat(total / 2));
    let second = format!("{}/{}", folder.display(), "b".repeat(total - total / 2));
    assert!(
        first.len() <= 1024 && second.len() <= 1024,
        "a word of the scan"
    );
    let whole = format!("{first:?}, {second:?}");
    assert_eq!(whole.len(), 2047);
    let command = format!("cat {first} {second}");
    let inner = LoopbackWrapper::default();
    let mut ruled = config();
    ruled.dlp.enabled = true;
    ruled.dlp.secret_patterns_extras = vec![r#"K7", "/"#.to_string()];
    let guard = scoped(&inner, &root, &ruled, &command);
    let redacted = guard.redact_base(&whole);
    assert!(
        redacted.len() > 2048 && !redacted.contains("K7"),
        "positive control: the mask both completes and overflows: {}",
        redacted.len()
    );
    assert!(
        guard.redact_base(&format!("{first:?}")).contains("K7"),
        "positive control: the first item alone is not masked"
    );
    let answer = dispatched(&guard, &ruled, folder.to_str().unwrap()).await;
    assert!(answer.contains(FOLDER), "{answer}");
    assert!(!answer.contains("K7"), "{answer}");
    let config = config();
    let plain = scoped(&inner, &root, &config, &command);
    let shown = dispatched(&plain, &config, folder.to_str().unwrap()).await;
    assert!(shown.contains("K7"), "the rule left out: {shown}");
}

/// review #21240 (MAJOR): under the Codex workdir caveat, only the wrapper's
/// typed `NotFound` names the caveat; a denied read or an untyped transport
/// failure of a path the disk lacks keeps its own message, and a typed miss
/// of a path the disk holds still names it.
#[tokio::test]
async fn the_codex_caveat_follows_the_wrappers_typed_miss() {
    let (_project_dir, root) = project();
    std::fs::write(root.join("here.service"), "mw-answers-caveat\n").unwrap();
    let config = config();
    for (kind, asked, caveat) in [
        (
            Some(std::io::ErrorKind::PermissionDenied),
            "gone.service",
            false,
        ),
        (None, "gone.service", false),
        (Some(std::io::ErrorKind::NotFound), "here.service", true),
    ] {
        let inner = FailingWrapper(LoopbackWrapper::default(), kind);
        let guard = scoped(&inner, &root, &config, "cat gone.service here.service")
            .with_relative_caveat(Some(RelativePathCaveat::CodexWorkdirUnreported));
        let answer = dispatched(&guard, &config, asked).await;
        assert_eq!(
            answer.contains("does not exist in the session directory"),
            caveat,
            "{kind:?} {asked}: {answer}"
        );
    }
}

/// review #21118: the judge's read of a folder inside the project is answered
/// as one too, through the dispatcher, as spelled or relative; an empty one
/// names nothing.
#[tokio::test]
async fn a_folder_in_the_project_is_answered_as_one() {
    let (_project_dir, root) = project();
    std::fs::create_dir(root.join("sub")).unwrap();
    std::fs::write(root.join("sub/x.service"), "mw-answers-inside\n").unwrap();
    std::fs::create_dir(root.join("empty")).unwrap();
    let config = config();
    let inner = LoopbackWrapper::default();
    let guard = scoped(
        &inner,
        &root,
        &config,
        &format!("cat sub/x.service {}/sub/y", root.display()),
    );
    for asked in [root.join("sub").display().to_string(), "sub".to_string()] {
        let answer = dispatched(&guard, &config, &asked).await;
        assert!(answer.contains(FOLDER), "{asked}: {answer}");
        assert_eq!(
            named_after(&answer, "in a folder of this name:"),
            [
                root.join("sub/y").display().to_string(),
                "sub/x.service".to_string()
            ],
            "{asked}: {answer}"
        );
    }
    let empty = dispatched(&guard, &config, root.join("empty").to_str().unwrap()).await;
    assert!(
        empty.contains("the call names no path in a folder of this name"),
        "{empty}"
    );
}

/// review #21118, #21166: a not-found answer never offers the asked path
/// again under another spelling it provably is (relative from the root,
/// through a variable the call assigns, or after a proved `cd X &&`); a
/// spelling it cannot tell apart after an unproved `cd X;` is still named.
#[tokio::test]
async fn a_missing_path_is_never_offered_back_under_an_alias() {
    let (_project_dir, root) = project();
    std::fs::create_dir(root.join("sub")).unwrap();
    std::fs::write(root.join("sub/x.service"), "mw-answers-inside\n").unwrap();
    let config = config();
    let inner = LoopbackWrapper::default();
    let asked = root.join("a/x.service");
    for (command, named) in [
        (
            "cat a/x.service sub/x.service".to_string(),
            vec!["sub/x.service"],
        ),
        (
            format!("D={}; cat $D/a/x.service sub/x.service", root.display()),
            vec!["sub/x.service"],
        ),
        (format!("cd {} && cat a/x.service", root.display()), vec![]),
        (
            format!("cd {} && cat a/x.service sub/x.service", root.display()),
            vec!["sub/x.service"],
        ),
        (
            format!("cd {}/sub; cat a/x.service", root.display()),
            vec!["a/x.service"],
        ),
    ] {
        let guard = scoped(&inner, &root, &config, &command);
        let missing = read(&guard, &asked).await.unwrap_err();
        if named.is_empty() {
            assert!(!missing.contains(SAME_NAME), "{command}: {missing}");
        } else {
            assert_eq!(
                named_after(&missing, SAME_NAME),
                named,
                "{command}: {missing}"
            );
        }
    }
    // A word no execution names, after a `cd` in the call: its folder
    // cannot be told, so it is named.
    let guard = scoped_arguments(
        &inner,
        &root,
        &config,
        json!({ "command": format!("cd {}/sub; true", root.display()), "file": "a/x.service" }),
    );
    let missing = read(&guard, &asked).await.unwrap_err();
    assert_eq!(
        named_after(&missing, SAME_NAME),
        ["a/x.service"],
        "{missing}"
    );
}

/// review #21166 (BLOCKER): with `judge.include_tool_args` off the prompt
/// shows none of the call's arguments, so neither answer names a path from
/// them, through the dispatcher; with it on, the same call's paths are named
/// (the control).
#[tokio::test]
async fn an_answer_names_no_argument_the_prompt_leaves_out() {
    let (_project_dir, root) = project();
    std::fs::create_dir(root.join("sub")).unwrap();
    let inner = LoopbackWrapper::default();
    let command = format!(
        "cat {root}/sub/y.service {root}/other/x.service",
        root = root.display()
    );
    for (show, named) in [(false, false), (true, true)] {
        let mut config = config();
        config.judge.include_tool_args = show;
        let guard = scoped(&inner, &root, &config, &command);
        let folder = dispatched(&guard, &config, root.join("sub").to_str().unwrap()).await;
        assert!(folder.contains(FOLDER), "{show}: {folder}");
        assert_eq!(folder.contains("y.service"), named, "{show}: {folder}");
        let missing = dispatched(&guard, &config, root.join("x.service").to_str().unwrap()).await;
        assert_eq!(missing.contains(SAME_NAME), named, "{show}: {missing}");
        assert_eq!(missing.contains("other"), named, "{show}: {missing}");
    }
}

/// review #21166 (minor): a link in the project to a folder in the project is
/// answered as that folder, as the wrapper resolves it, naming the call's
/// paths below the link; a link to a folder outside the root gets the
/// outside folder's answer, which names nothing the call does not.
#[tokio::test]
async fn a_link_to_a_folder_in_the_project_is_answered_as_one() {
    let (_project_dir, root) = project();
    let (_outside_dir, outside) = project();
    std::fs::create_dir(root.join("sub")).unwrap();
    std::os::unix::fs::symlink(root.join("sub"), root.join("link")).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("away")).unwrap();
    let config = config();
    let inner = LoopbackWrapper::default();
    let guard = scoped(&inner, &root, &config, "cat link/y.service");
    let answer = dispatched(&guard, &config, root.join("link").to_str().unwrap()).await;
    assert!(answer.contains(FOLDER), "{answer}");
    assert_eq!(
        named_after(&answer, "in a folder of this name:"),
        ["link/y.service"]
    );
    let away = dispatched(&guard, &config, root.join("away").to_str().unwrap()).await;
    assert!(
        away.contains("the call names no path in a folder of this name"),
        "{away}"
    );
}
