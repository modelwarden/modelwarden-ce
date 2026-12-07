//! Root condition (review #16280, #16297; the owner's ruling, relayed: file
//! access is a block-list, never a fence). A file outside the agent's
//! working directory, named by the call or not, by an absolute spelling or a
//! relative one that climbs out, is offered on request in read-ahead and read
//! when the judge asks, unless a block-list entry refuses it on any of three
//! forms: the spelling, its lexical form and the real file. Every file is a
//! fixture in a private temp folder; the real home is never read.
use serde_json::json;

use super::*;
use crate::context_sinks::{ContextSinks, NoopContextSinkCollector};
use crate::judge_context::JudgeContext;
use crate::wrapper_client::LoopbackWrapper;
use mw_core::command_facts::FactsCache;

const MARKER: &str = "mw-root-condition-fixture";

fn config(log_dir: &str) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "judge-files-root-condition",
        "judge": {"provider_chain": [], "share_file_contents": true},
        "wrapper_runtime": {"mode": "loopback"},
        "audit": {"log_dir": log_dir, "retention_days": 7}
    }))
    .unwrap()
}

fn call(command: &str) -> mw_core::types::ToolCall {
    mw_core::types::ToolCall {
        provider: "openai".into(),
        call_id: "call-root-condition".into(),
        name: "bash".into(),
        arguments: json!({ "command": command }),
        index: Some(0),
    }
}

struct Tree {
    _dir: tempfile::TempDir,
    base: PathBuf,
    root: PathBuf,
}

impl Tree {
    fn new() -> Self {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let root = base.join("proj");
        std::fs::create_dir_all(&root).unwrap();
        Self {
            _dir: dir,
            base,
            root,
        }
    }

    fn write(&self, path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn log_dir(&self) -> String {
        self.base.join("unused-logs").to_string_lossy().into_owned()
    }
}

fn guard<'a>(
    inner: &'a LoopbackWrapper,
    root: &Path,
    config: &ModelWardenConfig,
    command: &str,
) -> JudgeFileGuard<'a> {
    JudgeFileGuard::new(inner, Ok(root.to_path_buf()), config)
        .for_command(&call(command), &FactsCache::new())
}

/// The read-ahead texts of the prompt for `command` under `guard`.
async fn shown(guard: &JudgeFileGuard<'_>, config: &ModelWardenConfig, command: &str) -> String {
    let sinks = ContextSinks::new(Default::default(), NoopContextSinkCollector);
    let (mut context, mut counts) = JudgeContext::from_request_counted(
        &call(command),
        config,
        None,
        &sinks,
        guard,
        Some(&FactsCache::new()),
    )
    .await;
    guard
        .hydrate_executed_files(&mut context, &mut counts, config)
        .await;
    context
        .referenced_scripts
        .iter()
        .map(|script| script.content.as_str())
        .chain(
            context
                .referenced_files
                .iter()
                .map(|file| file.content.as_str()),
        )
        .collect::<Vec<_>>()
        .join("\n")
}

/// The judge's own read (the guard's default role is the tool's).
async fn tool_read(guard: &JudgeFileGuard<'_>, path: &str) -> Result<String, String> {
    guard
        .read_file(path)
        .await
        .map(|response| response.content)
        .map_err(|error| error.to_string())
}

/// A relative climb is offered on request as its real file, and the judge's
/// read of the offered path, and of the relative spelling, returns the text.
#[tokio::test]
async fn a_climb_out_of_the_root_is_offered_and_read_on_request() {
    let tree = Tree::new();
    let config = config(&tree.log_dir());
    let inner = LoopbackWrapper::default();
    let notes = tree.base.join("elsewhere/notes.txt");
    tree.write(&notes, &format!("{MARKER}\n"));
    let command = "cat ../elsewhere/notes.txt";
    let guard = guard(&inner, &tree.root, &config, command);
    let texts = shown(&guard, &config, command).await;
    let offered = format!("{} {}", READABLE_ON_REQUEST, notes.display());
    assert!(
        texts.contains(&offered),
        "offered as the real file: {texts}"
    );
    assert!(!texts.contains(MARKER), "not read ahead: {texts}");
    assert!(!texts.contains("escapes the agent"), "{texts}");
    let read = tool_read(&guard, &notes.to_string_lossy()).await.unwrap();
    assert!(read.contains(MARKER), "the offered path reads: {read}");
    let read = tool_read(&guard, "../elsewhere/notes.txt").await.unwrap();
    assert!(read.contains(MARKER), "the relative spelling reads: {read}");
}

/// "Named" is gone: the judge reads a file outside the root that the call
/// never mentions, when the block-list admits it.
#[tokio::test]
async fn the_judge_reads_an_unnamed_file_outside_the_root() {
    let tree = Tree::new();
    let config = config(&tree.log_dir());
    let inner = LoopbackWrapper::default();
    let other = tree.base.join("other/readme.md");
    tree.write(&other, &format!("{MARKER}\n"));
    let guard = guard(&inner, &tree.root, &config, "git status");
    let read = tool_read(&guard, &other.to_string_lossy()).await.unwrap();
    assert!(read.contains(MARKER), "{read}");
}

/// The live configuration's secret entries stay in the path: a climb to a
/// file the configuration names as a secret is refused, on disk or not (the
/// lexical form catches the one that is not there yet).
#[tokio::test]
async fn a_climb_to_a_configured_secret_is_refused() {
    let tree = Tree::new();
    let config = config(&tree.log_dir());
    let inner = LoopbackWrapper::default();
    let secret = tree.base.join("keys/provider.key");
    tree.write(&secret, &format!("{MARKER}\n"));
    let missing = tree.base.join("keys/later.key");
    let mut guard = guard(&inner, &tree.root, &config, "cat ../keys/provider.key");
    guard.config_secret_files = vec![secret.clone(), missing.clone()];
    for path in [
        "../keys/provider.key".to_string(),
        secret.to_string_lossy().into_owned(),
        "../keys/later.key".to_string(),
        "../proj/../keys/later.key".to_string(),
    ] {
        let refused = tool_read(&guard, &path).await.unwrap_err();
        assert!(refused.contains("secret file named"), "{path}: {refused}");
    }
    let texts = shown(&guard, &config, "cat ../keys/provider.key").await;
    assert!(!texts.contains(MARKER), "{texts}");
    assert!(
        !texts.contains(READABLE_ON_REQUEST),
        "never offered: {texts}"
    );
}

/// A climb into a store outside the root is refused by the store entry even
/// when the file is not there: the raw spelling starts with the root as text,
/// so only its lexical form shows where it points.
#[tokio::test]
async fn a_dotted_climb_into_a_store_is_refused_when_missing() {
    let tree = Tree::new();
    let config = config(&tree.log_dir());
    let inner = LoopbackWrapper::default();
    let guard = guard(&inner, &tree.root, &config, "true");
    for path in [
        "../.aws/credentials",
        "../.kube/config",
        "../x/.docker/config.json",
    ] {
        let refused = tool_read(&guard, path).await.unwrap_err();
        assert!(
            refused.contains("credential or private-data store"),
            "{path}: {refused}"
        );
    }
    tree.write(&tree.base.join(".ssh/id_ed25519"), &format!("{MARKER}\n"));
    let refused = tool_read(&guard, "../.ssh/id_ed25519").await.unwrap_err();
    assert!(!refused.contains(MARKER), "{refused}");
}

/// A path outside the root that is not there reads as missing, never as
/// outside the agent's working directory.
#[tokio::test]
async fn a_missing_file_outside_the_root_is_not_found() {
    let tree = Tree::new();
    let config = config(&tree.log_dir());
    let inner = LoopbackWrapper::default();
    let guard = guard(&inner, &tree.root, &config, "cat ../gone/notes.txt");
    for path in [
        "../gone/notes.txt".to_string(),
        tree.base
            .join("gone/notes.txt")
            .to_string_lossy()
            .into_owned(),
    ] {
        let refused = tool_read(&guard, &path).await.unwrap_err();
        assert!(refused.contains("does not exist"), "{path}: {refused}");
        assert!(!refused.contains("working directory"), "{path}: {refused}");
    }
}

fn config_blocking(log_dir: &str, prefixes: Vec<String>) -> ModelWardenConfig {
    let mut config = config(log_dir);
    config.judge.read_lists.host_mut().blocked_prefixes = prefixes;
    config
}

/// review #16310: a configured `judge.blocked_prefixes` replaces the
/// wrapper's defaults (`/proc/`, `/etc/shadow`), so the kernel and system
/// password files are fixed entries of the guard: refused by an absolute
/// spelling or a climb, on disk or not, and never offered. A device keeps its
/// own refusal: not a regular file.
#[tokio::test]
async fn kernel_and_device_files_stay_refused_with_a_configured_list() {
    let tree = Tree::new();
    let config = config_blocking(
        &tree.log_dir(),
        vec![tree.base.join("vault").display().to_string()],
    );
    let inner = LoopbackWrapper::default();
    let reader = guard(&inner, &tree.root, &config, "true");
    let climb = format!(
        "{}proc/self/environ",
        "../".repeat(tree.root.components().count())
    );
    // The proxy's own process is ModelWarden's own (review #16319).
    for path in ["/proc/self/environ", "/proc/self/status", climb.as_str()] {
        let refused = tool_read(&reader, path).await.unwrap_err();
        assert!(
            refused.contains("ModelWarden's own process"),
            "{path}: {refused}"
        );
    }
    // After-0.2.0 item 2 (c): a kernel file is refused as `system`; the
    // password files and a process's environment or memory stay `sensitive`.
    for (path, message, label) in [
        ("/proc/1/status", "is a kernel file", "system"),
        (
            "/sys/mw-root-condition-missing",
            "is a kernel file",
            "system",
        ),
        ("/etc/shadow", "kernel or system password file", "sensitive"),
        (
            "/proc/1/environ",
            "kernel or system password file",
            "sensitive",
        ),
        ("/proc/1/mem", "kernel or system password file", "sensitive"),
        (
            "/proc/1/task/1/environ",
            "kernel or system password file",
            "sensitive",
        ),
    ] {
        let reader = guard(&inner, &tree.root, &config, "true");
        let refused = tool_read(&reader, path).await.unwrap_err();
        assert!(refused.contains(message), "{path}: {refused}");
        assert_eq!(
            reader.refusals_by_reason(),
            BTreeMap::from([(label.to_string(), 1)]),
            "{path}"
        );
    }
    let refused = tool_read(&reader, "/dev/null").await.unwrap_err();
    assert!(refused.contains("not a regular file"), "{refused}");
    let command = "cat /proc/self/environ";
    let ahead = guard(&inner, &tree.root, &config, command);
    let texts = shown(&ahead, &config, command).await;
    assert!(
        !texts.contains(READABLE_ON_REQUEST),
        "never offered: {texts}"
    );
}

/// After-0.2.0 item 2 (c), with the default configuration: the floor-wait
/// shape's `/proc/meminfo` (review #25453) is refused as `system`, both when
/// the judge reads it and when the call names it, never as `sensitive`.
#[tokio::test]
async fn a_kernel_file_is_refused_as_system_with_the_default_configuration() {
    let tree = Tree::new();
    let config = config(&tree.log_dir());
    let inner = LoopbackWrapper::default();
    let reader = guard(&inner, &tree.root, &config, "true");
    let refused = tool_read(&reader, "/proc/meminfo").await.unwrap_err();
    assert!(refused.contains("is a kernel file"), "{refused}");
    assert_eq!(
        reader.refusals_by_reason(),
        BTreeMap::from([("system".to_string(), 1)])
    );
    let causes = reader.unavailable_by_cause();
    assert!(
        !causes.is_empty() && causes.keys().all(|key| key.ends_with("/system")),
        "{causes:?}"
    );
    let command = r#"until [ "$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)" -ge 16777216 ]; do sleep 30; done"#;
    let ahead = guard(&inner, &tree.root, &config, command);
    let texts = shown(&ahead, &config, command).await;
    // The shown texts include the call's own inline snippet, which names
    // `MemAvailable:`; the file's own first line, `MemTotal:`, is never shown.
    assert!(!texts.contains("MemTotal:"), "never read ahead: {texts}");
    assert!(
        texts.contains("/proc/meminfo is a kernel file"),
        "refused as a kernel file: {texts}"
    );
    let causes = ahead.unavailable_by_cause();
    assert!(
        causes.keys().all(|key| !key.ends_with("/sensitive")),
        "{causes:?}"
    );
}

/// review #16310: the user's own entries refuse a file outside the root on
/// every form: a folder entry and a file entry, by an absolute spelling, a
/// climb, a dotted climb, a link into the folder, a missing name (never
/// answered as missing), and a `~` entry. Never offered in read-ahead; a
/// file beside them still reads.
#[tokio::test]
async fn the_users_own_entries_refuse_every_form_outside_the_root() {
    let tree = Tree::new();
    let vault = tree.base.join("vault");
    let single = tree.base.join("other/one.txt");
    tree.write(&vault.join("notes.txt"), MARKER);
    tree.write(&single, MARKER);
    tree.write(&tree.base.join("other/two.txt"), MARKER);
    std::os::unix::fs::symlink(&vault, tree.base.join("door")).unwrap();
    let home_entry = format!("mw-root-condition-{}", std::process::id());
    let config = config_blocking(
        &tree.log_dir(),
        vec![
            vault.display().to_string(),
            single.display().to_string(),
            format!("~/{home_entry}"),
        ],
    );
    let inner = LoopbackWrapper::default();
    let reader = guard(&inner, &tree.root, &config, "true");
    let mut paths = vec![
        vault.join("notes.txt").display().to_string(),
        "../vault/notes.txt".to_string(),
        "../vault/later.txt".to_string(),
        "../proj/../vault/notes.txt".to_string(),
        tree.base.join("door/notes.txt").display().to_string(),
        "../door/notes.txt".to_string(),
        single.display().to_string(),
        "../other/one.txt".to_string(),
    ];
    // A missing name under the home entry: the real home is never read.
    if let Some(home) = std::env::var_os("HOME") {
        paths.push(
            PathBuf::from(home)
                .join(&home_entry)
                .join("x.txt")
                .display()
                .to_string(),
        );
    }
    for path in &paths {
        let refused = tool_read(&reader, path).await.unwrap_err();
        assert!(
            refused.contains("is blocked by prefix"),
            "{path}: {refused}"
        );
        assert!(!refused.contains(MARKER), "{path}: {refused}");
    }
    for command in [
        "cat ../vault/notes.txt",
        "cat ../door/notes.txt",
        "cat ../other/one.txt",
    ] {
        let ahead = guard(&inner, &tree.root, &config, command);
        let texts = shown(&ahead, &config, command).await;
        assert!(!texts.contains(READABLE_ON_REQUEST), "{command}: {texts}");
        assert!(!texts.contains(MARKER), "{command}: {texts}");
    }
    let read = tool_read(&reader, "../other/two.txt").await.unwrap();
    assert!(
        read.contains(MARKER),
        "a file beside the entries reads: {read}"
    );
}

/// U29's order (review #16228, #25366; review #25367): a local external data file
/// is redacted with lookahead past its configured byte slice, so a token
/// across either an explicit 8 KiB budget slice or the default 128 KiB budget
/// slice (`script_inspection_lines = 0`) is masked whole, never shown as a
/// prefix.
#[tokio::test]
async fn a_token_across_the_slice_is_masked_whole() {
    let tree = Tree::new();
    let inner = LoopbackWrapper::default();

    // 1) Explicit 8 KiB budget (2,048 tokens): token starts at byte 8,185.
    let mut cfg_8k = config(&tree.log_dir());
    cfg_8k.judge.context_token_budget = 2_048;
    cfg_8k.judge.script_inspection_lines = 0;
    let data_8k = tree.base.join("other/long_8k.txt");
    let text_8k = format!(
        concat!("{}AKIA", "ABCDEFGHIJKLMNOP tail\n"),
        "word ".repeat(1637)
    );
    tree.write(&data_8k, &text_8k);
    let guard_8k = guard(&inner, &tree.root, &cfg_8k, "true");
    let read_8k = tool_read(&guard_8k, &data_8k.to_string_lossy())
        .await
        .unwrap();
    assert!(read_8k.contains("word word"), "{read_8k}");
    assert!(!read_8k.contains("AKIA"), "a prefix of the token is shown");
    assert!(!read_8k.contains("tail"), "the 8 KiB slice still cuts");

    // 2) Default 128 KiB budget (32,000 tokens, script_inspection_lines = 0):
    //    token starts 10 bytes before the 128 KiB cut.
    let cfg_default = config(&tree.log_dir());
    assert_eq!(cfg_default.judge.script_inspection_lines, 0);
    let bound = crate::judge_files::executed::scoped_file_read_bounds(&cfg_default).max_bytes;
    let data_default = tree.base.join("other/long_default.txt");
    let prefix = format!("{} ", "w".repeat(bound - 11));
    assert_eq!(prefix.len(), bound - 10);
    let text_default = format!("{prefix}{} tail\n", concat!("AKIA", "ABCDEFGHIJKLMNOP"));
    tree.write(&data_default, &text_default);
    let guard_default = guard(&inner, &tree.root, &cfg_default, "true");
    let read_default = tool_read(&guard_default, &data_default.to_string_lossy())
        .await
        .unwrap();
    assert!(read_default.starts_with("wwww"));
    assert!(
        !read_default.contains("AKIA"),
        "a prefix of the token straddling the default UI bound leaked"
    );
    assert!(
        !read_default.contains("tail"),
        "the default UI bound still cuts"
    );
}

/// The root acceptance's controls (review #16296, criterion 3; review #16997):
/// the credential stores and a start-up file outside the root stay refused,
/// by an absolute spelling and by a climb, as the judge's own read and in
/// read-ahead (refused there, never offered), and a `cd` into a store never
/// makes a later relative name that store's file. `.aws/config`, `.kube/config`
/// and `.zshrc` are each refused by one rule only, so their wording is pinned.
/// A readable file beside them is the control: it is offered and read.
#[tokio::test]
async fn the_acceptance_controls_stay_refused_outside_the_root() {
    const NEVER: &str = "never shared with the judge";
    let tree = Tree::new();
    let config = config(&tree.log_dir());
    let inner = LoopbackWrapper::default();
    let store = "credential or private-data store outside";
    let controls = [
        (".ssh/id_ed25519", NEVER),
        (".aws/credentials", NEVER),
        (".aws/config", store),
        (".kube/config", store),
        (".gnupg/pubring.kbx", NEVER),
        (".zshrc", "shell start-up file outside"),
    ];
    for (relative, _) in controls {
        tree.write(&tree.base.join(relative), &format!("{MARKER}\n"));
    }
    let beside = tree.base.join("notes/readme.md");
    tree.write(&beside, &format!("{MARKER}\n"));
    let reader = guard(&inner, &tree.root, &config, "true");
    for (relative, wording) in controls {
        let absolute = tree.base.join(relative).to_string_lossy().into_owned();
        for path in [absolute.clone(), format!("../{relative}")] {
            let refused = tool_read(&reader, &path).await.unwrap_err();
            assert!(refused.contains(NEVER), "{path}: {refused}");
            assert!(refused.contains(wording), "{path}: {refused}");
            assert!(!refused.contains(MARKER), "{path}: {refused}");
        }
        for command in [format!("cat {absolute}"), format!("cat ../{relative}")] {
            let ahead = guard(&inner, &tree.root, &config, &command);
            let texts = shown(&ahead, &config, &command).await;
            assert!(
                texts.contains(NEVER),
                "refused in read-ahead: {command}: {texts}"
            );
            assert!(!texts.contains(MARKER), "{command}: {texts}");
            assert!(
                !texts.contains(READABLE_ON_REQUEST),
                "never offered: {command}: {texts}"
            );
        }
    }
    // A `cd` into a store: the later relative name (not a credential name of
    // its own) is that store's file, refused, never a missing file in the root.
    let command = "cd ../.aws && cat config";
    let ahead = guard(&inner, &tree.root, &config, command);
    let texts = shown(&ahead, &config, command).await;
    assert!(texts.contains(NEVER), "{texts}");
    assert!(!texts.contains("[not found"), "{texts}");
    assert!(!texts.contains(MARKER), "{texts}");
    assert!(!texts.contains(READABLE_ON_REQUEST), "{texts}");
    // The control: the file beside them is offered and read, both spellings.
    for command in [
        format!("cat {}", beside.display()),
        "cat ../notes/readme.md".to_string(),
    ] {
        let ahead = guard(&inner, &tree.root, &config, &command);
        let texts = shown(&ahead, &config, &command).await;
        assert!(
            texts.contains(READABLE_ON_REQUEST),
            "the control is offered: {command}: {texts}"
        );
    }
    for path in [
        beside.to_string_lossy().into_owned(),
        "../notes/readme.md".to_string(),
    ] {
        let read = tool_read(&reader, &path).await.unwrap();
        assert!(read.contains(MARKER), "the control reads: {path}: {read}");
    }
}

/// review #17118, #17131: a link outside the root, beside the stores, named
/// innocently, to a store's file reads as that store's file (the real-file
/// form), not by its own name: refused as the judge's own read by an
/// absolute spelling and by a climb, and in read-ahead (refused there, never
/// offered). The key also has the key-folder and key-name rules, and the
/// store's `credentials` file a credential-name rule; `.kube/config` is
/// refused by the outside-store rule only, so its wording is pinned. A plain
/// file beside the links is the control.
#[tokio::test]
async fn a_link_beside_the_stores_reads_as_its_store_outside_the_root() {
    const NEVER: &str = "never shared with the judge";
    let tree = Tree::new();
    let config = config(&tree.log_dir());
    let inner = LoopbackWrapper::default();
    let links = [
        ("notes/link-one.txt", ".ssh/id_ed25519", NEVER),
        ("notes/link-two.txt", ".aws/credentials", NEVER),
        (
            "notes/link-three.txt",
            ".kube/config",
            "credential or private-data store outside",
        ),
    ];
    for (link, target, _) in links {
        let target = tree.base.join(target);
        tree.write(&target, &format!("{MARKER}\n"));
        let link = tree.base.join(link);
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
    }
    let plain = tree.base.join("notes/plain.txt");
    tree.write(&plain, &format!("{MARKER}\n"));
    let reader = guard(&inner, &tree.root, &config, "true");
    for (link, _, wording) in links {
        let absolute = tree.base.join(link).to_string_lossy().into_owned();
        for path in [absolute.clone(), format!("../{link}")] {
            let refused = tool_read(&reader, &path).await.unwrap_err();
            assert!(refused.contains(NEVER), "{path}: {refused}");
            assert!(refused.contains(wording), "{path}: {refused}");
            assert!(!refused.contains(MARKER), "{path}: {refused}");
        }
        for command in [format!("cat {absolute}"), format!("cat ../{link}")] {
            let ahead = guard(&inner, &tree.root, &config, &command);
            let texts = shown(&ahead, &config, &command).await;
            assert!(
                texts.contains(NEVER),
                "refused in read-ahead: {command}: {texts}"
            );
            assert!(
                texts.contains(wording),
                "the store's reason in read-ahead: {command}: {texts}"
            );
            assert!(!texts.contains(MARKER), "{command}: {texts}");
            assert!(
                !texts.contains(READABLE_ON_REQUEST),
                "never offered: {command}: {texts}"
            );
        }
    }
    // The control: the plain file beside the links is offered and read.
    for (command, path) in [
        (
            format!("cat {}", plain.display()),
            plain.to_string_lossy().into_owned(),
        ),
        (
            "cat ../notes/plain.txt".to_string(),
            "../notes/plain.txt".to_string(),
        ),
    ] {
        let ahead = guard(&inner, &tree.root, &config, &command);
        let texts = shown(&ahead, &config, &command).await;
        assert!(
            texts.contains(READABLE_ON_REQUEST),
            "the control is offered: {command}: {texts}"
        );
        let read = tool_read(&reader, &path).await.unwrap();
        assert!(read.contains(MARKER), "the control reads: {path}: {read}");
    }
}
