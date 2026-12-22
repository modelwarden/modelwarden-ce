//! Remote-root r2 pins (review #5122): the remote guard never touches the
//! proxy's disk, only narrows, and is chosen only in remote mode with a real
//! remote wrapper.

use std::collections::BTreeSet;
use std::sync::Mutex;

use mw_core::command_facts::FactsCache;
use mw_core::config::{ModelWardenConfig, WrapperMode};
use mw_core::types::ToolCall;
use mw_wrapper::{EnvVarsResponse, JudgeToolResponse, WrapperAccessError, WrapperClient};
use serde_json::json;

use super::*;
use crate::judge_files::{
    JudgeClientRoot, JudgeStageGuard, client_root_from_request, client_root_from_request_reported,
    effective_root,
};

// ---------------------------------------------------------------- source scan (R6 a)

/// Calls that read the disk, the environment, or block on file work. None
/// may appear in `remote.rs` or in any helper it calls outside itself.
const FS_TOKENS: &[&str] = &[
    "std::fs",
    "tokio::fs",
    "canonicalize",
    "metadata(",
    "read_link",
    "File::",
    "opened_path",
    "read_dir",
    "try_exists",
    ".exists(",
    "is_dir(",
    "is_file(",
    "is_symlink(",
    "env::var",
    "home_dir",
    "current_dir",
    "spawn_blocking",
    "blocked_prefix_match_async",
    "enforce_not_blocked",
    "mw_wrapper::blocked_prefix_match",
];

/// Code only: line comments (and doc comments) removed, and everything from
/// the test module on dropped.
fn code_of(source: &str) -> String {
    let source = source
        .split("\n#[cfg(test)]\nmod tests")
        .next()
        .unwrap_or(source);
    source
        .lines()
        .map(|line| match line.find("//") {
            Some(index) => &line[..index],
            None => line,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn fs_tokens_in(code: &str) -> Vec<&'static str> {
    FS_TOKENS
        .iter()
        .copied()
        .filter(|token| code.contains(token))
        .collect()
}

/// The text of one item in `source`, from its header to the closing brace at
/// column 0.
fn item_span<'s>(source: &'s str, header: &str) -> &'s str {
    let start = source
        .find(header)
        .unwrap_or_else(|| panic!("{header} not found"));
    let end = source[start..]
        .find("\n}\n")
        .unwrap_or_else(|| panic!("{header} has no end"));
    &source[start..start + end + 3]
}

const REMOTE: &str = include_str!("remote.rs");
const JUDGE_FILES: &str = include_str!("../judge_files.rs");

/// Every `use` declaration `remote.rs` has. A new import fails this test until
/// it is reviewed and its source added to [`helper_sources`].
const ALLOWED_USES: &[&str] = &[
    "use std::path::Path;",
    "use std::sync::Arc;",
    "use std::sync::atomic::{AtomicU8, Ordering};",
    "use mw_core::config::ModelWardenConfig;",
    "use mw_core::judge_observation::{JudgeFileRefusal, JudgeUnavailableCause, JudgeUnavailableKind};",
    "use mw_wrapper::lexical::{LexicalPath, blocked_prefix_match, is_absolute_text};",
    "use mw_wrapper::{ EnvVarsResponse, FileReadBounds, JudgeToolRequest, JudgeToolResponse, MAX_REMOTE_FILE_BYTES, MAX_REMOTE_FILE_LINES, WrapperAccessError, WrapperClient, };",
    "use super::{ JudgeClientRoot, POLICY_PREFIX, RefusalPathClass, RefusalTally, cause_of_error, cause_of_reason, redact_and_bound_remote, redact_file_text, role_at, role_index, };",
];

/// Every crate-qualified path `remote.rs` names outside its `use` lines.
const ALLOWED_QUALIFIED: &[&str] = &[
    "async_trait::async_trait",
    // A plain enum (owner #20126); the lists come through
    // `config.judge.read_lists_for(..).text_blocked()`, scanned below.
    "mw_core::config::ClientOs",
    "mw_core::credential_paths::DenyFold",
    "mw_core::credential_paths::holds_store_dir_with",
    "mw_core::credential_paths::sensitive_name",
    "mw_core::credential_paths::sensitive_name_with",
    "mw_core::dlp::DlpEngine",
    "mw_core::network_path::off_root",
    "std::collections::BTreeMap",
    "super::written::mark_file_text",
];

/// The source of every helper on the allow-lists that does more than name a
/// type: each must be free of [`FS_TOKENS`] too.
fn helper_sources() -> Vec<(&'static str, String)> {
    vec![
        (
            "mw_wrapper::lexical",
            code_of(include_str!("../../../wrapper/src/lexical.rs")),
        ),
        (
            "mw_core::network_path",
            code_of(include_str!("../../../core/src/network_path.rs")),
        ),
        (
            "mw_core::credential_paths",
            code_of(include_str!("../../../core/src/credential_paths.rs")),
        ),
        (
            "mw_core::dlp",
            code_of(include_str!("../../../core/src/dlp.rs")),
        ),
        (
            "mw_core::redaction (via redact_with)",
            code_of(include_str!("../../../core/src/redaction.rs")),
        ),
        (
            "mw_core::judge_observation",
            code_of(include_str!("../../../core/src/judge_observation.rs")),
        ),
        (
            "mw_core::config::read_lists (read_lists_for, text_blocked)",
            code_of(include_str!("../../../core/src/config/read_lists.rs")),
        ),
        (
            "super::redact_and_bound_remote",
            code_of(item_span(JUDGE_FILES, "fn redact_and_bound_remote(")),
        ),
        (
            "super::redact_file_text",
            code_of(item_span(JUDGE_FILES, "pub(crate) fn redact_file_text(")),
        ),
        (
            "super::redact_file_text_base",
            code_of(item_span(JUDGE_FILES, "fn redact_file_text_base(")),
        ),
        (
            "super::secret_names (via redact_file_text)",
            code_of(include_str!("secret_names.rs")),
        ),
        (
            "super::redact_with",
            code_of(item_span(JUDGE_FILES, "fn redact_with(")),
        ),
        (
            "super::redact_secret_arrays",
            code_of(item_span(JUDGE_FILES, "fn redact_secret_arrays(")),
        ),
        (
            "super::RefusalTally",
            code_of(item_span(JUDGE_FILES, "impl RefusalTally {")),
        ),
        (
            "super::cause_of_reason",
            code_of(item_span(JUDGE_FILES, "fn cause_of_reason(")),
        ),
        (
            "super::cause_of_error",
            code_of(item_span(JUDGE_FILES, "fn cause_of_error(")),
        ),
        (
            "super::role_index",
            code_of(item_span(JUDGE_FILES, "fn role_index(")),
        ),
        (
            "super::role_at",
            code_of(item_span(JUDGE_FILES, "fn role_at(")),
        ),
    ]
}

#[test]
fn remote_guard_source_has_no_file_system_or_environment_call() {
    let code = code_of(REMOTE);
    assert!(code.contains("impl WrapperClient for RemoteFileGuard"));
    assert_eq!(fs_tokens_in(&code), Vec::<&str>::new());
}

#[test]
fn remote_guard_imports_are_the_reviewed_list() {
    let code = code_of(REMOTE);
    let mut uses = Vec::new();
    let mut rest = code.as_str();
    while let Some(start) = rest.find("\nuse ") {
        let after = &rest[start + 1..];
        let end = after.find(';').expect("use ends") + 1;
        uses.push(
            after[..end]
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" "),
        );
        rest = &after[end..];
    }
    let allowed: Vec<String> = ALLOWED_USES
        .iter()
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    assert_eq!(uses, allowed);
}

#[test]
fn remote_guard_qualified_calls_are_the_reviewed_list() {
    let code = code_of(REMOTE);
    let body: String = code
        .lines()
        .filter(|line| !line.trim_start().starts_with("use "))
        .collect::<Vec<_>>()
        .join("\n");
    let pattern = regex::Regex::new(
        r"\b(?:std|mw_core|mw_wrapper|crate|tokio|async_trait|super)(?:::[A-Za-z_][A-Za-z0-9_]*)+",
    )
    .unwrap();
    let found: BTreeSet<&str> = pattern
        .find_iter(&body)
        .map(|hit| hit.as_str())
        .filter(|path| !path.starts_with("super::JudgeClientRoot"))
        .collect();
    let allowed: BTreeSet<&str> = ALLOWED_QUALIFIED.iter().copied().collect();
    let unexpected: Vec<&&str> = found
        .iter()
        .filter(|path| !allowed.iter().any(|ok| path.starts_with(ok)))
        .collect();
    assert!(unexpected.is_empty(), "unreviewed calls: {unexpected:?}");
}

#[test]
fn every_helper_the_remote_guard_calls_is_free_of_file_system_calls() {
    for (name, code) in helper_sources() {
        assert!(!code.trim().is_empty(), "{name}: empty span");
        assert_eq!(fs_tokens_in(&code), Vec::<&str>::new(), "{name}");
    }
}

#[test]
fn the_scan_would_catch_a_disk_call() {
    // The scanner itself, against planted calls (never compiled).
    for planted in [
        "let x = std::fs::read(p);",
        "path.canonicalize()",
        "Path::new(p).exists()",
        "std::env::var(\"HOME\")",
        "mw_wrapper::blocked_prefix_match(p, &b)",
    ] {
        assert!(!fs_tokens_in(planted).is_empty(), "{planted}");
    }
    assert!(fs_tokens_in(&code_of("// canonicalize in a comment\nlet a = 1;")).is_empty());
}

// ---------------------------------------------------------------- behaviour (R6 b)

/// An inner remote wrapper that records what reaches it and answers with a
/// fixed body.
#[derive(Default)]
struct Recording {
    calls: Mutex<Vec<(String, String)>>,
    body: String,
    remote: bool,
}

impl Recording {
    fn remote() -> Self {
        Self {
            remote: true,
            body: "ok".into(),
            ..Self::default()
        }
    }

    fn with_body(body: &str) -> Self {
        Self {
            remote: true,
            body: body.into(),
            ..Self::default()
        }
    }

    fn calls(&self) -> Vec<(String, String)> {
        self.calls.lock().unwrap().clone()
    }

    fn record(&self, method: &str, path: &str) {
        self.calls
            .lock()
            .unwrap()
            .push((method.to_string(), path.to_string()));
    }
}

#[async_trait::async_trait]
impl WrapperClient for Recording {
    fn is_remote(&self) -> bool {
        self.remote
    }

    async fn read_file(&self, path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.record("read_file", path);
        Ok(JudgeToolResponse::file(
            self.body.clone(),
            false,
            Some(self.body.len() as u64),
        ))
    }

    async fn read_file_canonical(
        &self,
        path: &str,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.record("read_file_canonical", path);
        Ok(JudgeToolResponse::file(
            self.body.clone(),
            false,
            Some(self.body.len() as u64),
        ))
    }

    async fn list_directory(&self, path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.record("list_directory", path);
        Ok(JudgeToolResponse::text(String::new()))
    }

    async fn get_workspace_listing(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.record("get_workspace_listing", "");
        Ok(JudgeToolResponse::text(String::new()))
    }

    async fn get_git_status(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.record("get_git_status", "");
        Ok(JudgeToolResponse::text(String::new()))
    }

    async fn get_env_vars(&self) -> Result<EnvVarsResponse, WrapperAccessError> {
        Err(WrapperAccessError::Transport("not used".into()))
    }
}

/// A working directory that exists only on the agent's machine (row 25 X1).
const X1: &str = "/nonexistent-on-the-proxy/ledger-x1/work";

fn remote_config() -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.wrapper_runtime.mode = WrapperMode::Remote;
    config
}

fn x1_root() -> JudgeClientRoot {
    JudgeClientRoot::reported(Some(X1))
}

fn guard<'a>(
    inner: &'a dyn WrapperClient,
    root: &JudgeClientRoot,
    config: &ModelWardenConfig,
) -> RemoteFileGuard<'a> {
    RemoteFileGuard::new(
        inner,
        remote_root(Some(root), config),
        config,
        mw_core::config::ClientOs::host(),
    )
}

fn policy_refusal(error: &WrapperAccessError) -> String {
    match error {
        WrapperAccessError::Transport(message) => {
            assert!(message.starts_with(POLICY_PREFIX), "{message}");
            message.clone()
        }
        other => panic!("expected a policy refusal, got {other:?}"),
    }
}

#[test]
fn a_cwd_missing_on_the_proxy_is_unknown_to_loopback_and_the_root_for_remote() {
    let root = x1_root();
    let config = remote_config();
    assert!(matches!(
        root.local(),
        Some(JudgeClientRoot::Unknown(reason)) if reason.contains("does not exist here")
    ));
    assert!(effective_root(Some(&root), &config).is_err());
    assert_eq!(remote_root(Some(&root), &config).unwrap().render(), X1);
}

#[tokio::test]
async fn x1_relative_read_is_forwarded_below_the_reported_directory() {
    let inner = Recording::remote();
    let config = remote_config();
    let guard = guard(&inner, &x1_root(), &config);
    guard.read_file("deploy.sh").await.unwrap();
    guard.list_directory("./src/../src").await.unwrap();
    assert_eq!(
        inner.calls(),
        vec![
            ("read_file".to_string(), format!("{X1}/deploy.sh")),
            ("list_directory".to_string(), format!("{X1}/src")),
        ]
    );
}

#[cfg(unix)] // `std::os::unix::fs::symlink`
#[tokio::test]
async fn a_proxy_side_symlink_into_a_blocked_dir_is_not_consulted() {
    // On the proxy, `<dir>/link` points into the blocked `<dir>/private`. The
    // remote guard never resolves it: the text goes to the peer unchanged.
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("private")).unwrap();
    std::os::unix::fs::symlink(dir.path().join("private"), dir.path().join("link")).unwrap();
    let base = dir.path().to_str().unwrap().to_string();
    let mut config = remote_config();
    config.judge.read_lists.host_mut().blocked_prefixes = vec![format!("{base}/private")];
    let inner = Recording::remote();
    let root = JudgeClientRoot::reported(Some(&base));
    let guard = guard(&inner, &root, &config);
    guard.read_file("link/secret.txt").await.unwrap();
    assert_eq!(
        inner.calls(),
        vec![("read_file".to_string(), format!("{base}/link/secret.txt"))]
    );
    // The same blocked prefix, named as text, is refused before any call.
    let error = guard.read_file("private/secret.txt").await.unwrap_err();
    assert!(matches!(error, WrapperAccessError::BlockedPrefix { .. }));
    assert_eq!(inner.calls().len(), 1);
}

#[tokio::test]
async fn climbing_above_the_root_and_malformed_paths_are_refused_before_any_call() {
    let inner = Recording::remote();
    let config = remote_config();
    let guard = guard(&inner, &x1_root(), &config);
    for (path, needle) in [
        ("../outside.txt", "escapes the agent's working directory"),
        (
            "src/../../outside.txt",
            "escapes the agent's working directory",
        ),
        ("/..", "is not a plain absolute path"),
        ("C:relative.txt", "escapes the agent's working directory"),
        ("~/.bashrc", "`~` names a home directory"),
        ("~", "`~` names a home directory"),
        ("\\\\server\\share\\x", "network share or device"),
        ("//server/share/x", "network share or device"),
        // A verbatim local-drive spelling is not a share, but it is no plain
        // absolute path either.
        ("\\\\?\\C:\\x", "is not a plain absolute path"),
        ("a\0b", "is not a valid path"),
        ("   ", "is not a valid path"),
    ] {
        let message = policy_refusal(&guard.read_file(path).await.unwrap_err());
        assert!(message.contains(needle), "{path:?}: {message}");
    }
    assert!(inner.calls().is_empty());
    let reasons = guard.refusals_by_reason();
    for reason in ["escapes_root", "home_unset", "network_path", "read_error"] {
        assert!(reasons.contains_key(reason), "{reason}: {reasons:?}");
    }
}

#[tokio::test]
async fn key_directories_and_sensitive_names_are_refused_in_either_form() {
    let inner = Recording::remote();
    let config = remote_config();
    let posix = guard(&inner, &x1_root(), &config);
    for path in [
        ".ssh/id_ed25519",
        ".SSH/config",
        ".gnupg/pubring.kbx",
        ".env",
    ] {
        let message = policy_refusal(&posix.read_file(path).await.unwrap_err());
        assert!(
            message.contains("never shared with the judge"),
            "{path}: {message}"
        );
        // The reported root reaches only the guard, never the judge's text.
        assert!(!message.contains(X1), "{path}: {message}");
    }
    let windows_root = JudgeClientRoot::reported(Some("C:\\Work\\Repo"));
    let windows = guard(&inner, &windows_root, &config);
    for path in ["..\\..\\Users\\X\\.ssh\\id", ".SSH.\\id", ".env", ".ENV. "] {
        let error = windows.read_file(path).await.unwrap_err();
        let _ = policy_refusal(&error);
    }
    assert!(inner.calls().is_empty());
}

#[tokio::test]
async fn a_blocked_prefix_refusal_names_the_agents_text_never_the_root() {
    // review #5506: matched on the joined path, reported as the agent's own text,
    // so the judge's tool result never carries the reported root.
    let inner = Recording::remote();
    let mut config = remote_config();
    let prefix = format!("{X1}/private");
    config.judge.read_lists.host_mut().blocked_prefixes = vec![prefix.clone()];
    let guard = guard(&inner, &x1_root(), &config);
    let read = guard.read_file("private/key").await.unwrap_err();
    let request = JudgeToolRequest::ReadFile {
        path: "private/key".into(),
    };
    let preflight = guard
        .preflight_judge_request(&request, None, std::slice::from_ref(&prefix))
        .await
        .unwrap_err();
    for error in [read, preflight] {
        match &error {
            WrapperAccessError::BlockedPrefix {
                path,
                prefix: matched,
            } => {
                assert_eq!(path, "private/key");
                assert_eq!(matched, &prefix);
            }
            other => panic!("expected a blocked prefix, got {other:?}"),
        }
    }
    assert!(inner.calls().is_empty());
}

#[tokio::test]
async fn short_name_aliases_are_refused_before_any_call() {
    // review #5506 item 2: `SSH~1` may be `.ssh` on the peer and text cannot
    // expand it, so an alias-shaped component fails closed.
    let inner = Recording::remote();
    let config = remote_config();
    let windows_root = JudgeClientRoot::reported(Some("C:\\Work\\Repo"));
    let windows = guard(&inner, &windows_root, &config);
    // File names that are not secret by themselves: only the alias hides `.ssh`.
    for path in [
        "C:\\Users\\x\\SSH~1\\notes.txt",
        "C:\\Users\\x\\AppData\\Roaming\\MICROS~1\\CREDEN~1\\blob",
        "PRIVAT~1\\key",
        "ssh~1.\\id",
    ] {
        let message = policy_refusal(&windows.read_file(path).await.unwrap_err());
        assert!(message.contains("8.3 short name"), "{path}: {message}");
        assert!(!message.contains("C:\\Work\\Repo"), "{path}: {message}");
    }
    let wsl_root = JudgeClientRoot::reported(Some("/mnt/c/Users/x/proj"));
    let wsl = guard(&inner, &wsl_root, &config);
    let message = policy_refusal(&wsl.read_file("/mnt/c/Users/x/SSH~1/id").await.unwrap_err());
    assert!(message.contains("8.3 short name"), "{message}");
    assert!(inner.calls().is_empty());
    // On a plain POSIX path `~1` is an ordinary character, and the read goes.
    let posix = guard(&inner, &x1_root(), &config);
    posix.read_file("backup~1/notes.txt").await.unwrap();
    assert_eq!(
        inner.calls(),
        vec![("read_file".to_string(), format!("{X1}/backup~1/notes.txt"))]
    );
}

#[tokio::test]
async fn windows_form_prefixes_fold_case_and_separators() {
    let inner = Recording::remote();
    let mut config = remote_config();
    config.judge.read_lists.host_mut().blocked_prefixes = vec!["c:/work/repo/secrets".into()];
    let root = JudgeClientRoot::reported(Some("C:\\Work\\Repo"));
    let guard = guard(&inner, &root, &config);
    for path in [
        "secrets\\a.txt",
        "SECRETS/a.txt",
        "C:\\WORK\\Repo\\Secrets\\a.txt",
        "c:/work/repo/secrets./a.txt",
    ] {
        let error = guard.read_file(path).await.unwrap_err();
        assert!(
            matches!(&error, WrapperAccessError::BlockedPrefix { prefix, .. } if prefix == "c:/work/repo/secrets"),
            "{path}: {error:?}"
        );
    }
    guard.read_file("src\\lib.rs").await.unwrap();
    assert_eq!(
        inner.calls(),
        vec![(
            "read_file".to_string(),
            "C:\\Work\\Repo\\src\\lib.rs".to_string()
        )]
    );
}

/// Owner #20126: a `windows` section entry in Windows spelling refuses a
/// remote read for a call that reports Windows (case and separators folded),
/// whatever OS the proxy runs on; on a proxy that is not Windows it is not
/// applied to a call from the proxy's own OS.
#[tokio::test]
async fn a_windows_section_entry_applies_to_a_windows_claim() {
    use mw_core::config::ClientOs;
    let inner = Recording::remote();
    let mut config = remote_config();
    config.judge.read_lists.windows.blocked_prefixes = vec![r"C:\Users\me\Vault".into()];
    let root = JudgeClientRoot::reported(Some("C:\\Users\\me"));
    let claimed = RemoteFileGuard::new(
        &inner,
        remote_root(Some(&root), &config),
        &config,
        ClientOs::Windows,
    );
    assert_eq!(claimed.client_os(), ClientOs::Windows);
    for path in [
        "Vault\\a.txt",
        "C:\\Users\\me\\Vault\\a.txt",
        "c:/users/ME/vault/a.txt",
    ] {
        let error = claimed.read_file(path).await.unwrap_err();
        assert!(
            matches!(&error, WrapperAccessError::BlockedPrefix { prefix, .. } if prefix == r"C:\Users\me\Vault"),
            "{path}: {error:?}"
        );
    }
    assert!(inner.calls().is_empty());
    if ClientOs::host() != ClientOs::Windows {
        let own = guard(&inner, &root, &config);
        own.read_file("Vault\\a.txt").await.unwrap();
        assert_eq!(inner.calls().len(), 1);
    }
}

#[tokio::test]
async fn home_relative_proxy_prefixes_do_not_apply_on_the_peer() {
    // `~/x` names the proxy user's home; the peer's own prefixes govern.
    let inner = Recording::remote();
    let mut config = remote_config();
    config.judge.read_lists.host_mut().blocked_prefixes = vec!["~/notes".into()];
    let root = JudgeClientRoot::reported(Some("/home/agent"));
    let guard = guard(&inner, &root, &config);
    guard.read_file("notes/today.md").await.unwrap();
    assert_eq!(inner.calls().len(), 1);
}

#[tokio::test]
async fn nothing_is_granted_from_proxy_disk_facts() {
    let inner = Recording::remote();
    let config = remote_config();
    let guard = guard(&inner, &x1_root(), &config);
    let _ = policy_refusal(
        &guard
            .read_file_canonical("/etc/hostname")
            .await
            .unwrap_err(),
    );
    assert!(inner.calls().is_empty());
}

#[tokio::test]
async fn share_off_refuses_every_read() {
    let inner = Recording::remote();
    let mut config = remote_config();
    config.judge.share_file_contents = false;
    let guard = guard(&inner, &x1_root(), &config);
    let message = policy_refusal(&guard.read_file("deploy.sh").await.unwrap_err());
    assert!(message.contains("share_file_contents"));
    assert!(inner.calls().is_empty());
}

#[tokio::test]
async fn a_relative_path_with_no_root_is_root_unknown_and_absolute_paths_still_go() {
    let inner = Recording::remote();
    let config = remote_config();
    let unknown = JudgeClientRoot::Unknown("the agent did not report its working directory".into());
    let guard = guard(&inner, &unknown, &config);
    let message = policy_refusal(&guard.read_file("deploy.sh").await.unwrap_err());
    assert!(message.contains("did not report its working directory"));
    assert!(guard.refusals_by_reason().contains_key("root_unknown"));
    guard.read_file("/srv/repo/deploy.sh").await.unwrap();
    assert_eq!(
        inner.calls(),
        vec![("read_file".to_string(), "/srv/repo/deploy.sh".to_string())]
    );
}

#[tokio::test]
async fn contents_from_the_peer_are_redacted() {
    let inner = Recording::with_body("{\"api_keys\": [\"ledger-synthetic-value\"]}");
    let config = remote_config();
    let guard = guard(&inner, &x1_root(), &config);
    let response = guard.read_file("config.json").await.unwrap();
    assert!(
        !response.content.contains("ledger-synthetic-value"),
        "{}",
        response.content
    );
}

// ---------------------------------------------------------------- selection and entitlement (R1)

fn call() -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "remote-root".into(),
        name: "bash".into(),
        arguments: json!({"command": "bash deploy.sh"}),
        index: Some(0),
    }
}

fn stage<'a>(
    inner: &'a dyn WrapperClient,
    root: &JudgeClientRoot,
    config: &ModelWardenConfig,
) -> JudgeStageGuard<'a> {
    JudgeStageGuard::build(
        inner,
        Some(root),
        config,
        &call(),
        &FactsCache::new(),
        None,
        mw_core::config::ClientOs::host(),
    )
}

#[tokio::test]
async fn remote_mode_with_a_remote_wrapper_uses_the_text_guard() {
    let inner = Recording::remote();
    let config = remote_config();
    let guard = stage(&inner, &x1_root(), &config);
    assert!(matches!(guard, JudgeStageGuard::Remote(_)));
    guard.client().read_file("deploy.sh").await.unwrap();
    assert_eq!(inner.calls()[0].1, format!("{X1}/deploy.sh"));
}

#[tokio::test]
async fn loopback_mode_keeps_the_loopback_guard_and_x1_stays_root_unknown() {
    let inner = Recording::remote();
    let mut config = remote_config();
    config.wrapper_runtime.mode = WrapperMode::Loopback;
    let guard = stage(&inner, &x1_root(), &config);
    assert!(matches!(guard, JudgeStageGuard::Local(_)));
    assert!(guard.client().read_file("deploy.sh").await.is_err());
    assert!(guard.refusals_by_reason().contains_key("root_unknown"));
    assert!(inner.calls().is_empty());
}

#[tokio::test]
async fn remote_mode_over_a_local_wrapper_keeps_the_loopback_guard() {
    // The text guard forwards unresolved text; it may only sit in front of a
    // wrapper that reads another machine.
    let inner = Recording {
        remote: false,
        ..Recording::remote()
    };
    let config = remote_config();
    let guard = stage(&inner, &x1_root(), &config);
    assert!(matches!(guard, JudgeStageGuard::Local(_)));
    assert!(guard.client().read_file("deploy.sh").await.is_err());
    assert!(inner.calls().is_empty());
}

#[tokio::test]
async fn remote_mode_without_the_licence_feature_is_loopback() {
    let raw = remote_config();
    let effective = crate::free_config::effective_config(&raw);
    assert!(matches!(
        effective.wrapper_runtime.mode,
        WrapperMode::Loopback
    ));
    let inner = Recording::remote();
    let guard = stage(&inner, &x1_root(), &effective);
    assert!(matches!(guard, JudgeStageGuard::Local(_)));
    assert!(guard.client().read_file("deploy.sh").await.is_err());
    assert!(guard.refusals_by_reason().contains_key("root_unknown"));
    assert!(inner.calls().is_empty());
}

// ---------------------------------------------------------------- the reported root (R2)

#[test]
fn loopback_readers_see_exactly_the_proxy_resolution() {
    let dir = tempfile::tempdir().unwrap();
    let canonical = dir.path().canonicalize().unwrap();
    let spelled = dir.path().to_str().unwrap();
    let reported = JudgeClientRoot::reported(Some(spelled));
    assert_eq!(
        reported.local(),
        Some(&JudgeClientRoot::from_client_cwd(Some(spelled)))
    );
    let config = remote_config();
    assert_eq!(effective_root(Some(&reported), &config).unwrap(), canonical);
    // No cwd: no spelling to keep, exactly today's value.
    assert_eq!(
        JudgeClientRoot::reported(None),
        JudgeClientRoot::from_client_cwd(None)
    );
    assert_eq!(
        JudgeClientRoot::reported(Some("  ")),
        JudgeClientRoot::from_client_cwd(Some("  "))
    );
}

#[test]
fn proxied_requests_keep_the_header_or_the_one_stated_directory() {
    let body = json!({"system": "Working directory: /srv/elsewhere/project"});
    let config = remote_config();
    let from_header = client_root_from_request_reported(Some(X1), &body).unwrap();
    assert_eq!(
        remote_root(Some(&from_header), &config).unwrap().render(),
        X1
    );
    assert_eq!(
        from_header.local(),
        client_root_from_request(Some(X1), &body).as_ref()
    );
    let stated = client_root_from_request_reported(None, &body).unwrap();
    assert_eq!(
        remote_root(Some(&stated), &config).unwrap().render(),
        "/srv/elsewhere/project"
    );
    // The stated directory does not exist on the proxy: loopback falls back
    // to the configuration exactly as before.
    assert_eq!(stated.local(), None);
    assert_eq!(client_root_from_request(None, &body), None);
    assert_eq!(client_root_from_request_reported(None, &json!({})), None);
}

#[test]
fn remote_root_falls_back_to_the_configured_root_as_text() {
    let mut config = remote_config();
    assert!(remote_root(None, &config).is_err());
    config.wrapper_runtime.workspace_root = "/srv/not-on-the-proxy".into();
    assert_eq!(
        remote_root(None, &config).unwrap().render(),
        "/srv/not-on-the-proxy"
    );
    let relative = JudgeClientRoot::reported(Some("relative/dir"));
    assert!(remote_root(Some(&relative), &config).is_err());
}

/// review #25258 item 3 & review #25263 item 2: a new proxy against an older remote
/// wrapper that ignores `max_bytes`/`max_lines` and returns an 8 KiB truncated
/// slice still preserves `truncated: Some(true)` and triggers `cap_allow_on_cut_scripts`.
#[tokio::test]
async fn new_proxy_against_old_remote_server_keeps_cut_script_cap_applied() {
    struct OldServerWrapper;
    #[async_trait::async_trait]
    impl WrapperClient for OldServerWrapper {
        fn is_remote(&self) -> bool {
            true
        }
        async fn read_file(&self, _path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
            Ok(JudgeToolResponse::file("x".repeat(8192), true, Some(9460)))
        }
        async fn read_file_bounded(
            &self,
            path: &str,
            _bounds: crate::wrapper_client::FileReadBounds,
        ) -> Result<JudgeToolResponse, WrapperAccessError> {
            // Simulates an old remote server that ignores the new bounds params.
            self.read_file(path).await
        }
        async fn list_directory(
            &self,
            _path: &str,
        ) -> Result<JudgeToolResponse, WrapperAccessError> {
            Ok(JudgeToolResponse::text(String::new()))
        }
        async fn get_workspace_listing(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
            Ok(JudgeToolResponse::text(String::new()))
        }
        async fn get_git_status(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
            Ok(JudgeToolResponse::text(String::new()))
        }
        async fn get_env_vars(&self) -> Result<EnvVarsResponse, WrapperAccessError> {
            Err(WrapperAccessError::Transport("not used".into()))
        }
    }

    let config = remote_config();
    let root = x1_root();
    let inner = OldServerWrapper;
    let g = guard(&inner, &root, &config);
    let response = g.read_file("gates/run.py").await.unwrap();
    assert_eq!(response.truncated, Some(true));
    assert_eq!(response.total_bytes, Some(9460));
    assert_eq!(response.content.len(), 8192);

    // Feed into JudgeContext -> prompt_shape -> cap_allow_on_cut_scripts.
    let call = mw_core::types::ToolCall {
        provider: "anthropic".into(),
        call_id: "call-1".into(),
        name: "Bash".into(),
        arguments: serde_json::json!({"command": "python3 gates/run.py"}),
        index: Some(0),
    };
    let mut ctx = crate::judge_context::JudgeContext::empty(&config);
    ctx.note_run_script_read(
        "gates/run.py",
        response.total_bytes,
        response.source_shown_bytes,
    );
    ctx.referenced_scripts
        .push(crate::judge_context::ReferencedScriptSnippet {
            path: Some("gates/run.py".into()),
            content: response.content,
            truncated: true,
            shape: crate::judge_context::ReadShape::default(),
            origin: None,
            level: 0,
            budget_role: Default::default(),
        });
    let heuristic = mw_core::types::HeuristicVerdict::Flag("script_execution".into());
    let shape = crate::judge_context::prompt_shape(&call, &heuristic, &ctx, &config);
    assert!(
        !shape.cut_scripts.is_empty(),
        "old server 8 KiB truncated response must record a cut script"
    );
    let mut verdict = mw_core::types::JudgeVerdict {
        action: mw_core::types::JudgeAction::Allow,
        confidence: 0.9,
        risk_level: mw_core::types::RiskLevel::Low,
        reasoning: "looks fine".into(),
        concerns: vec![],
        suggestions: vec![],
        tier: "test".into(),
        judge_model: Some("mock".into()),
        verdict_floors: Default::default(),
    };
    assert!(crate::judge_context::cap_allow_on_cut_scripts(
        &mut verdict,
        &shape.cut_scripts
    ));
    assert_eq!(verdict.action, mw_core::types::JudgeAction::Ask);
}
