//! The `network_path` refusal through the judge file guard (Reviewer/Judge
//! #3830). The guard reads paths the Windows way here on every host
//! (`with_windows_paths`); the W3 lanes run the same tests natively.

use super::*;
use crate::wrapper_client::JudgeToolRequest;
use mw_core::command_facts::FactsCache;
use mw_core::types::ToolCall;
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};

/// An inner wrapper that records every call. A network path must be refused
/// before the guard reaches it.
#[derive(Default)]
struct CountingWrapper {
    calls: AtomicUsize,
}

impl CountingWrapper {
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn unavailable(&self) -> WrapperAccessError {
        self.calls.fetch_add(1, Ordering::SeqCst);
        WrapperAccessError::Transport("counting wrapper: no content".into())
    }
}

#[async_trait]
impl WrapperClient for CountingWrapper {
    async fn preflight_judge_request(
        &self,
        _request: &JudgeToolRequest,
        _workspace_hint: Option<&Path>,
        _judge_blocked_prefixes: &[String],
    ) -> Result<(), WrapperAccessError> {
        Err(self.unavailable())
    }
    async fn read_file(&self, _path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
        Err(self.unavailable())
    }
    async fn read_file_canonical(
        &self,
        _path: &str,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        Err(self.unavailable())
    }
    async fn list_directory(&self, _path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
        Err(self.unavailable())
    }
    async fn get_workspace_listing(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
        Err(self.unavailable())
    }
    async fn get_git_status(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
        Err(self.unavailable())
    }
    async fn get_env_vars(&self) -> Result<EnvVarsResponse, WrapperAccessError> {
        Err(self.unavailable())
    }
}

fn config() -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.judge.share_file_contents = true;
    config.judge.read_lists.host_mut().blocked_prefixes.clear();
    config
}

fn call(command: &str) -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "network-path-fixture".into(),
        name: "bash".into(),
        arguments: json!({ "command": command }),
        index: Some(0),
    }
}

const SHARE_SPELLINGS: [&str; 8] = [
    r"\\host.example.test\x\y.sh",
    "//host.example.test/x/y.sh",
    r"\\?\UNC\host.example.test\x\y.sh",
    r"\??\UNC\host.example.test\x\y.sh",
    r"\??\pipe\mw-network-path-fixture",
    r"\\.\pipe\mw-network-path-fixture",
    r"\\host.example.test@SSL\DavWWWRoot\y.sh",
    r" \\host.example.test\x\y.sh",
];

fn network_refusals(guard: &JudgeFileGuard<'_>) -> u32 {
    guard
        .refusals_by_reason()
        .get("network_path")
        .copied()
        .unwrap_or_default()
}

#[tokio::test]
async fn a_judge_tool_read_of_a_share_is_refused_before_the_wrapper_is_called() {
    let root = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let inner = CountingWrapper::default();
    let config = config();
    let guard =
        JudgeFileGuard::new(&inner, Ok(root.path().to_path_buf()), &config).with_windows_paths();
    for path in SHARE_SPELLINGS {
        for error in [
            guard.read_file(path).await.unwrap_err(),
            guard.list_directory(path).await.unwrap_err(),
        ] {
            let message = error.to_string();
            assert!(
                message.contains("network share or device"),
                "{path}: {message}"
            );
        }
    }
    assert_eq!(inner.calls(), 0);
    assert_eq!(network_refusals(&guard), 2 * SHARE_SPELLINGS.len() as u32);
    let causes = guard.unavailable_by_cause();
    assert!(
        causes
            .keys()
            .all(|key| key.starts_with("tool/") && key.ends_with("/escapes_root")),
        "{causes:?}"
    );
    assert_eq!(
        causes.values().sum::<u32>(),
        2 * SHARE_SPELLINGS.len() as u32
    );
}

#[tokio::test]
async fn a_command_that_runs_a_share_script_gets_no_grant_and_no_read() {
    let root = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let local = root.path().join("local.sh");
    std::fs::write(&local, "echo local-fixture\n").unwrap();
    let local = local.to_str().unwrap().to_string();
    let inner = CountingWrapper::default();
    let config = config();
    for command in [
        "bash //host.example.test/x/y.sh".to_string(),
        "//host.example.test/x/y.sh --flag".to_string(),
        "W=//host.example.test/x/y.sh; $W run".to_string(),
        "source //host.example.test/x/y.sh".to_string(),
    ] {
        let guard = JudgeFileGuard::new(&inner, Ok(root.path().to_path_buf()), &config)
            .with_windows_paths()
            .for_command(&call(&command), &FactsCache::new());
        // On Linux every spelling reaches the executed-file collection and is
        // counted there; on Windows the literal scope and `Path::is_absolute`
        // may already drop it, and nothing is opened either way.
        #[cfg(not(windows))]
        assert_eq!(network_refusals(&guard), 1, "{command}");
        let error = guard
            .read_file("//host.example.test/x/y.sh")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("network share or device"),
            "{command}: {error}"
        );
    }
    // A share path passed to a local script is not a candidate either.
    let guard = JudgeFileGuard::new(&inner, Ok(root.path().to_path_buf()), &config)
        .with_windows_paths()
        .for_command(
            &call(&format!("bash {local} //host.example.test/x/y.sh")),
            &FactsCache::new(),
        );
    let error = guard
        .read_file("//host.example.test/x/y.sh")
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("network share or device"), "{error}");
    assert_eq!(inner.calls(), 0);
}

#[tokio::test]
async fn a_file_on_the_roots_own_share_is_not_refused_as_a_network_path() {
    // The root is never opened here: only its spelling is compared.
    let root = PathBuf::from(r"\\?\UNC\files.example.test\Repos\project");
    let inner = CountingWrapper::default();
    let config = config();
    let guard = JudgeFileGuard::new(&inner, Ok(root), &config).with_windows_paths();
    // Not read: on a Windows host that would reach for the fixture server.
    for path in [
        r"\\files.example.test\Repos\project\run.sh",
        r"\\FILES.example.test\repos\project\run.sh",
        "//files.example.test/Repos/project/run.sh",
    ] {
        assert!(!guard.off_root_network(path), "{path}");
        assert!(guard.candidate(path).is_some(), "{path}");
    }
    for path in [
        r"\\files.example.test\Other\run.sh",
        r"\\files.example.test\Repos\..\Other\run.sh",
        r"\\host.example.test\Repos\project\run.sh",
    ] {
        let error = guard.read_file(path).await.unwrap_err().to_string();
        assert!(error.contains("network share or device"), "{path}: {error}");
    }
    assert_eq!(network_refusals(&guard), 3);
}

#[cfg(not(windows))]
#[tokio::test]
async fn off_windows_a_two_separator_path_is_not_a_network_path() {
    let root = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let inner = CountingWrapper::default();
    let config = config();
    let mut guard = JudgeFileGuard::new(&inner, Ok(root.path().to_path_buf()), &config);
    guard.windows_paths = false;
    let _ = guard.read_file("//host.example.test/x/y.sh").await;
    assert_eq!(network_refusals(&guard), 0);
}
