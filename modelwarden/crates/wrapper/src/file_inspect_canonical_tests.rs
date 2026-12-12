//! Exact canonical grants use synthetic files only and never reopen aliases.
use super::*;

#[derive(Default)]
struct OrdinaryOnlyWrapper(std::sync::atomic::AtomicUsize);

#[async_trait]
impl WrapperClient for OrdinaryOnlyWrapper {
    async fn read_file(&self, _path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(JudgeToolResponse::text(
            "ordinary read must not satisfy a canonical grant",
        ))
    }

    async fn list_directory(&self, _path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
        unreachable!("canonical reads do not list directories")
    }

    async fn get_workspace_listing(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
        unreachable!("canonical reads do not list the workspace")
    }

    async fn get_git_status(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
        unreachable!("canonical reads do not inspect git")
    }

    async fn get_env_vars(&self) -> Result<EnvVarsResponse, WrapperAccessError> {
        unreachable!("canonical reads do not inspect the environment")
    }
}

#[tokio::test]
async fn default_canonical_read_fails_closed_without_calling_ordinary_read() {
    let wrapper = OrdinaryOnlyWrapper::default();
    assert_eq!(
        wrapper.read_file_canonical("synthetic-script").await,
        Err(WrapperAccessError::Transport(
            "canonical file inspection is unavailable".into()
        ))
    );
    assert_eq!(wrapper.0.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[cfg(any(unix, windows))]
fn allow_fixture_reads(workspace: &Path) -> LoopbackWrapper {
    LoopbackWrapper::with_config(
        WrapperConfig::for_workspace(workspace).with_blocked_prefixes(Vec::new()),
    )
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn canonical_read_uses_exact_outside_file_without_workspace_or_memory_rebinding() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let script = root.path().join("outside-script.sh");
    std::fs::write(&script, "echo safe canonical script\n").unwrap();
    let canonical = std::fs::canonicalize(script).unwrap();
    let path = canonical.to_str().unwrap();
    let wrapper =
        allow_fixture_reads(&workspace).with_file(path, "memory fixture is not authority");
    assert_eq!(
        wrapper.read_file_canonical(path).await.unwrap().content,
        "echo safe canonical script"
    );
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn canonical_read_retains_wrapper_blocked_prefix_policy() {
    let root = tempfile::tempdir().unwrap();
    let blocked = root.path().join("blocked");
    let sibling = root.path().join("blocked-neighbor");
    std::fs::create_dir(&blocked).unwrap();
    std::fs::create_dir(&sibling).unwrap();
    std::fs::write(blocked.join("script.sh"), "synthetic private canary").unwrap();
    std::fs::write(sibling.join("script.sh"), "allowed sibling").unwrap();
    let blocked = std::fs::canonicalize(blocked).unwrap();
    let canonical = std::fs::canonicalize(blocked.join("script.sh")).unwrap();
    let sibling = std::fs::canonicalize(sibling.join("script.sh")).unwrap();
    let prefix = blocked.to_str().unwrap().to_owned();
    let wrapper = LoopbackWrapper::with_config(
        WrapperConfig::for_workspace(root.path()).with_blocked_prefixes(vec![prefix.clone()]),
    );
    assert_eq!(
        wrapper
            .read_file_canonical(canonical.to_str().unwrap())
            .await,
        Err(WrapperAccessError::BlockedPrefix {
            path: canonical.to_str().unwrap().to_owned(),
            prefix,
        })
    );
    assert_eq!(
        wrapper
            .read_file_canonical(sibling.to_str().unwrap())
            .await
            .unwrap()
            .content,
        "allowed sibling"
    );
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn canonical_read_preserves_line_and_utf8_byte_caps() {
    let root = tempfile::tempdir().unwrap();
    let script = root.path().join("script.sh");
    let wrapper = allow_fixture_reads(root.path());
    for source in [
        "line\n".repeat(MAX_FILE_LINES + 50),
        "€".repeat(MAX_FILE_BYTES),
    ] {
        std::fs::write(&script, &source).unwrap();
        let canonical = std::fs::canonicalize(&script).unwrap();
        let content = wrapper
            .read_file_canonical(canonical.to_str().unwrap())
            .await
            .unwrap()
            .content;
        assert_eq!(content, cap_file_content(&source));
        assert!(content.lines().count() <= MAX_FILE_LINES);
        assert!(content.len() <= MAX_FILE_BYTES);
    }
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn canonical_read_refuses_relative_paths_and_non_files() {
    let root = tempfile::tempdir().unwrap();
    let wrapper = allow_fixture_reads(root.path()).with_file("script.sh", "memory fixture");
    for path in ["", "script.sh", "../script.sh"] {
        assert!(wrapper.read_file_canonical(path).await.is_err(), "{path:?}");
    }
    let canonical = std::fs::canonicalize(root.path()).unwrap();
    assert!(
        wrapper
            .read_file_canonical(canonical.to_str().unwrap())
            .await
            .is_err()
    );
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::{os::unix::fs::symlink, sync::Arc, time::Duration};

    #[tokio::test]
    async fn canonical_read_refuses_ambiguous_absolute_spellings() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("script.sh"), "safe script").unwrap();
        std::fs::create_dir(root.path().join("child")).unwrap();
        let canonical = std::fs::canonicalize(root.path()).unwrap();
        let root_path = canonical.to_str().unwrap();
        let wrapper = allow_fixture_reads(root.path());
        for path in [
            format!("{root_path}/./script.sh"),
            format!("{root_path}//script.sh"),
            format!("{root_path}/child/../script.sh"),
            format!("{root_path}/script.sh/"),
            format!("{root_path}/script.sh\0ignored"),
        ] {
            assert!(
                wrapper.read_file_canonical(&path).await.is_err(),
                "{path:?}"
            );
        }
    }

    #[tokio::test]
    async fn canonical_read_checks_configured_blocked_alias_targets() {
        let root = tempfile::tempdir().unwrap();
        let blocked = root.path().join("private-fixture");
        std::fs::create_dir(&blocked).unwrap();
        std::fs::write(blocked.join("script.sh"), "synthetic private canary").unwrap();
        let alias = root.path().join("blocked-alias");
        symlink(&blocked, &alias).unwrap();
        let canonical = std::fs::canonicalize(blocked.join("script.sh")).unwrap();
        let wrapper = LoopbackWrapper::with_config(
            WrapperConfig::for_workspace(root.path())
                .with_blocked_prefixes(vec![alias.to_str().unwrap().to_owned()]),
        );
        assert!(matches!(
            wrapper
                .read_file_canonical(canonical.to_str().unwrap())
                .await,
            Err(WrapperAccessError::BlockedPrefix { .. })
        ));
    }

    struct SwapFixture {
        _root: tempfile::TempDir,
        allowed: PathBuf,
        private: PathBuf,
        canonical: PathBuf,
    }

    impl SwapFixture {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let allowed = root.path().join("allowed");
            let private = root.path().join("private-fixture");
            std::fs::create_dir(&allowed).unwrap();
            std::fs::create_dir(&private).unwrap();
            std::fs::write(allowed.join("script.sh"), "safe script").unwrap();
            std::fs::write(private.join("script.sh"), "synthetic private canary").unwrap();
            let canonical = std::fs::canonicalize(allowed.join("script.sh")).unwrap();
            Self {
                _root: root,
                allowed,
                private,
                canonical,
            }
        }

        fn swap(&self, parent: bool) {
            let (source, target) = if parent {
                (self.allowed.clone(), self.private.clone())
            } else {
                (
                    self.allowed.join("script.sh"),
                    self.private.join("script.sh"),
                )
            };
            std::fs::rename(&source, source.with_file_name("original-checked")).unwrap();
            symlink(target, source).unwrap();
            // The replacement is readable, so refusal cannot be a broken fixture.
            assert_eq!(
                std::fs::read_to_string(&self.canonical).unwrap(),
                "synthetic private canary"
            );
        }
    }

    #[tokio::test]
    async fn canonical_read_refuses_parent_and_leaf_retargeted_between_guard_and_wrapper() {
        for parent in [false, true] {
            let fixture = SwapFixture::new();
            let wrapper = allow_fixture_reads(&fixture.allowed);
            // The guard previously captured `canonical`; an attacker swaps it
            // before wrapper dispatch. Even empty wrapper policy cannot widen it.
            fixture.swap(parent);
            let response = wrapper
                .read_file_canonical(fixture.canonical.to_str().unwrap())
                .await;
            assert!(response.is_err(), "retargeted grant returned {response:?}");
        }
    }

    async fn read_during_swap(
        parent: bool,
        after_open: bool,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        let fixture = SwapFixture::new();
        let canonical = fixture.canonical.clone();
        let mut wrapper = allow_fixture_reads(&fixture.allowed);
        let (checked_tx, checked_rx) = std::sync::mpsc::sync_channel(1);
        let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
        let gate = Some(Arc::new(ReadPathGate {
            checked: checked_tx,
            resume: std::sync::Mutex::new(resume_rx),
        }));
        if after_open {
            wrapper.opened_path_gate = gate;
        } else {
            wrapper.read_path_gate = gate;
        }
        let swapper = std::thread::spawn(move || {
            checked_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            fixture.swap(parent);
            resume_tx.send(()).unwrap();
            fixture
        });
        let response = wrapper
            .read_file_canonical(canonical.to_str().unwrap())
            .await;
        let _fixture = swapper.join().unwrap();
        response
    }

    #[tokio::test]
    async fn canonical_read_refuses_parent_and_leaf_retargeted_after_wrapper_policy() {
        for parent in [false, true] {
            let response = read_during_swap(parent, false).await;
            assert!(response.is_err(), "retargeted grant returned {response:?}");
        }
    }

    #[tokio::test]
    async fn canonical_read_consumes_original_opened_object_after_parent_and_leaf_retarget() {
        for parent in [false, true] {
            assert_eq!(
                read_during_swap(parent, true).await.unwrap().content,
                "safe script"
            );
        }
    }
}
