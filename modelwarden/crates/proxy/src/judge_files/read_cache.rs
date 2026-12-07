//! One judge stage's reads, kept for its second collection (review #19588 (1),
//! review #19591). The floor is the old binary's selection over the old
//! binary's own inputs: its files and scripts are collected again at its line
//! cap, through a second guard. Both guards sit on this wrapper, so the
//! second collection is served the bytes the first one was admitted, not a
//! fresh read of a file that may have changed in between. Policy
//! (`preflight_judge_request`) is never cached: each guard checks every path
//! itself. After the collection, [`ReadCache::stop`] turns it into a plain
//! pass-through for the judge's own tool reads.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use mw_core::judge_observation::JudgeUnavailableKind;
use mw_wrapper::file_inspect::file_facts::FileFacts;

use crate::wrapper_client::{
    EnvVarsResponse, FileReadBounds, JudgeToolRequest, JudgeToolResponse, WrapperAccessError,
    WrapperClient,
};

type Read = Result<JudgeToolResponse, WrapperAccessError>;

/// Which read a cached answer belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Key {
    File(String),
    FileBounded(String, FileReadBounds),
    FileAs(String, String),
    Canonical(String),
    CanonicalBounded(String, FileReadBounds),
    Executed(String, usize),
    OwnTemp(String),
    OwnTempBounded(String, FileReadBounds),
    OpenedBounded(PathBuf, FileReadBounds),
    OpenedDirectory(PathBuf),
    Directory(String),
    Workspace,
    GitStatus,
}

pub(crate) struct ReadCache<'a> {
    inner: &'a dyn WrapperClient,
    recording: AtomicBool,
    reads: Mutex<HashMap<Key, Read>>,
    facts: Mutex<HashMap<String, Result<FileFacts, WrapperAccessError>>>,
    env: Mutex<Option<Result<EnvVarsResponse, WrapperAccessError>>>,
}

impl<'a> ReadCache<'a> {
    pub(crate) fn new(inner: &'a dyn WrapperClient) -> Self {
        Self {
            inner,
            recording: AtomicBool::new(true),
            reads: Mutex::new(HashMap::new()),
            facts: Mutex::new(HashMap::new()),
            env: Mutex::new(None),
        }
    }

    /// From now on every read goes to the wrapper, and nothing is kept.
    pub(crate) fn stop(&self) {
        self.recording.store(false, Ordering::SeqCst);
        self.reads
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clear();
        self.facts
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clear();
        *self.env.lock().unwrap_or_else(|error| error.into_inner()) = None;
    }

    fn recording(&self) -> bool {
        self.recording.load(Ordering::SeqCst)
    }

    async fn read(&self, key: Key, fetch: impl std::future::Future<Output = Read>) -> Read {
        if !self.recording() {
            return fetch.await;
        }
        if let Some(kept) = self
            .reads
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&key)
        {
            return kept.clone();
        }
        let answer = fetch.await;
        if self.recording() {
            self.reads
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .entry(key)
                .or_insert_with(|| answer.clone());
        }
        answer
    }
}

#[async_trait]
impl WrapperClient for ReadCache<'_> {
    fn is_remote(&self) -> bool {
        self.inner.is_remote()
    }

    fn peer_os(&self) -> Option<String> {
        self.inner.peer_os()
    }

    fn supports_pinned_open(&self) -> bool {
        self.inner.supports_pinned_open()
    }

    fn has_in_memory_fixtures(&self) -> bool {
        self.inner.has_in_memory_fixtures()
    }

    async fn preflight_judge_request(
        &self,
        request: &JudgeToolRequest,
        workspace_hint: Option<&Path>,
        judge_blocked_prefixes: &[String],
    ) -> Result<(), WrapperAccessError> {
        self.inner
            .preflight_judge_request(request, workspace_hint, judge_blocked_prefixes)
            .await
    }

    async fn read_file(&self, path: &str) -> Read {
        self.read(Key::File(path.to_owned()), self.inner.read_file(path))
            .await
    }

    async fn read_file_bounded(&self, path: &str, bounds: FileReadBounds) -> Read {
        self.read(
            Key::FileBounded(path.to_owned(), bounds),
            self.inner.read_file_bounded(path, bounds),
        )
        .await
    }

    async fn read_file_as(&self, kind: JudgeUnavailableKind, path: &str) -> Read {
        self.read(
            Key::FileAs(format!("{kind:?}"), path.to_owned()),
            self.inner.read_file_as(kind, path),
        )
        .await
    }

    async fn read_file_canonical(&self, path: &str) -> Read {
        self.read(
            Key::Canonical(path.to_owned()),
            self.inner.read_file_canonical(path),
        )
        .await
    }

    async fn read_file_canonical_bounded(&self, path: &str, bounds: FileReadBounds) -> Read {
        self.read(
            Key::CanonicalBounded(path.to_owned(), bounds),
            self.inner.read_file_canonical_bounded(path, bounds),
        )
        .await
    }

    async fn read_executed_file_canonical(&self, path: &str, max_bytes: usize) -> Read {
        self.read(
            Key::Executed(path.to_owned(), max_bytes),
            self.inner.read_executed_file_canonical(path, max_bytes),
        )
        .await
    }

    async fn read_own_temp_file_canonical(&self, path: &str) -> Read {
        self.read(
            Key::OwnTemp(path.to_owned()),
            self.inner.read_own_temp_file_canonical(path),
        )
        .await
    }

    async fn read_own_temp_file_canonical_bounded(
        &self,
        path: &str,
        bounds: FileReadBounds,
    ) -> Read {
        self.read(
            Key::OwnTempBounded(path.to_owned(), bounds),
            self.inner
                .read_own_temp_file_canonical_bounded(path, bounds),
        )
        .await
    }

    async fn file_facts_canonical(&self, path: &str) -> Result<FileFacts, WrapperAccessError> {
        if !self.recording() {
            return self.inner.file_facts_canonical(path).await;
        }
        if let Some(kept) = self
            .facts
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(path)
        {
            return kept.clone();
        }
        let answer = self.inner.file_facts_canonical(path).await;
        if self.recording() {
            self.facts
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .entry(path.to_owned())
                .or_insert_with(|| answer.clone());
        }
        answer
    }

    async fn read_opened_file_bounded(
        &self,
        canonical: &Path,
        file: std::fs::File,
        bounds: FileReadBounds,
    ) -> Option<Read> {
        if !self.recording() {
            return self
                .inner
                .read_opened_file_bounded(canonical, file, bounds)
                .await;
        }
        let key = Key::OpenedBounded(canonical.to_path_buf(), bounds);
        if let Some(kept) = self
            .reads
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&key)
        {
            return Some(kept.clone());
        }
        let answer = self
            .inner
            .read_opened_file_bounded(canonical, file, bounds)
            .await?;
        if self.recording() {
            self.reads
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .entry(key)
                .or_insert_with(|| answer.clone());
        }
        Some(answer)
    }

    async fn list_opened_directory(&self, canonical: &Path, file: std::fs::File) -> Option<Read> {
        if !self.recording() {
            return self.inner.list_opened_directory(canonical, file).await;
        }
        let key = Key::OpenedDirectory(canonical.to_path_buf());
        if let Some(kept) = self
            .reads
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&key)
        {
            return Some(kept.clone());
        }
        let answer = self.inner.list_opened_directory(canonical, file).await?;
        if self.recording() {
            self.reads
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .entry(key)
                .or_insert_with(|| answer.clone());
        }
        Some(answer)
    }

    async fn list_directory(&self, path: &str) -> Read {
        self.read(
            Key::Directory(path.to_owned()),
            self.inner.list_directory(path),
        )
        .await
    }

    async fn get_workspace_listing(&self) -> Read {
        self.read(Key::Workspace, self.inner.get_workspace_listing())
            .await
    }

    async fn get_git_status(&self) -> Read {
        self.read(Key::GitStatus, self.inner.get_git_status()).await
    }

    async fn get_env_vars(&self) -> Result<EnvVarsResponse, WrapperAccessError> {
        if !self.recording() {
            return self.inner.get_env_vars().await;
        }
        if let Some(kept) = self
            .env
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
        {
            return kept;
        }
        let answer = self.inner.get_env_vars().await;
        if self.recording() {
            self.env
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .get_or_insert_with(|| answer.clone());
        }
        answer
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// Counts reads, and answers each with a new text.
    #[derive(Default)]
    struct Counting {
        reads: AtomicUsize,
    }

    #[async_trait]
    impl WrapperClient for Counting {
        async fn read_file(&self, path: &str) -> Read {
            let n = self.reads.fetch_add(1, Ordering::SeqCst);
            Ok(JudgeToolResponse {
                content: format!("{path} read {n}"),
                truncated: Some(false),
                total_bytes: None,
                source_shown_bytes: None,
                ends_with_newline: None,
            })
        }
        async fn list_directory(&self, _path: &str) -> Read {
            Err(WrapperAccessError::Transport("none".into()))
        }
        async fn get_workspace_listing(&self) -> Read {
            Err(WrapperAccessError::Transport("none".into()))
        }
        async fn get_git_status(&self) -> Read {
            Err(WrapperAccessError::Transport("none".into()))
        }
        async fn get_env_vars(&self) -> Result<EnvVarsResponse, WrapperAccessError> {
            Err(WrapperAccessError::Transport("none".into()))
        }
    }

    #[tokio::test]
    async fn a_second_collection_is_served_the_first_ones_bytes_until_stopped() {
        let inner = Counting::default();
        let cache = ReadCache::new(&inner);
        let first = cache.read_file("a.sh").await.unwrap().content;
        let again = cache.read_file("a.sh").await.unwrap().content;
        assert_eq!(first, again);
        // A kind-tagged read is its own read.
        let as_file = cache
            .read_file_as(JudgeUnavailableKind::File, "a.sh")
            .await
            .unwrap()
            .content;
        assert_eq!(as_file, "a.sh read 1");
        assert_eq!(inner.reads.load(Ordering::SeqCst), 2);
        cache.stop();
        let after = cache.read_file("a.sh").await.unwrap().content;
        assert_eq!(after, "a.sh read 2");
        assert_ne!(cache.read_file("a.sh").await.unwrap().content, after);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn read_cache_forwards_pinned_handles_and_replays_first_pass_snapshot() {
        use crate::judge_files::{JudgeClientRoot, JudgeStageGuard};
        use mw_core::command_facts::FactsCache;
        use mw_core::config::{ClientOs, ModelWardenConfig};
        use mw_core::types::ToolCall;
        use mw_wrapper::{LoopbackWrapper, WrapperConfig};
        use serde_json::json;

        struct PinnedSpy {
            inner: LoopbackWrapper,
            opened_file_calls: AtomicUsize,
            opened_dir_calls: AtomicUsize,
            path_file_calls: AtomicUsize,
            path_dir_calls: AtomicUsize,
        }

        #[async_trait]
        impl WrapperClient for PinnedSpy {
            fn supports_pinned_open(&self) -> bool {
                self.inner.supports_pinned_open()
            }
            fn has_in_memory_fixtures(&self) -> bool {
                self.inner.has_in_memory_fixtures()
            }
            async fn read_file(&self, path: &str) -> Read {
                self.path_file_calls.fetch_add(1, Ordering::SeqCst);
                self.inner.read_file(path).await
            }
            async fn read_file_bounded(&self, path: &str, bounds: FileReadBounds) -> Read {
                self.path_file_calls.fetch_add(1, Ordering::SeqCst);
                self.inner.read_file_bounded(path, bounds).await
            }
            async fn read_opened_file_bounded(
                &self,
                canonical: &Path,
                file: std::fs::File,
                bounds: FileReadBounds,
            ) -> Option<Read> {
                self.opened_file_calls.fetch_add(1, Ordering::SeqCst);
                self.inner
                    .read_opened_file_bounded(canonical, file, bounds)
                    .await
            }
            async fn list_opened_directory(
                &self,
                canonical: &Path,
                file: std::fs::File,
            ) -> Option<Read> {
                self.opened_dir_calls.fetch_add(1, Ordering::SeqCst);
                self.inner.list_opened_directory(canonical, file).await
            }
            async fn list_directory(&self, path: &str) -> Read {
                self.path_dir_calls.fetch_add(1, Ordering::SeqCst);
                self.inner.list_directory(path).await
            }
            async fn get_workspace_listing(&self) -> Read {
                self.inner.get_workspace_listing().await
            }
            async fn get_git_status(&self) -> Read {
                self.inner.get_git_status().await
            }
            async fn get_env_vars(&self) -> Result<EnvVarsResponse, WrapperAccessError> {
                self.inner.get_env_vars().await
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let file_path = root.join("deploy.sh");
        std::fs::write(&file_path, "echo v1\n").unwrap();

        let wrapper = PinnedSpy {
            inner: LoopbackWrapper::with_config(WrapperConfig::for_workspace(root.clone())),
            opened_file_calls: AtomicUsize::new(0),
            opened_dir_calls: AtomicUsize::new(0),
            path_file_calls: AtomicUsize::new(0),
            path_dir_calls: AtomicUsize::new(0),
        };
        let cache = ReadCache::new(&wrapper);
        assert!(cache.supports_pinned_open());
        assert!(!cache.has_in_memory_fixtures());
        assert!(!cache.is_remote());
        assert_eq!(cache.peer_os(), None);

        let mut config = ModelWardenConfig::default_valid();
        config.wrapper_runtime.workspace_root = root.to_string_lossy().into_owned();
        let call = ToolCall {
            provider: "openai".into(),
            call_id: "rc-pinned".into(),
            name: "bash".into(),
            arguments: json!({"command": "echo hi"}),
            index: Some(0),
        };
        let client_root = JudgeClientRoot::reported(Some(root.to_str().unwrap()));

        let guard1 = JudgeStageGuard::build(
            &cache,
            Some(&client_root),
            &config,
            &call,
            &FactsCache::new(),
            None,
            ClientOs::host(),
        );
        let first = guard1.client().read_file("deploy.sh").await.unwrap();
        assert!(first.content.contains("echo v1"), "{first:?}");
        let dir_first = guard1.client().list_directory(".").await.unwrap();
        assert!(dir_first.content.contains("deploy.sh"), "{dir_first:?}");
        assert_eq!(wrapper.opened_file_calls.load(Ordering::SeqCst), 1);
        assert_eq!(wrapper.opened_dir_calls.load(Ordering::SeqCst), 1);
        assert_eq!(wrapper.path_file_calls.load(Ordering::SeqCst), 0);
        assert_eq!(wrapper.path_dir_calls.load(Ordering::SeqCst), 0);

        // Mutate the file and add a new file on disk between first and second collection passes.
        std::fs::write(&file_path, "echo v2\n").unwrap();
        std::fs::write(root.join("extra.txt"), "new\n").unwrap();

        // Second guard over the same recording ReadCache must replay the exact first-pass snapshot.
        let guard2 = JudgeStageGuard::build(
            &cache,
            Some(&client_root),
            &config,
            &call,
            &FactsCache::new(),
            None,
            ClientOs::host(),
        );
        let second = guard2.client().read_file("deploy.sh").await.unwrap();
        assert_eq!(second.content, first.content);
        let dir_second = guard2.client().list_directory(".").await.unwrap();
        assert_eq!(dir_second.content, dir_first.content);
        assert_eq!(wrapper.opened_file_calls.load(Ordering::SeqCst), 1);
        assert_eq!(wrapper.opened_dir_calls.load(Ordering::SeqCst), 1);
        assert_eq!(wrapper.path_file_calls.load(Ordering::SeqCst), 0);
        assert_eq!(wrapper.path_dir_calls.load(Ordering::SeqCst), 0);

        // After `stop()`, reads pass through pinned open directly and observe the updated disk state.
        cache.stop();
        let after_stop = guard2.client().read_file("deploy.sh").await.unwrap();
        assert!(after_stop.content.contains("echo v2"), "{after_stop:?}");
        let dir_after = guard2.client().list_directory(".").await.unwrap();
        assert!(dir_after.content.contains("extra.txt"), "{dir_after:?}");
        assert_eq!(wrapper.opened_file_calls.load(Ordering::SeqCst), 2);
        assert_eq!(wrapper.opened_dir_calls.load(Ordering::SeqCst), 2);
        assert_eq!(wrapper.path_file_calls.load(Ordering::SeqCst), 0);
        assert_eq!(wrapper.path_dir_calls.load(Ordering::SeqCst), 0);
    }
}
