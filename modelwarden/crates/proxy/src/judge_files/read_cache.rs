//! One judge stage's reads, kept for its second collection (Quill #19588 (1),
//! Vellum #19591). The floor is the old binary's selection over the old
//! binary's own inputs: its files and scripts are collected again at its line
//! cap, through a second guard. Both guards sit on this wrapper, so the
//! second collection is served the bytes the first one was admitted, not a
//! fresh read of a file that may have changed in between. Policy
//! (`preflight_judge_request`) is never cached: each guard checks every path
//! itself. After the collection, [`ReadCache::stop`] turns it into a plain
//! pass-through for the judge's own tool reads.
//!
//! Every file answer the judge is given, from the collection and from its own
//! tool reads, also leaves a SHA-256 that [`ReadCache::stop`] keeps.
//! [`ReadCache::recheck`] reads each of those files again,
//! just before the verdict is used, so an Allow on bytes another writer has
//! since changed is not used as given.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use mw_core::judge_observation::JudgeUnavailableKind;
use mw_wrapper::file_inspect::file_facts::FileFacts;
use sha2::{Digest, Sha256};

use crate::wrapper_client::{
    EnvVarsResponse, FileReadBounds, JudgeToolRequest, JudgeToolResponse, WrapperAccessError,
    WrapperClient,
};

type Read = Result<JudgeToolResponse, WrapperAccessError>;

/// SHA-256 of one file answer as the judge was given it.
type Seen = [u8; 32];

/// Hash a [`WrapperAccessError`] with its exact variant discriminant so
/// transitions such as `NotFound -> BlockedPrefix` or `NotFound ->
/// PermissionDenied` are always treated as changed.
fn hash_wrapper_error(hash: &mut Sha256, error: &WrapperAccessError) {
    match error {
        WrapperAccessError::BlockedPrefix { prefix, .. } => {
            hash.update(b"err:blocked\0");
            hash.update(prefix.as_bytes());
        }
        WrapperAccessError::Io { kind, .. } => {
            hash.update(b"err:io\0");
            hash.update(format!("{kind:?}").as_bytes());
        }
        WrapperAccessError::ReadableOnRequest(_) => {
            hash.update(b"err:on_request");
        }
        WrapperAccessError::Transport(_) => {
            hash.update(b"err:transport");
        }
    }
}

/// The answer's own bytes: the text, whether the read was cut, and the file's
/// size. Failed reads hash their exact error variant and kind.
fn seen_read(answer: &Read) -> Seen {
    let mut hash = Sha256::new();
    match answer {
        Ok(response) => {
            hash.update(b"ok\0");
            hash.update([match response.truncated {
                None => 0,
                Some(false) => 1,
                Some(true) => 2,
            }]);
            hash.update(response.total_bytes.unwrap_or(u64::MAX).to_le_bytes());
            hash.update(response.content.as_bytes());
        }
        Err(error) => hash_wrapper_error(&mut hash, error),
    }
    hash.finalize().into()
}

/// Facts compare whole: kind, size, modification time, program hash and the
/// (device, inode) identity, so a replaced program is a change.
fn seen_facts(answer: &Result<FileFacts, WrapperAccessError>) -> Seen {
    let mut hash = Sha256::new();
    match answer {
        Ok(facts) => {
            hash.update(b"ok\0");
            hash.update(serde_json::to_vec(facts).unwrap_or_default());
        }
        Err(error) => hash_wrapper_error(&mut hash, error),
    }
    hash.finalize().into()
}

/// Maximum size for full-content local re-check hashing; larger files hash
/// metadata (including sub-second mtime/ctime) plus head and tail windows.
const MAX_FULL_RECHECK_BYTES: u64 = 32 * 1024 * 1024;
const EDGE_RECHECK_BYTES: usize = 64 * 1024;

#[cfg(unix)]
fn read_at_exact_up_to(file: &std::fs::File, buf: &mut [u8], offset: u64) -> Option<usize> {
    use std::os::unix::fs::FileExt;
    let mut filled = 0;
    while filled < buf.len() {
        let n = file
            .read_at(&mut buf[filled..], offset + filled as u64)
            .ok()?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Some(filled)
}

#[cfg(not(unix))]
fn read_at_exact_up_to(_file: &std::fs::File, _buf: &mut [u8], _offset: u64) -> Option<usize> {
    None
}

/// Uncached fingerprint of an already-opened local regular file using `read_at`
/// so the caller's FD cursor is never moved.
fn fingerprint_local_file(file: &std::fs::File) -> Option<Seen> {
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() {
        return None;
    }
    let len = metadata.len();
    let mut hash = Sha256::new();
    hash.update(b"local-fp\0");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        hash.update(metadata.dev().to_le_bytes());
        hash.update(metadata.ino().to_le_bytes());
    }
    hash.update(len.to_le_bytes());
    if len <= MAX_FULL_RECHECK_BYTES {
        let mut buf = vec![0u8; 64 * 1024];
        let mut offset = 0u64;
        while offset < len {
            let want = (len - offset).min(buf.len() as u64) as usize;
            let n = read_at_exact_up_to(file, &mut buf[..want], offset)?;
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
            offset += n as u64;
        }
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            hash.update(metadata.mtime().to_le_bytes());
            hash.update(metadata.mtime_nsec().to_le_bytes());
            hash.update(metadata.ctime().to_le_bytes());
            hash.update(metadata.ctime_nsec().to_le_bytes());
        }
        let mut edge = vec![0u8; EDGE_RECHECK_BYTES];
        let head_n = read_at_exact_up_to(file, &mut edge, 0)?;
        hash.update(&edge[..head_n]);
        let tail_off = len.saturating_sub(EDGE_RECHECK_BYTES as u64);
        let tail_n = read_at_exact_up_to(file, &mut edge, tail_off)?;
        hash.update(&edge[..tail_n]);
    }
    Some(hash.finalize().into())
}

fn fingerprint_local_path(path: &Path) -> Option<Seen> {
    if !path.is_absolute() {
        return None;
    }
    let file = mw_wrapper::open_pinned(path, false).ok()?;
    fingerprint_local_file(&file)
}

/// How long the re-read before the verdict may take. A hung mount must not
/// stall the call; running out of time counts as changed.
const RECHECK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// The label is used for the existing approval note. Only the typed cause
/// goes into the verification record.
#[derive(Clone, Debug)]
pub(crate) struct ChangedInput {
    pub path: String,
    pub cause: mw_core::judge_verification::RecheckCause,
}

/// Which read a cached answer belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Key {
    File(String),
    FileBounded(String, FileReadBounds),
    FileAs(JudgeUnavailableKind, String),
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

impl Key {
    /// The path a file read names; `None` for listings, workspace and git
    /// status, which are context rather than bytes the call runs or reads.
    fn file_path(&self) -> Option<String> {
        match self {
            Self::File(path)
            | Self::FileBounded(path, _)
            | Self::FileAs(_, path)
            | Self::Canonical(path)
            | Self::CanonicalBounded(path, _)
            | Self::Executed(path, _)
            | Self::OwnTemp(path)
            | Self::OwnTempBounded(path, _) => Some(path.clone()),
            Self::OpenedBounded(path, _) => Some(path.display().to_string()),
            Self::OpenedDirectory(_) | Self::Directory(_) | Self::Workspace | Self::GitStatus => {
                None
            }
        }
    }
}

pub(crate) struct ReadCache<'a> {
    inner: &'a dyn WrapperClient,
    recording: AtomicBool,
    reads: Mutex<HashMap<Key, Read>>,
    facts: Mutex<HashMap<String, Result<FileFacts, WrapperAccessError>>>,
    env: Mutex<Option<Result<EnvVarsResponse, WrapperAccessError>>>,
    /// The first answer of every file read the judge was given, kept across
    /// [`Self::stop`] so its own tool reads count too.
    seen_reads: Mutex<HashMap<Key, Seen>>,
    seen_facts: Mutex<HashMap<String, Seen>>,
    /// `(candidate_spelling -> initial_canonical_target)` aliases observed
    /// during admission so symlink/directory swaps invalidate an Allow.
    seen_aliases: Mutex<HashMap<PathBuf, PathBuf>>,
    /// Uncached local file fingerprints for truncated reads and `FileFacts`
    /// lookups (catches same-size tail mutations and same-second overwrites).
    seen_local_digests: Mutex<HashMap<PathBuf, Seen>>,
}

impl<'a> ReadCache<'a> {
    pub(crate) fn new(inner: &'a dyn WrapperClient) -> Self {
        Self {
            inner,
            recording: AtomicBool::new(true),
            reads: Mutex::new(HashMap::new()),
            facts: Mutex::new(HashMap::new()),
            env: Mutex::new(None),
            seen_reads: Mutex::new(HashMap::new()),
            seen_facts: Mutex::new(HashMap::new()),
            seen_aliases: Mutex::new(HashMap::new()),
            seen_local_digests: Mutex::new(HashMap::new()),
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

    fn tracks_local_disk(&self) -> bool {
        !self.inner.is_remote() && !self.inner.has_in_memory_fixtures()
    }

    fn record_local_digest(&self, path: PathBuf, digest: Seen) {
        self.seen_local_digests
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .entry(path)
            .or_insert(digest);
    }

    fn note_seen(&self, key: &Key, answer: &Read) {
        if let Some(path) = key.file_path() {
            self.seen_reads
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .entry(key.clone())
                .or_insert_with(|| seen_read(answer));
            if self.tracks_local_disk()
                && !matches!(key, Key::OpenedBounded(_, _))
                && matches!(answer, Ok(resp) if resp.truncated == Some(true))
                && let Some(digest) = fingerprint_local_path(Path::new(&path))
            {
                self.record_local_digest(PathBuf::from(path), digest);
            }
        }
    }

    fn note_seen_facts(&self, path: &str, answer: &Result<FileFacts, WrapperAccessError>) {
        self.seen_facts
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .entry(path.to_owned())
            .or_insert_with(|| seen_facts(answer));
        if self.tracks_local_disk()
            && answer.is_ok()
            && let Some(digest) = fingerprint_local_path(Path::new(path))
        {
            self.record_local_digest(PathBuf::from(path), digest);
        }
    }

    /// The same read again, from the wrapper and never from the cache.
    async fn read_again(&self, key: &Key) -> Read {
        match key {
            Key::File(path) => self.inner.read_file(path).await,
            Key::FileAs(kind, path) => self.inner.read_file_as(*kind, path).await,
            Key::FileBounded(path, bounds) => self.inner.read_file_bounded(path, *bounds).await,
            Key::Canonical(path) => self.inner.read_file_canonical(path).await,
            Key::CanonicalBounded(path, bounds) => {
                self.inner.read_file_canonical_bounded(path, *bounds).await
            }
            Key::Executed(path, max_bytes) => {
                self.inner
                    .read_executed_file_canonical(path, *max_bytes)
                    .await
            }
            Key::OwnTemp(path) => self.inner.read_own_temp_file_canonical(path).await,
            Key::OwnTempBounded(path, bounds) => {
                self.inner
                    .read_own_temp_file_canonical_bounded(path, *bounds)
                    .await
            }
            // The guard's pinned handle is gone; the canonical read is the
            // same guarded open and the same capped read of that spelling.
            Key::OpenedBounded(path, bounds) => {
                self.inner
                    .read_file_canonical_bounded(&path.display().to_string(), *bounds)
                    .await
            }
            Key::OpenedDirectory(_) | Key::Directory(_) | Key::Workspace | Key::GitStatus => {
                Err(WrapperAccessError::Transport("not a file read".into()))
            }
        }
    }

    /// The first file the judge was given whose answer is no longer the same
    /// on a fresh read: changed, cut differently, deleted, or created where
    /// it was missing. `None` when every one still matches. A re-read that
    /// does not finish within [`RECHECK_TIMEOUT`] names the file it was on.
    pub(crate) async fn recheck(&self) -> Option<ChangedInput> {
        self.recheck_with_timeout(RECHECK_TIMEOUT).await
    }

    async fn recheck_with_timeout(&self, budget: std::time::Duration) -> Option<ChangedInput> {
        use mw_core::judge_verification::RecheckCause;
        let mut reads: Vec<(Key, Seen)> = self
            .seen_reads
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .iter()
            .map(|(key, seen)| (key.clone(), *seen))
            .collect();
        let mut facts: Vec<(String, Seen)> = self
            .seen_facts
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .iter()
            .map(|(path, seen)| (path.clone(), *seen))
            .collect();
        let mut aliases: Vec<(PathBuf, PathBuf)> = self
            .seen_aliases
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .iter()
            .map(|(cand, canon)| (cand.clone(), canon.clone()))
            .collect();
        let mut local_digests: Vec<(PathBuf, Seen)> = self
            .seen_local_digests
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .iter()
            .map(|(path, seen)| (path.clone(), *seen))
            .collect();
        // A stable order, so the file named is the same on every run.
        reads.sort_by_key(|(key, _)| key.file_path());
        facts.sort();
        aliases.sort();
        local_digests.sort_by(|a, b| a.0.cmp(&b.0));
        let current = Mutex::new(None::<String>);
        let recheck = async {
            if self.tracks_local_disk() {
                for (candidate, expected_canonical) in &aliases {
                    let cand_str = candidate.display().to_string();
                    *current.lock().unwrap_or_else(|error| error.into_inner()) =
                        Some(cand_str.clone());
                    let cand_clone = candidate.clone();
                    let actual =
                        tokio::task::spawn_blocking(move || std::fs::canonicalize(cand_clone))
                            .await
                            .ok()
                            .and_then(Result::ok);
                    if actual.as_deref() != Some(expected_canonical.as_path()) {
                        return Some(ChangedInput {
                            path: cand_str,
                            cause: if actual.is_some() {
                                RecheckCause::PathTarget
                            } else {
                                RecheckCause::Unavailable
                            },
                        });
                    }
                }
            }
            for (key, seen) in &reads {
                *current.lock().unwrap_or_else(|error| error.into_inner()) = key.file_path();
                let answer = self.read_again(key).await;
                if seen_read(&answer) != *seen {
                    return key.file_path().map(|path| ChangedInput {
                        path,
                        cause: if answer.is_ok() {
                            RecheckCause::ReadResult
                        } else {
                            RecheckCause::Unavailable
                        },
                    });
                }
            }
            for (path, seen) in &facts {
                *current.lock().unwrap_or_else(|error| error.into_inner()) = Some(path.clone());
                let answer = self.inner.file_facts_canonical(path).await;
                if seen_facts(&answer) != *seen {
                    return Some(ChangedInput {
                        path: path.clone(),
                        cause: if answer.is_ok() {
                            RecheckCause::FileFacts
                        } else {
                            RecheckCause::Unavailable
                        },
                    });
                }
            }
            if self.tracks_local_disk() {
                for (path, expected_digest) in &local_digests {
                    let path_str = path.display().to_string();
                    *current.lock().unwrap_or_else(|error| error.into_inner()) =
                        Some(path_str.clone());
                    let path_clone = path.clone();
                    let actual =
                        tokio::task::spawn_blocking(move || fingerprint_local_path(&path_clone))
                            .await
                            .ok()
                            .flatten();
                    if actual != Some(*expected_digest) {
                        return Some(ChangedInput {
                            path: path_str,
                            cause: if actual.is_some() {
                                RecheckCause::Fingerprint
                            } else {
                                RecheckCause::Unavailable
                            },
                        });
                    }
                }
            }
            None
        };
        match tokio::time::timeout(budget, recheck).await {
            Ok(changed) => changed,
            Err(_) => current
                .into_inner()
                .unwrap_or_else(|error| error.into_inner())
                .map(|path| ChangedInput {
                    path,
                    cause: RecheckCause::Timeout,
                }),
        }
    }

    #[cfg(test)]
    async fn first_changed_since_read(&self) -> Option<String> {
        self.recheck().await.map(|input| input.path)
    }

    async fn read(&self, key: Key, fetch: impl std::future::Future<Output = Read>) -> Read {
        if !self.recording() {
            let answer = fetch.await;
            self.note_seen(&key, &answer);
            return answer;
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
        self.note_seen(&key, &answer);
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

    fn note_resolved_path_alias(&self, candidate: &Path, canonical: &Path) {
        self.seen_aliases
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .entry(candidate.to_path_buf())
            .or_insert_with(|| canonical.to_path_buf());
        self.inner.note_resolved_path_alias(candidate, canonical);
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
            Key::FileAs(kind, path.to_owned()),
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
            let answer = self.inner.file_facts_canonical(path).await;
            self.note_seen_facts(path, &answer);
            return answer;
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
        self.note_seen_facts(path, &answer);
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
        let key = Key::OpenedBounded(canonical.to_path_buf(), bounds);
        let pinned_clone = if self.tracks_local_disk() {
            file.try_clone().ok()
        } else {
            None
        };
        if !self.recording() {
            let answer = self
                .inner
                .read_opened_file_bounded(canonical, file, bounds)
                .await?;
            self.note_seen(&key, &answer);
            if matches!(&answer, Ok(resp) if resp.truncated == Some(true))
                && let Some(cloned) = pinned_clone
                && let Some(digest) = fingerprint_local_file(&cloned)
            {
                self.record_local_digest(canonical.to_path_buf(), digest);
            }
            return Some(answer);
        }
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
        self.note_seen(&key, &answer);
        if matches!(&answer, Ok(resp) if resp.truncated == Some(true))
            && let Some(cloned) = pinned_clone
            && let Some(digest) = fingerprint_local_file(&cloned)
        {
            self.record_local_digest(canonical.to_path_buf(), digest);
        }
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
        stall_after_first: bool,
    }

    #[async_trait]
    impl WrapperClient for Counting {
        async fn read_file(&self, path: &str) -> Read {
            let n = self.reads.fetch_add(1, Ordering::SeqCst);
            if self.stall_after_first && n > 0 {
                return std::future::pending().await;
            }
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

    /// Files another writer may change between the judge's read and its
    /// verdict; git status and listings change on every read.
    #[derive(Default)]
    struct Disk {
        files: Mutex<HashMap<String, String>>,
        status_reads: AtomicUsize,
    }

    impl Disk {
        fn set(&self, path: &str, text: Option<&str>) {
            let mut files = self.files.lock().unwrap();
            match text {
                Some(text) => files.insert(path.to_owned(), text.to_owned()),
                None => files.remove(path),
            };
        }

        fn answer(&self, path: &str) -> Read {
            match self.files.lock().unwrap().get(path) {
                Some(text) => Ok(JudgeToolResponse {
                    content: text.clone(),
                    truncated: Some(false),
                    total_bytes: Some(text.len() as u64),
                    ..JudgeToolResponse::default()
                }),
                None => Err(WrapperAccessError::Transport("not found".into())),
            }
        }
    }

    #[async_trait]
    impl WrapperClient for Disk {
        async fn read_file(&self, path: &str) -> Read {
            self.answer(path)
        }
        async fn read_file_canonical(&self, path: &str) -> Read {
            self.answer(path)
        }
        async fn read_executed_file_canonical(&self, path: &str, _max_bytes: usize) -> Read {
            self.answer(path)
        }
        async fn file_facts_canonical(&self, path: &str) -> Result<FileFacts, WrapperAccessError> {
            let text = self.answer(path)?.content;
            Ok(FileFacts {
                kind: mw_wrapper::file_inspect::file_facts::FileKind::Pe {
                    machine: "x86-64".into(),
                },
                size: text.len() as u64,
                modified_unix_secs: None,
                sha256: Some(text),
                hash_note: None,
                root_owned_chain: false,
                writable_by_this_user: true,
                identity: None,
            })
        }
        async fn list_directory(&self, _path: &str) -> Read {
            let n = self.status_reads.fetch_add(1, Ordering::SeqCst);
            Ok(JudgeToolResponse::text(format!("listing {n}")))
        }
        async fn get_workspace_listing(&self) -> Read {
            self.list_directory(".").await
        }
        async fn get_git_status(&self) -> Read {
            self.list_directory(".").await
        }
        async fn get_env_vars(&self) -> Result<EnvVarsResponse, WrapperAccessError> {
            Err(WrapperAccessError::Transport("none".into()))
        }
    }

    struct SplitMix64(u64);
    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next_u64() % n as u64) as usize
        }
    }

    /// Deterministic seeded property test (`MW_SWEEP_SEED`, `MW_SWEEP_CASES`):
    /// for any mix of files read through the collection or the judge's own
    /// tool reads after `stop`, by any read form (including facts), and any
    /// change made after the reads (rewritten, same size, appended, deleted,
    /// created where it was missing, or written back unchanged),
    /// `first_changed_since_read` names a changed file exactly when one of
    /// the files the judge was given no longer answers the same, and never
    /// names a file that still does. Listings and git status, which change on
    /// every read, never count.
    #[tokio::test]
    async fn prop_a_change_is_found_exactly_when_a_judged_file_differs() {
        let seed: u64 = std::env::var("MW_SWEEP_SEED")
            .ok()
            .and_then(|v| {
                v.strip_prefix("0x")
                    .and_then(|h| u64::from_str_radix(h, 16).ok())
                    .or_else(|| v.parse().ok())
            })
            .unwrap_or(0x5EED_C4A6);
        let cases: usize = std::env::var("MW_SWEEP_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(256);
        let mut rng = SplitMix64(seed);
        for case in 0..cases {
            let disk = Disk::default();
            let cache = ReadCache::new(&disk);
            let count = 1 + rng.below(4);
            let paths: Vec<String> = (0..count).map(|i| format!("/w/f{i}.sh")).collect();
            for path in &paths {
                if rng.below(4) != 0 {
                    let text = format!("echo {}\n", rng.next_u64());
                    disk.set(path, Some(&text));
                }
            }
            // Read some of the files, each by one form, some after `stop`.
            let stop_at = rng.below(count + 1);
            let mut read = Vec::new();
            for (index, path) in paths.iter().enumerate() {
                if index == stop_at {
                    cache.stop();
                }
                if rng.below(5) == 0 {
                    continue;
                }
                let _ = match rng.below(5) {
                    0 => cache.read_file(path).await.map(drop),
                    1 => cache
                        .read_file_as(JudgeUnavailableKind::File, path)
                        .await
                        .map(drop),
                    2 => cache.read_file_canonical(path).await.map(drop),
                    3 => cache
                        .read_executed_file_canonical(path, 1 << 20)
                        .await
                        .map(drop),
                    _ => cache.file_facts_canonical(path).await.map(drop),
                };
                read.push(path.clone());
            }
            let _ = cache.get_git_status().await;
            let _ = cache.list_directory("/w").await;
            // Then another writer acts on every file.
            let mut changed = Vec::new();
            for path in &paths {
                let before = disk.files.lock().unwrap().get(path).cloned();
                let after = match (rng.below(6), before.as_deref()) {
                    (0, Some(text)) => Some(text.replace("echo", "eval")),
                    (1, Some(text)) => Some(format!("{text}rm -rf build\n")),
                    (2, Some(_)) => None,
                    (3, None) => Some("echo created\n".to_owned()),
                    (_, unchanged) => unchanged.map(str::to_owned),
                };
                disk.set(path, after.as_deref());
                if after != before && read.contains(path) {
                    changed.push(path.clone());
                }
            }
            let found = cache.first_changed_since_read().await;
            match (&found, changed.is_empty()) {
                (None, true) => {}
                (Some(path), false) => assert!(
                    changed.contains(path),
                    "SEED={seed:#x} case={case}: named {path}, changed {changed:?}"
                ),
                _ => panic!(
                    "SEED={seed:#x} case={case}: found {found:?}, changed {changed:?}, read {read:?}"
                ),
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn detects_symlink_and_directory_symlink_swaps() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let v1 = root.join("v1");
        let v2 = root.join("v2");
        std::fs::create_dir_all(&v1).unwrap();
        std::fs::create_dir_all(&v2).unwrap();
        let benign = v1.join("a.sh");
        let evil = v2.join("a.sh");
        std::fs::write(&benign, "echo ok\n").unwrap();
        std::fs::write(&evil, "rm -rf /\n").unwrap();

        let file_link = root.join("link.sh");
        std::os::unix::fs::symlink(&benign, &file_link).unwrap();
        let dir_link = root.join("cur");
        std::os::unix::fs::symlink(&v1, &dir_link).unwrap();

        let wrapper = mw_wrapper::LoopbackWrapper::with_config(mw_wrapper::WrapperConfig {
            workspace_root: Some(root.clone()),
            ..mw_wrapper::WrapperConfig::default()
        });
        // File symlink swap.
        let cache = ReadCache::new(&wrapper);
        cache.note_resolved_path_alias(&file_link, &benign);
        assert_eq!(cache.first_changed_since_read().await, None);
        std::fs::remove_file(&file_link).unwrap();
        std::os::unix::fs::symlink(&evil, &file_link).unwrap();
        assert_eq!(
            cache.recheck().await.unwrap().cause,
            mw_core::judge_verification::RecheckCause::PathTarget
        );
        assert_eq!(
            cache.first_changed_since_read().await.as_deref(),
            Some(file_link.to_string_lossy().as_ref())
        );

        // Parent directory symlink swap.
        let cache = ReadCache::new(&wrapper);
        let through_dir = dir_link.join("a.sh");
        cache.note_resolved_path_alias(&through_dir, &benign);
        assert_eq!(cache.first_changed_since_read().await, None);
        std::fs::remove_file(&dir_link).unwrap();
        std::os::unix::fs::symlink(&v2, &dir_link).unwrap();
        assert_eq!(
            cache.first_changed_since_read().await.as_deref(),
            Some(through_dir.to_string_lossy().as_ref())
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn detects_truncated_tail_overwrite_and_same_second_program_and_data_overwrites() {
        use std::io::{Seek, SeekFrom, Write};
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let wrapper = mw_wrapper::LoopbackWrapper::with_config(mw_wrapper::WrapperConfig {
            workspace_root: Some(root.clone()),
            ..mw_wrapper::WrapperConfig::default()
        });

        // 1. Truncated read (> 4 KiB), same-size mutation strictly in the unread tail.
        let script = root.join("big.sh");
        let mut content = vec![b'a'; 12 * 1024];
        std::fs::write(&script, &content).unwrap();
        let bounds = FileReadBounds {
            max_lines: Some(500),
            max_bytes: 4096,
        };
        let cache = ReadCache::new(&wrapper);
        let opened = std::fs::File::open(&script).unwrap();
        let res = cache
            .read_opened_file_bounded(&script, opened, bounds)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(res.truncated, Some(true));
        assert_eq!(cache.first_changed_since_read().await, None);
        content[10 * 1024] = b'Z';
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(&script)
            .unwrap();
        f.seek(SeekFrom::Start(10 * 1024)).unwrap();
        f.write_all(b"Z").unwrap();
        f.sync_all().unwrap();
        drop(f);
        assert_eq!(
            cache.first_changed_since_read().await.as_deref(),
            Some(script.to_string_lossy().as_ref())
        );

        // 2. Non-program data file (> 4096 bytes) read via file_facts_canonical, mutated past 4096.
        let data = root.join("blob.bin");
        let mut blob = vec![0xfeu8; 8192];
        blob[0] = 0xff;
        std::fs::write(&data, &blob).unwrap();
        let cache = ReadCache::new(&wrapper);
        assert!(
            cache
                .file_facts_canonical(&data.to_string_lossy())
                .await
                .is_ok()
        );
        assert_eq!(cache.first_changed_since_read().await, None);
        let mut f = std::fs::OpenOptions::new().write(true).open(&data).unwrap();
        f.seek(SeekFrom::Start(6000)).unwrap();
        f.write_all(&[0x42]).unwrap();
        f.sync_all().unwrap();
        drop(f);
        assert_eq!(
            cache.first_changed_since_read().await.as_deref(),
            Some(data.to_string_lossy().as_ref())
        );

        // 3. Same-second same-size ELF64 in-place overwrite caught via facts + local digest.
        let elf = root.join("tool.elf");
        let mut prog = vec![0u8; 512];
        prog[..4].copy_from_slice(b"\x7fELF");
        prog[4] = 2;
        prog[5] = 1;
        prog[16..18].copy_from_slice(&2u16.to_le_bytes());
        prog[18..20].copy_from_slice(&0x3eu16.to_le_bytes());
        std::fs::write(&elf, &prog).unwrap();
        let cache = ReadCache::new(&wrapper);
        assert!(
            cache
                .file_facts_canonical(&elf.to_string_lossy())
                .await
                .is_ok()
        );
        assert_eq!(cache.first_changed_since_read().await, None);
        let mut f = std::fs::OpenOptions::new().write(true).open(&elf).unwrap();
        f.seek(SeekFrom::Start(300)).unwrap();
        f.write_all(b"EVIL").unwrap();
        f.sync_all().unwrap();
        drop(f);
        assert_eq!(
            cache.first_changed_since_read().await.as_deref(),
            Some(elf.to_string_lossy().as_ref())
        );
    }

    #[tokio::test]
    async fn error_variants_distinguish_and_file_as_replays_kind() {
        use std::sync::Mutex as StdMutex;
        #[derive(Default)]
        struct ErrorFlip {
            err: StdMutex<Option<WrapperAccessError>>,
            seen_kinds: StdMutex<Vec<JudgeUnavailableKind>>,
        }
        #[async_trait]
        impl WrapperClient for ErrorFlip {
            fn has_in_memory_fixtures(&self) -> bool {
                true
            }
            async fn read_file(&self, _path: &str) -> Read {
                Err(self.err.lock().unwrap().clone().unwrap())
            }
            async fn read_file_as(&self, kind: JudgeUnavailableKind, _path: &str) -> Read {
                self.seen_kinds.lock().unwrap().push(kind);
                Err(self.err.lock().unwrap().clone().unwrap())
            }
            async fn list_directory(&self, _path: &str) -> Read {
                Err(WrapperAccessError::Transport("unused".into()))
            }
            async fn get_workspace_listing(&self) -> Read {
                Err(WrapperAccessError::Transport("unused".into()))
            }
            async fn get_git_status(&self) -> Read {
                Err(WrapperAccessError::Transport("unused".into()))
            }
            async fn get_env_vars(&self) -> Result<EnvVarsResponse, WrapperAccessError> {
                Err(WrapperAccessError::Transport("unused".into()))
            }
        }
        let flip = ErrorFlip::default();
        *flip.err.lock().unwrap() = Some(WrapperAccessError::io(
            "open",
            std::io::Error::from(std::io::ErrorKind::NotFound),
        ));
        let cache = ReadCache::new(&flip);
        let _ = cache
            .read_file_as(JudgeUnavailableKind::Script, "/w/s.sh")
            .await;
        assert_eq!(cache.first_changed_since_read().await, None);
        assert_eq!(
            *flip.seen_kinds.lock().unwrap(),
            vec![JudgeUnavailableKind::Script, JudgeUnavailableKind::Script]
        );
        *flip.err.lock().unwrap() = Some(WrapperAccessError::BlockedPrefix {
            path: "/w/s.sh".into(),
            prefix: "/w".into(),
        });
        assert_eq!(
            cache.first_changed_since_read().await.as_deref(),
            Some("/w/s.sh")
        );
        assert_eq!(
            cache.recheck().await.unwrap().cause,
            mw_core::judge_verification::RecheckCause::Unavailable
        );
    }

    #[tokio::test]
    async fn a_timed_out_file_recheck_is_reported_without_claiming_a_change() {
        use mw_core::judge_verification::RecheckCause;
        let wrapper = Counting {
            stall_after_first: true,
            ..Counting::default()
        };
        let cache = ReadCache::new(&wrapper);
        cache.read_file("fixture.log").await.unwrap();
        let change = cache
            .recheck_with_timeout(std::time::Duration::from_millis(5))
            .await
            .unwrap();
        assert_eq!(change.cause, RecheckCause::Timeout);
        assert_eq!(change.path, "fixture.log");
        let text = crate::judge_context::changed_since_read_note(
            &change,
            crate::judge_context::ChangedFileStop::NoTimeLeft,
        );
        assert!(text.contains("timed out") && text.contains("no time left"));
        assert!(!text.contains("changed after"));
    }
}
