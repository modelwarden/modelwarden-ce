use crate::config::{LogDrainConfig, LogDrainKind};
use crate::egress_policy::{EgressPolicy, EgressPolicyError, parse_host_port};
use chrono::Utc;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fmt,
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex, OnceLock, Weak},
    time::Duration,
};
use tokio::net::UdpSocket;
use tokio::sync::OnceCell;

#[derive(Clone, Default)]
struct SyslogSocketPool {
    v4: Arc<OnceCell<Arc<UdpSocket>>>,
    v6: Arc<OnceCell<Arc<UdpSocket>>>,
}

impl SyslogSocketPool {
    async fn send_to_addr(
        &self,
        target: std::net::SocketAddr,
        message: &[u8],
    ) -> std::io::Result<()> {
        let socket = match target {
            std::net::SocketAddr::V4(_) => {
                self.v4
                    .get_or_try_init(|| async { UdpSocket::bind("0.0.0.0:0").await.map(Arc::new) })
                    .await?
            }
            std::net::SocketAddr::V6(_) => {
                self.v6
                    .get_or_try_init(|| async { UdpSocket::bind("[::]:0").await.map(Arc::new) })
                    .await?
            }
        };
        socket.send_to(message, target).await?;
        Ok(())
    }
}

const DEFAULT_MAX_FILE_DRAIN_BYTES: u64 = 64 * 1024 * 1024;

static FILE_DRAIN_LOCKS: OnceLock<Mutex<HashMap<PathBuf, Weak<Mutex<()>>>>> = OnceLock::new();

fn file_drain_lock_for(target: &Path) -> Arc<Mutex<()>> {
    let locks = FILE_DRAIN_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = locks.lock().unwrap_or_else(|e| e.into_inner());
    if map.len() > 256 {
        map.retain(|_, weak| weak.strong_count() > 0);
    }
    if let Some(existing) = map.get(target).and_then(Weak::upgrade) {
        return existing;
    }
    let created = Arc::new(Mutex::new(()));
    map.insert(target.to_path_buf(), Arc::downgrade(&created));
    created
}

#[derive(Clone, Debug)]
pub(crate) enum FileDrainRoot {
    /// Strict sandbox confinement: both relative and absolute paths must reside inside this root.
    Confined(PathBuf),
    /// Default base directory (`logging.folder`): relative paths resolve & confine strictly under
    /// this base while explicit non-symlink absolute paths continue to be validated directly.
    RelativeBase(PathBuf),
}

#[derive(Clone)]
pub struct LogDrainDispatcher {
    drains: Vec<LogDrainConfig>,
    client: Option<reqwest::Client>,
    credentials: std::sync::Arc<crate::log_drain_credentials::PreparedLogDrainCredentials>,
    syslog_sockets: SyslogSocketPool,
    egress_policy: EgressPolicy,
    file_drain_root: Option<FileDrainRoot>,
    max_file_bytes: u64,
}

impl LogDrainDispatcher {
    pub fn empty() -> Self {
        Self {
            drains: Vec::new(),
            client: None,
            credentials: std::sync::Arc::new(
                crate::log_drain_credentials::PreparedLogDrainCredentials::locked(),
            ),
            syslog_sockets: SyslogSocketPool::default(),
            egress_policy: EgressPolicy::strict_public(),
            file_drain_root: None,
            max_file_bytes: DEFAULT_MAX_FILE_DRAIN_BYTES,
        }
    }

    pub fn new(drains: Vec<LogDrainConfig>) -> Self {
        Self::with_credentials(
            drains,
            std::sync::Arc::new(
                crate::log_drain_credentials::PreparedLogDrainCredentials::locked(),
            ),
        )
    }

    pub fn with_credentials(
        drains: Vec<LogDrainConfig>,
        credentials: std::sync::Arc<crate::log_drain_credentials::PreparedLogDrainCredentials>,
    ) -> Self {
        Self::with_credentials_and_policy(drains, credentials, EgressPolicy::strict_public())
    }

    pub fn with_credentials_and_policy(
        drains: Vec<LogDrainConfig>,
        credentials: std::sync::Arc<crate::log_drain_credentials::PreparedLogDrainCredentials>,
        egress_policy: EgressPolicy,
    ) -> Self {
        // A failed client build must never fall back to a redirect-following client.
        let client = egress_policy
            .build_http_client(None, Some(Duration::from_secs(10)))
            .ok();
        Self {
            drains,
            client,
            credentials,
            syslog_sockets: SyslogSocketPool::default(),
            egress_policy,
            file_drain_root: None,
            max_file_bytes: DEFAULT_MAX_FILE_DRAIN_BYTES,
        }
    }

    pub fn with_egress_policy(mut self, egress_policy: EgressPolicy) -> Self {
        self.client = egress_policy
            .build_http_client(None, Some(Duration::from_secs(10)))
            .ok();
        self.egress_policy = egress_policy;
        self
    }

    pub fn with_file_drain_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.file_drain_root = Some(FileDrainRoot::Confined(root.into()));
        self
    }

    pub fn with_relative_drain_base(mut self, base: impl Into<PathBuf>) -> Self {
        self.file_drain_root = Some(FileDrainRoot::RelativeBase(base.into()));
        self
    }

    pub fn with_max_file_bytes(mut self, max_bytes: u64) -> Self {
        self.max_file_bytes = max_bytes.max(1024);
        self
    }

    pub fn has_enabled_drains(&self) -> bool {
        self.drains.iter().any(|drain| drain.enabled)
    }

    pub(crate) fn reconfigured_with_policy(
        &self,
        drains: Vec<LogDrainConfig>,
        egress_policy: EgressPolicy,
        file_drain_root: Option<FileDrainRoot>,
    ) -> Self {
        let client = egress_policy
            .build_http_client(None, Some(Duration::from_secs(10)))
            .ok();
        Self {
            drains,
            client,
            credentials: self.credentials.clone(),
            syslog_sockets: self.syslog_sockets.clone(),
            egress_policy,
            file_drain_root,
            max_file_bytes: self.max_file_bytes,
        }
    }

    /// Keep admitted destinations/credentials, but intersect them with the
    /// operation's effective named drain permissions. A policy restriction or
    /// disabled entry must not revive an older admitted destination.
    pub(crate) fn restricted_to(&self, configured: &[LogDrainConfig]) -> Self {
        let enabled: HashMap<_, _> = configured
            .iter()
            .filter(|drain| drain.enabled)
            .map(|drain| (drain.name.as_str(), &drain.kind))
            .collect();
        Self {
            drains: self
                .drains
                .iter()
                .filter(|drain| {
                    enabled
                        .get(drain.name.as_str())
                        .is_some_and(|kind| *kind == &drain.kind)
                })
                .cloned()
                .collect(),
            client: self.client.clone(),
            credentials: self.credentials.clone(),
            syslog_sockets: self.syslog_sockets.clone(),
            egress_policy: self.egress_policy.clone(),
            file_drain_root: self.file_drain_root.clone(),
            max_file_bytes: self.max_file_bytes,
        }
    }

    pub async fn dispatch(&self, payload: Value) -> Vec<LogDrainError> {
        let mut tasks = tokio::task::JoinSet::new();
        let mut owners = HashMap::new();
        for (index, drain) in self
            .drains
            .iter()
            .filter(|drain| drain.enabled)
            .cloned()
            .enumerate()
        {
            let client = self.client.clone();
            let credentials = self.credentials.clone();
            let syslog_sockets = self.syslog_sockets.clone();
            let policy = self.egress_policy.clone();
            let file_drain_root = self.file_drain_root.clone();
            let max_file_bytes = self.max_file_bytes;
            let payload = drain_payload(&drain, &payload);
            let name = drain.name.clone();
            let id = tasks
                .spawn(async move {
                    send_to_drain(
                        client,
                        drain,
                        payload,
                        credentials,
                        syslog_sockets,
                        policy,
                        file_drain_root,
                        max_file_bytes,
                    )
                    .await
                })
                .id();
            owners.insert(id, (index, name));
        }
        // JoinSet owns cancellation: dropping dispatch aborts pending delivery futures.
        // Preserve configured order in diagnostics even when receivers complete out of order.
        let mut errors = Vec::new();
        while let Some(result) = tasks.join_next_with_id().await {
            let (id, error) = match result {
                Ok((id, result)) => (id, result.err()),
                Err(error) => (
                    error.id(),
                    Some(LogDrainError::Delivery {
                        name: owners
                            .get(&error.id())
                            .map(|(_, name)| name.clone())
                            .unwrap_or_default(),
                        failure: LogDrainFailure::Task,
                    }),
                ),
            };
            if let Some(error) = error {
                errors.push((
                    owners
                        .remove(&id)
                        .map(|(index, _)| index)
                        .unwrap_or(usize::MAX),
                    error,
                ));
            }
        }
        errors.sort_by_key(|(index, _)| *index);
        errors.into_iter().map(|(_, error)| error).collect()
    }
}

/// One drain's copy of the payload. A drain receives an audit row's terminal
/// identity only when it opted in (`include_terminal_identity`, default off).
fn drain_payload(drain: &LogDrainConfig, payload: &Value) -> Value {
    let mut payload = payload.clone();
    if !drain.include_terminal_identity {
        crate::client_identity::strip_from_row(&mut payload);
    }
    payload
}

fn failure(drain: &LogDrainConfig, failure: LogDrainFailure) -> LogDrainError {
    LogDrainError::Delivery {
        name: drain.name.clone(),
        failure,
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_to_drain(
    client: Option<reqwest::Client>,
    drain: LogDrainConfig,
    payload: Value,
    credentials: std::sync::Arc<crate::log_drain_credentials::PreparedLogDrainCredentials>,
    syslog_sockets: SyslogSocketPool,
    policy: EgressPolicy,
    file_drain_root: Option<FileDrainRoot>,
    max_file_bytes: u64,
) -> Result<(), LogDrainError> {
    let line =
        serde_json::to_string(&payload).map_err(|_| failure(&drain, LogDrainFailure::Serialize))?;
    if line.len() > drain.max_payload_bytes {
        return Err(LogDrainError::PayloadTooLarge {
            name: drain.name.clone(),
            bytes: line.len(),
            max: drain.max_payload_bytes,
        });
    }
    let timeout = Duration::from_millis(drain.timeout_ms);
    match drain.kind {
        LogDrainKind::File => {
            tokio::time::timeout(
                timeout,
                write_file_drain(&drain, &line, file_drain_root, max_file_bytes),
            )
            .await
        }
        LogDrainKind::Http => {
            tokio::time::timeout(
                timeout,
                post_http_drain(client, &drain, payload, &credentials, &policy),
            )
            .await
        }
        LogDrainKind::Syslog => {
            tokio::time::timeout(
                timeout,
                send_syslog_drain(&drain, &line, &policy, &syslog_sockets),
            )
            .await
        }
    }
    .map_err(|_| LogDrainError::Timeout(drain.name.clone()))?
}

async fn post_http_drain(
    client: Option<reqwest::Client>,
    drain: &LogDrainConfig,
    payload: Value,
    credentials: &crate::log_drain_credentials::PreparedLogDrainCredentials,
    policy: &EgressPolicy,
) -> Result<(), LogDrainError> {
    let client = client.ok_or_else(|| failure(drain, LogDrainFailure::Client))?;
    let destination = credentials
        .resolve_http(drain)
        .map_err(|_| failure(drain, LogDrainFailure::Configuration))?;
    let require_https = true;
    let addrs = policy
        .resolve_http_url(&destination.endpoint, require_https)
        .await
        .map_err(|err| match err {
            EgressPolicyError::DnsResolutionFailed(_) => failure(drain, LogDrainFailure::Transport),
            _ => failure(drain, LogDrainFailure::Configuration),
        })?;
    let host = destination
        .endpoint
        .host_str()
        .unwrap_or_default()
        .to_string();
    let response = policy
        .scope_pinned_dns(
            &host,
            addrs,
            client
                .post(destination.endpoint)
                .headers(destination.headers)
                .json(&payload)
                .send(),
        )
        .await
        .map_err(|_| failure(drain, LogDrainFailure::Transport))?;
    if !response.status().is_success() {
        return Err(failure(
            drain,
            LogDrainFailure::HttpStatus(response.status().as_u16()),
        ));
    }
    Ok(())
}

async fn write_file_drain(
    drain: &LogDrainConfig,
    line: &str,
    file_drain_root: Option<FileDrainRoot>,
    max_file_bytes: u64,
) -> Result<(), LogDrainError> {
    let raw = drain.path.trim().to_string();
    if raw.is_empty() || raw.contains('\0') {
        return Err(failure(drain, LogDrainFailure::Configuration));
    }
    let parsed = Path::new(&raw);
    if parsed
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(failure(drain, LogDrainFailure::Configuration));
    }
    let line = line.to_owned();
    tokio::task::spawn_blocking(move || {
        write_file_drain_sync(&raw, &line, file_drain_root.as_ref(), max_file_bytes)
    })
    .await
    .map_err(|_| failure(drain, LogDrainFailure::Task))?
    .map_err(|err| {
        if err.kind() == std::io::ErrorKind::InvalidInput {
            failure(drain, LogDrainFailure::Configuration)
        } else {
            failure(drain, LogDrainFailure::Io)
        }
    })
}

fn ensure_no_symlink_prefix(path: &Path) -> std::io::Result<()> {
    let mut cur = PathBuf::new();
    for component in path.components() {
        cur.push(component);
        if matches!(component, Component::RootDir | Component::Prefix(_)) {
            continue;
        }
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                // On macOS, /var and /tmp themselves are OS firmlinks/symlinks under root,
                // handled below when parent already exists; leaf/subpaths must not be symlinks.
                #[cfg(target_os = "macos")]
                if cur == Path::new("/tmp") || cur == Path::new("/var") {
                    continue;
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "log drain path traverses a symlink",
                ));
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn resolve_confined_under_root(candidate: &Path, root: &Path) -> std::io::Result<PathBuf> {
    ensure_no_symlink_prefix(root)?;
    if !root.exists() {
        crate::sensitive_file::create_private_directory_tree(root)?;
    }
    ensure_no_symlink_prefix(root)?;
    let canon_root = std::fs::canonicalize(root)?;
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        canon_root.join(candidate)
    };
    let parent = joined.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "file drain path has no parent",
        )
    })?;
    ensure_no_symlink_prefix(parent)?;
    if candidate.is_absolute() {
        // Verify the deepest existing ancestor resides under `canon_root`
        // BEFORE creating any directory tree, so absolute paths outside a
        // confined root can never trigger side-effect mkdir calls.
        let mut ancestor = parent;
        while !ancestor.exists() {
            ancestor = ancestor.parent().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "file drain path escapes configured root",
                )
            })?;
        }
        let canon_ancestor = std::fs::canonicalize(ancestor)?;
        if !canon_ancestor.starts_with(&canon_root) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "file drain path escapes configured root",
            ));
        }
    }
    if !parent.exists() {
        crate::sensitive_file::create_private_directory_tree(parent)?;
    }
    let canon_parent = std::fs::canonicalize(parent)?;
    if !canon_parent.starts_with(&canon_root) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "file drain path escapes configured root",
        ));
    }
    let file_name = joined.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "file drain path has no filename",
        )
    })?;
    Ok(canon_parent.join(file_name))
}

fn resolve_absolute_non_symlink(candidate: &Path) -> std::io::Result<PathBuf> {
    let parent = candidate.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "file drain path has no parent",
        )
    })?;
    ensure_no_symlink_prefix(parent)?;
    if !parent.as_os_str().is_empty() && !parent.exists() {
        crate::sensitive_file::create_private_directory_tree(parent)?;
    }
    let canon_parent = std::fs::canonicalize(parent)?;
    let file_name = candidate.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "file drain path has no filename",
        )
    })?;
    Ok(canon_parent.join(file_name))
}

fn resolve_confined_file_drain_path(
    raw: &str,
    file_drain_root: Option<&FileDrainRoot>,
) -> std::io::Result<PathBuf> {
    let candidate = Path::new(raw);
    if candidate
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "file drain path cannot contain parent traversal",
        ));
    }
    let target = match file_drain_root {
        Some(FileDrainRoot::Confined(root)) => resolve_confined_under_root(candidate, root)?,
        Some(FileDrainRoot::RelativeBase(base)) => {
            if candidate.is_absolute() {
                resolve_absolute_non_symlink(candidate)?
            } else {
                resolve_confined_under_root(candidate, base)?
            }
        }
        None => {
            if !candidate.is_absolute() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "file drain path must be absolute when no drain root is configured",
                ));
            }
            resolve_absolute_non_symlink(candidate)?
        }
    };
    ensure_no_symlink_prefix(&target)?;
    Ok(target)
}

fn write_file_drain_sync(
    raw: &str,
    line: &str,
    file_drain_root: Option<&FileDrainRoot>,
    max_file_bytes: u64,
) -> std::io::Result<()> {
    use std::io::Write as _;

    let target = resolve_confined_file_drain_path(raw, file_drain_root)?;
    let path_lock = file_drain_lock_for(&target);
    let _guard = path_lock.lock().unwrap_or_else(|e| e.into_inner());
    ensure_no_symlink_prefix(&target)?;

    let mut record = Vec::with_capacity(line.len() + 1);
    record.extend_from_slice(line.as_bytes());
    record.push(b'\n');

    if let Ok(meta) = std::fs::symlink_metadata(&target) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "file drain target is not a regular non-symlink file",
            ));
        }
        if meta.len() > 0 && meta.len().saturating_add(record.len() as u64) > max_file_bytes {
            let mut backup_os = target.as_os_str().to_os_string();
            backup_os.push(".1");
            let backup = PathBuf::from(backup_os);
            ensure_no_symlink_prefix(&backup)?;
            let _ = crate::sensitive_file::remove_protected_file(&backup);
            std::fs::rename(&target, &backup)?;
        }
    }

    let mut file = crate::sensitive_file::open_protected_file_for_append(&target)?.into_file();
    file.write_all(&record)?;
    file.flush()?;
    Ok(())
}

async fn send_syslog_drain(
    drain: &LogDrainConfig,
    line: &str,
    policy: &EgressPolicy,
    syslog_sockets: &SyslogSocketPool,
) -> Result<(), LogDrainError> {
    let Some((host, port)) = parse_host_port(drain.endpoint.trim()) else {
        return Err(failure(drain, LogDrainFailure::Configuration));
    };
    let addrs = policy
        .resolve_socket_addrs(&host, port)
        .await
        .map_err(|err| match err {
            EgressPolicyError::DnsResolutionFailed(_) => failure(drain, LogDrainFailure::Io),
            _ => failure(drain, LogDrainFailure::Configuration),
        })?;
    let target = addrs[0];
    let message = format!(
        "<14>1 {} modelwarden mw-proxy - - {}",
        Utc::now().to_rfc3339(),
        line
    );
    syslog_sockets
        .send_to_addr(target, message.as_bytes())
        .await
        .map_err(|_| failure(drain, LogDrainFailure::Io))?;
    Ok(())
}

pub fn drain_failure_event(errors: &[LogDrainError]) -> Option<Value> {
    if errors.is_empty() {
        return None;
    }
    Some(
        json!({"event":"log_drain.failures", "level":"error", "module":"log_drains", "count":errors.len(),
        "errors":errors.iter().map(ToString::to_string).collect::<Vec<_>>()}),
    )
}

/// Direct ErrorStore insertion avoids recursively sending a drain failure to that drain.
pub fn report_drain_failures(
    store: &std::sync::Mutex<crate::observability::ErrorStore>,
    errors: &[LogDrainError],
    source: &str,
) {
    use crate::observability::{ErrorCategory, ErrorReport, ErrorSeverity};
    if errors.is_empty() {
        return;
    }
    let mut store = store.lock().unwrap_or_else(|error| error.into_inner());
    for error in errors {
        store.push(ErrorReport::new(
            if error.classification()=="configuration" {ErrorCategory::ConfigError} else {ErrorCategory::InternalError},
            ErrorSeverity::Error, error.to_string(), String::new())
            .with_fingerprint(format!("log_drain:{source}:{}:{}",error.name().unwrap_or("unknown"),error.classification()))
            .with_metadata(json!({"component":"log_drains","source":source,"drain":error.name(),"classification":error.classification(),"terminal":true})));
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LogDrainFailure {
    #[error("HTTP client could not be prepared")]
    Client,
    #[error("invalid destination or HTTP headers")]
    Configuration,
    #[error("HTTP transport failed")]
    Transport,
    #[error("HTTP response {0}")]
    HttpStatus(u16),
    #[error("I/O failed")]
    Io,
    #[error("payload serialization failed")]
    Serialize,
    #[error("delivery task failed")]
    Task,
}

pub enum LogDrainError {
    // Retained for source compatibility. Diagnostics never expose the raw legacy detail.
    Io(String),
    Http(String),
    Serialize(String),
    PayloadTooLarge {
        name: String,
        bytes: usize,
        max: usize,
    },
    Timeout(String),
    Delivery {
        name: String,
        failure: LogDrainFailure,
    },
}

impl LogDrainError {
    pub fn name(&self) -> Option<&str> {
        match self {
            Self::PayloadTooLarge { name, .. }
            | Self::Delivery { name, .. }
            | Self::Timeout(name) => Some(name),
            _ => None,
        }
    }
    pub fn classification(&self) -> &'static str {
        match self {
            Self::Io(_)
            | Self::Delivery {
                failure: LogDrainFailure::Io,
                ..
            } => "io",
            Self::Http(_)
            | Self::Delivery {
                failure: LogDrainFailure::Transport,
                ..
            } => "http_transport",
            Self::Serialize(_)
            | Self::Delivery {
                failure: LogDrainFailure::Serialize,
                ..
            } => "serialization",
            Self::PayloadTooLarge { .. } => "payload_too_large",
            Self::Timeout(_) => "timeout",
            Self::Delivery {
                failure: LogDrainFailure::Client,
                ..
            } => "client_configuration",
            Self::Delivery {
                failure: LogDrainFailure::Configuration,
                ..
            } => "configuration",
            Self::Delivery {
                failure: LogDrainFailure::HttpStatus(_),
                ..
            } => "http_status",
            Self::Delivery {
                failure: LogDrainFailure::Task,
                ..
            } => "task",
        }
    }
}
impl fmt::Display for LogDrainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(_) => f.write_str("Log drain I/O failed"),
            Self::Http(_) => f.write_str("Log drain HTTP transport failed"),
            Self::Serialize(_) => f.write_str("Log drain serialization failed"),
            Self::PayloadTooLarge { name, bytes, max } => {
                write!(f, "drain {name} payload too large: {bytes} > {max}")
            }
            Self::Timeout(name) => write!(f, "drain {name} timed out"),
            Self::Delivery { name, failure } => write!(f, "drain {name}: {failure}"),
        }
    }
}
impl fmt::Debug for LogDrainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
impl std::error::Error for LogDrainError {}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{
        net::UdpSocket as StdUdpSocket,
        sync::{Arc, Mutex},
        time::{SystemTime, UNIX_EPOCH},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::{Duration, Instant},
    };

    /// A drain file inside an owner-only private test directory (matching the
    /// protected-file requirement of `LogDrainKind::File`).
    struct TempFile {
        _dir: tempfile::TempDir,
        path: PathBuf,
    }

    impl std::ops::Deref for TempFile {
        type Target = PathBuf;

        fn deref(&self) -> &PathBuf {
            &self.path
        }
    }

    impl AsRef<std::path::Path> for TempFile {
        fn as_ref(&self) -> &std::path::Path {
            &self.path
        }
    }

    fn temp_path(name: &str) -> TempFile {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = dir
            .path()
            .join(format!("mw-log-drain-{name}-{nanos}.jsonl"));
        TempFile { _dir: dir, path }
    }

    fn drain(kind: LogDrainKind) -> LogDrainConfig {
        LogDrainConfig {
            credential_refs: Default::default(),
            enabled: true,
            name: "test".into(),
            kind,
            path: String::new(),
            endpoint: String::new(),
            headers: Default::default(),
            timeout_ms: 2_000,
            max_payload_bytes: 262_144,
            include_terminal_identity: false,
        }
    }

    #[tokio::test]
    async fn file_drain_appends_jsonl() {
        let path = temp_path("file");
        let mut cfg = drain(LogDrainKind::File);
        cfg.path = path.to_string_lossy().to_string();
        let dispatcher = LogDrainDispatcher::new(vec![cfg]);

        let errors = dispatcher.dispatch(json!({"message": "file-ok"})).await;

        assert!(errors.is_empty(), "{errors:?}");
        let written = tokio::fs::read_to_string(path).await.unwrap();
        assert!(written.contains("file-ok"));
    }

    #[tokio::test]
    async fn file_drain_concurrent_writes_remain_jsonl() {
        let path = temp_path("file-concurrent");
        let mut cfg = drain(LogDrainKind::File);
        cfg.path = path.to_string_lossy().to_string();
        let dispatcher = LogDrainDispatcher::new(vec![cfg]);

        let mut tasks = Vec::new();
        for index in 0..25 {
            let dispatcher = dispatcher.clone();
            tasks.push(tokio::spawn(async move {
                dispatcher.dispatch(json!({"index": index})).await
            }));
        }

        for task in tasks {
            assert!(task.await.unwrap().is_empty());
        }

        let content = tokio::fs::read_to_string(path).await.unwrap();
        let lines: Vec<_> = content.trim().lines().collect();
        assert_eq!(lines.len(), 25);
        for line in lines {
            let parsed: serde_json::Value = serde_json::from_str(line).unwrap();
            assert!(parsed["index"].is_number());
        }
    }

    #[tokio::test]
    async fn http_drain_posts_json() {
        let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_for_task = seen.clone();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0_u8; 4096];
            let len = stream.read(&mut buf).await.unwrap();
            seen_for_task
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf[..len]).to_string());
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });
        let mut cfg = drain(LogDrainKind::Http);
        cfg.endpoint = format!("http://{addr}/drain");
        let dispatcher = LogDrainDispatcher::new(vec![cfg])
            .with_egress_policy(EgressPolicy::loopback_for_test());

        let errors = dispatcher.dispatch(json!({"message": "http-ok"})).await;

        assert!(errors.is_empty(), "{errors:?}");
        assert!(seen.lock().unwrap()[0].contains("http-ok"));
    }

    #[tokio::test]
    async fn slow_drains_fan_out_in_parallel() {
        async fn slow_http_endpoint() -> String {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let (_stream, _) = listener.accept().await.unwrap();
                tokio::time::sleep(Duration::from_secs(2)).await;
            });
            format!("http://{addr}/drain")
        }

        let first = slow_http_endpoint().await;
        let second = slow_http_endpoint().await;
        let mut first_drain = drain(LogDrainKind::Http);
        first_drain.name = "slow-one".into();
        first_drain.endpoint = first;
        first_drain.timeout_ms = 300;
        let mut second_drain = drain(LogDrainKind::Http);
        second_drain.name = "slow-two".into();
        second_drain.endpoint = second;
        second_drain.timeout_ms = 300;
        let dispatcher = LogDrainDispatcher::new(vec![first_drain, second_drain])
            .with_egress_policy(EgressPolicy::loopback_for_test());

        let started = Instant::now();
        let errors = dispatcher.dispatch(json!({"message": "slow"})).await;
        let elapsed = started.elapsed();

        assert_eq!(errors.len(), 2);
        assert!(
            elapsed < Duration::from_millis(525),
            "fanout should not sum per-drain timeouts; elapsed={elapsed:?}"
        );
    }

    #[tokio::test]
    async fn syslog_drain_sends_udp_datagram() {
        let socket = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let addr = socket.local_addr().unwrap();
        let mut cfg = drain(LogDrainKind::Syslog);
        cfg.endpoint = addr.to_string();
        let dispatcher = LogDrainDispatcher::new(vec![cfg])
            .with_egress_policy(EgressPolicy::loopback_for_test());

        let errors = dispatcher.dispatch(json!({"message": "syslog-ok"})).await;

        assert!(errors.is_empty(), "{errors:?}");
        let received = tokio::time::timeout(Duration::from_secs(2), async move {
            loop {
                let mut buf = [0_u8; 2048];
                match socket.recv_from(&mut buf) {
                    Ok((len, _)) => {
                        break String::from_utf8_lossy(&buf[..len]).to_string();
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Err(error) => panic!("udp receive failed: {error}"),
                }
            }
        })
        .await
        .unwrap();
        assert!(received.contains("syslog-ok"));
    }

    /// The serialized audit row shape S1b produces: `client_identity` is a
    /// top-level key appended after `call_id`.
    fn audit_row_with_identity() -> Value {
        json!({
            "session_id": "0f4e9a7c-1d2b-4c3a-9e8f-7a6b3f9c2a1b",
            "provider": "hook:claude-code",
            "final_action": "allow",
            "tool_args_redacted": "echo mw-u04-marker",
            "call_id": "toolu_01",
            "client_identity": {
                "client": "claude-code",
                "cwd": "/var/tmp/mw-u04/alpha",
                "cwd_source": "reported",
                "agent_type": "plugin:Explore",
                "host": "laptop-b",
                "source": "hook"
            }
        })
    }

    fn without_identity(mut row: Value) -> Value {
        row.as_object_mut().unwrap().shift_remove("client_identity");
        row
    }

    /// Accept one HTTP request and return its JSON body.
    async fn capture_http_body(listener: TcpListener) -> Value {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut received = Vec::new();
        let mut buf = [0_u8; 4096];
        loop {
            let len = stream.read(&mut buf).await.unwrap();
            assert!(len > 0, "connection closed before the body arrived");
            received.extend_from_slice(&buf[..len]);
            let text = String::from_utf8_lossy(&received).to_string();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        if name.eq_ignore_ascii_case("content-length") {
                            value.trim().parse::<usize>().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap();
                if body.len() >= length {
                    stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await
                        .unwrap();
                    return serde_json::from_str(&body[..length]).unwrap();
                }
            }
        }
    }

    async fn capture_syslog_line(socket: StdUdpSocket) -> Value {
        let datagram = tokio::time::timeout(Duration::from_secs(2), async move {
            loop {
                let mut buf = [0_u8; 8192];
                match socket.recv_from(&mut buf) {
                    Ok((len, _)) => break String::from_utf8_lossy(&buf[..len]).to_string(),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Err(error) => panic!("udp receive failed: {error}"),
                }
            }
        })
        .await
        .unwrap();
        let json_start = datagram.find('{').unwrap();
        serde_json::from_str(&datagram[json_start..]).unwrap()
    }

    #[tokio::test]
    async fn drain_without_the_option_never_receives_client_identity() {
        // Every drain kind, with the option left at its default.
        let file_path = temp_path("identity-default");
        let mut file = drain(LogDrainKind::File);
        file.name = "file-default".into();
        file.path = file_path.to_string_lossy().to_string();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut http = drain(LogDrainKind::Http);
        http.name = "http-default".into();
        http.endpoint = format!("http://{}/drain", listener.local_addr().unwrap());
        let socket = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let mut syslog = drain(LogDrainKind::Syslog);
        syslog.name = "syslog-default".into();
        syslog.endpoint = socket.local_addr().unwrap().to_string();
        let dispatcher = LogDrainDispatcher::new(vec![file, http, syslog])
            .with_egress_policy(EgressPolicy::loopback_for_test());

        let http_body = tokio::spawn(capture_http_body(listener));
        let errors = dispatcher.dispatch(audit_row_with_identity()).await;
        assert!(errors.is_empty(), "{errors:?}");

        let expected = without_identity(audit_row_with_identity());
        let file_line = tokio::fs::read_to_string(&file_path).await.unwrap();
        let received = [
            (
                "file",
                serde_json::from_str::<Value>(file_line.trim()).unwrap(),
            ),
            ("http", http_body.await.unwrap()),
            ("syslog", capture_syslog_line(socket).await),
        ];
        for (kind, row) in received {
            assert_eq!(row, expected, "{kind} drain");
            let text = row.to_string();
            for marker in [
                "client_identity",
                "laptop-b",
                "mw-u04/alpha",
                "plugin:Explore",
            ] {
                assert!(
                    !text.contains(marker),
                    "{kind} drain received {marker}: {text}"
                );
            }
        }
    }

    #[tokio::test]
    async fn drain_with_the_option_receives_client_identity() {
        // Two file drains and an HTTP drain in one dispatch: the option is per
        // drain, and one drain's choice never changes another's copy.
        let off_path = temp_path("identity-off");
        let mut off = drain(LogDrainKind::File);
        off.name = "identity-off".into();
        off.path = off_path.to_string_lossy().to_string();
        let on_path = temp_path("identity-on");
        let mut on = drain(LogDrainKind::File);
        on.name = "identity-on".into();
        on.path = on_path.to_string_lossy().to_string();
        on.include_terminal_identity = true;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut http_on = drain(LogDrainKind::Http);
        http_on.name = "identity-on-http".into();
        http_on.endpoint = format!("http://{}/drain", listener.local_addr().unwrap());
        http_on.include_terminal_identity = true;
        let dispatcher = LogDrainDispatcher::new(vec![on, off, http_on])
            .with_egress_policy(EgressPolicy::loopback_for_test());

        let http_body = tokio::spawn(capture_http_body(listener));
        let errors = dispatcher.dispatch(audit_row_with_identity()).await;
        assert!(errors.is_empty(), "{errors:?}");

        let read = |path: PathBuf| async move {
            let line = tokio::fs::read_to_string(path).await.unwrap();
            assert_eq!(line.lines().count(), 1);
            serde_json::from_str::<Value>(line.trim()).unwrap()
        };
        assert_eq!(read(on_path.to_path_buf()).await, audit_row_with_identity());
        assert_eq!(http_body.await.unwrap(), audit_row_with_identity());
        assert_eq!(
            read(off_path.to_path_buf()).await,
            without_identity(audit_row_with_identity())
        );

        // A row without an identity reaches an opted-in drain unchanged.
        let path = temp_path("identity-on-plain");
        let mut opted_in = drain(LogDrainKind::File);
        opted_in.path = path.to_string_lossy().to_string();
        opted_in.include_terminal_identity = true;
        let plain = without_identity(audit_row_with_identity());
        let errors = LogDrainDispatcher::new(vec![opted_in])
            .dispatch(plain.clone())
            .await;
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(read(path.to_path_buf()).await, plain);
    }

    #[tokio::test]
    async fn oversized_payload_is_rejected_without_sending() {
        let path = temp_path("oversized");
        let mut cfg = drain(LogDrainKind::File);
        cfg.name = "tiny".into();
        cfg.path = path.to_string_lossy().to_string();
        cfg.max_payload_bytes = 1;
        let dispatcher = LogDrainDispatcher::new(vec![cfg]);

        let errors = dispatcher.dispatch(json!({"message": "too-large"})).await;

        assert_eq!(errors.len(), 1);
        assert!(matches!(errors[0], LogDrainError::PayloadTooLarge { .. }));
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn ipv6_syslog_drain_sends_udp_datagram() {
        let Ok(socket) = StdUdpSocket::bind("[::1]:0") else {
            return; // IPv6 loopback disabled on host
        };
        socket.set_nonblocking(true).unwrap();
        let addr = socket.local_addr().unwrap();
        let mut cfg = drain(LogDrainKind::Syslog);
        cfg.endpoint = addr.to_string();
        let dispatcher = LogDrainDispatcher::new(vec![cfg])
            .with_egress_policy(EgressPolicy::loopback_for_test());

        let errors = dispatcher
            .dispatch(json!({"message": "syslog-v6-ok"}))
            .await;
        assert!(errors.is_empty(), "{errors:?}");
        let received = tokio::time::timeout(Duration::from_secs(2), async move {
            loop {
                let mut buf = [0_u8; 2048];
                match socket.recv_from(&mut buf) {
                    Ok((len, _)) => break String::from_utf8_lossy(&buf[..len]).to_string(),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Err(error) => panic!("udp receive failed: {error}"),
                }
            }
        })
        .await
        .unwrap();
        assert!(received.contains("syslog-v6-ok"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn file_drain_rejects_symlinks_traversal_and_enforces_mode_0600_and_rotation() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let secret_target = dir.path().join("victim.txt");
        std::fs::write(&secret_target, b"victim-original\n").unwrap();
        let symlink_path = dir.path().join("evil-link.jsonl");
        std::os::unix::fs::symlink(&secret_target, &symlink_path).unwrap();

        let mut sym_cfg = drain(LogDrainKind::File);
        sym_cfg.path = symlink_path.to_string_lossy().to_string();
        let errs = LogDrainDispatcher::new(vec![sym_cfg])
            .with_file_drain_root(dir.path())
            .dispatch(json!({"msg": "overwrite"}))
            .await;
        assert_eq!(errs.len(), 1);
        assert_eq!(
            std::fs::read_to_string(&secret_target).unwrap(),
            "victim-original\n"
        );

        let mut escape_cfg = drain(LogDrainKind::File);
        escape_cfg.path = "../outside.jsonl".into();
        let errs = LogDrainDispatcher::new(vec![escape_cfg])
            .with_file_drain_root(dir.path())
            .dispatch(json!({"msg": "escape"}))
            .await;
        assert_eq!(errs.len(), 1);

        let rot_path = dir.path().join("rotated.jsonl");
        let mut rot_cfg = drain(LogDrainKind::File);
        rot_cfg.path = rot_path.to_string_lossy().to_string();
        let dispatcher = LogDrainDispatcher::new(vec![rot_cfg])
            .with_file_drain_root(dir.path())
            .with_max_file_bytes(1024);
        for idx in 0..20 {
            let errs = dispatcher
                .dispatch(json!({"idx": idx, "pad": "x".repeat(80)}))
                .await;
            assert!(errs.is_empty(), "{errs:?}");
        }
        let mode = std::fs::symlink_metadata(&rot_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let backup = dir.path().join("rotated.jsonl.1");
        assert!(backup.exists(), "size rotation must roll overflow to .1");
    }

    #[tokio::test]
    async fn concurrent_file_drain_rotation_never_drops_or_corrupts_records() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let mut rot_cfg = drain(LogDrainKind::File);
        rot_cfg.path = "concurrent-rot.jsonl".into();
        let dispatcher = Arc::new(
            LogDrainDispatcher::new(vec![rot_cfg])
                .with_relative_drain_base(dir.path())
                .with_max_file_bytes(1024),
        );
        let total = 48usize;
        let mut set = tokio::task::JoinSet::new();
        for idx in 0..total {
            let d = dispatcher.clone();
            set.spawn(async move { d.dispatch(json!({"idx": idx, "pad": "y".repeat(90)})).await });
        }
        while let Some(res) = set.join_next().await {
            let errs = res.unwrap();
            assert!(errs.is_empty(), "concurrent rotation errors: {errs:?}");
        }
        let active = dir.path().join("concurrent-rot.jsonl");
        let backup = dir.path().join("concurrent-rot.jsonl.1");
        assert!(active.exists());
        assert!(backup.exists());
        for path in [&active, &backup] {
            let content = std::fs::read_to_string(path).unwrap();
            for line in content.lines() {
                let parsed: Value = serde_json::from_str(line).expect("complete JSONL line");
                assert!(parsed["idx"].is_u64());
            }
        }
    }

    #[tokio::test]
    async fn relative_drain_base_confines_relative_drains_and_blocks_symlinks() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let log_folder = dir.path().join("logs");
        let mut cfg = crate::config::ModelWardenConfig::default_valid();
        cfg.logging.folder = log_folder.to_string_lossy().into_owned();
        let mut rel = drain(LogDrainKind::File);
        rel.path = "sub/relative-events.jsonl".into();
        cfg.logging.drains = vec![rel];
        crate::config::validate_config(&cfg).unwrap();

        let prepared = crate::logging_runtime::PreparedLogging::prepare_sync(&cfg);
        let errs = prepared.drains.dispatch(json!({"ok": true})).await;
        assert!(errs.is_empty(), "{errs:?}");
        let expected = log_folder.join("sub/relative-events.jsonl");
        assert!(expected.exists());
    }

    #[tokio::test]
    async fn syslog_drain_rejects_metadata_link_local_and_private_targets() {
        for forbidden in [
            "169.254.169.254:514",
            "[::169.254.169.254]:514",
            "168.63.129.16:514",
            "[::168.63.129.16]:514",
            "[fe80::1]:514",
            "10.0.0.1:514",
            "[::10.0.0.1]:514",
            "192.168.1.50:514",
            "metadata.google.internal:514",
            "0.0.0.0:514",
        ] {
            let mut cfg = drain(LogDrainKind::Syslog);
            cfg.name = "ssrf-syslog".into();
            cfg.endpoint = forbidden.into();
            let dispatcher = LogDrainDispatcher::new(vec![cfg]);
            let errors = dispatcher.dispatch(json!({"event": "ssrf-check"})).await;
            assert_eq!(errors.len(), 1, "expected {forbidden} blocked");
            assert!(
                matches!(
                    errors[0],
                    LogDrainError::Delivery {
                        failure: LogDrainFailure::Configuration,
                        ..
                    }
                ),
                "expected Configuration failure for {forbidden}, got {:?}",
                errors[0]
            );
        }
    }

    #[tokio::test]
    async fn confined_root_rejects_outside_absolute_path_before_creating_directories() {
        let root_dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let outside_dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let uncreated_subdir = outside_dir.path().join("must-not-be-created");
        let target = uncreated_subdir.join("escape.jsonl");
        let mut cfg = drain(LogDrainKind::File);
        cfg.path = target.to_string_lossy().into_owned();
        let errs = LogDrainDispatcher::new(vec![cfg])
            .with_file_drain_root(root_dir.path())
            .dispatch(json!({"msg": "blocked"}))
            .await;
        assert_eq!(errs.len(), 1);
        assert!(
            !uncreated_subdir.exists(),
            "must not create dirs outside confined root"
        );
    }

    #[tokio::test]
    async fn http_drain_always_requires_https_without_explicit_plaintext_opt_in() {
        let mut cfg = drain(LogDrainKind::Http);
        cfg.endpoint = "http://93.184.216.34/drain".into();
        let errors = LogDrainDispatcher::new(vec![cfg])
            .with_egress_policy(EgressPolicy::strict_public())
            .dispatch(json!({"event": "plaintext-check"}))
            .await;
        assert_eq!(errors.len(), 1);
        assert!(matches!(
            errors[0],
            LogDrainError::Delivery {
                failure: LogDrainFailure::Configuration,
                ..
            }
        ));
    }
}
