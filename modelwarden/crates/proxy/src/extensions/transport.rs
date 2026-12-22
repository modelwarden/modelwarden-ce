//! Out-of-process JSON-RPC 2.0 transports for server-side extensions.
//!
//! Supported transports:
//! - `stdio`: spawned with stripped environment (ZERO `MW_*`, provider keys,
//!   dynamic-linker/runtime hijack vars, or ambient secret env vars inherited;
//!   only minimal `PATH`/`HOME` + vetted `env_allowlist` + explicit `env_refs`),
//!   process-group (`setpgid`/`killpg` on Unix) or kill-on-drop teardown,
//!   bounded concurrency semaphores, persistent `pooled` or `per_call` worker
//!   modes, early-exit `BrokenPipe` read-first recovery, bounded redacted
//!   `stderr` + exit-code diagnostics, newline-delimited JSON-RPC 2.0, bounded
//!   stdout line read (`<= max_payload_bytes`), and per-call timeout.
//! - `unix`: validated (`lstat` non-symlink, `S_ISSOCK`, owner UID check) Unix
//!   domain socket newline-delimited JSON-RPC 2.0 with early-exit `BrokenPipe`
//!   recovery (on `#[cfg(unix)]`; cleanly rejected on non-Unix platforms).
//! - `http`: `reqwest` with `redirect::Policy::none()`, `.no_proxy()`,
//!   `.connect_timeout(...)`, NO `Client::new()` fallback, cloud-IMDS SSRF +
//!   cleartext-secret guards, cached `headers_refs` marked `set_sensitive(true)`
//!   with safe trailing-newline trimming, URL-stripped error sanitization,
//!   bounded streaming response body (`<= max_payload_bytes`), and per-call
//!   timeout.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::process::Stdio;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime};

pub use mw_core::config::is_forbidden_child_env_var;
use mw_core::config::{
    DEFAULT_HOOK_MAX_CONCURRENCY, DEFAULT_POOL_MAX_REQUESTS, ExtensionPoint, ExtensionTransport,
    ExtensionsConfig, StdioWorkerMode, is_blocked_imds_hostname, is_blocked_imds_ip,
    is_runtime_hijack_or_mw_env_var, validate_extension_http_url,
};
use mw_core::credentials::{SecretReference, SecretValue, resolve_secret_reference};
use mw_core::provider_credentials::without_one_line_break;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Semaphore;
use uuid::Uuid;

/// Hard global concurrency cap across all out-of-process extension invocations
/// so parallel tool calls × 64 hooks cannot fork-bomb or exhaust FDs.
pub const DEFAULT_GLOBAL_EXTENSION_CONCURRENCY: usize = 32;
/// Maximum bytes stored from a child process's `stderr` for redacted diagnostics.
const MAX_STDERR_CAPTURE_BYTES: usize = 2048;
/// Maximum bytes drained from `stderr` to avoid blocking a noisy child.
const MAX_STDERR_DRAIN_BYTES: usize = 64 * 1024;
/// Maximum length of sanitized diagnostic error strings.
const MAX_DIAGNOSTIC_TEXT_BYTES: usize = 512;
/// Maximum idle time for cached file/env secret reads before re-validating.
const SECRET_CACHE_TTL: Duration = Duration::from_secs(5);
/// Maximum entries kept in the secret reference cache.
const MAX_SECRET_CACHE_ENTRIES: usize = 256;

/// Structured transport error (never embeds resolved secret values or raw URLs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    PayloadTooLarge { limit: usize },
    Timeout { timeout_ms: u64 },
    UnsupportedPlatform(&'static str),
    CredentialUnavailable,
    BlockedTarget(String),
    SpawnFailed(String),
    Io(String),
    HttpStatus(u16),
    InvalidResponse(String),
    RpcError { code: i64, message: String },
}

impl TransportError {
    /// Short, model-safe category string that never exposes URLs, file paths,
    /// stderr text, or internal transport details.
    pub fn safe_public_category(&self) -> &'static str {
        match self {
            Self::PayloadTooLarge { .. } => "payload_too_large",
            Self::Timeout { .. } => "timeout",
            Self::UnsupportedPlatform(_) => "unsupported_platform",
            Self::CredentialUnavailable => "credential_unavailable",
            Self::BlockedTarget(_) => "blocked_target",
            Self::SpawnFailed(_) => "spawn_failed",
            Self::Io(_) => "transport_io_error",
            Self::HttpStatus(_) => "http_error",
            Self::InvalidResponse(_) => "invalid_response",
            Self::RpcError { .. } => "rpc_error",
        }
    }
}

impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PayloadTooLarge { limit } => {
                write!(f, "extension payload exceeded max_payload_bytes ({limit})")
            }
            Self::Timeout { timeout_ms } => {
                write!(f, "extension call timed out after {timeout_ms}ms")
            }
            Self::UnsupportedPlatform(msg) => f.write_str(msg),
            Self::CredentialUnavailable => {
                f.write_str("extension secret reference could not be resolved")
            }
            Self::BlockedTarget(msg) => write!(f, "extension target blocked: {msg}"),
            Self::SpawnFailed(msg) => write!(f, "failed to spawn stdio extension: {msg}"),
            Self::Io(msg) => write!(f, "extension transport I/O error: {msg}"),
            Self::HttpStatus(code) => write!(f, "HTTP extension returned status {code}"),
            Self::InvalidResponse(msg) => write!(f, "invalid JSON-RPC response: {msg}"),
            Self::RpcError { code, message } => {
                write!(f, "extension JSON-RPC error ({code}): {message}")
            }
        }
    }
}

impl std::error::Error for TransportError {}

fn sanitize_diagnostic(raw: &str) -> String {
    let redacted = mw_core::redaction::redact_text(raw);
    let mut out = String::with_capacity(redacted.len().min(MAX_DIAGNOSTIC_TEXT_BYTES));
    let mut prev_space = false;
    for ch in redacted.chars() {
        let mapped = if ch.is_control() { ' ' } else { ch };
        if mapped == ' ' {
            if prev_space || out.is_empty() {
                continue;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
        if out.len() + mapped.len_utf8() > MAX_DIAGNOSTIC_TEXT_BYTES {
            break;
        }
        out.push(mapped);
    }
    out.trim().to_string()
}

fn sanitize_reqwest_error(err: &reqwest::Error) -> String {
    // Strip the URL (and any userinfo/query-string credentials) from reqwest::Error
    // before converting to text and redacting.
    let mut parts = Vec::new();
    if err.is_timeout() {
        parts.push("timeout");
    } else if err.is_connect() {
        parts.push("connection_failed");
    } else if err.is_redirect() {
        parts.push("redirect_blocked");
    } else if err.is_body() || err.is_decode() {
        parts.push("body_io_error");
    } else {
        parts.push("request_failed");
    }
    if let Some(status) = err.status() {
        return format!("{} (HTTP {})", parts.join(","), status.as_u16());
    }
    let stripped = err.source_message_without_url();
    if stripped.is_empty() {
        parts.join(",")
    } else {
        format!("{}: {}", parts.join(","), sanitize_diagnostic(&stripped))
    }
}

trait ReqwestErrorSanitizeExt {
    fn source_message_without_url(&self) -> String;
}

impl ReqwestErrorSanitizeExt for reqwest::Error {
    fn source_message_without_url(&self) -> String {
        use std::error::Error as StdError;
        let mut cursor = self.source();
        let mut out = Vec::new();
        let mut depth = 0;
        while let Some(src) = cursor {
            let msg = src.to_string();
            if !msg.trim().is_empty() {
                out.push(msg);
            }
            cursor = src.source();
            depth += 1;
            if depth >= 3 {
                break;
            }
        }
        out.join(": ")
    }
}

/// Construct the minimal sanitized environment map for a `stdio` child process.
///
/// Only `PATH` and `HOME` (plus `USERPROFILE`/`SYSTEMROOT`/`COMSPEC` on Windows)
/// and explicitly allowlisted non-sensitive variables are passed through.
pub fn build_sanitized_child_env(env_allowlist: &[String]) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for base_key in ["PATH", "HOME"] {
        if let Ok(val) = std::env::var(base_key) {
            env.insert(base_key.to_string(), val);
        }
    }
    #[cfg(windows)]
    for win_key in ["USERPROFILE", "SYSTEMROOT", "COMSPEC"] {
        if let Ok(val) = std::env::var(win_key) {
            env.insert(win_key.to_string(), val);
        }
    }
    for requested in env_allowlist {
        let key = requested.trim();
        if key.is_empty() || is_forbidden_child_env_var(key) {
            continue;
        }
        if let Ok(val) = std::env::var(key) {
            env.insert(key.to_string(), val);
        }
    }
    env
}

/// Internal marker attached to `std::io::Error` returned by
/// [`ExtensionDnsResolver`] / [`ValidatingDnsResolver`] so `invoke_http` maps
/// DNS-layer SSRF blocks to [`TransportError::BlockedTarget`].
const BLOCKED_TARGET_ERROR_MARKER: &str = "mw_extension_blocked_target:";

/// Validate a set of resolved socket addresses for an extension HTTP host.
///
/// Fails closed if `host` is a cloud metadata hostname, if `addrs` is empty,
/// or if ANY resolved address satisfies [`is_blocked_imds_ip`] (covering
/// `169.254.0.0/16`, `168.63.129.16`, `fe80::/10`, `fd00:ec2::254`,
/// IPv4-mapped, IPv4-compatible `::169.254.169.254`, NAT64 `64:ff9b::/96`,
/// and RFC 8215 `64:ff9b:1::/48`).
pub fn validate_resolved_extension_addrs(
    host: &str,
    addrs: Vec<std::net::SocketAddr>,
) -> Result<Vec<std::net::SocketAddr>, std::io::Error> {
    if is_blocked_imds_hostname(host) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{BLOCKED_TARGET_ERROR_MARKER} cloud metadata hostname is blocked"),
        ));
    }
    if addrs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "DNS resolution returned no addresses",
        ));
    }
    for addr in &addrs {
        if is_blocked_imds_ip(addr.ip()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "{BLOCKED_TARGET_ERROR_MARKER} DNS resolved to a blocked link-local or cloud metadata IP"
                ),
            ));
        }
    }
    Ok(addrs)
}

/// Custom `reqwest::dns::Resolve` installed directly on the extension HTTP
/// client so DNS resolution happens ONCE atomically inside `reqwest`, fails
/// closed on lookup errors, rejects every cloud-metadata/link-local/NAT64 IP,
/// and pins the exact validated `SocketAddr` list for the TCP connection
/// (eliminating DNS-rebinding TOCTOU).
#[derive(Clone, Default)]
pub struct ExtensionDnsResolver;

impl reqwest::dns::Resolve for ExtensionDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            if is_blocked_imds_hostname(&host) {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("{BLOCKED_TARGET_ERROR_MARKER} cloud metadata hostname is blocked"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let stripped = host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(&host);
            let resolved: Vec<std::net::SocketAddr> = if let Ok(ip) =
                stripped.parse::<std::net::IpAddr>()
            {
                vec![std::net::SocketAddr::new(ip, 0)]
            } else {
                tokio::net::lookup_host((stripped, 0))
                    .await
                    .map_err(|e| {
                        Box::new(std::io::Error::new(
                            e.kind(),
                            format!("DNS resolution failed: {e}"),
                        )) as Box<dyn std::error::Error + Send + Sync>
                    })?
                    .collect()
            };
            let validated = validate_resolved_extension_addrs(&host, resolved)
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            Ok(Box::new(validated.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Wrapper that enforces [`validate_resolved_extension_addrs`] over any custom
/// `reqwest::dns::Resolve` backend (used for deterministic DNS-rebinding /
/// NAT64 / DNS-failure tests).
pub struct ValidatingDnsResolver<R> {
    inner: Arc<R>,
}

impl<R> ValidatingDnsResolver<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner: Arc::new(inner),
        }
    }
}

impl<R: reqwest::dns::Resolve + 'static> reqwest::dns::Resolve for ValidatingDnsResolver<R> {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            if is_blocked_imds_hostname(&host) {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("{BLOCKED_TARGET_ERROR_MARKER} cloud metadata hostname is blocked"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let raw = inner.resolve(name).await?;
            let addrs: Vec<std::net::SocketAddr> = raw.collect();
            let validated = validate_resolved_extension_addrs(&host, addrs)
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            Ok(Box::new(validated.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Build the dedicated extension HTTP client with redirects strictly disabled,
/// `.no_proxy()`, a bounded connect timeout, and our fail-closed IMDS-blocking
/// DNS resolver pinned directly into `reqwest`.
///
/// Never falls back to `reqwest::Client::new()` (which would silently re-enable
/// HTTP redirects and proxy env inheritance).
pub fn build_extension_http_client() -> Result<reqwest::Client, TransportError> {
    build_extension_http_client_with_resolver(ExtensionDnsResolver)
}

/// Build an extension HTTP client backed by a custom `reqwest::dns::Resolve`
/// (automatically wrapped with [`ValidatingDnsResolver`] when using custom
/// backends or directly using [`ExtensionDnsResolver`]).
pub fn build_extension_http_client_with_resolver<R>(
    resolver: R,
) -> Result<reqwest::Client, TransportError>
where
    R: reqwest::dns::Resolve + 'static,
{
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .pool_idle_timeout(Duration::from_secs(30))
        .dns_resolver(Arc::new(ValidatingDnsResolver::new(resolver)))
        .build()
        .map_err(|e| {
            TransportError::Io(format!(
                "failed to build extension HTTP client: {}",
                sanitize_reqwest_error(&e)
            ))
        })
}

/// Cached resolved secret with file metadata / TTL validation so HTTP/stdio
/// invocations avoid `spawn_blocking` disk reads on every single RPC while
/// picking up rotations automatically.
#[derive(Clone)]
struct CachedSecret {
    value: SecretValue,
    fetched_at: Instant,
    file_mtime: Option<SystemTime>,
    file_len: Option<u64>,
}

#[derive(Default)]
pub struct SecretRefCache {
    entries: Mutex<HashMap<SecretReference, CachedSecret>>,
}

impl SecretRefCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Resolve `reference` using the cache, safely trimming a single trailing
    /// `\r\n` or `\n` (common in Docker/Kubernetes mounted secret files).
    pub async fn resolve_trimmed(
        &self,
        reference: &SecretReference,
    ) -> Result<String, TransportError> {
        let cached = {
            let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            guard.get(reference).cloned()
        };
        if let Some(entry) = cached {
            let still_fresh = match reference {
                SecretReference::Environment { .. } => {
                    entry.fetched_at.elapsed() < SECRET_CACHE_TTL
                }
                SecretReference::File { path } => {
                    if entry.fetched_at.elapsed() < SECRET_CACHE_TTL {
                        true
                    } else if let Ok(meta) = tokio::fs::metadata(path).await {
                        meta.modified().ok() == entry.file_mtime
                            && Some(meta.len()) == entry.file_len
                    } else {
                        false
                    }
                }
            };
            if still_fresh {
                return Ok(without_one_line_break(entry.value.expose()).to_string());
            }
        }

        let resolved = resolve_secret_reference(reference)
            .await
            .map_err(|_| TransportError::CredentialUnavailable)?;
        let (file_mtime, file_len) = match reference {
            SecretReference::File { path } => match tokio::fs::metadata(path).await {
                Ok(meta) => (meta.modified().ok(), Some(meta.len())),
                Err(_) => (None, None),
            },
            SecretReference::Environment { .. } => (None, None),
        };
        let trimmed = without_one_line_break(resolved.expose()).to_string();
        {
            let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            if guard.len() >= MAX_SECRET_CACHE_ENTRIES
                && !guard.contains_key(reference)
                && let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, v)| v.fetched_at)
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
            guard.insert(
                reference.clone(),
                CachedSecret {
                    value: resolved,
                    fetched_at: Instant::now(),
                    file_mtime,
                    file_len,
                },
            );
        }
        Ok(trimmed)
    }

    pub fn clear(&self) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }
}

/// Process-group guard ensuring timed-out, cancelled, or recycled `stdio`
/// extension workers terminate their entire process group (including grandchild
/// subshells) on drop.
struct ProcessGroupGuard {
    child: Child,
    #[cfg(unix)]
    pgid: Option<i32>,
    #[cfg(windows)]
    _job: Option<WindowsJobGuard>,
}

impl ProcessGroupGuard {
    fn new(child: Child) -> Self {
        #[cfg(unix)]
        let pgid = child.id().and_then(|pid| i32::try_from(pid).ok());
        #[cfg(windows)]
        let job = WindowsJobGuard::assign(&child);
        Self {
            child,
            #[cfg(unix)]
            pgid,
            #[cfg(windows)]
            _job: job,
        }
    }

    fn kill_group_now(&mut self) {
        #[cfg(unix)]
        if let Some(pgid) = self.pgid
            && pgid > 1
        {
            // SAFETY: `pgid` was created as a dedicated process group via
            // `Command::process_group(0)` for this child process.
            unsafe {
                let _ = libc::killpg(pgid, libc::SIGKILL);
            }
        }
        let _ = self.child.start_kill();
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        // If child has not already exited cleanly, kill the entire process group
        // so grandchild processes are never orphaned.
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            self.kill_group_now();
        }
    }
}

#[cfg(windows)]
struct WindowsJobGuard(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
unsafe impl Send for WindowsJobGuard {}
#[cfg(windows)]
unsafe impl Sync for WindowsJobGuard {}

#[cfg(windows)]
impl WindowsJobGuard {
    fn assign(child: &Child) -> Option<Self> {
        use std::ptr;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        };
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
        };
        let pid = child.id()?;
        unsafe {
            let job = CreateJobObjectW(ptr::null(), ptr::null());
            if job.is_null() {
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) == 0
            {
                CloseHandle(job);
                return None;
            }
            let proc_handle = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
            if proc_handle.is_null() {
                CloseHandle(job);
                return None;
            }
            let assigned = AssignProcessToJobObject(job, proc_handle) != 0;
            CloseHandle(proc_handle);
            if !assigned {
                CloseHandle(job);
                return None;
            }
            Some(Self(job))
        }
    }
}

#[cfg(windows)]
impl Drop for WindowsJobGuard {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

/// Snapshot of runtime diagnostics for one extension hook (exposed by
/// `GET /admin/api/v1/extensions/status`).
#[derive(Debug, Clone, Default, Serialize)]
pub struct HookRuntimeMetricsSnapshot {
    pub invocations: u64,
    pub errors: u64,
    pub timeouts: u64,
    pub last_latency_ms: Option<u64>,
    pub last_error: Option<String>,
    pub last_invoked_at: Option<String>,
    pub active_pooled_workers: usize,
}

#[derive(Default)]
struct HookRuntimeMetrics {
    invocations: u64,
    errors: u64,
    timeouts: u64,
    last_latency_ms: Option<u64>,
    last_error: Option<String>,
    last_invoked_at: Option<String>,
}

struct PooledWorker {
    guard: ProcessGroupGuard,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    stderr_tail: Arc<Mutex<Vec<u8>>>,
    requests_served: u64,
    max_requests: u64,
}

impl PooledWorker {
    fn is_alive(&mut self) -> bool {
        matches!(self.guard.child.try_wait(), Ok(None)) && self.requests_served < self.max_requests
    }

    fn stderr_snippet(&self) -> String {
        let bytes = self
            .stderr_tail
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        sanitize_diagnostic(&String::from_utf8_lossy(&bytes))
    }
}

struct HookWorkerPool {
    config_fingerprint: String,
    fingerprint: String,
    generation: u64,
    idle: VecDeque<PooledWorker>,
}

#[derive(Default)]
struct StdioPoolRegistry {
    generation: u64,
    /// `Some(...)` once reconciled with an `ExtensionsConfig`; prevents an
    /// in-flight call from resurrecting a `HookWorkerPool` for a removed,
    /// disabled, or edited hook after hot-reload.
    active_fingerprints: Option<HashMap<String, String>>,
    pools: HashMap<String, HookWorkerPool>,
}

/// Shared concurrency, HTTP, secret-cache, pooled-worker, and runtime-metrics
/// coordinator owned by `ExtensionRunner`.
pub struct ExtensionTransportRuntime {
    http_client: Result<reqwest::Client, String>,
    global_semaphore: Arc<Semaphore>,
    per_hook_semaphores: Mutex<HashMap<String, (usize, Arc<Semaphore>)>>,
    secret_cache: SecretRefCache,
    stdio_pools: Mutex<StdioPoolRegistry>,
    metrics: Mutex<HashMap<String, HookRuntimeMetrics>>,
}

impl Default for ExtensionTransportRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl ExtensionTransportRuntime {
    pub fn new() -> Self {
        let http_client = build_extension_http_client().map_err(|e| e.to_string());
        Self::from_http_client_result(http_client)
    }

    /// Construct a runtime backed by an explicit `reqwest::Client` (used by
    /// tests verifying custom `reqwest::dns::Resolve` IMDS/rebinding guards).
    pub fn with_http_client(http_client: reqwest::Client) -> Self {
        Self::from_http_client_result(Ok(http_client))
    }

    fn from_http_client_result(http_client: Result<reqwest::Client, String>) -> Self {
        Self {
            http_client,
            global_semaphore: Arc::new(Semaphore::new(DEFAULT_GLOBAL_EXTENSION_CONCURRENCY)),
            per_hook_semaphores: Mutex::new(HashMap::new()),
            secret_cache: SecretRefCache::new(),
            stdio_pools: Mutex::new(StdioPoolRegistry::default()),
            metrics: Mutex::new(HashMap::new()),
        }
    }

    fn hook_semaphore(&self, hook_key: &str, max_concurrency: usize) -> Arc<Semaphore> {
        let cap = max_concurrency.max(1);
        let mut guard = self
            .per_hook_semaphores
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some((existing_cap, sem)) = guard.get(hook_key)
            && *existing_cap == cap
        {
            return Arc::clone(sem);
        }
        let sem = Arc::new(Semaphore::new(cap));
        guard.insert(hook_key.to_string(), (cap, Arc::clone(&sem)));
        sem
    }

    /// Evict idle pooled workers and stale semaphores for hooks that were
    /// removed, disabled, or whose transport configuration changed on reload,
    /// and advance `generation` so in-flight workers spawned under an older
    /// configuration or secret snapshot are dropped on completion rather than
    /// resurrected into `stdio_pools`.
    pub fn reconcile_config(&self, config: &ExtensionsConfig) {
        let active_fingerprints: HashMap<String, String> = if config.enabled {
            config
                .hooks
                .iter()
                .filter(|h| h.enabled)
                .map(|h| (h.normalized_name(), stdio_pool_fingerprint(&h.transport)))
                .collect()
        } else {
            HashMap::new()
        };
        {
            let mut reg = self.stdio_pools.lock().unwrap_or_else(|e| e.into_inner());
            reg.generation = reg.generation.saturating_add(1);
            let current_gen = reg.generation;
            reg.pools.retain(|key, pool| {
                pool.generation == current_gen
                    && active_fingerprints
                        .get(key)
                        .is_some_and(|fp| !fp.is_empty() && *fp == pool.config_fingerprint)
            });
            reg.active_fingerprints = Some(active_fingerprints.clone());
        }
        {
            let mut sems = self
                .per_hook_semaphores
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            sems.retain(|key, _| active_fingerprints.contains_key(key));
        }
        self.secret_cache.clear();
    }

    /// Return runtime diagnostics snapshot for `hook_name`.
    pub fn hook_metrics(&self, hook_name: &str) -> HookRuntimeMetricsSnapshot {
        let key = hook_name.trim().to_ascii_lowercase();
        let active_pooled_workers = self
            .stdio_pools
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pools
            .get(&key)
            .map(|p| p.idle.len())
            .unwrap_or(0);
        let guard = self.metrics.lock().unwrap_or_else(|e| e.into_inner());
        match guard.get(&key) {
            Some(m) => HookRuntimeMetricsSnapshot {
                invocations: m.invocations,
                errors: m.errors,
                timeouts: m.timeouts,
                last_latency_ms: m.last_latency_ms,
                last_error: m.last_error.clone(),
                last_invoked_at: m.last_invoked_at.clone(),
                active_pooled_workers,
            },
            None => HookRuntimeMetricsSnapshot {
                active_pooled_workers,
                ..Default::default()
            },
        }
    }

    fn record_outcome(
        &self,
        hook_key: &str,
        latency_ms: u64,
        result: &Result<Value, TransportError>,
    ) {
        if hook_key.is_empty() {
            return;
        }
        let mut guard = self.metrics.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.entry(hook_key.to_string()).or_default();
        entry.invocations = entry.invocations.saturating_add(1);
        entry.last_latency_ms = Some(latency_ms);
        entry.last_invoked_at = Some(chrono::Utc::now().to_rfc3339());
        match result {
            Ok(_) => {
                entry.last_error = None;
            }
            Err(err) => {
                entry.errors = entry.errors.saturating_add(1);
                if matches!(err, TransportError::Timeout { .. }) {
                    entry.timeouts = entry.timeouts.saturating_add(1);
                }
                entry.last_error = Some(sanitize_diagnostic(&err.to_string()));
            }
        }
    }

    /// Invoke one out-of-process extension RPC through bounded per-hook & global
    /// semaphores, pooled/per-call stdio workers, validated Unix sockets, or
    /// hardened HTTP.
    pub async fn invoke_method(
        &self,
        hook_name: &str,
        transport: &ExtensionTransport,
        method: &str,
        params: Value,
        timeout_ms: u64,
        max_payload_bytes: usize,
    ) -> Result<Value, TransportError> {
        let hook_key = hook_name.trim().to_ascii_lowercase();
        let started = Instant::now();
        let res = self
            .invoke_method_inner(
                &hook_key,
                transport,
                method,
                params,
                timeout_ms,
                max_payload_bytes,
            )
            .await;
        self.record_outcome(&hook_key, started.elapsed().as_millis() as u64, &res);
        res
    }

    async fn invoke_method_inner(
        &self,
        hook_key: &str,
        transport: &ExtensionTransport,
        method: &str,
        params: Value,
        timeout_ms: u64,
        max_payload_bytes: usize,
    ) -> Result<Value, TransportError> {
        let id = Uuid::new_v4().to_string();
        let request = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let serialized = serde_json::to_vec(&request)
            .map_err(|e| TransportError::InvalidResponse(e.to_string()))?;
        if serialized.len() > max_payload_bytes {
            return Err(TransportError::PayloadTooLarge {
                limit: max_payload_bytes,
            });
        }

        let timeout = Duration::from_millis(timeout_ms);
        let hook_sem = if hook_key.is_empty() {
            None
        } else {
            Some(self.hook_semaphore(hook_key, transport.effective_max_concurrency()))
        };
        let global_sem = Arc::clone(&self.global_semaphore);

        tokio::time::timeout(timeout, async move {
            let _hook_permit =
                if let Some(sem) = &hook_sem {
                    Some(sem.acquire().await.map_err(|_| {
                        TransportError::Io("hook concurrency limiter closed".into())
                    })?)
                } else {
                    None
                };
            let _global_permit = global_sem
                .acquire()
                .await
                .map_err(|_| TransportError::Io("global concurrency limiter closed".into()))?;

            match transport {
                ExtensionTransport::Stdio {
                    command,
                    args,
                    env_allowlist,
                    env_refs,
                    worker_mode,
                    max_concurrency: _,
                    max_requests,
                } => {
                    let env = match self
                        .build_child_env_with_refs(env_allowlist, env_refs)
                        .await
                    {
                        Ok(env) => env,
                        Err(err) => {
                            if !hook_key.is_empty() {
                                self.stdio_pools
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .pools
                                    .remove(hook_key);
                            }
                            return Err(err);
                        }
                    };
                    match worker_mode {
                        StdioWorkerMode::PerCall => {
                            let raw_response = invoke_stdio_per_call(
                                command,
                                args,
                                &env,
                                &serialized,
                                max_payload_bytes,
                            )
                            .await?;
                            parse_json_rpc_response(&raw_response, &id)
                        }
                        StdioWorkerMode::Pooled if !hook_key.is_empty() => {
                            let config_fp = stdio_pool_fingerprint(transport);
                            let limit = max_requests.unwrap_or(DEFAULT_POOL_MAX_REQUESTS).max(1);
                            self.invoke_stdio_pooled(
                                hook_key,
                                &config_fp,
                                command,
                                args,
                                &env,
                                &serialized,
                                &id,
                                max_payload_bytes,
                                limit,
                            )
                            .await
                        }
                        StdioWorkerMode::Pooled => {
                            let raw_response = invoke_stdio_per_call(
                                command,
                                args,
                                &env,
                                &serialized,
                                max_payload_bytes,
                            )
                            .await?;
                            parse_json_rpc_response(&raw_response, &id)
                        }
                    }
                }
                ExtensionTransport::Unix { path } => {
                    let raw_response = invoke_unix(path, &serialized, max_payload_bytes).await?;
                    parse_json_rpc_response(&raw_response, &id)
                }
                ExtensionTransport::Http { url, headers_refs } => {
                    let client = self
                        .http_client
                        .as_ref()
                        .map_err(|msg| TransportError::Io(msg.clone()))?;
                    let raw_response = invoke_http(
                        client,
                        &self.secret_cache,
                        url,
                        headers_refs,
                        &serialized,
                        max_payload_bytes,
                    )
                    .await?;
                    parse_json_rpc_response(&raw_response, &id)
                }
            }
        })
        .await
        .map_err(|_| TransportError::Timeout { timeout_ms })?
    }

    async fn build_child_env_with_refs(
        &self,
        env_allowlist: &[String],
        env_refs: &BTreeMap<String, SecretReference>,
    ) -> Result<BTreeMap<String, String>, TransportError> {
        let mut env = build_sanitized_child_env(env_allowlist);
        for (name, secret_ref) in env_refs {
            let trimmed = name.trim();
            let upper = trimmed.to_ascii_uppercase();
            if trimmed.is_empty()
                || is_runtime_hijack_or_mw_env_var(trimmed)
                || matches!(
                    upper.as_str(),
                    "PATH" | "HOME" | "USERPROFILE" | "SYSTEMROOT" | "COMSPEC"
                )
            {
                return Err(TransportError::CredentialUnavailable);
            }
            let val = self.secret_cache.resolve_trimmed(secret_ref).await?;
            if val.contains('\0') {
                return Err(TransportError::CredentialUnavailable);
            }
            env.insert(trimmed.to_string(), val);
        }
        Ok(env)
    }

    #[allow(clippy::too_many_arguments)]
    async fn invoke_stdio_pooled(
        &self,
        hook_key: &str,
        config_fingerprint: &str,
        command: &str,
        args: &[String],
        env: &BTreeMap<String, String>,
        request_bytes: &[u8],
        expected_id: &str,
        max_payload_bytes: usize,
        max_requests: u64,
    ) -> Result<Value, TransportError> {
        let (start_gen, fingerprint, existing) = {
            let mut reg = self.stdio_pools.lock().unwrap_or_else(|e| e.into_inner());
            let generation = reg.generation;
            let fingerprint = stdio_pool_runtime_fingerprint(config_fingerprint, env, generation);
            let worker = match reg.pools.get_mut(hook_key) {
                Some(pool)
                    if pool.generation == generation
                        && pool.config_fingerprint == config_fingerprint
                        && pool.fingerprint == fingerprint =>
                {
                    let mut chosen = None;
                    while let Some(mut worker) = pool.idle.pop_front() {
                        if worker.is_alive() {
                            chosen = Some(worker);
                            break;
                        }
                    }
                    chosen
                }
                Some(_) => {
                    // Secret rotated or generation changed: drop old pooled workers immediately.
                    reg.pools.remove(hook_key);
                    None
                }
                None => None,
            };
            (generation, fingerprint, worker)
        };

        let mut worker = match existing {
            Some(w) => w,
            None => spawn_pooled_worker(command, args, env, max_requests)?,
        };

        let (stdin, stdout) = (&mut worker.stdin, &mut worker.stdout);
        let write_fut = async move {
            stdin.write_all(request_bytes).await?;
            stdin.write_all(b"\n").await?;
            stdin.flush().await?;
            Ok::<(), std::io::Error>(())
        };
        let read_fut = read_bounded_line_from_buf(stdout, max_payload_bytes);
        let (write_res, read_res) = tokio::join!(write_fut, read_fut);
        let line = match (write_res, read_res) {
            (Ok(()), Ok(line)) if !line.is_empty() => line,
            (Err(werr), Ok(line))
                if werr.kind() == std::io::ErrorKind::BrokenPipe && !line.is_empty() =>
            {
                // Worker exited early after emitting a response; parse & return
                // without recycling (drop guard cleans up process group).
                return parse_json_rpc_response(&line, expected_id);
            }
            (Err(werr), _) => {
                let diag = format_stdio_failure(&werr.to_string(), None, &worker.stderr_snippet());
                return Err(TransportError::Io(diag));
            }
            (Ok(()), Err(rerr)) => {
                let stderr = worker.stderr_snippet();
                if stderr.is_empty() {
                    return Err(rerr);
                }
                return Err(TransportError::Io(format!("{rerr}; stderr: {stderr}")));
            }
            (Ok(()), Ok(_empty)) => {
                let exit = worker
                    .guard
                    .child
                    .try_wait()
                    .ok()
                    .flatten()
                    .and_then(|s| s.code());
                let diag = format_stdio_failure(
                    "pooled worker closed stdout before responding",
                    exit,
                    &worker.stderr_snippet(),
                );
                return Err(TransportError::InvalidResponse(diag));
            }
        };

        // Parse & validate the JSON-RPC frame BEFORE deciding whether the
        // worker is clean enough to recycle. Any invalid JSON, wrong/missing
        // `id`, non-object `result`, or `RpcError` drops/kills the worker
        // immediately so a desynced worker can NEVER poison subsequent calls.
        let parsed = parse_json_rpc_response(&line, expected_id)?;

        // Also refuse recycling if the worker already wrote extra unconsumed
        // trailing bytes into stdout's BufReader buffer (e.g. stray debug line
        // or second unsolicited frame that would desync the next caller).
        let stdout_clean = worker.stdout.buffer().is_empty();

        worker.requests_served = worker.requests_served.saturating_add(1);
        if stdout_clean && worker.is_alive() {
            let mut reg = self.stdio_pools.lock().unwrap_or_else(|e| e.into_inner());
            let still_current = reg.generation == start_gen
                && reg.active_fingerprints.as_ref().is_none_or(|active| {
                    active
                        .get(hook_key)
                        .is_some_and(|fp| !fp.is_empty() && fp == config_fingerprint)
                });
            if still_current {
                let pool =
                    reg.pools
                        .entry(hook_key.to_string())
                        .or_insert_with(|| HookWorkerPool {
                            config_fingerprint: config_fingerprint.to_string(),
                            fingerprint: fingerprint.clone(),
                            generation: start_gen,
                            idle: VecDeque::new(),
                        });
                if pool.generation == start_gen
                    && pool.config_fingerprint == config_fingerprint
                    && pool.fingerprint == fingerprint
                    && pool.idle.len() < DEFAULT_HOOK_MAX_CONCURRENCY.max(16)
                {
                    pool.idle.push_back(worker);
                }
            }
        }
        Ok(parsed)
    }
}

fn stdio_pool_fingerprint(transport: &ExtensionTransport) -> String {
    match transport {
        ExtensionTransport::Stdio {
            command,
            args,
            env_allowlist,
            env_refs,
            worker_mode: StdioWorkerMode::Pooled,
            max_concurrency,
            max_requests,
        } => serde_json::to_string(&(
            command,
            args,
            env_allowlist,
            env_refs,
            max_concurrency,
            max_requests,
        ))
        .unwrap_or_default(),
        _ => String::new(),
    }
}

fn stdio_pool_runtime_fingerprint(
    config_fingerprint: &str,
    resolved_env: &BTreeMap<String, String>,
    generation: u64,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(config_fingerprint.as_bytes());
    hasher.update(b"\0gen:");
    hasher.update(generation.to_le_bytes());
    for (key, value) in resolved_env {
        hasher.update(b"\0");
        hasher.update((key.len() as u64).to_le_bytes());
        hasher.update(key.as_bytes());
        hasher.update(b"=");
        hasher.update((value.len() as u64).to_le_bytes());
        hasher.update(value.as_bytes());
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn spawn_stdio_command(
    command: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
) -> Result<Command, TransportError> {
    if command.trim().is_empty() {
        return Err(TransportError::SpawnFailed("empty command".into()));
    }
    let mut cmd = Command::new(command);
    cmd.args(args)
        .env_clear()
        .envs(env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    Ok(cmd)
}

fn spawn_pooled_worker(
    command: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
    max_requests: u64,
) -> Result<PooledWorker, TransportError> {
    let mut cmd = spawn_stdio_command(command, args, env)?;
    let mut child = cmd
        .spawn()
        .map_err(|e| TransportError::SpawnFailed(sanitize_diagnostic(&e.to_string())))?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| TransportError::Io("child stdin unavailable".into()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| TransportError::Io("child stdout unavailable".into()))?;
    let stderr = child.stderr.take();
    let stderr_tail = Arc::new(Mutex::new(Vec::new()));
    if let Some(mut stderr) = stderr {
        let tail = Arc::clone(&stderr_tail);
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok(n) = stderr.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                let mut guard = tail.lock().unwrap_or_else(|e| e.into_inner());
                guard.extend_from_slice(&buf[..n]);
                if guard.len() > MAX_STDERR_CAPTURE_BYTES {
                    let excess = guard.len() - MAX_STDERR_CAPTURE_BYTES;
                    guard.drain(..excess);
                }
            }
        });
    }
    Ok(PooledWorker {
        guard: ProcessGroupGuard::new(child),
        stdin,
        stdout: BufReader::new(stdout),
        stderr_tail,
        requests_served: 0,
        max_requests,
    })
}

static STANDALONE_TRANSPORT_RUNTIME: LazyLock<ExtensionTransportRuntime> =
    LazyLock::new(ExtensionTransportRuntime::new);

/// Invoke one out-of-process extension hook with JSON-RPC 2.0 framing, strict
/// payload bounds, and per-call deadline.
pub async fn invoke_json_rpc(
    transport: &ExtensionTransport,
    point: ExtensionPoint,
    params: Value,
    timeout_ms: u64,
    max_payload_bytes: usize,
    _http_client: &reqwest::Client,
) -> Result<Value, TransportError> {
    STANDALONE_TRANSPORT_RUNTIME
        .invoke_method(
            "",
            transport,
            point.rpc_method(),
            params,
            timeout_ms,
            max_payload_bytes,
        )
        .await
}

/// Invoke one out-of-process extension RPC with an explicit JSON-RPC method
/// name (e.g. `mw.extension.approval_snapshot.v1`).
pub async fn invoke_json_rpc_method(
    transport: &ExtensionTransport,
    method: &str,
    params: Value,
    timeout_ms: u64,
    max_payload_bytes: usize,
    _http_client: &reqwest::Client,
) -> Result<Value, TransportError> {
    STANDALONE_TRANSPORT_RUNTIME
        .invoke_method("", transport, method, params, timeout_ms, max_payload_bytes)
        .await
}

async fn drain_bounded_stderr(stderr: Option<tokio::process::ChildStderr>) -> String {
    let Some(mut stderr) = stderr else {
        return String::new();
    };
    let mut captured = Vec::new();
    let mut drained = 0usize;
    let mut chunk = [0u8; 512];
    while drained < MAX_STDERR_DRAIN_BYTES {
        match stderr.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                drained = drained.saturating_add(n);
                if captured.len() < MAX_STDERR_CAPTURE_BYTES {
                    let remaining = MAX_STDERR_CAPTURE_BYTES - captured.len();
                    captured.extend_from_slice(&chunk[..n.min(remaining)]);
                }
            }
        }
    }
    sanitize_diagnostic(&String::from_utf8_lossy(&captured))
}

fn format_stdio_failure(base: &str, exit_code: Option<i32>, stderr: &str) -> String {
    let mut msg = sanitize_diagnostic(base);
    if let Some(code) = exit_code {
        msg.push_str(&format!(" (exit={code})"));
    }
    if !stderr.is_empty() {
        msg.push_str(&format!("; stderr: {stderr}"));
    }
    msg
}

async fn invoke_stdio_per_call(
    command: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
    request_bytes: &[u8],
    max_payload_bytes: usize,
) -> Result<Vec<u8>, TransportError> {
    let mut cmd = spawn_stdio_command(command, args, env)?;
    let mut child = cmd
        .spawn()
        .map_err(|e| TransportError::SpawnFailed(sanitize_diagnostic(&e.to_string())))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| TransportError::Io("child stdin unavailable".into()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| TransportError::Io("child stdout unavailable".into()))?;
    let stderr = child.stderr.take();
    let mut guard = ProcessGroupGuard::new(child);

    // Drive stdin write+shutdown, bounded stdout read, and bounded stderr capture
    // concurrently so payloads exceeding OS pipe buffer capacity (>64 KiB) never
    // deadlock AND early-exit `BrokenPipe` never discards a valid response line!
    let write_fut = async move {
        stdin.write_all(request_bytes).await?;
        stdin.write_all(b"\n").await?;
        stdin.flush().await?;
        let _ = stdin.shutdown().await;
        drop(stdin);
        Ok::<(), std::io::Error>(())
    };
    let read_fut = read_bounded_line(stdout, max_payload_bytes);
    let stderr_fut = drain_bounded_stderr(stderr);
    let (write_res, read_res, stderr_text) = tokio::join!(write_fut, read_fut, stderr_fut);

    let exit_status = tokio::time::timeout(Duration::from_millis(50), guard.child.wait())
        .await
        .ok()
        .and_then(Result::ok);
    let exit_code = exit_status.and_then(|s| s.code());

    match (write_res, read_res) {
        (Ok(()), Ok(line)) if !line.is_empty() => Ok(line),
        (Err(werr), Ok(line))
            if werr.kind() == std::io::ErrorKind::BrokenPipe && !line.is_empty() =>
        {
            // Hook inspected prefix, emitted a valid response (e.g. Deny/Block),
            // and exited early before consuming all stdin bytes. Accept it!
            Ok(line)
        }
        (Err(werr), _) => Err(TransportError::Io(format_stdio_failure(
            &werr.to_string(),
            exit_code,
            &stderr_text,
        ))),
        (Ok(()), Err(rerr)) => {
            if stderr_text.is_empty() && exit_code.is_none() {
                Err(rerr)
            } else {
                Err(TransportError::Io(format_stdio_failure(
                    &rerr.to_string(),
                    exit_code,
                    &stderr_text,
                )))
            }
        }
        (Ok(()), Ok(_empty)) => Err(TransportError::InvalidResponse(format_stdio_failure(
            "empty response from stdio extension",
            exit_code,
            &stderr_text,
        ))),
    }
}

#[cfg(unix)]
fn validate_unix_socket_path(path: &std::path::Path) -> Result<(), TransportError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        TransportError::Io(format!(
            "unix socket unavailable: {}",
            sanitize_diagnostic(&e.to_string())
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(TransportError::BlockedTarget(
            "unix socket path must not be a symlink".into(),
        ));
    }
    if !meta.file_type().is_socket() {
        return Err(TransportError::BlockedTarget(
            "unix transport path is not a domain socket".into(),
        ));
    }
    // SAFETY: `geteuid()` is a standard POSIX read-only syscall.
    let euid = unsafe { libc::geteuid() };
    let owner_uid = meta.uid();
    if owner_uid != euid && owner_uid != 0 {
        return Err(TransportError::BlockedTarget(
            "unix domain socket is owned by a different user".into(),
        ));
    }
    Ok(())
}

#[cfg(unix)]
async fn invoke_unix(
    path: &std::path::Path,
    request_bytes: &[u8],
    max_payload_bytes: usize,
) -> Result<Vec<u8>, TransportError> {
    validate_unix_socket_path(path)?;
    let stream = tokio::net::UnixStream::connect(path)
        .await
        .map_err(|e| TransportError::Io(sanitize_diagnostic(&e.to_string())))?;
    let (read_half, mut write_half) = stream.into_split();
    let write_fut = async move {
        write_half.write_all(request_bytes).await?;
        write_half.write_all(b"\n").await?;
        write_half.flush().await?;
        let _ = write_half.shutdown().await;
        Ok::<(), std::io::Error>(())
    };
    let read_fut = read_bounded_line(read_half, max_payload_bytes);
    let (write_res, read_res) = tokio::join!(write_fut, read_fut);
    match (write_res, read_res) {
        (Ok(()), res) => res,
        (Err(werr), Ok(line))
            if werr.kind() == std::io::ErrorKind::BrokenPipe && !line.is_empty() =>
        {
            Ok(line)
        }
        (Err(werr), _) => Err(TransportError::Io(sanitize_diagnostic(&werr.to_string()))),
    }
}

#[cfg(not(unix))]
async fn invoke_unix(
    _path: &std::path::Path,
    _request_bytes: &[u8],
    _max_payload_bytes: usize,
) -> Result<Vec<u8>, TransportError> {
    Err(TransportError::UnsupportedPlatform(
        "unix domain socket extension transport is not supported on this platform",
    ))
}

fn extract_blocked_target_from_reqwest(err: &reqwest::Error) -> Option<String> {
    let mut cursor: Option<&(dyn std::error::Error + 'static)> = Some(err);
    let mut depth = 0;
    while let Some(src) = cursor {
        let msg = src.to_string();
        if let Some(idx) = msg.find(BLOCKED_TARGET_ERROR_MARKER) {
            let detail = msg[idx + BLOCKED_TARGET_ERROR_MARKER.len()..].trim();
            return Some(if detail.is_empty() {
                "DNS resolved to a blocked link-local or cloud metadata IP".to_string()
            } else {
                detail.to_string()
            });
        }
        cursor = src.source();
        depth += 1;
        if depth >= 8 {
            break;
        }
    }
    None
}

async fn invoke_http(
    http_client: &reqwest::Client,
    secret_cache: &SecretRefCache,
    url: &str,
    headers_refs: &BTreeMap<String, SecretReference>,
    request_bytes: &[u8],
    max_payload_bytes: usize,
) -> Result<Vec<u8>, TransportError> {
    let mut parsed_url = validate_extension_http_url(url, !headers_refs.is_empty())
        .map_err(TransportError::BlockedTarget)?;
    parsed_url.set_fragment(None);
    let mut builder = http_client
        .post(parsed_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json");
    for (header_name, secret_ref) in headers_refs {
        let secret = secret_cache.resolve_trimmed(secret_ref).await?;
        let name = reqwest::header::HeaderName::from_bytes(header_name.as_bytes())
            .map_err(|_| TransportError::CredentialUnavailable)?;
        let mut value = reqwest::header::HeaderValue::from_str(&secret)
            .map_err(|_| TransportError::CredentialUnavailable)?;
        value.set_sensitive(true);
        builder = builder.header(name, value);
    }

    let mut response = builder
        .body(request_bytes.to_vec())
        .send()
        .await
        .map_err(|e| {
            if let Some(reason) = extract_blocked_target_from_reqwest(&e) {
                TransportError::BlockedTarget(reason)
            } else {
                TransportError::Io(sanitize_reqwest_error(&e))
            }
        })?;

    let status = response.status();
    if !status.is_success() {
        return Err(TransportError::HttpStatus(status.as_u16()));
    }

    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| TransportError::Io(sanitize_reqwest_error(&e)))?
    {
        if body.len().saturating_add(chunk.len()) > max_payload_bytes {
            return Err(TransportError::PayloadTooLarge {
                limit: max_payload_bytes,
            });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Read a single newline-delimited JSON line up to `max_bytes` strictly.
async fn read_bounded_line<R: AsyncRead + Unpin>(
    reader: R,
    max_bytes: usize,
) -> Result<Vec<u8>, TransportError> {
    let mut buf_reader = BufReader::new(reader);
    read_bounded_line_from_buf(&mut buf_reader, max_bytes).await
}

async fn read_bounded_line_from_buf<R: AsyncRead + Unpin>(
    buf_reader: &mut BufReader<R>,
    max_bytes: usize,
) -> Result<Vec<u8>, TransportError> {
    let mut line = Vec::new();
    loop {
        let available = buf_reader
            .fill_buf()
            .await
            .map_err(|e| TransportError::Io(sanitize_diagnostic(&e.to_string())))?;
        if available.is_empty() {
            break;
        }
        if let Some(newline_idx) = available.iter().position(|&b| b == b'\n') {
            if line.len().saturating_add(newline_idx) > max_payload_bytes_with_cr(max_bytes) {
                return Err(TransportError::PayloadTooLarge { limit: max_bytes });
            }
            line.extend_from_slice(&available[..newline_idx]);
            buf_reader.consume(newline_idx + 1);
            break;
        }
        if line.len().saturating_add(available.len()) > max_payload_bytes_with_cr(max_bytes) {
            return Err(TransportError::PayloadTooLarge { limit: max_bytes });
        }
        let len = available.len();
        line.extend_from_slice(available);
        buf_reader.consume(len);
    }
    if line.ends_with(b"\r") {
        line.pop();
    }
    if line.len() > max_bytes {
        return Err(TransportError::PayloadTooLarge { limit: max_bytes });
    }
    Ok(line)
}

#[inline]
fn max_payload_bytes_with_cr(max_bytes: usize) -> usize {
    max_bytes.saturating_add(1)
}

/// Strictly parse a JSON-RPC 2.0 response envelope.
///
/// Enforces:
/// - JSON object with `"jsonrpc": "2.0"` and matching string `"id"`.
/// - Non-null `"error"` returns `TransportError::RpcError` (with sanitized message).
/// - `"error": null` is treated as absent when `"result"` is present.
/// - Missing `"result"` returns `TransportError::InvalidResponse` (fail closed!).
pub fn parse_json_rpc_response(raw: &[u8], expected_id: &str) -> Result<Value, TransportError> {
    if raw.is_empty() {
        return Err(TransportError::InvalidResponse(
            "empty response from extension".into(),
        ));
    }
    let parsed: Value = serde_json::from_slice(raw)
        .map_err(|e| TransportError::InvalidResponse(sanitize_diagnostic(&e.to_string())))?;
    let Some(obj) = parsed.as_object() else {
        return Err(TransportError::InvalidResponse(
            "response must be a JSON object".into(),
        ));
    };
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(TransportError::InvalidResponse(
            "missing or invalid jsonrpc version (expected \"2.0\")".into(),
        ));
    }
    if obj.get("id").and_then(Value::as_str) != Some(expected_id) {
        return Err(TransportError::InvalidResponse(
            "missing or mismatched JSON-RPC response id".into(),
        ));
    }
    if let Some(err) = obj.get("error")
        && !err.is_null()
    {
        let code = err.get("code").and_then(Value::as_i64).unwrap_or(-32000);
        let message = err
            .get("message")
            .and_then(Value::as_str)
            .map(sanitize_diagnostic)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "extension error".to_string());
        return Err(TransportError::RpcError { code, message });
    }
    let Some(result) = obj.get("result") else {
        return Err(TransportError::InvalidResponse(
            "missing JSON-RPC result field".into(),
        ));
    };
    Ok(result.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdio_pool_runtime_fingerprint_tracks_env_secret_values_and_generation() {
        let mut env_a = BTreeMap::new();
        env_a.insert("API_TOKEN".to_string(), "secret-v1".to_string());
        let mut env_b = BTreeMap::new();
        env_b.insert("API_TOKEN".to_string(), "secret-v2".to_string());

        let fp_v1 = stdio_pool_runtime_fingerprint("cfg-1", &env_a, 1);
        let fp_v2 = stdio_pool_runtime_fingerprint("cfg-1", &env_b, 1);
        let fp_gen2 = stdio_pool_runtime_fingerprint("cfg-1", &env_a, 2);

        assert_ne!(
            fp_v1, fp_v2,
            "rotated secret value must change pool fingerprint"
        );
        assert_ne!(
            fp_v1, fp_gen2,
            "reload generation must change pool fingerprint"
        );
        assert_eq!(fp_v1, stdio_pool_runtime_fingerprint("cfg-1", &env_a, 1));
    }

    #[tokio::test]
    async fn invoke_http_rejects_public_cleartext_and_url_credentials() {
        let client = build_extension_http_client().expect("http client");
        let cache = SecretRefCache::new();
        let headers = BTreeMap::new();
        for bad in [
            "http://public.example.test/rpc",
            "https://user:pass@public.example.test/rpc",
            "https://public.example.test/rpc?token=secret",
        ] {
            let err = invoke_http(&client, &cache, bad, &headers, b"{}", 1024)
                .await
                .expect_err("must reject insecure extension URL");
            assert!(matches!(err, TransportError::BlockedTarget(_)));
        }
    }
}
