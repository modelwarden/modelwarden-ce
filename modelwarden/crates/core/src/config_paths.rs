use std::{
    env, fmt,
    path::{Component, Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;

/// The platform naming policy used by the runtime path resolver.
///
/// This is intentionally independent of the host that runs the pure resolver
/// tests. That lets the Windows and macOS path contracts be checked without
/// mutating process-global environment variables or requiring those hosts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimePlatform {
    Linux,
    MacOs,
    Windows,
}

impl RuntimePlatform {
    #[cfg(target_os = "windows")]
    pub const fn current() -> Self {
        Self::Windows
    }

    #[cfg(target_os = "macos")]
    pub const fn current() -> Self {
        Self::MacOs
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    pub const fn current() -> Self {
        Self::Linux
    }
}

/// Environment and home-directory inputs for [`resolve_runtime_paths`].
///
/// The fields are snapshots. Callers should construct one at the boundary
/// and pass it through rather than reading environment variables while a path
/// is being used. `current` is the production snapshot; tests can populate
/// this value directly with deterministic paths.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RuntimePathInputs {
    pub home_dir: Option<PathBuf>,
    pub xdg_config_home: Option<PathBuf>,
    pub xdg_data_home: Option<PathBuf>,
    pub xdg_state_home: Option<PathBuf>,
    pub xdg_cache_home: Option<PathBuf>,
    pub xdg_runtime_dir: Option<PathBuf>,
    pub systemd_runtime_dir: Option<PathBuf>,
    pub appdata: Option<PathBuf>,
    pub local_appdata: Option<PathBuf>,
    pub tmpdir: Option<PathBuf>,
}

impl RuntimePathInputs {
    /// Capture the process environment once for a production resolution.
    pub fn current() -> Self {
        Self {
            home_dir: dirs::home_dir(),
            xdg_config_home: env_path("XDG_CONFIG_HOME"),
            xdg_data_home: env_path("XDG_DATA_HOME"),
            xdg_state_home: env_path("XDG_STATE_HOME"),
            xdg_cache_home: env_path("XDG_CACHE_HOME"),
            xdg_runtime_dir: env_path("XDG_RUNTIME_DIR"),
            systemd_runtime_dir: first_systemd_runtime_dir(),
            appdata: env_path("APPDATA"),
            local_appdata: env_path("LOCALAPPDATA"),
            tmpdir: current_tmpdir(),
        }
    }
}

fn env_path(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn first_systemd_runtime_dir() -> Option<PathBuf> {
    let raw = env::var_os("RUNTIME_DIRECTORY").filter(|value| !value.is_empty())?;
    #[cfg(unix)]
    {
        std::env::split_paths(&raw).find(|path| !path.as_os_str().is_empty())
    }
    #[cfg(not(unix))]
    {
        Some(PathBuf::from(raw))
    }
}

fn current_tmpdir() -> Option<PathBuf> {
    if let Some(path) = env_path("TMPDIR") {
        return Some(path);
    }
    #[cfg(target_os = "macos")]
    {
        macos_confstr_tmpdir()
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

#[cfg(target_os = "macos")]
fn macos_confstr_tmpdir() -> Option<PathBuf> {
    let mut buf = vec![0u8; 1024];
    // SAFETY: passing a valid writable stack/vec buffer to Darwin confstr(_CS_DARWIN_USER_TEMP_DIR).
    let needed = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_TEMP_DIR,
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
        )
    };
    if needed == 0 {
        return None;
    }
    if needed > buf.len() {
        buf.resize(needed, 0);
        // SAFETY: resized buffer holds `needed` bytes including trailing NUL.
        let again = unsafe {
            libc::confstr(
                libc::_CS_DARWIN_USER_TEMP_DIR,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
            )
        };
        if again == 0 || again > buf.len() {
            return None;
        }
    }
    let nul_pos = buf.iter().position(|byte| *byte == 0).unwrap_or(buf.len());
    if nul_pos == 0 {
        return None;
    }
    let trimmed = std::ffi::OsStr::from_bytes(&buf[..nul_pos]);
    let candidate = trimmed.to_string_lossy().trim_end_matches('/').to_owned();
    if candidate.is_empty() {
        None
    } else {
        Some(PathBuf::from(candidate))
    }
}

/// The complete set of ModelWarden-owned default locations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimePaths {
    pub platform: RuntimePlatform,
    pub config_dir: PathBuf,
    pub state_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub log_dir: PathBuf,
    /// The private root used by local IPC endpoints and transient sentinel
    /// state. Linux endpoint callers retain their protocol-specific directory
    /// below this root; macOS endpoints use short protocol-prefixed names
    /// directly below this already-private per-user root.
    pub runtime_dir: PathBuf,
    pub sentinel_path: PathBuf,
}

/// The three Unix local-control namespaces. The short macOS prefixes are part
/// of the on-disk contract so the diagnostics, owner, and approvals CLI
/// sockets cannot collide after their per-user runtime directory is shared.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnixIpcKind {
    Diagnostics,
    Owner,
    Approvals,
}

impl UnixIpcKind {
    const fn linux_directory_prefix(self) -> &'static str {
        match self {
            Self::Diagnostics => "modelwarden-diagnostics",
            Self::Owner => "modelwarden-mcp-owner",
            Self::Approvals => "modelwarden-approvals",
        }
    }

    const fn macos_basename_prefix(self) -> &'static str {
        match self {
            Self::Diagnostics => "d",
            Self::Owner => "o",
            Self::Approvals => "a",
        }
    }
}

/// Validated Unix endpoint paths shared by the local diagnostics and owner
/// transports. `id` is deliberately not stored here: callers retain the
/// complete digest in their protocol context and frames.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnixIpcPaths {
    pub runtime_dir: PathBuf,
    pub socket: PathBuf,
    pub receiver_lock: PathBuf,
}

impl RuntimePaths {
    /// Derive the historical endpoint directory spelling. Linux callers that
    /// need byte compatibility may retain this helper; current Unix IPC
    /// constructors use [`Self::unix_ipc_paths`] so macOS can avoid a child
    /// protocol/UID directory.
    pub fn unix_endpoint_dir(&self, prefix: &str, uid: u32) -> PathBuf {
        self.runtime_dir.join(format!("{prefix}-{uid}"))
    }

    /// Derive distinct protocol namespaces for local Unix endpoints.
    ///
    /// Linux keeps the historical `/tmp/modelwarden-*-uid/<digest>.{sock,lock}`
    /// byte layout. macOS keeps endpoints below the validated private
    /// `$TMPDIR/modelwarden` root but removes the redundant protocol and UID
    /// directory components: `d<digest-prefix>` plus its `.lock` is
    /// diagnostics and `o<digest-prefix>` plus its `.lock` is the allocation
    /// owner. The full 64-character digest remains the caller's context/frame
    /// identity.
    pub fn unix_ipc_paths(
        &self,
        kind: UnixIpcKind,
        id: &str,
        uid: u32,
    ) -> Result<UnixIpcPaths, RuntimePathError> {
        let id = validate_unix_ipc_id(id)?;
        let digest_prefix = &id[..32];
        let (runtime_dir, basename) = match self.platform {
            RuntimePlatform::MacOs => (
                self.runtime_dir.clone(),
                format!("{}{}", kind.macos_basename_prefix(), digest_prefix),
            ),
            RuntimePlatform::Linux | RuntimePlatform::Windows => (
                self.unix_endpoint_dir(kind.linux_directory_prefix(), uid),
                digest_prefix.to_owned(),
            ),
        };
        let socket = if self.platform == RuntimePlatform::MacOs {
            runtime_dir.join(&basename)
        } else {
            runtime_dir.join(format!("{basename}.sock"))
        };
        let receiver_lock = runtime_dir.join(format!("{basename}.lock"));
        validate_unix_ipc_path(self.platform, &receiver_lock)?;
        validate_unix_ipc_socket(self.platform, &socket)?;
        Ok(UnixIpcPaths {
            runtime_dir,
            socket,
            receiver_lock,
        })
    }

    /// The data/state location under this platform's naming policy.
    pub fn data_dir(&self) -> &Path {
        &self.state_dir
    }
}

/// Errors returned by the pure runtime path resolver.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RuntimePathError {
    Missing(&'static str),
    NotAbsolute { name: &'static str, path: PathBuf },
    Traversal { name: &'static str, path: PathBuf },
    NonUtf8 { name: &'static str, path: PathBuf },
    UnsafeTempDir(PathBuf),
    InvalidUnixIpcIdentity,
    InvalidUnixIpcPath,
    UnixIpcPathTooLong { bytes: usize },
}

impl fmt::Display for RuntimePathError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(name) => {
                write!(formatter, "required runtime path input {name} is missing")
            }
            Self::NotAbsolute { name, path } => write!(
                formatter,
                "runtime path input {name} is not absolute: {}",
                path.display()
            ),
            Self::Traversal { name, path } => write!(
                formatter,
                "runtime path input {name} contains a traversal component: {}",
                path.display()
            ),
            Self::NonUtf8 { name, path } => write!(
                formatter,
                "runtime path input {name} is not representable in persisted configuration: {}",
                path.display()
            ),
            Self::UnsafeTempDir(path) => write!(
                formatter,
                "macOS TMPDIR is missing or unsafe; refusing global fallback: {}",
                path.display()
            ),
            Self::InvalidUnixIpcIdentity => {
                write!(
                    formatter,
                    "Unix IPC identity is not a lowercase 256-bit digest"
                )
            }
            Self::InvalidUnixIpcPath => write!(formatter, "Unix IPC endpoint path is invalid"),
            Self::UnixIpcPathTooLong { bytes } => write!(
                formatter,
                "Unix IPC endpoint path exceeds the macOS byte limit ({bytes} bytes)"
            ),
        }
    }
}

impl std::error::Error for RuntimePathError {}

fn validate_unix_ipc_id(id: &str) -> Result<&str, RuntimePathError> {
    if id.len() != 64
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(RuntimePathError::InvalidUnixIpcIdentity);
    }
    Ok(id)
}

#[cfg(unix)]
fn endpoint_path_bytes(path: &Path) -> &[u8] {
    path.as_os_str().as_bytes()
}

#[cfg(not(unix))]
fn endpoint_path_bytes(path: &Path) -> Result<&[u8], RuntimePathError> {
    path.to_str()
        .map(str::as_bytes)
        .ok_or(RuntimePathError::InvalidUnixIpcPath)
}

fn validate_unix_ipc_path(platform: RuntimePlatform, path: &Path) -> Result<(), RuntimePathError> {
    #[cfg(unix)]
    let bytes = endpoint_path_bytes(path);
    #[cfg(not(unix))]
    let bytes = endpoint_path_bytes(path)?;
    if bytes.contains(&0) {
        return Err(RuntimePathError::InvalidUnixIpcPath);
    }
    if platform == RuntimePlatform::MacOs && std::str::from_utf8(bytes).is_err() {
        return Err(RuntimePathError::InvalidUnixIpcPath);
    }
    Ok(())
}

fn validate_unix_ipc_socket(
    platform: RuntimePlatform,
    path: &Path,
) -> Result<(), RuntimePathError> {
    validate_unix_ipc_path(platform, path)?;
    #[cfg(unix)]
    let bytes = endpoint_path_bytes(path);
    #[cfg(not(unix))]
    let bytes = endpoint_path_bytes(path)?;
    // sockaddr_un.sun_path is 104 bytes on Darwin and includes the NUL
    // terminator. Reject before bind rather than relying on a platform errno.
    if platform == RuntimePlatform::MacOs && bytes.len() > 103 {
        return Err(RuntimePathError::UnixIpcPathTooLong { bytes: bytes.len() });
    }
    Ok(())
}

fn required_absolute(
    value: Option<&PathBuf>,
    name: &'static str,
) -> Result<PathBuf, RuntimePathError> {
    let path = value.ok_or(RuntimePathError::Missing(name))?;
    validate_input_path(path, name)?;
    if !path.is_absolute() {
        return Err(RuntimePathError::NotAbsolute {
            name,
            path: path.clone(),
        });
    }
    Ok(path.clone())
}

fn validate_input_path(path: &Path, name: &'static str) -> Result<(), RuntimePathError> {
    // These paths eventually populate String configuration fields on some
    // platforms. Reject the input at resolution time rather than allowing a
    // later to_string_lossy conversion to silently change the location.
    let Some(value) = path.to_str() else {
        return Err(RuntimePathError::NonUtf8 {
            name,
            path: path.to_path_buf(),
        });
    };
    // Path::components() normalizes some `.` components. Inspect the textual
    // separators too so a platform-neutral synthetic test cannot smuggle a
    // traversal component through that normalization.
    if value
        .split(['/', '\\'])
        .any(|component| matches!(component, "." | ".."))
        || path
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
    {
        return Err(RuntimePathError::Traversal {
            name,
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

fn validate_optional_input(
    value: Option<&PathBuf>,
    name: &'static str,
) -> Result<(), RuntimePathError> {
    if let Some(path) = value {
        validate_input_path(path, name)?;
    }
    Ok(())
}

fn is_shared_macos_tmpdir(path: &Path) -> bool {
    [
        Path::new("/tmp"),
        Path::new("/var/tmp"),
        Path::new("/private/tmp"),
        Path::new("/private/var/tmp"),
    ]
    .into_iter()
    .any(|root| path == root || path.starts_with(root))
}

fn is_shared_macos_tmpdir_target(path: &Path) -> bool {
    if is_shared_macos_tmpdir(path) {
        return true;
    }
    [
        Path::new("/tmp"),
        Path::new("/var/tmp"),
        Path::new("/private/tmp"),
        Path::new("/private/var/tmp"),
    ]
    .into_iter()
    .filter_map(|root| std::fs::canonicalize(root).ok())
    .any(|root| path == root.as_path() || path.starts_with(&root))
}

fn macos_tmpdir(value: Option<&PathBuf>) -> Result<PathBuf, RuntimePathError> {
    let path = required_absolute(value, "TMPDIR")?;
    // A root directory or a path containing traversal is not a safe base for
    // a private IPC directory. In particular, never turn a missing/unsafe
    // TMPDIR into the global `/tmp` fallback used by older Unix code.
    let unsafe_path =
        path == Path::new("/") || path.as_os_str().is_empty() || is_shared_macos_tmpdir(&path);
    if unsafe_path {
        return Err(RuntimePathError::UnsafeTempDir(path));
    }
    Ok(path)
}

fn canonicalize_macos_tmpdir(value: Option<&PathBuf>) -> Result<PathBuf, RuntimePathError> {
    // Reject known shared roots before resolving aliases, then repeat the
    // check on the canonical target so a private-looking symlink cannot place
    // endpoints in the global temporary namespace.
    let path = macos_tmpdir(value)?;
    let canonical =
        std::fs::canonicalize(&path).map_err(|_| RuntimePathError::UnsafeTempDir(path.clone()))?;
    validate_input_path(&canonical, "TMPDIR")?;
    if is_shared_macos_tmpdir_target(&canonical) {
        return Err(RuntimePathError::UnsafeTempDir(canonical));
    }
    crate::sensitive_file::validate_existing_private_directory(&canonical)
        .map_err(|_| RuntimePathError::UnsafeTempDir(canonical.clone()))?;
    Ok(canonical)
}

struct PersistentPaths {
    config_dir: PathBuf,
    state_dir: PathBuf,
    cache_dir: PathBuf,
    log_dir: PathBuf,
    linux_state_home: Option<PathBuf>,
}

fn is_shared_linux_tmp(path: &Path) -> bool {
    [
        Path::new("/"),
        Path::new("/tmp"),
        Path::new("/var/tmp"),
        Path::new("/dev/shm"),
    ]
    .into_iter()
    .any(|root| {
        if *root == *Path::new("/") {
            *path == *root
        } else {
            *path == *root || path.starts_with(root)
        }
    })
}

fn resolve_persistent_paths(
    platform: RuntimePlatform,
    inputs: &RuntimePathInputs,
) -> Result<PersistentPaths, RuntimePathError> {
    match platform {
        RuntimePlatform::Linux => {
            validate_optional_input(inputs.xdg_config_home.as_ref(), "XDG_CONFIG_HOME")?;
            validate_optional_input(inputs.xdg_data_home.as_ref(), "XDG_DATA_HOME")?;
            validate_optional_input(inputs.xdg_state_home.as_ref(), "XDG_STATE_HOME")?;
            validate_optional_input(inputs.xdg_cache_home.as_ref(), "XDG_CACHE_HOME")?;
            // Match dirs' Linux policy: a relative XDG value is ignored and
            // falls back to HOME rather than changing the established result.
            let needs_home = [
                inputs.xdg_config_home.as_deref(),
                inputs.xdg_data_home.as_deref(),
                inputs.xdg_state_home.as_deref(),
                inputs.xdg_cache_home.as_deref(),
            ]
            .into_iter()
            .any(|value| !value.is_some_and(|path| path.is_absolute()));
            let home = if needs_home {
                validate_optional_input(inputs.home_dir.as_ref(), "HOME")?;
                let path = inputs
                    .home_dir
                    .as_deref()
                    .ok_or(RuntimePathError::Missing("HOME"))?;
                if !path.is_absolute() {
                    return Err(RuntimePathError::NotAbsolute {
                        name: "HOME",
                        path: path.to_path_buf(),
                    });
                }
                Some(path)
            } else {
                None
            };
            let config_base = inputs
                .xdg_config_home
                .as_deref()
                .filter(|path| path.is_absolute())
                .map(Path::to_path_buf)
                .or_else(|| home.map(|path| path.join(".config")))
                .ok_or(RuntimePathError::Missing("HOME"))?;
            let data_base = inputs
                .xdg_data_home
                .as_deref()
                .filter(|path| path.is_absolute())
                .map(Path::to_path_buf)
                .or_else(|| home.map(|path| path.join(".local/share")))
                .ok_or(RuntimePathError::Missing("HOME"))?;
            let state_home = inputs
                .xdg_state_home
                .as_deref()
                .filter(|path| path.is_absolute())
                .map(Path::to_path_buf)
                .or_else(|| home.map(|path| path.join(".local/state")))
                .ok_or(RuntimePathError::Missing("HOME"))?;
            let cache_base = inputs
                .xdg_cache_home
                .as_deref()
                .filter(|path| path.is_absolute())
                .map(Path::to_path_buf)
                .or_else(|| home.map(|path| path.join(".cache")))
                .ok_or(RuntimePathError::Missing("HOME"))?;
            Ok(PersistentPaths {
                config_dir: config_base.join("modelwarden"),
                state_dir: data_base.join("modelwarden"),
                cache_dir: cache_base.join("modelwarden"),
                log_dir: state_home.join("modelwarden/logs"),
                linux_state_home: Some(state_home),
            })
        }
        RuntimePlatform::Windows => {
            validate_optional_input(inputs.appdata.as_ref(), "APPDATA")?;
            validate_optional_input(inputs.local_appdata.as_ref(), "LOCALAPPDATA")?;
            let appdata = required_absolute(inputs.appdata.as_ref(), "APPDATA")?;
            let local_appdata = required_absolute(inputs.local_appdata.as_ref(), "LOCALAPPDATA")?;
            Ok(PersistentPaths {
                config_dir: appdata.join("modelwarden"),
                state_dir: local_appdata.join("ModelWarden"),
                cache_dir: local_appdata.join("ModelWarden/Cache"),
                log_dir: local_appdata.join("ModelWarden/Logs"),
                linux_state_home: None,
            })
        }
        RuntimePlatform::MacOs => {
            validate_optional_input(inputs.home_dir.as_ref(), "HOME")?;
            let home = required_absolute(inputs.home_dir.as_ref(), "HOME")?;
            let application_support = home.join("Library/Application Support/modelwarden");
            Ok(PersistentPaths {
                config_dir: application_support.clone(),
                state_dir: application_support,
                cache_dir: home.join("Library/Caches/modelwarden"),
                log_dir: home.join("Library/Logs/ModelWarden"),
                linux_state_home: None,
            })
        }
    }
}

/// Resolve all default ModelWarden locations from explicit inputs.
///
/// Linux uses XDG config/data/state/cache roots and places transient runtime
/// state (including the kill-switch sentinel) under owner-verified
/// `$RUNTIME_DIRECTORY`, `$XDG_RUNTIME_DIR/modelwarden`, or
/// `$XDG_STATE_HOME/modelwarden/run` — never world-writable `/tmp`. Windows uses
/// roaming `%APPDATA%` only for config and local `%LOCALAPPDATA%\ModelWarden`
/// for all other application state. macOS follows Application Support/Logs and
/// requires a safe private `$TMPDIR` for local IPC.
pub fn resolve_runtime_paths(
    platform: RuntimePlatform,
    inputs: &RuntimePathInputs,
) -> Result<RuntimePaths, RuntimePathError> {
    let persistent = resolve_persistent_paths(platform, inputs)?;
    match platform {
        RuntimePlatform::Linux => {
            validate_optional_input(inputs.xdg_runtime_dir.as_ref(), "XDG_RUNTIME_DIR")?;
            validate_optional_input(inputs.systemd_runtime_dir.as_ref(), "RUNTIME_DIRECTORY")?;
            if let Some(dir) = inputs
                .systemd_runtime_dir
                .as_deref()
                .filter(|path| path.is_absolute())
                && is_shared_linux_tmp(dir)
            {
                return Err(RuntimePathError::UnsafeTempDir(dir.to_path_buf()));
            }
            if let Some(dir) = inputs
                .xdg_runtime_dir
                .as_deref()
                .filter(|path| path.is_absolute())
                && is_shared_linux_tmp(dir)
            {
                return Err(RuntimePathError::UnsafeTempDir(dir.to_path_buf()));
            }
            let state_home = persistent
                .linux_state_home
                .expect("linux persistent resolution always populates linux_state_home");
            let runtime_dir = inputs
                .systemd_runtime_dir
                .as_deref()
                .filter(|path| path.is_absolute())
                .map(Path::to_path_buf)
                .or_else(|| {
                    inputs
                        .xdg_runtime_dir
                        .as_deref()
                        .filter(|path| path.is_absolute())
                        .map(|dir| dir.join("modelwarden"))
                })
                .unwrap_or_else(|| state_home.join("modelwarden/run"));
            Ok(RuntimePaths {
                platform,
                config_dir: persistent.config_dir,
                state_dir: persistent.state_dir,
                cache_dir: persistent.cache_dir,
                log_dir: persistent.log_dir,
                sentinel_path: runtime_dir.join("modelwarden.kill"),
                runtime_dir,
            })
        }
        RuntimePlatform::Windows => {
            let runtime_dir = persistent.state_dir.join("Runtime");
            Ok(RuntimePaths {
                platform,
                config_dir: persistent.config_dir,
                state_dir: persistent.state_dir,
                cache_dir: persistent.cache_dir,
                log_dir: persistent.log_dir,
                sentinel_path: runtime_dir.join("modelwarden.kill"),
                runtime_dir,
            })
        }
        RuntimePlatform::MacOs => {
            validate_optional_input(inputs.tmpdir.as_ref(), "TMPDIR")?;
            let tmpdir = macos_tmpdir(inputs.tmpdir.as_ref())?;
            let runtime_dir = tmpdir.join("modelwarden");
            Ok(RuntimePaths {
                platform,
                config_dir: persistent.config_dir,
                state_dir: persistent.state_dir,
                cache_dir: persistent.cache_dir,
                log_dir: persistent.log_dir,
                sentinel_path: runtime_dir.join("modelwarden.kill"),
                runtime_dir,
            })
        }
    }
}

/// Resolve a captured environment snapshot, canonicalizing macOS `$TMPDIR`
/// before deriving runtime IPC paths.
fn resolve_runtime_paths_from_snapshot(
    platform: RuntimePlatform,
    mut inputs: RuntimePathInputs,
) -> Result<RuntimePaths, RuntimePathError> {
    if platform == RuntimePlatform::MacOs {
        inputs.tmpdir = Some(canonicalize_macos_tmpdir(inputs.tmpdir.as_ref())?);
    }
    resolve_runtime_paths(platform, &inputs)
}

/// Resolve locations using one snapshot of the current process environment.
pub fn runtime_paths() -> Result<RuntimePaths, RuntimePathError> {
    resolve_runtime_paths_from_snapshot(RuntimePlatform::current(), RuntimePathInputs::current())
}

/// Return the root used for Unix local-control endpoints.
///
/// Linux deliberately keeps its historical `/tmp` rendezvous even when a
/// home/config directory is unavailable. macOS requires the private per-user
/// `$TMPDIR` root from [`runtime_paths`].
#[cfg(unix)]
pub fn unix_ipc_root() -> Result<PathBuf, RuntimePathError> {
    #[cfg(target_os = "macos")]
    {
        runtime_paths().map(|paths| paths.runtime_dir)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(PathBuf::from("/tmp"))
    }
}

/// Resolve the current process's Unix IPC layout without making Linux depend
/// on HOME/XDG configuration. macOS deliberately goes through the validated
/// TMPDIR snapshot; there is no shared `/tmp` fallback on that platform.
#[cfg(unix)]
pub fn unix_ipc_paths(
    kind: UnixIpcKind,
    id: &str,
    uid: u32,
) -> Result<UnixIpcPaths, RuntimePathError> {
    #[cfg(target_os = "macos")]
    {
        runtime_paths()?.unix_ipc_paths(kind, id, uid)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let paths = RuntimePaths {
            platform: RuntimePlatform::Linux,
            config_dir: PathBuf::new(),
            state_dir: PathBuf::new(),
            cache_dir: PathBuf::new(),
            log_dir: PathBuf::new(),
            runtime_dir: unix_ipc_root()?,
            sentinel_path: PathBuf::from("/tmp/modelwarden.kill"),
        };
        paths.unix_ipc_paths(kind, id, uid)
    }
}

fn persistent_paths() -> Result<PersistentPaths, RuntimePathError> {
    resolve_persistent_paths(RuntimePlatform::current(), &RuntimePathInputs::current())
}

/// Return the platform-appropriate directory for ModelWarden config files.
///
/// - Linux:   `$XDG_CONFIG_HOME/modelwarden` (fallback `~/.config/modelwarden`)
/// - macOS:   `~/Library/Application Support/modelwarden` (independent of `$TMPDIR`)
/// - Windows: `%APPDATA%\modelwarden`
pub fn config_dir() -> Option<PathBuf> {
    persistent_paths().ok().map(|paths| paths.config_dir)
}

/// Return the full path to the default config file inside the config directory.
pub fn config_file_path() -> Option<PathBuf> {
    config_dir().map(|dir| dir.join("config.json"))
}

/// Return the platform default state/data directory.
pub fn state_dir() -> Option<PathBuf> {
    persistent_paths().ok().map(|paths| paths.state_dir)
}

/// Return the platform default cache directory.
pub fn cache_dir() -> Option<PathBuf> {
    persistent_paths().ok().map(|paths| paths.cache_dir)
}

/// Return the platform default log directory.
pub fn log_dir() -> Option<PathBuf> {
    persistent_paths().ok().map(|paths| paths.log_dir)
}

/// Return the platform default root for local IPC endpoints.
pub fn runtime_dir() -> Option<PathBuf> {
    runtime_paths().ok().map(|paths| paths.runtime_dir)
}

/// Return the platform default kill-switch sentinel path.
pub fn sentinel_path() -> Option<PathBuf> {
    runtime_paths().ok().map(|paths| paths.sentinel_path)
}

/// Ensure the config directory exists with private (`0700` / protected DACL)
/// permissions on creation.
pub async fn ensure_config_dir() -> std::io::Result<PathBuf> {
    let dir = config_dir().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "no config directory found")
    })?;
    let create_dir = dir.clone();
    tokio::task::spawn_blocking(move || {
        if !create_dir.exists() {
            crate::sensitive_file::create_private_directory_tree(&create_dir)
        } else {
            Ok(())
        }
    })
    .await
    .map_err(|_| std::io::Error::other("config directory task failed"))??;
    Ok(dir)
}

/// Return a list of candidate config paths to search, in priority order:
/// 1. Explicit CLI path (passed in)
/// 2. Platform config dir (`~/.config/modelwarden/config.json` on Linux, etc.)
/// 3. Current working directory (`modelwarden.json`)
/// 4. System-wide fallback (`/etc/modelwarden/config.json` on Unix)
pub fn config_search_candidates(explicit: Option<&Path>) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(path) = explicit {
        candidates.push(path.to_path_buf());
    }
    if let Some(path) = config_file_path() {
        candidates.push(path);
    }
    candidates.push(PathBuf::from("modelwarden.json"));
    #[cfg(unix)]
    candidates.push(PathBuf::from("/etc/modelwarden/config.json"));
    candidates
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::ffi::OsStringExt;

    fn host_absolute(path: &str) -> PathBuf {
        #[cfg(windows)]
        {
            PathBuf::from(r"C:\ModelWardenTest").join(path.replace('/', "\\"))
        }
        #[cfg(not(windows))]
        {
            Path::new("/").join(path)
        }
    }

    fn inputs() -> RuntimePathInputs {
        RuntimePathInputs {
            home_dir: Some(host_absolute("home/tester")),
            xdg_config_home: None,
            xdg_data_home: None,
            xdg_state_home: None,
            xdg_cache_home: None,
            xdg_runtime_dir: None,
            systemd_runtime_dir: None,
            appdata: Some(host_absolute("profiles/tester/AppData/Roaming")),
            local_appdata: Some(host_absolute("profiles/tester/AppData/Local")),
            // A synthetic private macOS TMPDIR. Shared temporary roots and
            // their descendants are rejected.
            tmpdir: Some(host_absolute("var/folders/zz/tester/T")),
        }
    }

    #[test]
    fn linux_defaults_use_private_state_runtime_and_preserve_ipc_root() {
        let paths = resolve_runtime_paths(RuntimePlatform::Linux, &inputs()).unwrap();
        let home = host_absolute("home/tester");
        assert_eq!(paths.config_dir, home.join(".config/modelwarden"));
        assert_eq!(paths.log_dir, home.join(".local/state/modelwarden/logs"));
        assert_eq!(paths.runtime_dir, home.join(".local/state/modelwarden/run"));
        assert_eq!(
            paths.sentinel_path,
            home.join(".local/state/modelwarden/run/modelwarden.kill")
        );

        let mut systemd_inputs = inputs();
        systemd_inputs.systemd_runtime_dir = Some(host_absolute("run/modelwarden"));
        systemd_inputs.xdg_state_home = Some(host_absolute("var/lib"));
        let systemd_paths = resolve_runtime_paths(RuntimePlatform::Linux, &systemd_inputs).unwrap();
        assert_eq!(
            systemd_paths.log_dir,
            host_absolute("var/lib/modelwarden/logs")
        );
        assert_eq!(systemd_paths.runtime_dir, host_absolute("run/modelwarden"));
        assert_eq!(
            systemd_paths.sentinel_path,
            host_absolute("run/modelwarden/modelwarden.kill")
        );

        let mut xdg_runtime_inputs = inputs();
        xdg_runtime_inputs.xdg_runtime_dir = Some(host_absolute("run/user/1000"));
        let xdg_runtime_paths =
            resolve_runtime_paths(RuntimePlatform::Linux, &xdg_runtime_inputs).unwrap();
        assert_eq!(
            xdg_runtime_paths.sentinel_path,
            host_absolute("run/user/1000/modelwarden/modelwarden.kill")
        );

        let mut shared_tmp_runtime = inputs();
        shared_tmp_runtime.xdg_runtime_dir = Some(PathBuf::from("/tmp"));
        assert!(matches!(
            resolve_runtime_paths(RuntimePlatform::Linux, &shared_tmp_runtime),
            Err(RuntimePathError::UnsafeTempDir(_))
        ));
    }

    fn synthetic_ipc_paths(platform: RuntimePlatform, runtime_dir: PathBuf) -> RuntimePaths {
        RuntimePaths {
            platform,
            config_dir: PathBuf::new(),
            state_dir: PathBuf::new(),
            cache_dir: PathBuf::new(),
            log_dir: PathBuf::new(),
            runtime_dir,
            sentinel_path: PathBuf::new(),
        }
    }

    #[test]
    fn unix_ipc_layout_keeps_linux_names_byte_exact() {
        let id = "a".repeat(64);
        let paths = synthetic_ipc_paths(RuntimePlatform::Linux, PathBuf::from("/tmp"));
        let owner = paths.unix_ipc_paths(UnixIpcKind::Owner, &id, 1000).unwrap();
        let diagnostics = paths
            .unix_ipc_paths(UnixIpcKind::Diagnostics, &id, 1000)
            .unwrap();
        let approvals = paths
            .unix_ipc_paths(UnixIpcKind::Approvals, &id, 1000)
            .unwrap();
        assert_eq!(
            owner.runtime_dir,
            PathBuf::from("/tmp/modelwarden-mcp-owner-1000")
        );
        assert_eq!(
            owner.socket,
            PathBuf::from(format!(
                "/tmp/modelwarden-mcp-owner-1000/{}.sock",
                &id[..32]
            ))
        );
        assert_eq!(
            owner.receiver_lock,
            PathBuf::from(format!(
                "/tmp/modelwarden-mcp-owner-1000/{}.lock",
                &id[..32]
            ))
        );
        assert_eq!(
            diagnostics.runtime_dir,
            PathBuf::from("/tmp/modelwarden-diagnostics-1000")
        );
        assert_eq!(
            approvals.runtime_dir,
            PathBuf::from("/tmp/modelwarden-approvals-1000")
        );
        assert_ne!(owner.socket, diagnostics.socket);
        assert_ne!(owner.socket, approvals.socket);
        assert_ne!(diagnostics.socket, approvals.socket);
    }

    #[test]
    fn macos_ipc_layout_uses_short_names_below_private_runtime_root() {
        let id = "b".repeat(64);
        let runtime = PathBuf::from("/private/var/folders/zz/tester/T/modelwarden");
        let paths = synthetic_ipc_paths(RuntimePlatform::MacOs, runtime.clone());
        let owner = paths.unix_ipc_paths(UnixIpcKind::Owner, &id, 1000).unwrap();
        let diagnostics = paths
            .unix_ipc_paths(UnixIpcKind::Diagnostics, &id, 1000)
            .unwrap();
        let approvals = paths
            .unix_ipc_paths(UnixIpcKind::Approvals, &id, 1000)
            .unwrap();
        assert_eq!(owner.runtime_dir, runtime);
        assert_eq!(
            owner.socket,
            PathBuf::from(format!("{}/o{}", runtime.display(), &id[..32]))
        );
        assert_eq!(
            owner.receiver_lock,
            PathBuf::from(format!("{}/o{}.lock", runtime.display(), &id[..32]))
        );
        assert_eq!(
            diagnostics.socket,
            PathBuf::from(format!("{}/d{}", runtime.display(), &id[..32]))
        );
        assert_eq!(
            approvals.socket,
            PathBuf::from(format!("{}/a{}", runtime.display(), &id[..32]))
        );
        assert_ne!(owner.socket, diagnostics.socket);
        assert!(owner.socket.to_str().unwrap().len() <= 103);
    }

    #[test]
    fn macos_ipc_namespaces_are_uid_isolated_by_private_root() {
        let id = "c".repeat(64);
        let user_a = synthetic_ipc_paths(
            RuntimePlatform::MacOs,
            PathBuf::from("/private/var/folders/aa/user-a/T/modelwarden"),
        );
        let user_b = synthetic_ipc_paths(
            RuntimePlatform::MacOs,
            PathBuf::from("/private/var/folders/bb/user-b/T/modelwarden"),
        );
        let socket_a = user_a
            .unix_ipc_paths(UnixIpcKind::Diagnostics, &id, 1000)
            .unwrap()
            .socket;
        let socket_b = user_b
            .unix_ipc_paths(UnixIpcKind::Diagnostics, &id, 1000)
            .unwrap()
            .socket;
        assert_ne!(socket_a, socket_b);
        let linux = synthetic_ipc_paths(RuntimePlatform::Linux, PathBuf::from("/tmp"));
        let linux_a = linux
            .unix_ipc_paths(UnixIpcKind::Diagnostics, &id, 1000)
            .unwrap()
            .socket;
        let linux_b = linux
            .unix_ipc_paths(UnixIpcKind::Diagnostics, &id, 1001)
            .unwrap()
            .socket;
        assert_ne!(linux_a, linux_b);
    }

    #[test]
    fn unix_ipc_identity_and_darwin_path_limits_fail_closed() {
        let paths = synthetic_ipc_paths(
            RuntimePlatform::MacOs,
            PathBuf::from("/private/var/folders/zz/tester/T/modelwarden"),
        );
        for id in ["", "a", &"a".repeat(63), &"a".repeat(65), &"A".repeat(64)] {
            assert_eq!(
                paths.unix_ipc_paths(UnixIpcKind::Owner, id, 1000),
                Err(RuntimePathError::InvalidUnixIpcIdentity),
                "invalid identity was accepted"
            );
        }
        let nul_root = synthetic_ipc_paths(
            RuntimePlatform::MacOs,
            PathBuf::from("/private/var/\0folders/modelwarden"),
        );
        assert_eq!(
            nul_root.unix_ipc_paths(UnixIpcKind::Owner, &"d".repeat(64), 1000),
            Err(RuntimePathError::InvalidUnixIpcPath)
        );
        #[cfg(unix)]
        {
            let non_utf8 = PathBuf::from(std::ffi::OsString::from_vec(
                b"/private/var/folders/\xff/modelwarden".to_vec(),
            ));
            let non_utf8_root = synthetic_ipc_paths(RuntimePlatform::MacOs, non_utf8);
            assert_eq!(
                non_utf8_root.unix_ipc_paths(UnixIpcKind::Owner, &"d".repeat(64), 1000),
                Err(RuntimePathError::InvalidUnixIpcPath)
            );
        }

        let exactly_max = synthetic_ipc_paths(
            RuntimePlatform::MacOs,
            PathBuf::from(format!("/{}", "r".repeat(68))),
        );
        let endpoint = exactly_max
            .unix_ipc_paths(UnixIpcKind::Owner, &"e".repeat(64), 1000)
            .unwrap();
        assert_eq!(endpoint.socket.to_str().unwrap().len(), 103);

        let too_long = synthetic_ipc_paths(
            RuntimePlatform::MacOs,
            PathBuf::from(format!("/{}", "r".repeat(69))),
        );
        assert!(matches!(
            too_long.unix_ipc_paths(UnixIpcKind::Owner, &"e".repeat(64), 1000),
            Err(RuntimePathError::UnixIpcPathTooLong { bytes: 104 })
        ));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn linux_ipc_root_does_not_depend_on_home_resolution() {
        assert_eq!(unix_ipc_root().unwrap(), PathBuf::from("/tmp"));
    }

    #[test]
    fn linux_xdg_overrides_are_absolute_and_deterministic() {
        let mut values = inputs();
        values.xdg_config_home = Some(host_absolute("custom/config"));
        values.xdg_data_home = Some(host_absolute("custom/data"));
        values.xdg_state_home = Some(host_absolute("custom/state"));
        values.xdg_cache_home = Some(host_absolute("custom/cache"));
        let paths = resolve_runtime_paths(RuntimePlatform::Linux, &values).unwrap();
        assert_eq!(
            paths.config_dir,
            host_absolute("custom/config").join("modelwarden")
        );
        assert_eq!(
            paths.state_dir,
            host_absolute("custom/data").join("modelwarden")
        );
        assert_eq!(
            paths.log_dir,
            host_absolute("custom/state").join("modelwarden/logs")
        );
        assert_eq!(
            paths.cache_dir,
            host_absolute("custom/cache").join("modelwarden")
        );
    }

    #[test]
    fn linux_relative_xdg_values_keep_the_existing_home_fallback() {
        let mut values = inputs();
        values.xdg_config_home = Some(PathBuf::from("relative/config"));
        values.xdg_data_home = Some(PathBuf::from("relative/data"));
        values.xdg_cache_home = Some(PathBuf::from("relative/cache"));
        let paths = resolve_runtime_paths(RuntimePlatform::Linux, &values).unwrap();
        assert_eq!(
            paths.config_dir,
            host_absolute("home/tester").join(".config/modelwarden")
        );
        assert_eq!(
            paths.state_dir,
            host_absolute("home/tester").join(".local/share/modelwarden")
        );
        assert_eq!(
            paths.cache_dir,
            host_absolute("home/tester").join(".cache/modelwarden")
        );
    }

    #[test]
    fn windows_splits_roaming_config_from_local_runtime_locations() {
        let paths = resolve_runtime_paths(RuntimePlatform::Windows, &inputs()).unwrap();
        assert_eq!(
            paths.config_dir,
            host_absolute("profiles/tester/AppData/Roaming").join("modelwarden")
        );
        assert_eq!(
            paths.state_dir,
            host_absolute("profiles/tester/AppData/Local").join("ModelWarden")
        );
        assert_eq!(
            paths.cache_dir,
            host_absolute("profiles/tester/AppData/Local").join("ModelWarden/Cache")
        );
        assert_eq!(
            paths.log_dir,
            host_absolute("profiles/tester/AppData/Local").join("ModelWarden/Logs")
        );
        assert_eq!(
            paths.runtime_dir,
            host_absolute("profiles/tester/AppData/Local").join("ModelWarden/Runtime")
        );
        assert_eq!(
            paths.sentinel_path,
            host_absolute("profiles/tester/AppData/Local")
                .join("ModelWarden/Runtime/modelwarden.kill")
        );
    }

    #[test]
    fn macos_uses_application_support_logs_and_private_tmp_root() {
        let paths = resolve_runtime_paths(RuntimePlatform::MacOs, &inputs()).unwrap();
        let home = host_absolute("home/tester");
        let tmpdir = host_absolute("var/folders/zz/tester/T");
        let support = home.join("Library/Application Support/modelwarden");
        assert_eq!(paths.config_dir, support);
        assert_eq!(paths.state_dir, paths.config_dir);
        assert_eq!(paths.cache_dir, home.join("Library/Caches/modelwarden"));
        assert_eq!(paths.log_dir, home.join("Library/Logs/ModelWarden"));
        assert_eq!(paths.runtime_dir, tmpdir.join("modelwarden"));
        assert_eq!(
            paths.sentinel_path,
            tmpdir.join("modelwarden/modelwarden.kill")
        );
    }

    #[test]
    fn macos_missing_or_unsafe_tmpdir_fails_closed() {
        let mut values = inputs();
        values.tmpdir = None;
        assert!(matches!(
            resolve_runtime_paths(RuntimePlatform::MacOs, &values),
            Err(RuntimePathError::Missing("TMPDIR"))
        ));
        // Persistent directories (config_dir, state_dir, log_dir) remain
        // available on macOS even when $TMPDIR is unset or invalid.
        let persistent = resolve_persistent_paths(RuntimePlatform::MacOs, &values).unwrap();
        assert_eq!(
            persistent.config_dir,
            host_absolute("home/tester").join("Library/Application Support/modelwarden")
        );

        for value in [
            PathBuf::from("relative"),
            PathBuf::from("/"),
            PathBuf::from("/tmp/../var/tmp"),
        ] {
            values.tmpdir = Some(value.clone());
            assert!(
                matches!(
                    resolve_runtime_paths(RuntimePlatform::MacOs, &values),
                    Err(RuntimePathError::NotAbsolute { .. })
                        | Err(RuntimePathError::UnsafeTempDir(_))
                        | Err(RuntimePathError::Traversal { .. })
                ),
                "unsafe TMPDIR accepted: {}",
                value.display()
            );
        }
    }

    #[test]
    fn required_windows_inputs_fail_closed_without_fallbacks() {
        let mut values = inputs();
        values.appdata = None;
        assert!(matches!(
            resolve_runtime_paths(RuntimePlatform::Windows, &values),
            Err(RuntimePathError::Missing("APPDATA"))
        ));
        values.appdata = Some(PathBuf::from("relative/appdata"));
        assert!(matches!(
            resolve_runtime_paths(RuntimePlatform::Windows, &values),
            Err(RuntimePathError::NotAbsolute {
                name: "APPDATA",
                ..
            })
        ));
    }

    #[test]
    fn missing_required_platform_input_is_a_resolution_error() {
        let mut values = inputs();
        values.home_dir = None;
        values.xdg_config_home = None;
        values.xdg_data_home = None;
        values.xdg_cache_home = None;
        assert_eq!(
            resolve_runtime_paths(RuntimePlatform::Linux, &values),
            Err(RuntimePathError::Missing("HOME"))
        );
    }

    #[test]
    fn traversal_is_rejected_for_each_active_platform_base_input() {
        for (platform, name) in [
            (RuntimePlatform::Linux, "HOME"),
            (RuntimePlatform::Linux, "XDG_CONFIG_HOME"),
            (RuntimePlatform::Linux, "XDG_DATA_HOME"),
            (RuntimePlatform::Linux, "XDG_STATE_HOME"),
            (RuntimePlatform::Linux, "XDG_CACHE_HOME"),
            (RuntimePlatform::Linux, "XDG_RUNTIME_DIR"),
            (RuntimePlatform::Linux, "RUNTIME_DIRECTORY"),
            (RuntimePlatform::Windows, "APPDATA"),
            (RuntimePlatform::Windows, "LOCALAPPDATA"),
            (RuntimePlatform::MacOs, "HOME"),
            (RuntimePlatform::MacOs, "TMPDIR"),
        ] {
            let mut values = inputs();
            let path = match name {
                "HOME" => &mut values.home_dir,
                "XDG_CONFIG_HOME" => &mut values.xdg_config_home,
                "XDG_DATA_HOME" => &mut values.xdg_data_home,
                "XDG_STATE_HOME" => &mut values.xdg_state_home,
                "XDG_CACHE_HOME" => &mut values.xdg_cache_home,
                "XDG_RUNTIME_DIR" => &mut values.xdg_runtime_dir,
                "RUNTIME_DIRECTORY" => &mut values.systemd_runtime_dir,
                "APPDATA" => &mut values.appdata,
                "LOCALAPPDATA" => &mut values.local_appdata,
                "TMPDIR" => &mut values.tmpdir,
                _ => unreachable!(),
            };
            *path = Some(PathBuf::from("/base/../other"));
            assert!(
                matches!(
                    resolve_runtime_paths(platform, &values),
                    Err(RuntimePathError::Traversal { name: actual, .. }) if actual == name
                ),
                "{name} traversal was accepted for {platform:?}"
            );
        }
    }

    #[test]
    fn unrelated_platform_environment_paths_do_not_block_resolution() {
        let mut values = inputs();
        values.appdata = Some(PathBuf::from("/ignored/../appdata"));
        values.local_appdata = Some(PathBuf::from("/ignored/../local-appdata"));
        values.tmpdir = Some(PathBuf::from("/ignored/../tmp"));
        assert!(resolve_runtime_paths(RuntimePlatform::Linux, &values).is_ok());

        values.xdg_config_home = Some(host_absolute("custom/config"));
        values.xdg_data_home = Some(host_absolute("custom/data"));
        values.xdg_state_home = Some(host_absolute("custom/state"));
        values.xdg_cache_home = Some(host_absolute("custom/cache"));
        values.home_dir = Some(PathBuf::from("/ignored/../home"));
        assert!(resolve_runtime_paths(RuntimePlatform::Linux, &values).is_ok());

        values.xdg_config_home = Some(PathBuf::from("/ignored/../config"));
        values.xdg_data_home = Some(PathBuf::from("/ignored/../data"));
        values.xdg_cache_home = Some(PathBuf::from("/ignored/../cache"));
        values.home_dir = Some(PathBuf::from("/home/tester"));
        values.appdata = Some(host_absolute("profiles/tester/AppData/Roaming"));
        values.local_appdata = Some(host_absolute("profiles/tester/AppData/Local"));
        assert!(resolve_runtime_paths(RuntimePlatform::Windows, &values).is_ok());

        values.home_dir = Some(host_absolute("home/tester"));
        values.tmpdir = Some(host_absolute("var/folders/zz/tester/T"));
        values.appdata = Some(PathBuf::from("/ignored/../appdata"));
        values.local_appdata = Some(PathBuf::from("/ignored/../local-appdata"));
        assert!(resolve_runtime_paths(RuntimePlatform::MacOs, &values).is_ok());
    }

    #[test]
    fn shared_macos_tmpdir_roots_are_rejected() {
        for value in [
            "/tmp",
            "/tmp/modelwarden",
            "/var/tmp",
            "/var/tmp/user",
            "/private/tmp",
            "/private/tmp/user",
            "/private/var/tmp",
            "/private/var/tmp/user",
        ] {
            assert!(
                is_shared_macos_tmpdir(Path::new(value)),
                "shared TMPDIR root did not match: {value}"
            );
            #[cfg(not(windows))]
            {
                let mut values = inputs();
                values.tmpdir = Some(PathBuf::from(value));
                assert!(
                    matches!(
                        resolve_runtime_paths(RuntimePlatform::MacOs, &values),
                        Err(RuntimePathError::UnsafeTempDir(_))
                    ),
                    "shared TMPDIR was accepted: {value}"
                );
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn canonical_macos_tmpdir_resolves_private_aliases_and_rejects_shared_targets() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::fs::symlink;

        let home = PathBuf::from(std::env::var_os("HOME").expect("HOME must be set for this test"));
        let root = tempfile::tempdir_in(home).unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let private = root.path().join("private-tmp");
        std::fs::create_dir(&private).unwrap();
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).unwrap();
        let alias = root.path().join("tmp-alias");
        symlink(&private, &alias).unwrap();

        crate::sensitive_file::validate_existing_private_directory(&private)
            .expect("private TMPDIR target must pass the protected-directory boundary");
        let canonical = canonicalize_macos_tmpdir(Some(&alias)).unwrap();
        assert_eq!(canonical, private.canonicalize().unwrap());
        assert!(canonical.is_absolute());

        let mut values = inputs();
        values.tmpdir = Some(alias.clone());
        let paths = resolve_runtime_paths_from_snapshot(RuntimePlatform::MacOs, values).unwrap();
        assert_eq!(paths.runtime_dir, canonical.join("modelwarden"));
        assert_eq!(
            paths.sentinel_path,
            canonical.join("modelwarden/modelwarden.kill")
        );

        let missing = root.path().join("missing-tmpdir");
        assert!(matches!(
            resolve_runtime_paths_from_snapshot(
                RuntimePlatform::MacOs,
                RuntimePathInputs {
                    tmpdir: Some(missing),
                    ..inputs()
                }
            ),
            Err(RuntimePathError::UnsafeTempDir(_))
        ));
        let file = root.path().join("not-a-directory");
        std::fs::write(&file, b"fixture").unwrap();
        assert!(matches!(
            resolve_runtime_paths_from_snapshot(
                RuntimePlatform::MacOs,
                RuntimePathInputs {
                    tmpdir: Some(file),
                    ..inputs()
                }
            ),
            Err(RuntimePathError::UnsafeTempDir(_))
        ));

        let shared_alias = root.path().join("shared-tmp-alias");
        symlink("/tmp", &shared_alias).unwrap();
        assert!(matches!(
            resolve_runtime_paths_from_snapshot(
                RuntimePlatform::MacOs,
                RuntimePathInputs {
                    tmpdir: Some(shared_alias),
                    ..inputs()
                }
            ),
            Err(RuntimePathError::UnsafeTempDir(_))
        ));

        let sticky_shared = root.path().join("custom-sticky-shared-root");
        std::fs::create_dir(&sticky_shared).unwrap();
        std::fs::set_permissions(&sticky_shared, std::fs::Permissions::from_mode(0o1777)).unwrap();
        assert!(matches!(
            resolve_runtime_paths_from_snapshot(
                RuntimePlatform::MacOs,
                RuntimePathInputs {
                    tmpdir: Some(sticky_shared),
                    ..inputs()
                }
            ),
            Err(RuntimePathError::UnsafeTempDir(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_unix_base_is_rejected_before_string_persistence() {
        let mut values = inputs();
        values.home_dir = Some(PathBuf::from(std::ffi::OsString::from_vec(vec![
            b'/', b'h', b'o', b'm', b'e', b'/', 0xff,
        ])));
        assert!(matches!(
            resolve_runtime_paths(RuntimePlatform::Linux, &values),
            Err(RuntimePathError::NonUtf8 { name: "HOME", .. })
        ));
    }

    // These synthetic Windows cases intentionally use platform-neutral
    // absolute components. Drive-letter/UNC parsing must be verified on a
    // native Windows runner; it remains a native hardening gate here.

    #[test]
    fn config_dir_returns_non_empty_path() {
        let dir = config_dir().unwrap();
        let value = dir.to_string_lossy();
        assert!(
            value.contains("modelwarden"),
            "config_dir should contain 'modelwarden', got: {value}"
        );
    }

    #[test]
    fn config_file_path_has_json_extension() {
        let path = config_file_path().unwrap();
        assert_eq!(path.extension().unwrap(), "json");
    }

    #[test]
    fn search_candidates_include_explicit_and_defaults() {
        let explicit = PathBuf::from("/tmp/my.json");
        let candidates = config_search_candidates(Some(&explicit));
        assert_eq!(candidates[0], explicit);
        assert!(candidates.len() >= 3);
    }

    #[test]
    fn search_candidates_without_explicit_still_has_defaults() {
        let candidates = config_search_candidates(None);
        assert!(candidates.len() >= 2);
        assert!(
            candidates
                .iter()
                .any(|path| path.to_string_lossy().contains("modelwarden")),
            "should include platform config path"
        );
    }
}
