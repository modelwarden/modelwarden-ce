//! Judge file access guard.
//!
//! Every file the judge sees (prompt hydration of referenced files and invoked
//! scripts, and the judge's own `read_file` / `list_directory` tools) is read
//! through [`JudgeFileGuard`], which wraps the runtime wrapper and enforces:
//!
//! - **The agent's working directory as the root.** Relative paths resolve
//!   against the root ModelWarden knows for this call (the client hook's
//!   `cwd`, the MCP gateway's working directory, or an operator-configured
//!   `wrapper_runtime.workspace_root`). When the root is unknown (the default
//!   `"."` is the proxy's own directory, unrelated to the agent), relative
//!   paths are refused with an explicit reason instead of silently reading a
//!   different file with the same name.
//! - **Containment.** A relative path may not escape the root, lexically or
//!   through symlinks.
//! - **Sensitive files.** Secrets are never read, whatever
//!   `judge.blocked_prefixes` says: `.env` files, private keys, certificates
//!   and credential stores, matched on both the requested and the resolved
//!   (symlink-followed) name.
//! - **Redaction.** Returned text is passed through credential redaction,
//!   `redact_keys` and the DLP secret patterns before it can reach a judge
//!   provider.
//! - **`judge.share_file_contents: false`** refuses all file contents.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use async_trait::async_trait;
use mw_core::config::ModelWardenConfig;
use mw_core::credential_paths::{
    DenyFold, HOME_STORE_DIRS as HOME_SECRET_DIRS, HOST_DENY_FOLD, deny_component_eq,
    deny_fold_name, deny_starts_with,
};
use mw_core::judge_observation::{JudgeFileRefusal, JudgeUnavailableCause, JudgeUnavailableKind};

use crate::wrapper_client::{
    EnvVarsResponse, JudgeToolResponse, WrapperAccessError, WrapperClient,
};

/// The agent's working directory for one evaluation, when the entry point
/// knows it. `None` on the pipeline means "use the operator configuration".
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JudgeClientRoot {
    Known(PathBuf),
    Unknown(String),
    /// What a production entry point resolved on the proxy (`local`, `None`
    /// meaning "use the operator configuration"), plus the working directory
    /// exactly as the agent spelled it. Every loopback reader looks at `local`
    /// only ([`Self::local`]); only the remote wrapper's text-only guard reads
    /// `raw`, because there the directory is on the agent's machine, not here.
    Reported {
        local: Option<Box<JudgeClientRoot>>,
        raw: String,
        /// The validated project boundary (look-back fix 2), when the client
        /// reported a project folder that contains the cwd. `local` remains
        /// the join base; this only widens containment.
        boundary: Option<PathBuf>,
    },
}

impl JudgeClientRoot {
    /// [`Self::from_client_cwd`], keeping the agent's own spelling beside it
    /// for a remote wrapper. A missing or blank `cwd` has no spelling to keep.
    pub(crate) fn reported(cwd: Option<&str>) -> Self {
        let local = Self::from_client_cwd(cwd);
        match cwd.map(str::trim).filter(|raw| !raw.is_empty()) {
            Some(raw) => Self::Reported {
                local: Some(Box::new(local)),
                raw: raw.to_string(),
                boundary: None,
            },
            None => local,
        }
    }

    /// What a loopback reader sees: the proxy's own resolution. `None` means
    /// "use the operator configuration".
    pub(crate) fn local(&self) -> Option<&JudgeClientRoot> {
        match self {
            Self::Reported { local, .. } => local.as_deref().and_then(Self::local),
            other => Some(other),
        }
    }

    /// Validate a client-reported working directory: it must be an absolute,
    /// existing directory. The canonical form is kept so symlink checks are
    /// meaningful.
    pub(crate) fn from_client_cwd(cwd: Option<&str>) -> Self {
        Self::from_client_cwd_on(cwd, cross_form::path_host())
    }

    /// [`Self::from_client_cwd`] for a given host form. A folder written in
    /// the other side's form (WSL or Windows) is mapped first; the mapped
    /// path then meets the same rules as a native one (absolute, existing).
    pub(crate) fn from_client_cwd_on(cwd: Option<&str>, host: &cross_form::PathHost) -> Self {
        let Some(raw) = cwd.map(str::trim).filter(|raw| !raw.is_empty()) else {
            return Self::Unknown("the agent did not report its working directory".into());
        };
        let mapped = cross_form::cross_form_native(raw, host);
        let path = Path::new(mapped.as_deref().unwrap_or(raw));
        if !path.is_absolute() {
            return Self::Unknown("the agent's working directory is not an absolute path".into());
        }
        match path.canonicalize() {
            Ok(canonical) if canonical.is_dir() => Self::Known(canonical),
            _ => Self::Unknown("the agent's working directory does not exist here".into()),
        }
    }

    /// The project boundary the client reported, when it was accepted. This is
    /// never the join base: [`Self::local`] stays the cwd. Look-back fix 2.
    pub(crate) fn boundary(&self) -> Option<&Path> {
        match self {
            Self::Reported { boundary, .. } => boundary.as_deref(),
            _ => None,
        }
    }

    /// Widen the containment boundary to the client's project folder, when it
    /// is a usable ancestor of the canonical cwd. No-op for anything else.
    pub(crate) fn with_boundary(self, project_dir: Option<&str>) -> Self {
        self.with_boundary_on(project_dir, home_dir().as_deref(), cross_form::path_host())
    }

    /// [`Self::with_boundary`] with an injected home and host form (tests).
    /// Only `Reported` roots with a `Known` local cwd can gain a boundary. The
    /// project folder must map cross-form, be absolute, and canonicalise to an
    /// existing directory `P` that contains the cwd; `P` may not be a
    /// filesystem root, the home directory, or a parent of home. A boundary is
    /// refused when the home directory is unknown or cannot be canonicalised,
    /// so `$HOME` can never become a boundary. `P == cwd` yields no boundary
    /// (the cwd boundary is already equivalent).
    pub(crate) fn with_boundary_on(
        mut self,
        project_dir: Option<&str>,
        home: Option<&Path>,
        host: &cross_form::PathHost,
    ) -> Self {
        let Self::Reported { local, .. } = &self else {
            return self;
        };
        let Some(JudgeClientRoot::Known(cwd)) = local.as_deref() else {
            return self;
        };
        let Some(project_dir) = project_dir.map(str::trim).filter(|raw| !raw.is_empty()) else {
            return self;
        };
        let mapped = cross_form::cross_form_native(project_dir, host);
        let path = Path::new(mapped.as_deref().unwrap_or(project_dir));
        if !path.is_absolute() {
            return self;
        }
        let Ok(project) = path.canonicalize() else {
            return self;
        };
        if !project.is_dir()
            || project.parent().is_none()
            || project == *cwd
            || !cwd.starts_with(&project)
        {
            return self;
        }
        // An unknown (or uncanonicalisable) home is a refusal: we must prove
        // the project folder is not `$HOME` or one of its parents.
        let Some(home) = home.and_then(|home| home.canonicalize().ok()) else {
            return self;
        };
        if project == home || home.starts_with(&project) {
            return self;
        }
        if let Self::Reported { boundary, .. } = &mut self {
            *boundary = Some(project);
        }
        self
    }
}

/// The part of `text` after the user's own `~`: `~` alone or `~/…` (and
/// `~\…` on Windows). `None` for `~user/…` and for anything else.
fn home_relative(text: &str) -> Option<&str> {
    if text == "~" {
        return Some("");
    }
    text.strip_prefix("~/")
}

/// The user's home folder, for the boundary's `$HOME` exclusions. `None` when
/// the environment does not name one.
fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|home| !home.is_empty())
        .map(PathBuf::from)
}

/// Why relative paths in one call may not resolve where its command runs,
/// when the entry point knows it (H0). The root itself is still the right
/// default; the judge is told it may be wrong for this call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelativePathCaveat {
    /// A Codex hook shell call: Codex reports the session's directory but
    /// not the call's own `workdir`, so the command may run elsewhere.
    CodexWorkdirUnreported,
}

impl RelativePathCaveat {
    /// The judge prompt's working-directory line for this call.
    pub(crate) fn judge_note(self) -> &'static str {
        match self {
            Self::CodexWorkdirUnreported => {
                "not reported. Codex hooks send the session's directory, not this call's own \
                 working directory, so relative paths were resolved against the session \
                 directory and may name other files if the command runs elsewhere."
            }
        }
    }

    /// The read failure for a relative path missing under the session directory.
    fn missing(self, requested: &str) -> String {
        match self {
            Self::CodexWorkdirUnreported => format!(
                "relative path {requested:?} does not exist in the session directory; Codex does \
                 not report this call's working directory, so the command may run elsewhere, \
                 where the path may exist"
            ),
        }
    }
}

/// Request header a proxied client uses to report the agent's working
/// directory, so relative paths in its tool calls resolve like hook calls.
pub(crate) const CLIENT_CWD_HEADER: &str = "x-modelwarden-cwd";

/// The agent's working directory for a proxied request.
///
/// 1. The [`CLIENT_CWD_HEADER`] header. When present it is authoritative: an
///    invalid value yields `Unknown` (relative paths refused with a reason).
/// 2. Otherwise the directory the client itself states in its instructions:
///    Claude Code / ZCode / OpenCode `<env>` blocks (`Working directory: …`),
///    Codex `<environment_context><cwd>…</cwd>` and pi `<cwd>…</cwd>`. Only
///    system/developer instructions are read (plus Codex's exact
///    `<environment_context>` tag, which Codex sends as a user message), so
///    conversation or tool output cannot steer it. Conflicting candidates or
///    a path that is not an existing absolute directory yield `None`.
/// 3. `None` falls back to `wrapper_runtime.workspace_root` ([`effective_root`]).
///
/// The root only changes how *relative* paths resolve; absolute paths were
/// always readable, and the guard's containment and secret rules still apply.
pub(crate) fn client_root_from_request(
    header: Option<&str>,
    body: &serde_json::Value,
) -> Option<JudgeClientRoot> {
    client_root_from_request_on(header, body, cross_form::path_host())
}

/// [`client_root_from_request`] for a given host form.
pub(crate) fn client_root_from_request_on(
    header: Option<&str>,
    body: &serde_json::Value,
    host: &cross_form::PathHost,
) -> Option<JudgeClientRoot> {
    if let Some(header) = header.map(str::trim).filter(|value| !value.is_empty()) {
        return Some(JudgeClientRoot::from_client_cwd_on(Some(header), host));
    }
    let mut candidates: Vec<String> = Vec::new();
    for text in instruction_texts(body) {
        for candidate in stated_working_directories(&text, host) {
            if !candidates.contains(&candidate) {
                candidates.push(candidate);
            }
        }
    }
    match candidates.as_slice() {
        [single] => match JudgeClientRoot::from_client_cwd_on(Some(single), host) {
            known @ JudgeClientRoot::Known(_) => Some(known),
            JudgeClientRoot::Unknown(_) | JudgeClientRoot::Reported { .. } => None,
        },
        _ => None,
    }
}

/// [`client_root_from_request`] for the proxied-request entry point, keeping
/// the directory as the client spelled it (the header, else its one stated
/// directory) beside the proxy's resolution, for a remote wrapper
/// ([`JudgeClientRoot::Reported`]). Loopback readers see exactly
/// [`client_root_from_request`].
pub(crate) fn client_root_from_request_reported(
    header: Option<&str>,
    body: &serde_json::Value,
) -> Option<JudgeClientRoot> {
    let local = client_root_from_request(header, body);
    let raw = header
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .or_else(|| stated_client_directory(body));
    match raw {
        Some(raw) => Some(JudgeClientRoot::Reported {
            local: local.map(Box::new),
            raw,
            boundary: None,
        }),
        None => local,
    }
}

/// The working directory the client states in its instructions, as written,
/// for display only (user04 terminal identity). It reads the same instruction
/// texts with the same parse as [`client_root_from_request`]: one distinct
/// stated directory is returned and conflicting candidates yield `None`.
/// Unlike the judge root it does not require the directory to exist on the
/// proxy host, because a client on another machine still named a project.
/// It never reads [`CLIENT_CWD_HEADER`] and never changes the loopback judge
/// root; a remote wrapper's text-only guard joins below it
/// ([`client_root_from_request_reported`]), where the peer's own root is the
/// boundary.
pub(crate) fn stated_client_directory(body: &serde_json::Value) -> Option<String> {
    stated_client_directory_on(body, cross_form::path_host())
}

/// [`stated_client_directory`] for a given host form. A folder in the other
/// side's form counts when it maps; it is returned as the client wrote it.
pub(crate) fn stated_client_directory_on(
    body: &serde_json::Value,
    host: &cross_form::PathHost,
) -> Option<String> {
    let mut candidates: Vec<String> = Vec::new();
    for text in instruction_texts(body) {
        for candidate in stated_working_directories(&text, host) {
            if !candidates.contains(&candidate) {
                candidates.push(candidate);
            }
        }
    }
    match <[String; 1]>::try_from(candidates) {
        Ok([single]) => Some(single),
        Err(_) => None,
    }
}

/// System/developer instruction text across the OpenAI Chat, Anthropic
/// Messages and Responses shapes, plus user text carrying Codex's
/// `<environment_context>` block.
fn instruction_texts(body: &serde_json::Value) -> Vec<String> {
    fn text_of(content: &serde_json::Value) -> String {
        match content {
            serde_json::Value::String(text) => text.clone(),
            serde_json::Value::Array(parts) => parts
                .iter()
                .filter_map(|part| part.get("text").and_then(serde_json::Value::as_str))
                .collect::<Vec<_>>()
                .join("\n"),
            _ => String::new(),
        }
    }
    let mut texts = Vec::new();
    for key in ["system", "instructions"] {
        if let Some(value) = body.get(key) {
            texts.push(text_of(value));
        }
    }
    for list in ["messages", "input"] {
        let Some(items) = body.get(list).and_then(serde_json::Value::as_array) else {
            continue;
        };
        for item in items {
            let role = item
                .get("role")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            let text = item.get("content").map(text_of).unwrap_or_default();
            if matches!(role, "system" | "developer") {
                texts.push(text);
            } else if role == "user"
                && let Some(block) = text
                    .split("<environment_context>")
                    .nth(1)
                    .and_then(|rest| rest.split("</environment_context>").next())
            {
                texts.push(format!(
                    "<environment_context>{block}</environment_context>"
                ));
            }
        }
    }
    texts
}

/// Whether a stated directory is written in the other side's form and maps on
/// this host, so the display can say it was mapped (item 3).
pub(crate) fn stated_directory_is_mapped(stated: &str) -> bool {
    cross_form::cross_form_native(stated, cross_form::path_host()).is_some()
}

// Instruction text may name native filesystem roots, not arbitrary Windows
// device/object namespaces. Absolute-path recognition alone accepts those too.
fn is_absolute_instruction_directory(raw: &str) -> bool {
    let path = Path::new(raw);
    if !path.is_absolute() {
        return false;
    }
    true
}

/// Working directories stated in one instruction text.
fn stated_working_directories(text: &str, host: &cross_form::PathHost) -> Vec<String> {
    // A native absolute folder, or one in the other side's form that maps here.
    let usable = |path: &str| {
        !path.contains(char::is_whitespace)
            && (is_absolute_instruction_directory(path)
                || cross_form::cross_form_native(path, host).is_some())
    };
    let mut found = Vec::new();
    // `<env>` blocks: "Working directory: /path" / "Primary working directory: /path".
    for line in text.lines() {
        let line = line.trim().trim_start_matches(['-', '*', ' ']);
        for prefix in ["Primary working directory:", "Working directory:"] {
            if let Some(rest) = line.strip_prefix(prefix) {
                let path = rest.trim();
                if usable(path) {
                    found.push(path.to_string());
                }
            }
        }
    }
    // `<cwd>/path</cwd>` (Codex environment_context, pi).
    let mut rest = text;
    while let Some(start) = rest.find("<cwd>") {
        let after = &rest[start + "<cwd>".len()..];
        let Some(end) = after.find("</cwd>") else {
            break;
        };
        let path = after[..end].trim();
        if usable(path) {
            found.push(path.to_string());
        }
        rest = &after[end..];
    }
    found
}

/// Resolve the root for one evaluation.
pub(crate) fn effective_root(
    client: Option<&JudgeClientRoot>,
    config: &ModelWardenConfig,
) -> Result<PathBuf, String> {
    match client.and_then(JudgeClientRoot::local) {
        Some(JudgeClientRoot::Known(root)) => Ok(root.clone()),
        Some(JudgeClientRoot::Unknown(reason)) => Err(reason.clone()),
        Some(JudgeClientRoot::Reported { .. }) | None => {
            let configured = config.wrapper_runtime.workspace_root.trim();
            if configured.is_empty() || configured == "." || configured == "./" {
                return Err(
                    "the agent's working directory is unknown to ModelWarden for this call \
                            (set wrapper_runtime.workspace_root to the project directory to enable \
                            relative paths)"
                        .into(),
                );
            }
            Path::new(configured)
                .canonicalize()
                .map_err(|_| "the configured workspace root does not exist".to_string())
        }
    }
}

/// Basenames whose contents are never shared with a judge. The list lives in
/// `mw_core::credential_paths` so the heuristic row and both guard forms share
/// one source; the historical broader `.env` rule stays for the guard.
fn sensitive_name(name: &str) -> Option<&'static str> {
    mw_core::credential_paths::sensitive_name(name)
}

fn sensitive_path(path: &Path) -> Option<&'static str> {
    if path.components().any(|component| {
        matches!(component, Component::Normal(part) if
            deny_component_eq(part, OsStr::new(".ssh"))
                || deny_component_eq(part, OsStr::new(".gnupg")))
    }) {
        return Some("key directory");
    }
    path.file_name()
        .and_then(|name| name.to_str())
        .and_then(sensitive_name)
}

/// Lexically normalise `root.join(relative)` and require it to stay inside
/// `root`.
fn contained_join(root: &Path, relative: &Path) -> Option<PathBuf> {
    contained_join_within(root, root, relative)
}

/// Lexically normalise `base.join(relative)` and require it to stay inside
/// `limit`, which holds `base`: relative paths join on the agent's cwd while
/// the validated project boundary bounds them (root drift, option (b)).
fn contained_join_within(base: &Path, limit: &Path, relative: &Path) -> Option<PathBuf> {
    if !base.starts_with(limit) {
        return None;
    }
    let mut joined = base.to_path_buf();
    for component in relative.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if joined == limit || !joined.pop() || !joined.starts_with(limit) {
                    return None;
                }
            }
            Component::Normal(part) => joined.push(part),
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    joined.starts_with(limit).then_some(joined)
}

/// Whether `candidate`, as spelled, lies inside `root` without escaping it
/// through `..`. A plain Windows spelling is also compared with the root's
/// plain form ([`plain_windows_root`]); callers still check the canonical
/// target against the canonical root.
fn lexically_contained(root: &Path, candidate: &Path) -> bool {
    let plain = plain_windows_root(root);
    std::iter::once(root).chain(plain.as_deref()).any(|base| {
        candidate
            .strip_prefix(base)
            .is_ok_and(|relative| contained_join(base, relative).is_some())
    })
}

/// How a shell command or script names `path`: on Windows the plain form
/// with forward slashes (`C:/Users/…`), as real Claude Code Bash commands do
/// (credential-free capture, w3-v45), never the canonical verbatim form; on
/// Unix, the path as is. `None` when the path is not UTF-8.
pub(super) fn shell_spelling(path: &Path) -> Option<String> {
    let plain = plain_windows_root(path);
    let text = plain.as_deref().unwrap_or(path).to_str()?;
    Some(if cfg!(windows) {
        text.replace('\\', "/")
    } else {
        text.to_string()
    })
}

/// [`shell_spelling`] for test fixtures, whose paths are UTF-8.
#[cfg(test)]
pub(super) fn shell_path(path: &Path) -> String {
    shell_spelling(path).expect("test paths are UTF-8")
}

/// The plain form of a verbatim Windows root: `\\?\C:\x` becomes `C:\x` and
/// `\\?\UNC\server\share\x` becomes `\\server\share\x`. A client root is
/// canonical, which on Windows is verbatim, while a path a command names is
/// plain, so the two never compared equal (native W3 probe, 2026-10-18). Any
/// other prefix, device paths included, has no plain form and keeps failing
/// closed. On Unix no path has a prefix, so this is always `None`.
fn plain_windows_root(root: &Path) -> Option<PathBuf> {
    let mut components = root.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return None;
    };
    let mut plain = match prefix.kind() {
        std::path::Prefix::VerbatimDisk(letter) => {
            PathBuf::from(format!("{}:", char::from(letter).to_ascii_uppercase()))
        }
        std::path::Prefix::VerbatimUNC(server, share) => {
            PathBuf::from(format!("\\\\{}\\{}", server.to_str()?, share.to_str()?))
        }
        _ => return None,
    };
    for component in components {
        plain.push(component.as_os_str());
    }
    Some(plain)
}

/// Prefix of every refusal issued by the guard (as opposed to a file that
/// simply does not exist), so callers can show the judge why content is absent.
pub(crate) const POLICY_PREFIX: &str = "[judge file policy]";

#[cfg(test)]
pub(crate) use written::NOT_FOUND_TEXT;
/// The text in place of a file that could not be read, `[not found: …]` for a
/// missing one, and (for the tests outside this module) the test for either.
#[cfg(test)]
pub(crate) use written::is_unavailable;
pub(crate) use written::unavailable_text;

/// What the file pass says about a file the call names outside the working
/// directory, followed by the absolute path the judge's own read opens (after a
/// proved `cd`, the written relative name would stay an escape). Never
/// "unavailable".
pub(crate) const READABLE_ON_REQUEST: &str = "not read ahead: the call names this file outside the agent's working directory; if its content matters, read it with the file tool at";

/// The configuration files this process runs with (`--config`, the platform
/// default, or the MCP gateway's config), each as spelled and, for a
/// symlink, as resolved.
static ACTIVE_CONFIGS: std::sync::RwLock<Vec<PathBuf>> = std::sync::RwLock::new(Vec::new());

/// ModelWarden's dedicated configuration, credential and state directories
/// (provider keys, client key, OAuth tokens, license state). Their contents
/// never reach a judge. Every entry is kept as spelled and canonicalised, so a
/// symlink in either direction cannot hide a private file.
fn modelwarden_private_dirs() -> Vec<PathBuf> {
    let roots: Vec<PathBuf> = [
        mw_core::config_paths::config_dir(),
        mw_core::config_paths::state_dir(),
        std::env::var_os("MODELWARDEN_OAUTH_STORE_DIR").map(PathBuf::from),
    ]
    .into_iter()
    .flatten()
    .collect();
    // Linux packages (systemd unit) keep config in /etc and state, including
    // the OAuth store, in /var/lib.
    #[cfg(target_os = "linux")]
    let roots: Vec<PathBuf> = roots
        .into_iter()
        .chain([
            PathBuf::from("/etc/modelwarden"),
            PathBuf::from("/var/lib/modelwarden"),
        ])
        .collect();
    let mut dirs = Vec::new();
    for root in roots {
        push_spelled_and_canonical(&mut dirs, root);
    }
    dirs
}

/// ModelWarden's audit folder (`audit.log_dir`), as spelled (a relative one
/// against the proxy's own working directory, as the audit writer opens it) and
/// resolved. Wherever the config puts it: the Linux and macOS defaults are
/// outside the config and state folders ( (3), Reviewer
/// ). Not when it is the agent's folder or holds it, which would close the
/// whole workspace, and not when it is a shared folder (`/`, or a
/// world-writable sticky one such as `/tmp`), which is not ModelWarden's:
/// stated limits, like the config folder's narrowing.
fn audit_private_dirs(config: &ModelWardenConfig, root: Option<&Path>) -> Vec<PathBuf> {
    let spelled = config.audit.log_dir.trim();
    if spelled.is_empty() || shared_folder(Path::new(spelled)) {
        return Vec::new();
    }
    let mut dirs = Vec::new();
    push_spelled_and_canonical(&mut dirs, PathBuf::from(spelled));
    let holds_root = root.is_some_and(|root| {
        let canonical_root = root.canonicalize().ok();
        dirs.iter().any(|dir| {
            root.starts_with(dir)
                || canonical_root
                    .as_deref()
                    .is_some_and(|root| root.starts_with(dir))
        })
    });
    if holds_root { Vec::new() } else { dirs }
}

/// The shells' start-up and login files bash, zsh and fish read on their own.
/// Outside the agent's working directory they are its own login files, which
/// often export tokens. The name is compared in lower case, so a
/// case-insensitive file system's other spellings count too.
const SHELL_STARTUP_NAMES: &[&str] = &[
    ".zshenv",
    ".zprofile",
    ".zlogin",
    ".zshrc",
    ".bash_profile",
    ".bash_login",
    ".bashrc",
    ".profile",
    // Debian's and Ubuntu's `.bashrc` sources `.bash_aliases`; ksh's, csh's and
    // tcsh's own start-up files.
    ".bash_aliases",
    ".kshrc",
    ".cshrc",
    ".tcshrc",
    ".login",
];

/// A shell start-up file by its name: one of [`SHELL_STARTUP_NAMES`]; or in
/// fish's `.config/fish`, `config.fish`, `fish_variables` (where `set -Ux`
/// keeps exported universal variables) and any file under `conf.d/`, which fish
/// sources at start-up. `functions/` stays readable: it is code the judge may
/// need. A file a start-up file sources by a name of its own choosing is a
/// stated limit; the masking is the line for it.
fn shell_startup_file(path: &Path) -> bool {
    let parts: Vec<String> = path
        .components()
        .filter_map(|part| part.as_os_str().to_str())
        .map(str::to_ascii_lowercase)
        .collect();
    let Some((name, folders)) = parts.split_last() else {
        return false;
    };
    if SHELL_STARTUP_NAMES.contains(&name.as_str()) {
        return true;
    }
    // PowerShell's profiles (`profile.ps1`, and
    // `Microsoft.PowerShell_profile.ps1` and the like).
    if name == "profile.ps1" || name.ends_with("_profile.ps1") {
        return true;
    }
    let fish = |at: usize| folders.get(at..at + 2) == Some(&[".config".into(), "fish".into()][..]);
    let in_fish = folders.len() >= 2 && fish(folders.len() - 2);
    if in_fish && matches!(name.as_str(), "config.fish" | "fish_variables") {
        return true;
    }
    (0..folders.len().saturating_sub(2)).any(|at| fish(at) && folders[at + 2] == "conf.d")
}

/// Home as spelled and, when it differs, as resolved: the anchors of
/// [`home_startup_file`].
fn startup_homes_under(home: &Path) -> Vec<PathBuf> {
    let mut homes = vec![home.to_path_buf()];
    if let Ok(canonical) = home.canonicalize()
        && canonical != home
    {
        homes.push(canonical);
    }
    homes
}

/// One of the user's own shell start-up files, anchored at home: a
/// [`SHELL_STARTUP_NAMES`] name directly in home; `config.fish` or
/// `fish_variables` in `.config/fish`, or any file under its `conf.d/`; a
/// PowerShell profile (`profile.ps1`, `*_profile.ps1`) directly in
/// `.config/powershell`, `Documents/PowerShell` or
/// `Documents/WindowsPowerShell`. The owner's block-list holds them by kind
/// (2026-11-14), and an agent working in home doesn't make them safer to send
/// out, so they are refused wherever the agent's folder is. Home's components
/// compare with the deny-side fold and the rest in lower case: over-matching
/// only refuses more. A copy elsewhere (a project's `.bashrc`) is not one of
/// them; `functions/` stays readable.
fn home_startup_file(path: &Path, homes: &[PathBuf]) -> bool {
    homes.iter().any(|home| {
        let mut parts = path.components();
        let under_home = home.components().all(|expected| {
            parts
                .next()
                .is_some_and(|actual| deny_component_eq(actual.as_os_str(), expected.as_os_str()))
        });
        if !under_home {
            return false;
        }
        let rest: Vec<String> = parts
            .map(|part| part.as_os_str().to_string_lossy().to_ascii_lowercase())
            .collect();
        match rest.as_slice() {
            [name] => SHELL_STARTUP_NAMES.contains(&name.as_str()),
            [config, fish, name] if config == ".config" && fish == "fish" => {
                matches!(name.as_str(), "config.fish" | "fish_variables")
            }
            [config, fish, conf_d, _, ..] if config == ".config" && fish == "fish" => {
                conf_d == "conf.d"
            }
            [first, second, name] => {
                let profiles = (first == ".config" && second == "powershell")
                    || (first == "documents"
                        && matches!(second.as_str(), "powershell" | "windowspowershell"));
                profiles && (name == "profile.ps1" || name.ends_with("_profile.ps1"))
            }
            _ => false,
        }
    })
}

/// `/`, or a world-writable folder with the sticky bit (a shared temp
/// folder), as resolved.
fn shared_folder(path: &Path) -> bool {
    let resolved = std::path::absolute(path)
        .ok()
        .and_then(|path| path.canonicalize().ok());
    let Some(resolved) = resolved else {
        return false;
    };
    if resolved.parent().is_none() {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(&resolved).is_ok_and(|meta| meta.permissions().mode() & 0o1002 == 0o1002)
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn push_spelled_and_canonical(paths: &mut Vec<PathBuf>, path: PathBuf) {
    let path = std::path::absolute(&path).unwrap_or(path);
    if let Ok(canonical) = path.canonicalize()
        && !paths.contains(&canonical)
    {
        paths.push(canonical);
    }
    if !paths.contains(&path) {
        paths.push(path);
    }
}

/// An active config whose directory also holds the agent's workspace (for
/// example `--config ~/config.json`, or a config at a project root). Only the
/// config, its same-stem backups and sidecars, and the license state are
/// private there, so the judge can still read the workspace.
struct SharedConfigFiles {
    dirs: Vec<PathBuf>,
    name: String,
    stem_prefix: String,
}

impl SharedConfigFiles {
    fn contains(&self, path: &Path) -> bool {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return false;
        };
        if !self.dirs.iter().any(|dir| same_path(dir, parent)) {
            return false;
        }
        let name = deny_fold_name(&name.to_string_lossy());
        name == self.name
            || name.starts_with(&self.stem_prefix)
            || name.starts_with("license-state")
    }
}

fn same_path(left: &Path, right: &Path) -> bool {
    if cfg!(windows) {
        left.to_string_lossy()
            .eq_ignore_ascii_case(&right.to_string_lossy())
    } else if HOST_DENY_FOLD == DenyFold::Exact {
        left == right
    } else {
        let mut right_parts = right.components();
        left.components().all(|left_part| {
            right_parts.next().is_some_and(|right_part| {
                deny_component_eq(left_part.as_os_str(), right_part.as_os_str())
            })
        }) && right_parts.next().is_none()
    }
}

/// Splits the active configs for one guard: a config directory that is
/// dedicated (does not contain the workspace) is private as a whole; one that
/// equals or contains the workspace root protects only the config's own files.
/// Without a known root every config directory is private (fail closed).
fn active_config_protection(root: Option<&Path>) -> (Vec<PathBuf>, Vec<SharedConfigFiles>) {
    let mut roots = Vec::new();
    if let Some(root) = root {
        push_spelled_and_canonical(&mut roots, root.to_path_buf());
    }
    let configs = ACTIVE_CONFIGS
        .read()
        .unwrap_or_else(|error| error.into_inner())
        .clone();
    let mut dirs = Vec::new();
    let mut shared = Vec::new();
    for config in configs {
        let (Some(parent), Some(name)) = (config.parent(), config.file_name()) else {
            continue;
        };
        let mut config_dirs = Vec::new();
        push_spelled_and_canonical(&mut config_dirs, parent.to_path_buf());
        let holds_workspace = roots.iter().any(|root| {
            config_dirs
                .iter()
                .any(|dir| root_inside_config_dir(root, dir))
        });
        if holds_workspace {
            let name = name.to_string_lossy();
            let stem = config
                .file_stem()
                .map(|stem| stem.to_string_lossy().into_owned())
                .unwrap_or_else(|| name.clone().into_owned());
            let (name, stem) = (deny_fold_name(&name), deny_fold_name(&stem));
            shared.push(SharedConfigFiles {
                dirs: config_dirs,
                name,
                stem_prefix: format!("{stem}."),
            });
        } else {
            for dir in config_dirs {
                if !dirs.contains(&dir) {
                    dirs.push(dir);
                }
            }
        }
    }
    (dirs, shared)
}

/// The files of each active install, wherever its config and client discovery
/// file put them (§0a step 1, D-12): the config, its credential store, the
/// discovery file, the session-mode ledger, policy and key, the local Offline
/// notes and the judge's user memory. A config at a project root narrows
/// [`active_config_protection`] to the config's own names; these stay private
/// there too.
fn active_install_files(
    config: &ModelWardenConfig,
) -> Vec<mw_core::protected_files::ProtectedFiles> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|home| !home.is_empty())
        .map(PathBuf::from);
    ACTIVE_CONFIGS
        .read()
        .unwrap_or_else(|error| error.into_inner())
        .iter()
        .map(|config_path| {
            let discovery = crate::client_discovery::discovery_path(config, config_path);
            mw_core::protected_files::ProtectedFiles::for_install(
                config_path,
                &discovery,
                home.as_deref(),
            )
        })
        .collect()
}

/// Every file the active configuration names as a secret (§0a step 1, D-12):
/// each `{"kind": "file", "path": …}` secret reference (providers, licence,
/// dashboard bearer, notifications, log drains, MCP gateway refs), the TLS
/// `key_path` and the audit chain's `signing_key_path`, as spelled and with
/// links resolved. Read from the configuration as JSON so a reference added
/// later is covered without a list to keep in step. Never opened.
fn config_secret_files(config: &ModelWardenConfig) -> Vec<PathBuf> {
    fn collect(value: &serde_json::Value, out: &mut Vec<PathBuf>) {
        match value {
            serde_json::Value::Object(map) => {
                if map.len() == 2
                    && map.get("kind").and_then(serde_json::Value::as_str) == Some("file")
                    && let Some(path) = map.get("path").and_then(serde_json::Value::as_str)
                {
                    out.push(PathBuf::from(path));
                }
                for (key, item) in map {
                    if matches!(key.as_str(), "key_path" | "signing_key_path")
                        && let Some(path) = item.as_str()
                        && !path.trim().is_empty()
                    {
                        out.push(PathBuf::from(path));
                    }
                    collect(item, out);
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    collect(item, out);
                }
            }
            _ => {}
        }
    }
    let mut named = Vec::new();
    if let Ok(value) = serde_json::to_value(config) {
        collect(&value, &mut named);
    }
    let mut files = Vec::new();
    for path in named {
        push_spelled_and_canonical(&mut files, path);
    }
    files
}

/// Keeps the configuration file this process runs with, and what
/// ModelWarden keeps beside it, out of judge file inspection for the life of
/// the process (config reloads use the same file). A symlinked config is
/// registered under both its spelling and its real target.
pub fn protect_active_config_path(path: &Path) {
    let spelled = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut files = vec![spelled.clone()];
    if let Ok(real) = spelled.canonicalize()
        && real != spelled
    {
        files.push(real);
    }
    let mut active = ACTIVE_CONFIGS
        .write()
        .unwrap_or_else(|error| error.into_inner());
    for file in files {
        if !active.contains(&file) {
            active.push(file);
        }
    }
}

fn home_secret_dirs_under(home: &Path) -> Vec<PathBuf> {
    let canonical = home.canonicalize().ok();
    // One component at a time: a Windows verbatim (`\\?\`) canonical home
    // keeps `/` literal, so `join(".config/gcloud")` would make a single
    // component that never matches.
    let under = |base: &Path, relative: &str| {
        let mut dir = base.to_path_buf();
        dir.extend(relative.split('/'));
        dir
    };
    let mut dirs = Vec::new();
    for relative in HOME_SECRET_DIRS
        .iter()
        .chain(mw_core::credential_paths::JUDGE_ONLY_STORE_DIRS)
    {
        dirs.push(under(home, relative));
        if let Some(canonical) = &canonical
            && canonical != home
        {
            dirs.push(under(canonical, relative));
        }
    }
    dirs
}

fn home_secret_dirs() -> Vec<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|home| !home.is_empty())
        .map(|home| home_secret_dirs_under(Path::new(&home)))
        .unwrap_or_default()
}

fn private_path(path: &Path, private_dirs: &[PathBuf]) -> bool {
    private_dirs.iter().any(|dir| deny_starts_with(path, dir))
}

/// Whether the workspace root is the config directory or inside it, compared
/// exactly and component by component on purpose: this test decides whether
/// protection **narrows** to the config's named files, so it must never use
/// the deny-side fold. A case-variant spelling of the config directory keeps
/// the whole directory private.
fn root_inside_config_dir(root: &Path, dir: &Path) -> bool {
    root.starts_with(dir)
}

/// Path classes recorded for `escapes_root` and `read_error` refusals. Fixed
/// labels only, never paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
enum RefusalPathClass {
    /// Relative, with no known working directory to resolve it against.
    Relative = 0,
    /// Inside the agent's working directory (a missing file there).
    Workspace,
    Tmp,
    HomeConfig,
    Home,
    Other,
}

impl RefusalPathClass {
    const ALL: [Self; 6] = [
        Self::Relative,
        Self::Workspace,
        Self::Tmp,
        Self::HomeConfig,
        Self::Home,
        Self::Other,
    ];

    const fn label(self) -> &'static str {
        match self {
            Self::Relative => "relative",
            Self::Workspace => "workspace",
            Self::Tmp => "tmp",
            Self::HomeConfig => "home_config",
            Self::Home => "home",
            Self::Other => "other",
        }
    }
}

/// Directories used to classify a requested path before it is read.
#[derive(Debug, Clone, Default)]
struct RefusalPathRoots {
    tmp: Vec<PathBuf>,
    home: Option<PathBuf>,
    home_config: Vec<PathBuf>,
}

impl RefusalPathRoots {
    fn from_env() -> Self {
        let mut roots = Self::default();
        {
            roots.tmp.push(PathBuf::from("/tmp"));
            roots.tmp.push(PathBuf::from("/var/tmp"));
            if let Some(path) = nonempty_env("TMPDIR") {
                roots.tmp.push(PathBuf::from(path));
            }
            roots.home = nonempty_env("HOME").map(PathBuf::from);
        }
        if let Some(home) = &roots.home {
            for relative in [".config", ".local", ".cache"] {
                roots.home_config.push(home.join(relative));
            }
        }
        roots
    }

    /// The class of `requested` as the agent spelled it. `~/` resolves against
    /// the home directory and a relative path against `workspace`, lexically
    /// (`..` steps up), so a relative path that escapes the working directory
    /// is classed by where it lands.
    fn classify(&self, requested: &str, workspace: Option<&Path>) -> RefusalPathClass {
        let trimmed = requested.trim();
        let home_relative = trimmed
            .strip_prefix("~/")
            .or_else(|| trimmed.strip_prefix("~\\"));
        let path = match (home_relative, &self.home, workspace) {
            (Some(rest), Some(home), _) => lexical_join(home, Path::new(rest)),
            (Some(_), None, _) => return RefusalPathClass::Relative,
            _ if Path::new(trimmed).is_absolute() => PathBuf::from(trimmed),
            (_, _, Some(workspace)) => lexical_join(workspace, Path::new(trimmed)),
            _ => return RefusalPathClass::Relative,
        };
        if workspace.is_some_and(|workspace| path.starts_with(workspace)) {
            return RefusalPathClass::Workspace;
        }
        if self.tmp.iter().any(|root| path.starts_with(root)) {
            return RefusalPathClass::Tmp;
        }
        if self.home_config.iter().any(|root| path.starts_with(root)) {
            return RefusalPathClass::HomeConfig;
        }
        if self
            .home
            .as_ref()
            .is_some_and(|home| path.starts_with(home))
        {
            return RefusalPathClass::Home;
        }
        RefusalPathClass::Other
    }
}

fn nonempty_env(name: &str) -> Option<std::ffi::OsString> {
    std::env::var_os(name).filter(|value| !value.is_empty())
}

/// `base.join(relative)` with `.` dropped and `..` stepping up, without
/// touching the file system. For classification only, never for access.
fn lexical_join(base: &Path, relative: &Path) -> PathBuf {
    let mut joined = base.to_path_buf();
    for component in relative.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                joined.pop();
            }
            other => joined.push(other.as_os_str()),
        }
    }
    joined
}

/// The reasons that also record a requested-path class.
const CLASSED_REFUSALS: [JudgeFileRefusal; 2] =
    [JudgeFileRefusal::EscapesRoot, JudgeFileRefusal::ReadError];

/// The `role` slot spelling of a kind (see [`JudgeFileGuard::begin_role`]).
fn role_index(kind: JudgeUnavailableKind) -> u8 {
    JudgeUnavailableKind::ALL
        .iter()
        .position(|candidate| *candidate == kind)
        .map_or(0, |index| index as u8)
}

fn role_at(index: u8) -> JudgeUnavailableKind {
    JudgeUnavailableKind::ALL
        .get(index as usize)
        .copied()
        .unwrap_or(JudgeUnavailableKind::Tool)
}

/// The fixed cause a refusal reason stands for, for
/// `JudgeContextCounts::unavailable_by_cause`. Three `read_error` sites name a
/// more precise cause than the reason alone (`not_text`, an unrepresentable
/// path, a script that changed) and pass it themselves.
fn cause_of_reason(reason: JudgeFileRefusal) -> JudgeUnavailableCause {
    match reason {
        JudgeFileRefusal::ShareOff => JudgeUnavailableCause::ShareDisabled,
        // No home directory to expand `~` against: the root the path needed
        // was unknown, so the file itself was never examined.
        JudgeFileRefusal::HomeUnset => JudgeUnavailableCause::RootUnknown,
        JudgeFileRefusal::RootUnknown => JudgeUnavailableCause::RootUnknown,
        JudgeFileRefusal::EscapesRoot => JudgeUnavailableCause::EscapesRoot,
        JudgeFileRefusal::SymlinkEscape => JudgeUnavailableCause::SymlinkRefused,
        JudgeFileRefusal::ModelwardenState => JudgeUnavailableCause::ModelwardenState,
        JudgeFileRefusal::Sensitive => JudgeUnavailableCause::Sensitive,
        JudgeFileRefusal::BlockedPrefix => JudgeUnavailableCause::BlockedPrefix,
        JudgeFileRefusal::ReadError => JudgeUnavailableCause::IoOther,
        // A share or device the agent's working directory is not on is
        // outside it; the file itself was never examined.
        JudgeFileRefusal::NetworkPath => JudgeUnavailableCause::EscapesRoot,
        JudgeFileRefusal::NotOwnTempFile => JudgeUnavailableCause::NotOwnTempFile,
        JudgeFileRefusal::CdAmbiguous => JudgeUnavailableCause::CdAmbiguous,
    }
}

/// The fixed cause of an error the inner wrapper (or a blocked-prefix check)
/// returned. A local file-system failure keeps its [`std::io::ErrorKind`];
/// anything that crossed a transport boundary has none and is `io_other`.
fn cause_of_error(error: &WrapperAccessError) -> JudgeUnavailableCause {
    match error {
        WrapperAccessError::BlockedPrefix { .. } => JudgeUnavailableCause::BlockedPrefix,
        WrapperAccessError::Io { kind, .. } => match kind {
            std::io::ErrorKind::NotFound => JudgeUnavailableCause::NotFound,
            std::io::ErrorKind::PermissionDenied => JudgeUnavailableCause::PermissionDenied,
            // Reading a directory as a file.
            std::io::ErrorKind::IsADirectory => JudgeUnavailableCause::NotRegularFile,
            _ => JudgeUnavailableCause::IoOther,
        },
        WrapperAccessError::Transport(_) => JudgeUnavailableCause::IoOther,
        WrapperAccessError::ReadableOnRequest(_) => JudgeUnavailableCause::OnRequest,
    }
}

/// Refusals and failed reads seen by one guard (one evaluation), by fixed
/// category. Feeds `JudgeContextCounts::refused_by_reason`,
/// `JudgeContextCounts::refused_by_class` and
/// `JudgeContextCounts::unavailable_by_cause`.
#[derive(Debug, Default)]
struct RefusalTally {
    reasons: [AtomicU32; JudgeFileRefusal::ALL.len()],
    classes: [[AtomicU32; RefusalPathClass::ALL.len()]; CLASSED_REFUSALS.len()],
    /// `"<kind>/<class>/<cause>"` counts. A map, not an array: the key space
    /// is three fixed label sets and the guard sees few reads per evaluation.
    causes: std::sync::Mutex<BTreeMap<String, u32>>,
    /// The origin of each unavailable judge tool read
    /// (`JudgeContextCounts::refused_origin`), fixed labels only.
    origins: std::sync::Mutex<BTreeMap<String, u32>>,
}

impl RefusalTally {
    fn note(&self, reason: JudgeFileRefusal) {
        let index = JudgeFileRefusal::ALL
            .iter()
            .position(|candidate| *candidate == reason)
            .expect("every refusal is listed in JudgeFileRefusal::ALL");
        self.reasons[index].fetch_add(1, Ordering::Relaxed);
    }

    fn note_class(&self, reason: JudgeFileRefusal, class: RefusalPathClass) {
        let Some(index) = CLASSED_REFUSALS
            .iter()
            .position(|candidate| *candidate == reason)
        else {
            return;
        };
        self.classes[index][class as usize].fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> BTreeMap<String, u32> {
        JudgeFileRefusal::ALL
            .iter()
            .zip(&self.reasons)
            .map(|(reason, count)| (reason, count.load(Ordering::Relaxed)))
            .filter(|(_, count)| *count > 0)
            .map(|(reason, count)| (reason.label().to_string(), count))
            .collect()
    }

    fn class_snapshot(&self) -> BTreeMap<String, u32> {
        let mut counts = BTreeMap::new();
        for (reason_index, reason) in CLASSED_REFUSALS.iter().enumerate() {
            for (class_index, class) in RefusalPathClass::ALL.iter().enumerate() {
                let count = self.classes[reason_index][class_index].load(Ordering::Relaxed);
                if count > 0 {
                    counts.insert(format!("{}/{}", reason.label(), class.label()), count);
                }
            }
        }
        counts
    }

    fn note_cause(
        &self,
        kind: JudgeUnavailableKind,
        class: RefusalPathClass,
        cause: JudgeUnavailableCause,
    ) {
        let key = mw_core::judge_observation::unavailable_cause_key(kind, class.label(), cause);
        let mut counts = self
            .causes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *counts.entry(key).or_default() += 1;
    }

    fn cause_snapshot(&self) -> BTreeMap<String, u32> {
        self.causes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn note_origin(&self, origin: &'static str, cause: JudgeUnavailableCause) {
        let mut counts = self
            .origins
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *counts
            .entry(format!("{origin}/{}", cause.label()))
            .or_default() += 1;
    }

    fn origin_snapshot(&self) -> BTreeMap<String, u32> {
        self.origins
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

pub(crate) struct JudgeFileGuard<'a> {
    inner: &'a dyn WrapperClient,
    /// The agent's cwd: the base relative paths join on.
    root: Result<PathBuf, String>,
    /// The validated project folder that holds `root`
    /// ([`JudgeClientRoot::boundary`]): reads are contained in it instead of
    /// in `root` (root drift, option (b)). None keeps `root` as the boundary.
    boundary: Option<PathBuf>,
    /// The user's home folder (canonical when it exists): what `~` names
    /// (§0a step 3 (2), W-18). None when unknown, and `~` is then refused.
    home: Option<PathBuf>,
    private_dirs: Vec<PathBuf>,
    private_config_files: Vec<SharedConfigFiles>,
    /// The active installs' own files (§0a step 1).
    install_files: Vec<mw_core::protected_files::ProtectedFiles>,
    /// Files the active configuration names as secrets (§0a step 1).
    config_secret_files: Vec<PathBuf>,
    secret_dirs: Vec<PathBuf>,
    /// Home as spelled and as resolved, for the user's own start-up files
    /// ([`home_startup_file`]). Empty when the environment names no home
    /// (`HOME`, else `USERPROFILE`): the home rule is then off, and the
    /// by-name rule outside the agent's folder still holds.
    startup_homes: Vec<PathBuf>,
    /// WSL's automount root, where Windows homes are reachable from Linux
    /// (`/mnt`; a test points it at a fixture).
    mount_root: PathBuf,
    share: bool,
    redact_keys: Vec<String>,
    dlp: Arc<mw_core::dlp::DlpEngine>,
    refusals: RefusalTally,
    refusal_roots: RefusalPathRoots,
    blocked_prefixes: Vec<String>,
    /// The programs in `heuristics.visible_command_programs`: a listed runner
    /// runs the command after its `--`, and that command is executed by this
    /// call (the same reading the heuristics take).
    visible_runners: Vec<String>,
    command_scope: Option<executed::CommandScope>,
    relative_caveat: Option<RelativePathCaveat>,
    /// Maximum bytes read whole for an executed file
    /// ([`executed::executed_file_max_bytes`]).
    executed_max_bytes: usize,
    /// Configured line and byte bounds for scoped file reads
    /// (`judge.script_inspection_lines` and `judge.context_token_budget`).
    scoped_bounds: crate::wrapper_client::FileReadBounds,
    /// Whether paths are read the Windows way, where a share or namespace
    /// spelling opens a network share or device (`network_path`). Always
    /// `cfg!(windows)` outside tests, which turn it on to test the refusal on
    /// every host. A remote wrapper on Windows behind a non-Windows proxy is
    /// not covered: the wrapper protocol carries no platform yet, so that
    /// surface stays open for its follow-up.
    windows_paths: bool,
    /// Which consumer is reading right now: a script, a referenced file or the
    /// judge's own tool. It only names the kind of an unavailable read in
    /// `unavailable_by_cause`; reads through one guard do not overlap, and the
    /// default (`tool`) is what a direct `read_file` means.
    role: std::sync::atomic::AtomicU8,
}

impl<'a> JudgeFileGuard<'a> {
    pub(crate) fn new(
        inner: &'a dyn WrapperClient,
        root: Result<PathBuf, String>,
        config: &ModelWardenConfig,
    ) -> Self {
        let (config_dirs, private_config_files) =
            active_config_protection(root.as_ref().ok().map(PathBuf::as_path));
        let mut private_dirs = modelwarden_private_dirs();
        let audit_dirs = audit_private_dirs(config, root.as_ref().ok().map(PathBuf::as_path));
        for dir in config_dirs.into_iter().chain(audit_dirs) {
            if !private_dirs.contains(&dir) {
                private_dirs.push(dir);
            }
        }
        Self {
            inner,
            root,
            boundary: None,
            home: home_dir().map(|home| home.canonicalize().unwrap_or(home)),
            private_dirs,
            private_config_files,
            install_files: active_install_files(config),
            config_secret_files: config_secret_files(config),
            secret_dirs: home_secret_dirs(),
            startup_homes: home_dir()
                .map(|home| startup_homes_under(&home))
                .unwrap_or_default(),
            mount_root: PathBuf::from("/mnt"),
            share: config.judge.share_file_contents,
            redact_keys: config.redact_keys.clone(),
            dlp: Arc::new(mw_core::dlp::DlpEngine::from_config(&config.dlp)),
            refusals: RefusalTally::default(),
            refusal_roots: RefusalPathRoots::from_env(),
            blocked_prefixes: config.judge.blocked_prefixes.clone(),
            visible_runners: config.heuristics.visible_command_programs.clone(),
            command_scope: None,
            relative_caveat: None,
            executed_max_bytes: executed::executed_file_max_bytes(config),
            scoped_bounds: executed::scoped_file_read_bounds(config),
            windows_paths: cfg!(windows),
            role: std::sync::atomic::AtomicU8::new(role_index(JudgeUnavailableKind::Tool)),
        }
    }

    /// Contain reads in the client's validated project folder (boundary`])
    /// while relative paths keep joining on the cwd. Taken only when it holds
    /// the cwd root; anything else leaves the cwd as the boundary.
    pub(crate) fn with_boundary(mut self, boundary: Option<&Path>) -> Self {
        if let (Ok(root), Some(boundary)) = (self.root.as_ref(), boundary)
            && root.starts_with(boundary)
            && root.as_path() != boundary
        {
            self.boundary = Some(boundary.to_path_buf());
        }
        self
    }

    /// Where reads are contained: the project boundary, else the cwd root.
    fn containment<'s>(&'s self, root: &'s Path) -> &'s Path {
        self.boundary.as_deref().unwrap_or(root)
    }

    /// Whether `path` lies outside the containment limit (the boundary, else
    /// the root), spelled or canonical; true while the root is unknown. Only
    /// widens a refusal (the store rule in `admit`), or keeps a route that
    /// admits files outside the limit to those (B's dotted names, and an
    /// absolute request for a join after a `cd` on its own line), never an
    /// admission of its own.
    fn outside_containment(&self, path: &Path) -> bool {
        let Ok(root) = self.root.as_ref() else {
            return true;
        };
        let limit = self.containment(root);
        let canonical_limit = limit.canonicalize().ok();
        !(path.starts_with(limit)
            || canonical_limit
                .as_deref()
                .is_some_and(|limit| path.starts_with(limit)))
    }

    /// What a `~` path names (§0a step 3 (2), W-18): `Ok(None)` when `text`
    /// does not start with `~`; the home folder's path for `~` or `~/…`.
    /// Refused, and never joined onto the root: `~user/…` (another user's
    /// home) and any `~` while the home folder is unknown.
    fn resolve_tilde(
        &self,
        requested: &str,
        text: &str,
    ) -> Result<Option<PathBuf>, WrapperAccessError> {
        if !text.starts_with('~') {
            return Ok(None);
        }
        match (home_relative(text), self.home.as_ref()) {
            (Some(rest), Some(home)) => Ok(Some(home.join(rest))),
            (Some(_), None) => Err(self.refuse_as(
                JudgeFileRefusal::HomeUnset,
                requested,
                "cannot resolve ~ without a home directory",
            )),
            (None, _) => Err(self.refuse_requested_as(
                JudgeFileRefusal::EscapesRoot,
                requested,
                format!("path {requested:?} names another user's home folder; it is not resolved"),
            )),
        }
    }

    /// A test's own home folder, so `~` pins never read the real `$HOME`.
    #[cfg(test)]
    pub(crate) fn with_home(mut self, home: Option<PathBuf>) -> Self {
        self.home = home.map(|home| home.canonicalize().unwrap_or(home));
        self
    }

    /// Read paths the Windows way on any host, so the `network_path`
    /// refusal is tested everywhere.
    #[cfg(test)]
    pub(crate) fn with_windows_paths(mut self) -> Self {
        self.windows_paths = true;
        self
    }

    /// Whether touching `text` could open a network share or device the
    /// agent's working directory is not on ([`mw_core::network_path::off_root`]).
    /// Checked on the spelling as given and trimmed, before any file-system
    /// call on it.
    fn off_root_network(&self, text: &str) -> bool {
        let root = self.root.as_deref().ok();
        mw_core::network_path::off_root(text, root, self.windows_paths)
            || mw_core::network_path::off_root(text.trim(), root, self.windows_paths)
    }

    /// Refuse `requested` as `network_path` when it names a share or device
    /// the agent's working directory is not on. The refusal itself touches
    /// nothing: its class is lexical, and [`Self::kind_of`] stops at
    /// [`Self::candidate`], which admits no such path.
    fn refuse_network(&self, requested: &str) -> Result<(), WrapperAccessError> {
        if self.off_root_network(requested) {
            return Err(self.refuse_requested_as(
                JudgeFileRefusal::NetworkPath,
                requested,
                format!(
                    "path {requested:?} names a network share or device that is not the agent's working directory; it is never opened for the judge"
                ),
            ));
        }
        Ok(())
    }

    /// Point the mounted-home matcher at a fixture instead of `/mnt`.
    #[cfg(test)]
    pub(crate) fn with_mount_root(mut self, mount_root: PathBuf) -> Self {
        self.mount_root = mount_root;
        self
    }

    /// Name `caveat` when a relative path is missing under the root (H0).
    pub(crate) fn with_relative_caveat(mut self, caveat: Option<RelativePathCaveat>) -> Self {
        self.relative_caveat = caveat;
        self
    }

    /// A read error for `requested` (read at `resolved`). Under a caveat, a
    /// relative path that does not exist names the caveat instead of the bare
    /// missing-file error. Policy refusals, other failures and paths that
    /// exist keep their own message.
    fn relative_miss(
        &self,
        requested: &str,
        resolved: &str,
        error: WrapperAccessError,
    ) -> WrapperAccessError {
        let Some(caveat) = self.relative_caveat else {
            return error;
        };
        let trimmed = requested.trim();
        let relative = !Path::new(trimmed).is_absolute() && !trimmed.starts_with('~');
        let missing = matches!(
            std::fs::symlink_metadata(resolved),
            Err(failure) if failure.kind() == std::io::ErrorKind::NotFound
        );
        if relative
            && missing
            && matches!(
                error,
                WrapperAccessError::Transport(_) | WrapperAccessError::Io { .. }
            )
        {
            return WrapperAccessError::Transport(caveat.missing(trimmed));
        }
        error
    }

    /// Refusals and failed reads so far through this guard (prompt hydration
    /// and judge file tools), by category label. Only categories that
    /// occurred are present.
    pub(crate) fn refusals_by_reason(&self) -> BTreeMap<String, u32> {
        self.refusals.snapshot()
    }

    /// Refusal and read-error counts for the two path-shaped reasons, keyed
    /// `"<reason>/<class>"`. Only categories that occurred are present.
    pub(crate) fn refusals_by_class(&self) -> BTreeMap<String, u32> {
        self.refusals.class_snapshot()
    }

    /// Why each unavailable read failed, keyed `"<kind>/<class>/<cause>"`
    /// (`JudgeContextCounts::unavailable_by_cause`).
    pub(crate) fn unavailable_by_cause(&self) -> BTreeMap<String, u32> {
        self.refusals.cause_snapshot()
    }

    /// Where each unavailable judge tool read's path came from
    /// (`JudgeContextCounts::refused_origin`).
    pub(crate) fn refused_origin(&self) -> BTreeMap<String, u32> {
        self.refusals.origin_snapshot()
    }

    /// The kind an unavailable read is counted under.
    fn role(&self) -> JudgeUnavailableKind {
        role_at(self.role.load(Ordering::Relaxed))
    }

    /// Read as `kind` until [`Self::end_role`]. Returns the kind to restore.
    /// Reads through one guard are sequential (one hydration loop, one tool
    /// call at a time), so a single slot is enough.
    pub(crate) fn begin_role(&self, kind: JudgeUnavailableKind) -> JudgeUnavailableKind {
        role_at(self.role.swap(role_index(kind), Ordering::Relaxed))
    }

    pub(crate) fn end_role(&self, previous: JudgeUnavailableKind) {
        self.role.store(role_index(previous), Ordering::Relaxed);
    }

    /// Count one unavailable read under the current role, the class of
    /// `requested` and `cause`.
    fn note_unavailable(&self, requested: &str, cause: JudgeUnavailableCause) {
        let kind = self.kind_of(requested);
        self.refusals
            .note_cause(kind, self.class_of(requested), cause);
        // Every refused judge read, an executed file's included (`kind_of`
        // calls that one `Script`; (6)).
        if self.role() == JudgeUnavailableKind::Tool {
            self.refusals.note_origin(self.origin_of(requested), cause);
        }
    }

    /// Where a path the judge's own tools asked for came from. Lexical, from
    /// what this call and its shown scripts name; one metadata call for the
    /// folder test.
    fn origin_of(&self, requested: &str) -> &'static str {
        let Some(candidate) = self.candidate(requested) else {
            return "unnamed";
        };
        if std::fs::metadata(&candidate).is_ok_and(|metadata| metadata.is_dir()) {
            return "directory";
        }
        self.command_scope
            .as_ref()
            .and_then(|scope| scope.origin_of(&candidate))
            .unwrap_or("unnamed")
    }

    /// The kind of an unavailable read of `requested`.
    ///
    /// A file this command executes is a `script` read, whoever asked for
    /// it: the judge's own `read_file` of the command's program word (a
    /// launcher, for instance) is the same file the command runs. Every
    /// other read keeps the consumer's role: `file` for a referenced file,
    /// `script` for an invoked script, `tool` for the judge's own tool.
    fn kind_of(&self, requested: &str) -> JudgeUnavailableKind {
        let role = self.role();
        if role != JudgeUnavailableKind::Tool {
            return role;
        }
        let Some(scope) = self.command_scope.as_ref() else {
            return role;
        };
        let Some(candidate) = self.candidate(requested) else {
            return role;
        };
        let Ok(canonical) = candidate.canonicalize() else {
            return role;
        };
        if scope.admits(&canonical) {
            JudgeUnavailableKind::Script
        } else {
            role
        }
    }

    fn refuse(message: impl Into<String>) -> WrapperAccessError {
        WrapperAccessError::Transport(format!("{POLICY_PREFIX} {}", message.into()))
    }

    /// [`Self::refuse`], counted under `reason` and its fixed cause.
    fn refuse_as(
        &self,
        reason: JudgeFileRefusal,
        requested: &str,
        message: impl Into<String>,
    ) -> WrapperAccessError {
        self.refusals.note(reason);
        self.note_unavailable(requested, cause_of_reason(reason));
        Self::refuse(message)
    }

    /// The class a refused `requested` path is counted under.
    fn class_of(&self, requested: &str) -> RefusalPathClass {
        self.refusal_roots
            .classify(requested, self.root.as_deref().ok())
    }

    /// [`Self::refuse`], counted under `reason` and, for the two path-shaped
    /// reasons, under the class of the requested path.
    fn refuse_requested_as(
        &self,
        reason: JudgeFileRefusal,
        requested: &str,
        message: impl Into<String>,
    ) -> WrapperAccessError {
        self.refusals.note_class(reason, self.class_of(requested));
        self.refuse_as(reason, requested, message)
    }

    /// A `read_error` refusal whose cause is more precise than the reason:
    /// a file that is not plain text, a path that cannot be represented, a
    /// script that changed between discovery and inspection.
    fn refuse_read_error_as(
        &self,
        cause: JudgeUnavailableCause,
        requested: &str,
        message: impl Into<String>,
    ) -> WrapperAccessError {
        self.count_read_error_as(cause, requested);
        Self::refuse(message)
    }

    /// The counts [`Self::refuse_read_error_as`] makes, for a refusal that
    /// carries its own typed error.
    fn count_read_error_as(&self, cause: JudgeUnavailableCause, requested: &str) {
        self.refusals
            .note_class(JudgeFileRefusal::ReadError, self.class_of(requested));
        self.refusals.note(JudgeFileRefusal::ReadError);
        self.note_unavailable(requested, cause);
    }

    /// Count an error from the inner wrapper (or the blocked-prefix check)
    /// and pass it through unchanged.
    fn inner_failure(&self, requested: &str, error: WrapperAccessError) -> WrapperAccessError {
        match &error {
            WrapperAccessError::BlockedPrefix { .. } => {
                self.refusals.note(JudgeFileRefusal::BlockedPrefix);
            }
            WrapperAccessError::Transport(_)
            | WrapperAccessError::Io { .. }
            | WrapperAccessError::ReadableOnRequest(_) => {
                self.refusals.note(JudgeFileRefusal::ReadError);
                self.refusals
                    .note_class(JudgeFileRefusal::ReadError, self.class_of(requested));
            }
        }
        self.note_unavailable(requested, cause_of_error(&error));
        error
    }

    /// Resolve and police one requested path. Returns the absolute path to
    /// hand to the inner wrapper.
    fn is_private(&self, path: &Path) -> bool {
        private_path(path, &self.private_dirs)
            || self
                .private_config_files
                .iter()
                .any(|files| files.contains(path))
            || path.to_str().is_some_and(|word| {
                self.install_files
                    .iter()
                    .any(|files| files.is_protected(word) || files.is_secret(word))
            })
    }

    /// Whether `path` is a file the active configuration names as a secret.
    fn is_config_secret(&self, path: &Path) -> bool {
        self.config_secret_files
            .iter()
            .any(|secret| same_path(secret, path))
    }

    fn admit(&self, requested: &str) -> Result<String, WrapperAccessError> {
        if !self.share {
            return Err(self.refuse_as(
                JudgeFileRefusal::ShareOff,
                requested,
                "file contents are not shared with the judge (judge.share_file_contents is off)",
            ));
        }
        self.refuse_network(requested)?;
        let trimmed = requested.trim();
        // `~` names the home folder, never `<root>/~` (§0a step 3 (2)).
        let home_path = self.resolve_tilde(requested, trimmed)?;
        let expanded = home_path.unwrap_or_else(|| PathBuf::from(trimmed));
        let candidate = if expanded.is_absolute() {
            expanded
        } else {
            let root = self.root.as_ref().map_err(|reason| {
                self.refuse_as(
                    JudgeFileRefusal::RootUnknown,
                    trimmed,
                    format!("relative path {trimmed:?} not read: {reason}"),
                )
            })?;
            let limit = self.containment(root);
            contained_join_within(root, limit, &expanded).ok_or_else(|| {
                self.refuse_requested_as(
                    JudgeFileRefusal::EscapesRoot,
                    trimmed,
                    format!("relative path {trimmed:?} escapes the agent's working directory"),
                )
            })?;
            // The lexical join above is only the containment check. The read
            // opens the raw spelling, so the kernel resolves a `..` from the
            // physical folder: a link before it can't put the lexical decoy in
            // place of the file the command reads (, Reviewer
            // ). The canonical check below bounds where that lands.
            let joined = root.join(&expanded);
            if let Ok(canonical) = joined.canonicalize()
                && !canonical.starts_with(limit)
            {
                return Err(self.refuse_as(
                    JudgeFileRefusal::SymlinkEscape,
                    trimmed,
                    format!(
                        "relative path {trimmed:?} leaves the agent's working directory through a symlink"
                    ),
                ));
            }
            joined
        };
        let canonical = candidate.canonicalize().ok();
        if self.is_private(&candidate)
            || canonical
                .as_deref()
                .is_some_and(|path| self.is_private(path))
        {
            return Err(self.refuse_as(
                JudgeFileRefusal::ModelwardenState,
                trimmed,
                format!(
                    "{} is in ModelWarden's own configuration or state; its contents are never shared with the judge",
                    candidate.display()
                ),
            ));
        }
        if self.is_config_secret(&candidate)
            || canonical
                .as_deref()
                .is_some_and(|path| self.is_config_secret(path))
        {
            return Err(self.refuse_as(
                JudgeFileRefusal::Sensitive,
                trimmed,
                format!(
                    "{} is a secret file named in ModelWarden's active configuration; its contents are never shared with the judge",
                    candidate.display()
                ),
            ));
        }
        if private_path(&candidate, &self.secret_dirs)
            || canonical
                .as_deref()
                .is_some_and(|path| private_path(path, &self.secret_dirs))
        {
            return Err(self.refuse_as(
                JudgeFileRefusal::Sensitive,
                trimmed,
                format!(
                    "{} is in a credential store under the home directory; its contents are never shared with the judge",
                    candidate.display()
                ),
            ));
        }
        // The user's own start-up files, wherever the agent's folder is, by the
        // spelling or where it resolves (a link in a project that lands on
        // `~/.bashrc`), whether the call runs or reads them. The by-name rule
        // below still covers any start-up file outside the folder.
        if std::iter::once(candidate.as_path())
            .chain(canonical.as_deref())
            .any(|path| home_startup_file(path, &self.startup_homes))
        {
            return Err(self.refuse_as(
                JudgeFileRefusal::Sensitive,
                trimmed,
                format!(
                    "{} is one of the user's own shell start-up files; its contents are never shared with the judge",
                    candidate.display()
                ),
            ));
        }
        // Outside the agent's working directory a store has no fixed place
        // (another account's home, a copied or mounted one, or no HOME at all),
        // so a path through one is refused wherever it is. Inside the folder
        // the home-anchored rule above stays: a repository's own `.docker/`
        // costs nothing ( (2), ).
        if std::iter::once(candidate.as_path())
            .chain(canonical.as_deref())
            .any(|path| {
                self.outside_containment(path) && mw_core::credential_paths::holds_store_dir(path)
            })
        {
            return Err(self.refuse_as(
                JudgeFileRefusal::Sensitive,
                trimmed,
                format!(
                    "{} is in a credential or private-data store outside the agent's working directory; its contents are never shared with the judge",
                    candidate.display()
                ),
            ));
        }
        // A shell start-up file outside the agent's working directory, by its
        // spelling or where it resolves, whether the call runs it or reads it
        // (the data branch's offer passes here too). A copy inside the folder
        // reads as before. Permanent: the owner keeps these blocked, as entries
        // on the list of what they specifically don't want shown (2026-11-14,
        // Reviewer
        // ); a new sensitive kind is a new entry, not a folder fence.
        if std::iter::once(candidate.as_path())
            .chain(canonical.as_deref())
            .any(|path| self.outside_containment(path) && shell_startup_file(path))
        {
            return Err(self.refuse_as(
                JudgeFileRefusal::Sensitive,
                trimmed,
                format!(
                    "{} is a shell start-up file outside the agent's working directory; its contents are never shared with the judge",
                    candidate.display()
                ),
            ));
        }
        // A Windows home mounted under WSL's automount root keeps its
        // credential stores and ModelWarden's own state closed for any user,
        // for relative and absolute requests alike.
        for path in std::iter::once(candidate.as_path()).chain(canonical.as_deref()) {
            match cross_form::mounted_home_store(path, &self.mount_root, HOME_SECRET_DIRS) {
                Some(cross_form::MountedStore::ModelwardenState) => {
                    return Err(self.refuse_as(
                        JudgeFileRefusal::ModelwardenState,
                        trimmed,
                        format!(
                            "{} is in ModelWarden's own configuration or state in a mounted Windows home; its contents are never shared with the judge",
                            candidate.display()
                        ),
                    ));
                }
                Some(cross_form::MountedStore::Credential) => {
                    return Err(self.refuse_as(
                        JudgeFileRefusal::Sensitive,
                        trimmed,
                        format!(
                            "{} is in a credential store of a mounted Windows home; its contents are never shared with the judge",
                            candidate.display()
                        ),
                    ));
                }
                None => {}
            }
        }
        if let Some(kind) = sensitive_path(&candidate) {
            return Err(self.refuse_as(
                JudgeFileRefusal::Sensitive,
                trimmed,
                format!(
                    "{} is a {kind}; its contents are never shared with the judge",
                    candidate.display()
                ),
            ));
        }
        if let Ok(canonical) = candidate.canonicalize()
            && let Some(kind) = sensitive_path(&canonical)
        {
            return Err(self.refuse_as(
                JudgeFileRefusal::Sensitive,
                trimmed,
                format!(
                    "{} resolves to a {kind}; its contents are never shared with the judge",
                    candidate.display()
                ),
            ));
        }
        Ok(candidate.to_string_lossy().into_owned())
    }

    fn redact(&self, text: &str) -> String {
        redact_file_text(text, &self.redact_keys, &self.dlp)
    }
}

/// Redact text before it can reach a judge provider: credential patterns,
/// `redact_keys` and the DLP secret patterns. Used for file contents and for
/// client-supplied conversation context.
pub(crate) fn redact_all_for_judge<'t>(
    texts: impl IntoIterator<Item = &'t str>,
    config: &ModelWardenConfig,
) -> Vec<String> {
    let dlp = mw_core::dlp::DlpEngine::from_config(&config.dlp);
    texts
        .into_iter()
        .map(|text| redact_with(text, &config.redact_keys, &dlp, false))
        .collect()
}

/// JSON arrays and flat objects under secret-named keys (`"api_keys": [...]`,
/// `"client_key": {...}`), which the scalar credential patterns do not cover.
fn redact_secret_arrays(text: &str, keep_operators: bool) -> String {
    static SECRET_ARRAY: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r#"(?i)("[a-z0-9_\-]*(?:key|keys|token|tokens|secret|secrets|password|passwords|credential|credentials)"\s*:\s*)(?:\[[^\]]*\]|\{[^}]*\})"#,
        )
        .expect("static secret-array pattern")
    });
    SECRET_ARRAY
        .replace_all(text, |captures: &regex::Captures<'_>| {
            let masked = format!("{}[\"<redacted>\"]", &captures[1]);
            if keep_operators && mw_core::redaction::removes_operator(&captures[0], &masked) {
                // Each item keeps its operators, and the runs around them are
                // masked.
                mw_core::secret_containers::mask_secret_containers(
                    &captures[0],
                    "<redacted>",
                    |_| true,
                    |value| Some(file_value_mask(value)),
                )
            } else {
                masked
            }
        })
        .into_owned()
}

/// What a file's contents shown to the judge put in place of a secret span: the
/// mask, or for a span holding a shell operator, the operators with the runs
/// around them masked.
fn file_value_mask(value: &str) -> String {
    if mw_core::redaction::removes_operator(value, "<redacted>") {
        mw_core::redaction::mask_segments(value)
    } else {
        "<redacted>".to_owned()
    }
}

/// A file's contents for the judge: [`redact_with`] keeping every shell
/// operator, then the literal value of a secret-named assignment. Never for the
/// conversation context, where it would mask the user's own words.
fn redact_file_text(text: &str, redact_keys: &[String], dlp: &mw_core::dlp::DlpEngine) -> String {
    secret_names::redact_secret_named_assignments(&redact_with(text, redact_keys, dlp, true))
}

/// The shared masks. With `keep_operators` (a file's contents only), a match
/// whose mask would take away a shell operator keeps each operator, with the
/// runs around it masked; the conversation context keeps every mask whole
/// (round 4 for that side).
fn redact_with(
    text: &str,
    redact_keys: &[String],
    dlp: &mw_core::dlp::DlpEngine,
    keep_operators: bool,
) -> String {
    let text = redact_secret_arrays(text, keep_operators);
    let text = if keep_operators {
        mw_core::redaction::redact_file_text_with_keys(&text, redact_keys)
    } else {
        mw_core::redaction::redact_text_with_keys(&text, redact_keys)
    };
    let mut spans: Vec<(usize, usize)> = dlp
        .scan(&text)
        .into_iter()
        .filter(|hit| hit.category == mw_core::dlp::DlpCategory::Secret)
        .map(|hit| (hit.start, hit.end))
        .collect();
    if spans.is_empty() {
        return text;
    }
    spans.sort_unstable();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for (start, end) in spans {
        if start < cursor {
            cursor = cursor.max(end);
            continue;
        }
        out.push_str(&text[cursor..start]);
        // On a file's contents a span holding an operator keeps it, with the
        // runs around it masked.
        if keep_operators {
            out.push_str(&file_value_mask(&text[start..end]));
        } else {
            out.push_str("<redacted>");
        }
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    out
}

/// The local file guard used by one judge evaluation.
pub(crate) struct JudgeStageGuard<'a>(Box<JudgeFileGuard<'a>>);
impl<'a> JudgeStageGuard<'a> {
    pub(crate) fn build(
        inner: &'a dyn WrapperClient,
        client_root: Option<&JudgeClientRoot>,
        config: &ModelWardenConfig,
        tool_call: &mw_core::types::ToolCall,
        facts: &mw_core::command_facts::FactsCache,
        relative_caveat: Option<RelativePathCaveat>,
    ) -> Self {
        Self(Box::new(
            JudgeFileGuard::new(inner, effective_root(client_root, config), config)
                .with_boundary(client_root.and_then(JudgeClientRoot::boundary))
                .for_command(tool_call, facts)
                .with_relative_caveat(relative_caveat),
        ))
    }
    pub(crate) fn client(&self) -> &dyn WrapperClient {
        self.0.as_ref()
    }
    pub(crate) async fn hydrate_executed_files(
        &self,
        context: &mut crate::judge_context::JudgeContext,
        counts: &mut crate::judge_context::HydrationCounts,
        config: &ModelWardenConfig,
    ) {
        self.0.hydrate_executed_files(context, counts, config).await;
    }
    pub(crate) fn refusals_by_reason(&self) -> BTreeMap<String, u32> {
        self.0.refusals_by_reason()
    }
    pub(crate) fn refusals_by_class(&self) -> BTreeMap<String, u32> {
        self.0.refusals_by_class()
    }
    pub(crate) fn unavailable_by_cause(&self) -> BTreeMap<String, u32> {
        self.0.unavailable_by_cause()
    }
    pub(crate) fn refused_origin(&self) -> BTreeMap<String, u32> {
        self.0.refused_origin()
    }
}

#[async_trait]
impl WrapperClient for JudgeFileGuard<'_> {
    /// The trait's default policy (judge blocked prefixes on the raw path,
    /// exactly as `WrapperClient::preflight_judge_request`), with the
    /// refusal counted for the evaluation's judge context.
    async fn preflight_judge_request(
        &self,
        request: &crate::wrapper_client::JudgeToolRequest,
        _workspace_hint: Option<&Path>,
        judge_blocked_prefixes: &[String],
    ) -> Result<(), WrapperAccessError> {
        let raw = request.path();
        if self.command_scope.is_some() {
            return self.preflight_scoped(request, judge_blocked_prefixes).await;
        }
        match mw_wrapper::blocked_prefix_match_async(raw, judge_blocked_prefixes).await {
            Ok(None) => Ok(()),
            Ok(Some(prefix)) => Err(self.inner_failure(
                raw,
                WrapperAccessError::BlockedPrefix {
                    path: raw.to_string(),
                    prefix,
                },
            )),
            Err(error) => Err(self.inner_failure(raw, error)),
        }
    }

    /// Read as the named judge-context consumer: an unavailable read is
    /// counted under that kind. The role is restored even on failure.
    async fn read_file_as(
        &self,
        kind: JudgeUnavailableKind,
        path: &str,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        let previous = self.begin_role(kind);
        let result = self.read_file(path).await;
        self.end_role(previous);
        result
    }

    async fn read_file(&self, path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.read_file_bounded(path, self.scoped_bounds).await
    }

    async fn read_file_bounded(
        &self,
        path: &str,
        bounds: crate::wrapper_client::FileReadBounds,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        let effective = bounds.clamp_to(self.scoped_bounds);
        if self.command_scope.is_some() {
            // §0a step 9 (D-10): a relative name after a literal `cd` opens
            // in that folder, through the same scoped read.
            #[cfg(unix)]
            if let Some(read) = self.cd_read(path)? {
                return Ok(
                    read.labelled(self.read_scoped_with_bounds(&read.path, effective).await?)
                );
            }
            return self.read_scoped_with_bounds(path, effective).await;
        }
        let admitted = self.admit(path)?;
        let fetch_bounds = executed::lookahead_read_bounds(effective);
        let fetched_with_lookahead = fetch_bounds != effective;
        let response = self
            .inner
            .read_file_bounded(&admitted, fetch_bounds)
            .await
            .map_err(|error| {
                self.relative_miss(path, &admitted, self.inner_failure(path, error))
            })?;
        // Redact over the lookahead window before slicing back to `effective`
        // so secrets straddling the cut never leak a prefix. File text cannot
        // pass itself off as a label.
        let (content, truncated) = self.redact_and_bound_read(
            &response.content,
            response.truncated,
            effective,
            fetched_with_lookahead,
            false,
        );
        Ok(JudgeToolResponse {
            content: written::mark_file_text(content),
            truncated,
            total_bytes: response.total_bytes,
        })
    }

    async fn list_directory(&self, path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
        if self.command_scope.is_some() {
            return self.list_scoped(path).await;
        }
        let admitted = self.admit(path)?;
        let response = self
            .inner
            .list_directory(&admitted)
            .await
            .map_err(|error| {
                self.relative_miss(path, &admitted, self.inner_failure(path, error))
            })?;
        Ok(response)
    }

    async fn get_workspace_listing(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.inner.get_workspace_listing().await
    }

    async fn get_git_status(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.inner.get_git_status().await
    }

    async fn get_env_vars(&self) -> Result<EnvVarsResponse, WrapperAccessError> {
        self.inner.get_env_vars().await
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod boundary_tests;

// The guard contains reads in the validated project boundary (root drift,
// option (b); ).
#[cfg(all(test, unix))]
mod boundary_guard_tests;

// `~` names the home folder, never `<root>/~` (§0a step 3 (2), W-18).
#[cfg(all(test, unix))]
mod tilde_tests;

// A relative name after a literal `cd` resolves in that folder (§0a step 9,
// D-10).
#[cfg(unix)]
mod cd_base;
#[cfg(all(test, unix))]
mod cd_base_tests;

// §0a step 3 (1), W-21b: the files a command writes are shown from its text.
mod written;
#[cfg(all(test, unix))]
mod written_tests;

// §0a step 4, W-21: an executed file outside the root in an incomplete command.
#[cfg(all(test, unix))]
mod incomplete_tests;

#[cfg(test)]
mod macos_case_tests;

pub(crate) mod cross_form;

#[cfg(test)]
mod network_path_tests;

#[cfg(test)]
mod cross_form_tests;

// The block-list outside the agent's folder, and secret-named values masked in
// a file the judge reads (,
// ).
#[cfg(all(test, unix))]
mod blocklist_tests;
mod secret_names;

mod executed;

// The files that configure the tools a call runs.
#[cfg(unix)]
mod configured;
#[cfg(all(test, unix))]
mod configured_tests;
#[cfg(unix)]
mod git_config;
// The note on a file the call only syntax-checks.
#[cfg(unix)]
mod checked;
#[cfg(all(test, unix))]
mod checked_tests;

// What a call and its shown scripts name.
mod data_names;

mod nested;

#[cfg(test)]
mod design_b_tests;

// .
pub(crate) mod binary_facts;
#[cfg(all(test, unix))]
mod binary_facts_tests;

#[cfg(test)]
mod design_b_nested_tests;

#[cfg(test)]
mod private_roots_tests;

#[cfg(test)]
mod secret_inventory_tests;

#[cfg(all(test, unix))]
mod own_temp_tests;

// §0a step 5: the agent's own file in a shared temporary folder.
#[cfg(unix)]
mod own_temp;

#[cfg(test)]
mod windows_paths_tests;

#[cfg(all(test, unix))]
mod ui_bounds_tests;
