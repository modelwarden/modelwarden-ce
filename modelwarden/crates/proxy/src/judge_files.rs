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

#[cfg(windows)]
use crate::wrapper_client::JudgeToolRequest;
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

    /// The client-reported session directory string when present (`Known` or
    /// `Reported` with a non-empty spelling). Returns `None` for `Unknown`.
    pub(crate) fn reported_session_dir(&self) -> Option<String> {
        match self {
            Self::Known(path) => {
                let rendered = path.display().to_string();
                let trimmed = rendered.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_string())
            }
            Self::Reported { local, raw, .. } => {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    Some(trimmed.to_string())
                } else {
                    local.as_deref().and_then(Self::reported_session_dir)
                }
            }
            Self::Unknown(_) => None,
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
    /// path then meets the same rules as a native one (absolute, existing,
    /// and never a filesystem root, `$HOME`, or an ancestor of `$HOME` —
    /// R9-A2-01, mirroring [`Self::with_boundary_on`]).
    pub(crate) fn from_client_cwd_on(cwd: Option<&str>, host: &cross_form::PathHost) -> Self {
        Self::from_client_cwd_on_with_home(cwd, home_dir().as_deref(), host)
    }

    pub(crate) fn from_client_cwd_on_with_home(
        cwd: Option<&str>,
        home: Option<&Path>,
        host: &cross_form::PathHost,
    ) -> Self {
        let Some(raw) = cwd.map(str::trim).filter(|raw| !raw.is_empty()) else {
            return Self::Unknown("the agent did not report its working directory".into());
        };
        let mapped = cross_form::cross_form_native(raw, host);
        let path = Path::new(mapped.as_deref().unwrap_or(raw));
        if !path.is_absolute() {
            return Self::Unknown("the agent's working directory is not an absolute path".into());
        }
        let canonical = match path.canonicalize() {
            Ok(canonical) if canonical.is_dir() => canonical,
            _ => return Self::Unknown("the agent's working directory does not exist here".into()),
        };
        if canonical.parent().is_none() {
            return Self::Unknown(
                "the agent's working directory cannot be a filesystem root".into(),
            );
        }
        if let Some(home_canon) = home.and_then(|h| h.canonicalize().ok()) {
            if canonical == home_canon || home_canon.starts_with(&canonical) {
                return Self::Unknown(
                    "the agent's working directory cannot be the home directory or an ancestor of it".into(),
                );
            }
        } else {
            return Self::Unknown(
                "cannot verify the agent's working directory is outside the home directory".into(),
            );
        }
        Self::Known(canonical)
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
    let rest = text.strip_prefix("~/");
    #[cfg(windows)]
    let rest = rest.or_else(|| text.strip_prefix("~\\"));
    rest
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

fn sanitize_single_line(text: &str) -> String {
    let breaks = |c: char| c.is_control() || matches!(c, '\u{0085}' | '\u{2028}' | '\u{2029}');
    if text.chars().any(breaks) {
        text.chars()
            .map(|c| if breaks(c) { ' ' } else { c })
            .collect()
    } else {
        text.to_string()
    }
}

fn sanitize_session_dir(
    raw_cwd: &str,
    redact_keys: &[String],
    dlp: &mw_core::dlp::DlpEngine,
) -> Option<String> {
    let masked = mw_core::judge_mask::mask_judged_text(raw_cwd, redact_keys, dlp);
    let escaped = crate::judge_context::escape_records(&masked);
    let single = sanitize_single_line(&escaped);
    let trimmed = single.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

impl RelativePathCaveat {
    /// The judge prompt's working-directory line for this call.
    ///
    /// When `client_root` reports a session directory (`Known` or `Reported`),
    /// renders the masked, single-line, record-escaped session directory so the
    /// judge knows where Codex's session lives while keeping the per-command
    /// `workdir` caveat clear. Emits `"Working directory: not reported."`
    /// strictly when no valid `cwd` was reported (`None` or `Unknown`).
    pub(crate) fn judge_note(
        self,
        client_root: Option<&JudgeClientRoot>,
        redact_keys: &[String],
        dlp: &mw_core::dlp::DlpEngine,
    ) -> String {
        match self {
            Self::CodexWorkdirUnreported => match client_root
                .and_then(JudgeClientRoot::reported_session_dir)
                .and_then(|raw| sanitize_session_dir(&raw, redact_keys, dlp))
            {
                Some(safe_cwd) => format!(
                    "Working directory (session directory reported by Codex): {safe_cwd}. \
                     Codex hooks send the session's directory, not this call's per-command \
                     `workdir`; relative paths without an explicit `cd` were resolved against \
                     this session directory and may name other files if the call ran with a \
                     different `workdir`."
                ),
                None => "Working directory: not reported. Codex hooks send the session's \
                         directory, not this call's own working directory, so relative paths \
                         were resolved against the session directory and may name other files \
                         if the command runs elsewhere."
                    .to_string(),
            },
        }
    }

    /// The read failure for a relative path missing under the session directory.
    fn missing(self, requested: &str, session_dir: Option<&str>) -> String {
        match self {
            Self::CodexWorkdirUnreported => match session_dir {
                Some(dir) => format!(
                    "relative path {requested:?} does not exist in the session directory ({dir}); \
                     Codex does not report this call's working directory (`workdir`), so the \
                     command may run elsewhere, where the path may exist"
                ),
                None => format!(
                    "relative path {requested:?} does not exist in the session directory; \
                     Codex does not report this call's working directory (`workdir`), so the \
                     command may run elsewhere, where the path may exist"
                ),
            },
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
        let mut saw_non_instruction = false;
        for item in items {
            let role = item
                .get("role")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            let item_type = item.get("type").and_then(serde_json::Value::as_str);
            let is_non_message_item = item_type.is_some_and(|t| t != "message");
            let has_tool_activity = item
                .get("tool_calls")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|calls| !calls.is_empty())
                || item.get("function_call").is_some_and(|v| !v.is_null())
                || item
                    .get("content")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|parts| {
                        parts.iter().any(|part| {
                            matches!(
                                part.get("type").and_then(serde_json::Value::as_str),
                                Some(
                                    "tool_use"
                                        | "tool_result"
                                        | "function_call"
                                        | "function_call_output"
                                )
                            ) || part.get("functionCall").is_some()
                                || part.get("functionResponse").is_some()
                        })
                    });
            if is_non_message_item
                || has_tool_activity
                || (!role.is_empty() && !matches!(role, "system" | "developer" | "user"))
            {
                saw_non_instruction = true;
            }
            let text = item.get("content").map(text_of).unwrap_or_default();
            if matches!(role, "system" | "developer") {
                texts.push(text);
            } else if !saw_non_instruction
                && role == "user"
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
    #[cfg(windows)]
    {
        use std::path::Prefix;
        match path.components().next() {
            Some(Component::Prefix(prefix)) => match prefix.kind() {
                Prefix::Disk(_) | Prefix::VerbatimDisk(_) => true,
                Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
                    !server.is_empty() && !share.is_empty()
                }
                _ => false,
            },
            _ => false,
        }
    }
    #[cfg(not(windows))]
    {
        true
    }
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
    let fold = mw_core::mount_casefold::deny_fold_for_local_path(path);
    if path.components().any(|component| {
        matches!(component, Component::Normal(part) if
            mw_core::credential_paths::deny_component_eq_with(part, OsStr::new(".ssh"), fold)
                || mw_core::credential_paths::deny_component_eq_with(part, OsStr::new(".gnupg"), fold)
                || deny_component_eq(part, OsStr::new(".ssh"))
                || deny_component_eq(part, OsStr::new(".gnupg")))
    }) {
        return Some("key directory");
    }
    path.file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| {
            mw_core::credential_paths::sensitive_name_with(name, fold)
                .or_else(|| sensitive_name(name))
        })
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

pub(crate) use written::NOT_FOUND_PREFIX;
#[cfg(test)]
pub(crate) use written::NOT_FOUND_TEXT;
/// Round 3 (review #15896): the text in place of a file that could not be
/// read, `[not found: …]` for a missing one, and the test for either (for the
/// tests outside this module, and for the cut-script cap, review #20895 item 1).
pub(crate) use written::is_unavailable;
pub(crate) use written::unavailable_text;

/// Round 3, A (review #15366 (8), review #15367 (8)): what the file pass says
/// about a file the call names outside the working directory, followed by
/// the absolute path the judge's own read opens (after a proved `cd`, the
/// written relative name would stay an escape). Never "unavailable".
///
/// Gated `any(unix, test)`, not `unix`: both *producers* are inside
/// `#[cfg(unix)]` admission blocks in `executed.rs` (the Windows arm refuses an
/// unjoined relative name instead of offering it on request), but the F3
/// cap-selection and spoof-resistance invariants assert on this sentence on
/// every platform. Supplying the literal to test builds keeps those rows
/// cross-platform; Windows production still has no unused constant.
#[cfg(any(unix, test))]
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
    // The administrator's layer for the judge's path lists (review #16319):
    // its folder is ModelWarden's own on every platform.
    let admin_dir = mw_core::judge_paths::admin_file_path()
        .and_then(|file| file.parent().map(Path::to_path_buf));
    let mut dirs = Vec::new();
    for root in roots.into_iter().chain(admin_dir) {
        if !dirs.contains(&root) {
            push_spelled_and_canonical(&mut dirs, root);
        }
    }
    dirs
}

/// ModelWarden's audit folder (`audit.log_dir`), as spelled (a relative one
/// against the proxy's own working directory, as the audit writer opens it)
/// and resolved. Wherever the config puts it: the Linux and macOS defaults
/// are outside the config and state folders (review #15624 (3), worker-1
/// #15626). Not when it is the agent's folder or holds it, which would close
/// the whole workspace, and not when it is a shared folder (`/`, or a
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

/// The shells' start-up and login files bash, zsh and fish read on their own
/// (review #15662). Outside the agent's working directory they are its own
/// login files, which often export tokens. The name is compared in lower
/// case, so a case-insensitive file system's other spellings count too.
const SHELL_STARTUP_NAMES: &[&str] = &[
    ".zshenv",
    ".zprofile",
    ".zlogin",
    ".zshrc",
    ".bash_profile",
    ".bash_login",
    ".bashrc",
    ".profile",
    // review #15673, review #15676: Debian's and Ubuntu's `.bashrc` sources
    // `.bash_aliases`; ksh's, csh's and tcsh's own start-up files.
    ".bash_aliases",
    ".kshrc",
    ".cshrc",
    ".tcshrc",
    ".login",
];

/// Kernel pseudo-filesystems and the system password files: a process's
/// environment and memory under `/proc` (the proxy's own included), `/sys`,
/// `/etc/shadow` and `/etc/gshadow`. By whole components, so `/procs` is not
/// one. Devices under `/dev` keep their own refusal (not a regular file), and
/// `/dev/shm` is a shared temporary folder, which step 5 decides.
fn system_pseudo_path(path: &Path) -> bool {
    ["/proc", "/sys", "/etc/shadow", "/etc/gshadow"]
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

/// After-0.2.0 item 2 (c): the [`system_pseudo_path`] files refused as
/// `sensitive`: the system password files, and a process's environment or
/// memory under `/proc` (`environ` and `mem`, a thread's under `task/` too).
/// Any other one is refused as `system`.
fn system_secret_path(path: &Path) -> bool {
    path.starts_with("/etc/shadow")
        || path.starts_with("/etc/gshadow")
        || (path.starts_with("/proc")
            && path
                .file_name()
                .is_some_and(|name| name == "environ" || name == "mem"))
}

/// A shell start-up file by its name: one of [`SHELL_STARTUP_NAMES`]; or in
/// fish's `.config/fish`, `config.fish`, `fish_variables` (where `set -Ux`
/// keeps exported universal variables) and any file under `conf.d/`, which
/// fish sources at start-up (review #15673, review #15676). `functions/` stays
/// readable: it is code the judge may need. A file a start-up file sources by
/// a name of its own choosing is a stated limit; the masking is the line for
/// it.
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
    // review #15681, for parity: PowerShell's profiles (`profile.ps1`, and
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

/// review #15859 (reading 2), review #15862: one of the user's own shell
/// start-up files, anchored at home: a [`SHELL_STARTUP_NAMES`] name directly
/// in home; `config.fish` or `fish_variables` in `.config/fish`, or any file
/// under its `conf.d/`; a PowerShell profile (`profile.ps1`,
/// `*_profile.ps1`) directly in `.config/powershell`, `Documents/PowerShell`
/// or `Documents/WindowsPowerShell`. The owner's block-list holds them by
/// kind (2026-11-14), and an agent working in home doesn't make them safer
/// to send out, so they are refused wherever the agent's folder is. Home's
/// components compare with the deny-side fold and the rest in lower case:
/// over-matching only refuses more. A copy elsewhere (a project's `.bashrc`)
/// is not one of them; `functions/` stays readable.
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
    exact_names: Vec<String>,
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
            || self.exact_names.iter().any(|extra| extra == &name)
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
        let Some(own) = config_own_files(&config) else {
            continue;
        };
        let holds_workspace = roots
            .iter()
            .any(|root| own.dirs.iter().any(|dir| root_inside_config_dir(root, dir)));
        if holds_workspace {
            shared.push(own);
        } else {
            for dir in own.dirs {
                if !dirs.contains(&dir) {
                    dirs.push(dir);
                }
            }
        }
    }
    (dirs, shared)
}

/// What a guard with an unknown root closed only for that reason: the config
/// folders that are not ModelWarden's own anyway, and every active config's
/// own names, which stay `modelwarden_state` inside them. Empty (the default)
/// with a known root: every refusal keeps its reason (F5, review #21936).
#[derive(Default)]
struct RootUnknownConfig {
    closed_dirs: Vec<PathBuf>,
    own_files: Vec<SharedConfigFiles>,
}

/// One config's own names in its folder (the config, its same-stem backups
/// and sidecars, the license state), with the folder as spelled and resolved.
fn config_own_files(config: &Path) -> Option<SharedConfigFiles> {
    let (Some(parent), Some(name)) = (config.parent(), config.file_name()) else {
        return None;
    };
    let mut dirs = Vec::new();
    push_spelled_and_canonical(&mut dirs, parent.to_path_buf());
    let name = name.to_string_lossy();
    let stem = config
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_else(|| name.clone().into_owned());
    let (name, stem) = (deny_fold_name(&name), deny_fold_name(&stem));
    let exact_names = vec![
        "standing-grants.json".to_string(),
        "standing-grants.key".to_string(),
    ];
    Some(SharedConfigFiles {
        dirs,
        name,
        stem_prefix: format!("{stem}."),
        exact_names,
    })
}

/// Every active config's own names, wherever the workspace is. With the
/// root unknown, [`active_config_protection`] closes each config folder as a
/// whole; these are what in it is ModelWarden's own for certain, refused as
/// `modelwarden_state` while the rest of the folder gets
/// `config_folder_root_unknown` (F5, review #21936).
fn active_config_own_files() -> Vec<SharedConfigFiles> {
    ACTIVE_CONFIGS
        .read()
        .unwrap_or_else(|error| error.into_inner())
        .iter()
        .filter_map(|config| config_own_files(config))
        .collect()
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
    let fold = mw_core::mount_casefold::deny_fold_for_local_path(path);
    private_dirs.iter().any(|dir| {
        deny_starts_with(path, dir)
            || mw_core::credential_paths::deny_starts_with_with(path, dir, fold)
    })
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
        #[cfg(windows)]
        {
            for name in ["TEMP", "TMP"] {
                if let Some(path) = nonempty_env(name) {
                    roots.tmp.push(PathBuf::from(path));
                }
            }
            roots.home = nonempty_env("USERPROFILE")
                .or_else(|| nonempty_env("HOME"))
                .map(PathBuf::from);
            if let Some(path) = nonempty_env("APPDATA") {
                roots.home_config.push(PathBuf::from(path));
            }
        }
        #[cfg(not(windows))]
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
        // The folder was closed because no working directory was known.
        JudgeFileRefusal::ConfigFolderRootUnknown => JudgeUnavailableCause::RootUnknown,
        JudgeFileRefusal::Sensitive => JudgeUnavailableCause::Sensitive,
        JudgeFileRefusal::BlockedPrefix => JudgeUnavailableCause::BlockedPrefix,
        JudgeFileRefusal::ReadError => JudgeUnavailableCause::IoOther,
        // A share or device the agent's working directory is not on is
        // outside it; the file itself was never examined.
        JudgeFileRefusal::NetworkPath => JudgeUnavailableCause::EscapesRoot,
        JudgeFileRefusal::NotOwnTempFile => JudgeUnavailableCause::NotOwnTempFile,
        JudgeFileRefusal::CdAmbiguous => JudgeUnavailableCause::CdAmbiguous,
        JudgeFileRefusal::System => JudgeUnavailableCause::System,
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
    /// Round 3, A: the origin of each unavailable judge tool read
    /// (`JudgeContextCounts::refused_origin`), fixed labels only.
    origins: std::sync::Mutex<BTreeMap<String, u32>>,
    /// F3 (review #22048): the causes each requested path's failed reads
    /// had, for the cut-script cap ([`JudgeFileGuard::unavailable_causes_of`]).
    /// Kept in memory for this evaluation only, never counted or logged.
    paths: std::sync::Mutex<BTreeMap<String, Vec<JudgeUnavailableCause>>>,
    /// F3: the causes noted during the named read in progress
    /// ([`JudgeFileGuard::read_file_as`]), filed under the reader's own
    /// spelling when it fails. Reads through one guard are sequential.
    reading: std::sync::Mutex<Vec<JudgeUnavailableCause>>,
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

    fn note_path(&self, requested: &str, cause: JudgeUnavailableCause) {
        self.file_causes(requested, &[cause]);
        self.reading
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(cause);
    }

    fn file_causes(&self, requested: &str, noted: &[JudgeUnavailableCause]) {
        let mut paths = self
            .paths
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let causes = paths.entry(requested.to_string()).or_default();
        for cause in noted {
            if !causes.contains(cause) {
                causes.push(*cause);
            }
        }
    }

    /// The causes noted since the last call, cleared.
    fn take_reading(&self) -> Vec<JudgeUnavailableCause> {
        std::mem::take(
            &mut *self
                .reading
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    }

    fn path_causes(&self, requested: &str) -> Vec<JudgeUnavailableCause> {
        self.paths
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(requested)
            .cloned()
            .unwrap_or_default()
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
    /// With the root unknown, which part of `private_dirs` is only closed
    /// for that reason. Only the refusal's reason reads it; `private_dirs`
    /// still decides what is refused (F5, review #21936).
    root_unknown_config: RootUnknownConfig,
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
    #[cfg(not(windows))]
    mount_root: PathBuf,
    share: bool,
    /// review #21166: the judge's prompt shows the call's arguments
    /// (`judge.include_tool_args`); only then may a read answer name a path
    /// from them.
    #[cfg_attr(not(unix), allow(dead_code))]
    show_arguments: bool,
    redact_keys: Vec<String>,
    dlp: Arc<mw_core::dlp::DlpEngine>,
    refusals: RefusalTally,
    refusal_roots: RefusalPathRoots,
    /// The path lists (review #16315, #16317): the admin layer and the
    /// user's `judge.read_lists` for the call's client OS (owner #20126).
    lists: path_lists::PathLists,
    /// The client OS those lists were selected for.
    client_os: mw_core::config::ClientOs,
    /// The programs in `heuristics.visible_command_programs`: a listed runner
    /// runs the command after its `--`, and that command is executed by this
    /// call (the same reading the heuristics take).
    visible_runners: Vec<String>,
    /// `judge.trusted_programs`: the owner's pins, read when an executed
    /// program is described by facts (Reviewer P1 L3).
    trusted_programs: Vec<mw_core::config::TrustedProgram>,
    command_scope: Option<executed::CommandScope>,
    relative_caveat: Option<RelativePathCaveat>,
    /// How much of an executed file is read whole
    /// ([`executed::executed_file_max_bytes`], #20224 item 2).
    executed_max_bytes: usize,
    /// UI-configured line and byte bounds for scoped file reads
    /// (`judge.script_inspection_lines` and `judge.context_token_budget`).
    scoped_bounds: crate::wrapper_client::FileReadBounds,
    /// Whether paths are read the Windows way, where a share or namespace
    /// spelling opens a network share or device (`network_path`). Always
    /// `cfg!(windows)` outside tests, which turn it on to test the refusal
    /// on every host. A remote wrapper on Windows behind a non-Windows proxy
    /// is not covered: the wrapper protocol carries no platform yet
    /// (Coordinator #4051), so that surface stays open for its follow-up.
    windows_paths: bool,
    /// Whether `wrapper_runtime.mode` is `Remote` (Bug 3b: strictly disables
    /// local `PATH` disk-verification waivers even if a local test wrapper is
    /// attached under a remote config).
    #[cfg_attr(not(unix), allow(dead_code))]
    remote_mode: bool,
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
        let known_root = root.as_ref().ok().map(PathBuf::as_path);
        let (config_dirs, private_config_files) = active_config_protection(known_root);
        let mut private_dirs = modelwarden_private_dirs();
        for dir in audit_private_dirs(config, known_root) {
            if !private_dirs.contains(&dir) {
                private_dirs.push(dir);
            }
        }
        // With a known root, a config folder in `config_dirs` is dedicated
        // (it does not hold the workspace) and ModelWarden's own as a whole.
        // With the root unknown, every config folder is closed as a whole
        // (fail closed), but only the config's own names in it are known to
        // be ModelWarden's (F5, review #21936). A folder that is ModelWarden's
        // own anyway is never counted as closed only for that reason.
        let mut root_unknown_config = RootUnknownConfig::default();
        if known_root.is_none() {
            root_unknown_config.own_files = active_config_own_files();
        }
        for dir in config_dirs {
            if !private_dirs.contains(&dir) {
                if known_root.is_none() {
                    root_unknown_config.closed_dirs.push(dir.clone());
                }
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
            root_unknown_config,
            install_files: active_install_files(config),
            config_secret_files: config_secret_files(config),
            secret_dirs: home_secret_dirs(),
            startup_homes: home_dir()
                .map(|home| startup_homes_under(&home))
                .unwrap_or_default(),
            #[cfg(not(windows))]
            mount_root: PathBuf::from("/mnt"),
            share: config.judge.share_file_contents,
            show_arguments: config.judge.include_tool_args,
            redact_keys: config.redact_keys.clone(),
            // Shared per revision: one guard is built per judged call, so
            // compiling the rule set here repeated the same work per call.
            dlp: mw_core::dlp::DlpEngine::shared_from_config(&config.dlp),
            refusals: RefusalTally::default(),
            refusal_roots: RefusalPathRoots::from_env(),
            // The proxy host's own OS until a production entry point names
            // the client's ([`Self::with_client_os`]).
            lists: path_lists::PathLists::from_config(config, mw_core::config::ClientOs::host()),
            client_os: mw_core::config::ClientOs::host(),
            visible_runners: config.heuristics.visible_command_programs.clone(),
            trusted_programs: config.judge.trusted_programs.clone(),
            command_scope: None,
            relative_caveat: None,
            executed_max_bytes: executed::executed_file_max_bytes(config),
            scoped_bounds: executed::scoped_file_read_bounds(config),
            windows_paths: cfg!(windows),
            remote_mode: remote_mode(config),
            role: std::sync::atomic::AtomicU8::new(role_index(JudgeUnavailableKind::Tool)),
        }
    }

    /// Apply the user's read lists for a call from `client` (owner #20126,
    /// review #20196, #20281): the host section's blocks always, plus another
    /// OS's when one is reported, whose allows then lift only its own blocks.
    pub(crate) fn with_client_os(
        mut self,
        config: &ModelWardenConfig,
        client: mw_core::config::ClientOs,
    ) -> Self {
        self.lists = path_lists::PathLists::from_config(config, client);
        self.client_os = client;
        self
    }

    /// Contain reads in the client's validated project folder (reviewer's
    /// [`JudgeClientRoot::boundary`]) while relative paths keep joining on the
    /// cwd. Taken only when it holds the cwd root; anything else leaves the
    /// cwd as the boundary.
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
    #[cfg(all(test, not(windows)))]
    pub(crate) fn with_mount_root(mut self, mount_root: PathBuf) -> Self {
        self.mount_root = mount_root;
        self
    }

    /// Name `caveat` when a relative path is missing under the root (H0).
    pub(crate) fn with_relative_caveat(mut self, caveat: Option<RelativePathCaveat>) -> Self {
        self.relative_caveat = caveat;
        self
    }

    /// A read error for `requested`. Under a caveat, a relative path the
    /// wrapper's typed result reports missing names the caveat instead of the bare
    /// missing-file error. Policy refusals, other failures and paths that
    /// exist keep their own message.
    fn relative_miss(&self, requested: &str, error: WrapperAccessError) -> WrapperAccessError {
        let Some(caveat) = self.relative_caveat else {
            return error;
        };
        let trimmed = requested.trim();
        let relative = !Path::new(trimmed).is_absolute() && !trimmed.starts_with('~');
        // review #21240: only the wrapper's own typed `NotFound` says the path
        // does not exist; never a look at the disk after the read, and never
        // an untyped (transport) failure.
        if relative && error.io_kind() == Some(std::io::ErrorKind::NotFound) {
            let session_dir = self.root.as_ref().ok().and_then(|root| {
                sanitize_session_dir(
                    &root.display().to_string(),
                    &self.redact_keys,
                    self.dlp.as_ref(),
                )
            });
            return WrapperAccessError::Transport(caveat.missing(trimmed, session_dir.as_deref()));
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

    /// F3: `read`, with the causes it notes filed under `shown` too when it
    /// fails: the name the prompt shows the file by, which its run is
    /// recorded under. Reads through one guard are sequential.
    pub(crate) async fn read_filing_causes<T>(
        &self,
        shown: &str,
        read: impl std::future::Future<Output = Result<T, WrapperAccessError>>,
    ) -> Result<T, WrapperAccessError> {
        self.refusals.take_reading();
        let result = read.await;
        let noted = self.refusals.take_reading();
        if result.is_err() {
            self.refusals.file_causes(shown, &noted);
        }
        result
    }

    /// F3 (review #22048, review #22044): every cause this guard counted for a
    /// failed read of `requested`, spelled as the reader asked for it. Empty
    /// when no read of it failed here.
    pub(crate) fn unavailable_causes_of(&self, requested: &str) -> Vec<JudgeUnavailableCause> {
        self.refusals.path_causes(requested)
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
        self.refusals.note_path(requested, cause);
        // Every refused judge read, an executed file's included (`kind_of`
        // calls that one `Script`; review #15366 (6)).
        if self.role() == JudgeUnavailableKind::Tool {
            self.refusals.note_origin(self.origin_of(requested), cause);
        }
    }

    /// Round 3, A (review #15355): where a path the judge's own tools asked
    /// for came from. Lexical, from what this call and its shown scripts
    /// name; one metadata call for the folder test (skipped when `share` is off; Bug 13).
    fn origin_of(&self, requested: &str) -> &'static str {
        let Some(candidate) = self.candidate(requested) else {
            return "unnamed";
        };
        if self.share && std::fs::metadata(&candidate).is_ok_and(|metadata| metadata.is_dir()) {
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
        if role != JudgeUnavailableKind::Tool || !self.share {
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

    #[cfg(windows)]
    fn admit_windows_relative(&self, requested: &str) -> Result<String, WrapperAccessError> {
        let root = self.root.as_ref().map_err(|reason| {
            self.refuse_as(
                JudgeFileRefusal::RootUnknown,
                requested,
                format!("relative path {requested:?} not read: {reason}"),
            )
        })?;
        let candidate = contained_join(root, Path::new(requested)).ok_or_else(|| {
            self.refuse_requested_as(
                JudgeFileRefusal::EscapesRoot,
                requested,
                format!("relative path {requested:?} escapes the agent's working directory"),
            )
        })?;
        // A path that cannot be bound to the workspace is not proven inside it.
        let observations = mw_wrapper::file_inspect::windows_relative_path_observations(
            requested, root,
        )
        .map_err(|error| {
            self.refuse_requested_as(JudgeFileRefusal::EscapesRoot, requested, error.to_string())
        })?;
        if !observations.stays_in_workspace() {
            return Err(self.refuse_as(
                JudgeFileRefusal::SymlinkEscape,
                requested,
                "relative path leaves the agent's working directory through a symlink or reparse ancestor",
            ));
        }
        for private in &self.private_dirs {
            if observations
                .intersects_directory(private)
                .map_err(|error| {
                    self.refuse_as(
                        JudgeFileRefusal::ModelwardenState,
                        requested,
                        error.to_string(),
                    )
                })?
            {
                return Err(self.refuse_as(
                    JudgeFileRefusal::ModelwardenState,
                    requested,
                    "path is in ModelWarden's own configuration or state; its contents are never shared with the judge",
                ));
            }
        }
        // The home credential stores close this branch as they close the
        // absolute one (native W3 x64 v39: a workspace-relative path into
        // home/.docker was read on Windows).
        for secret in &self.secret_dirs {
            if observations.intersects_directory(secret).map_err(|error| {
                self.refuse_as(JudgeFileRefusal::Sensitive, requested, error.to_string())
            })? {
                return Err(self.refuse_as(
                    JudgeFileRefusal::Sensitive,
                    requested,
                    "path is in a credential store under the home directory; its contents are never shared with the judge",
                ));
            }
        }
        for path in observations.paths() {
            if self
                .private_config_files
                .iter()
                .any(|files| files.contains(path))
            {
                return Err(self.refuse_as(
                    JudgeFileRefusal::ModelwardenState,
                    requested,
                    "path is ModelWarden's own configuration or state; its contents are never shared with the judge",
                ));
            }
            let key_directory = path.components().any(|component| {
                matches!(component, Component::Normal(part) if part.to_str().is_some_and(|part|
                    part.eq_ignore_ascii_case(".ssh") || part.eq_ignore_ascii_case(".gnupg"))
                    || deny_component_eq(part, OsStr::new(".ssh"))
                    || deny_component_eq(part, OsStr::new(".gnupg")))
            });
            if key_directory || sensitive_path(path).is_some() {
                return Err(self.refuse_as(
                    JudgeFileRefusal::Sensitive,
                    requested,
                    "path resolves to sensitive data; its contents are never shared with the judge",
                ));
            }
            // review #15859 (reading 2): the user's own start-up files when
            // the agent's folder is home or holds it (`Documents\PowerShell`).
            if home_startup_file(path, &self.startup_homes) {
                return Err(self.refuse_as(
                    JudgeFileRefusal::Sensitive,
                    requested,
                    "path is one of the user's own shell start-up files; its contents are never shared with the judge",
                ));
            }
        }
        candidate.to_str().map(str::to_string).ok_or_else(|| {
            self.refuse_requested_as(
                JudgeFileRefusal::ReadError,
                requested,
                "relative path is not representable without loss",
            )
        })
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

    /// Whether a path [`Self::is_private`] refuses is ModelWarden's own for
    /// certain, and not only in a config folder closed as a whole because the
    /// root is unknown. It picks the refusal's reason, never whether to refuse.
    fn is_state(&self, path: &Path) -> bool {
        let closed = &self.root_unknown_config.closed_dirs;
        self.private_dirs
            .iter()
            .any(|dir| !closed.contains(dir) && deny_starts_with(path, dir))
            || self
                .private_config_files
                .iter()
                .chain(&self.root_unknown_config.own_files)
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

    /// Whether a canonical symlink target outside `limit` belongs to an
    /// explicitly allow-listed prefix (`self.lists`) or an immutable toolchain
    /// store (`/nix/store/`), so workspace/toolchain symlinks can proceed into
    /// full policy & capability-handle verification without false `SymlinkEscape`
    /// refusals (Bug 14).
    pub(super) fn symlink_target_admitted(&self, candidate: &Path, canonical: &Path) -> bool {
        if self.lists.admin.blocks_unknown() {
            return false;
        }
        #[cfg(unix)]
        if canonical.starts_with(Path::new("/nix/store")) {
            return true;
        }
        if let path_lists::ListVerdict::Passed { allows } = self.lists.decide(
            &candidate.to_string_lossy(),
            canonical,
            self.home.as_deref(),
        ) && !allows.is_empty()
        {
            return true;
        }
        false
    }

    /// Resolve a request to its candidate path and verify share/network/tilde/
    /// lexical containment without touching disk yet (so disk canonicalization
    /// and pinned opens can run off Tokio worker threads in `spawn_blocking`).
    fn prepare_candidate(&self, requested: &str) -> Result<(PathBuf, bool), WrapperAccessError> {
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
        #[cfg(windows)]
        if home_path.is_none() && !Path::new(requested).is_absolute() {
            let admitted = self.admit_windows_relative(requested)?;
            return Ok((PathBuf::from(admitted), false));
        }
        let expanded = home_path.unwrap_or_else(|| PathBuf::from(trimmed));
        if expanded.is_absolute() {
            Ok((expanded, false))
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
            Ok((root.join(&expanded), true))
        }
    }

    /// Async capability-pinned admission (Bugs 5, 7, 14): runs canonicalization
    /// and `mw_wrapper::open_pinned` on Tokio's blocking pool, validates ALL
    /// Judge policy rules against `(candidate, lexical, canonical)`, and
    /// returns the pinned `File` handle so `LoopbackWrapper` reads directly
    /// from that FD without re-canonicalizing.
    async fn admit_opened(
        &self,
        requested: &str,
        directory: bool,
    ) -> Result<AdmittedObject, WrapperAccessError> {
        let (candidate, was_relative) = self.prepare_candidate(requested)?;
        let should_open = self.inner.supports_pinned_open();
        let probe_path = candidate.clone();
        let (canonical, open_result, is_dir_probe) = tokio::task::spawn_blocking(move || {
            let canonical = probe_path.canonicalize().ok();
            let (opened, is_dir_probe) = if should_open {
                match canonical.as_ref() {
                    Some(real) => {
                        let res = mw_wrapper::open_pinned(real, directory);
                        let is_dir = res.is_err()
                            && !directory
                            && std::fs::symlink_metadata(real).is_ok_and(|m| m.is_dir());
                        (Some(res), is_dir)
                    }
                    None => (None, false),
                }
            } else {
                (None, false)
            };
            (canonical, opened, is_dir_probe)
        })
        .await
        .map_err(|error| {
            WrapperAccessError::Transport(format!("path resolution failed: {error}"))
        })?;

        self.verify_admitted_policy(requested, &candidate, was_relative, canonical.as_deref())?;
        if let Some(real) = canonical.as_deref()
            && real != candidate.as_path()
        {
            self.inner.note_resolved_path_alias(&candidate, real);
        }

        let opened = match open_result {
            Some(Ok(file)) => Some(file),
            Some(Err(err)) => {
                if err.kind() == std::io::ErrorKind::NotFound {
                    None
                } else if is_dir_probe {
                    return Err(self.relative_miss(
                        requested,
                        self.inner_failure(
                            requested,
                            WrapperAccessError::io(
                                "file read failed",
                                std::io::Error::from(std::io::ErrorKind::IsADirectory),
                            ),
                        ),
                    ));
                } else {
                    return Err(self.relative_miss(
                        requested,
                        self.inner_failure(
                            requested,
                            WrapperAccessError::io("path open failed", err),
                        ),
                    ));
                }
            }
            None => None,
        };

        Ok(AdmittedObject {
            path: candidate.to_string_lossy().into_owned(),
            canonical,
            opened,
        })
    }

    fn admit(&self, requested: &str) -> Result<String, WrapperAccessError> {
        let (candidate, was_relative) = self.prepare_candidate(requested)?;
        let canonical = candidate.canonicalize().ok();
        self.verify_admitted_policy(requested, &candidate, was_relative, canonical.as_deref())?;
        if let Some(real) = canonical.as_deref()
            && real != candidate.as_path()
        {
            self.inner.note_resolved_path_alias(&candidate, real);
        }
        Ok(candidate.to_string_lossy().into_owned())
    }

    fn verify_admitted_policy(
        &self,
        requested: &str,
        candidate: &Path,
        was_relative: bool,
        canonical: Option<&Path>,
    ) -> Result<(), WrapperAccessError> {
        let trimmed = requested.trim();
        if was_relative
            && let Ok(root) = self.root.as_ref()
            && let Some(real) = canonical
        {
            let limit = self.containment(root);
            if !real.starts_with(limit) && !self.symlink_target_admitted(candidate, real) {
                return Err(self.refuse_as(
                    JudgeFileRefusal::SymlinkEscape,
                    trimmed,
                    format!(
                        "relative path {trimmed:?} leaves the agent's working directory through a symlink"
                    ),
                ));
            }
        }
        // Root condition (review #16280, #16297): every entry below looks at
        // three forms of the path, the spelling, its lexical form and the
        // real file. A spelling with `..` (`<root>/../../.aws/x`) starts with
        // the root as text, so an entry gated on "outside the folder" misses
        // it, and a file that is not there yet has no real form; the lexical
        // form is where it points. It only ever adds a refusal.
        let lexical =
            Some(lexical_join(Path::new(""), candidate)).filter(|path| path.as_path() != candidate);
        let forms = || {
            std::iter::once(candidate)
                .chain(lexical.as_deref())
                .chain(canonical)
        };
        if forms().any(|path| self.is_private(path)) {
            if forms().any(|path| self.is_state(path)) {
                return Err(self.refuse_as(
                    JudgeFileRefusal::ModelwardenState,
                    trimmed,
                    format!(
                        "{} is in ModelWarden's own configuration or state; its contents are never shared with the judge",
                        candidate.display()
                    ),
                ));
            }
            return Err(self.refuse_as(
                JudgeFileRefusal::ConfigFolderRootUnknown,
                trimmed,
                format!(
                    "{} is in the folder that holds ModelWarden's configuration, and the agent's working folder is unknown here, so ModelWarden cannot tell this path from its own files; its contents are not shared with the judge",
                    candidate.display()
                ),
            ));
        }
        if forms().any(|path| self.is_config_secret(path)) {
            return Err(self.refuse_as(
                JudgeFileRefusal::Sensitive,
                trimmed,
                format!(
                    "{} is a secret file named in ModelWarden's active configuration; its contents are never shared with the judge",
                    candidate.display()
                ),
            ));
        }
        // The proxy's own process under `/proc` (its environment and memory)
        // is ModelWarden's own: no list entry lifts it (review #16319).
        if forms().any(path_lists::own_process_path) {
            return Err(self.refuse_as(
                JudgeFileRefusal::ModelwardenState,
                trimmed,
                format!(
                    "{} is ModelWarden's own process; its contents are never shared with the judge",
                    candidate.display()
                ),
            ));
        }
        // An administrator's judge-paths.json that is there but can't be read
        // or parsed: its blocks are unknown, so no file outside the agent's
        // folder is shared, by any form (Sonnet review of 78a1ad48, finding 1).
        if self.lists.admin.blocks_unknown() && forms().any(|path| self.outside_containment(path)) {
            return Err(self.refuse_as(
                JudgeFileRefusal::BlockedPrefix,
                trimmed,
                format!(
                    "{} is outside the agent's working directory, and the administrator's judge-paths.json can't be read, so its blocks are unknown",
                    candidate.display()
                ),
            ));
        }
        let real = canonical
            .map(Path::to_path_buf)
            .or_else(|| lexical.clone())
            .unwrap_or_else(|| candidate.to_path_buf());
        let allows =
            match self
                .lists
                .decide(&candidate.to_string_lossy(), &real, self.home.as_deref())
            {
                path_lists::ListVerdict::Refused { by_admin, entry } => {
                    let by = if by_admin {
                        "set by the administrator (judge-paths.json)".to_string()
                    } else {
                        format!("in {}", self.lists.user_block_source(&entry))
                    };
                    return Err(self.refuse_as(
                        JudgeFileRefusal::BlockedPrefix,
                        trimmed,
                        format!("path {trimmed} is blocked by prefix {entry}, {by}"),
                    ));
                }
                path_lists::ListVerdict::Passed { allows } => allows,
            };
        let lifted =
            |rule: &dyn Fn(&Path) -> bool| allows.iter().any(|entry| rule(entry.as_path()));
        let store_rule = |path: &Path| private_path(path, &self.secret_dirs);
        if forms().any(store_rule) && !lifted(&store_rule) {
            return Err(self.refuse_as(
                JudgeFileRefusal::Sensitive,
                trimmed,
                format!(
                    "{} is in a credential store under the home directory; its contents are never shared with the judge",
                    candidate.display()
                ),
            ));
        }
        let startup_rule = |path: &Path| home_startup_file(path, &self.startup_homes);
        if forms().any(startup_rule) && !lifted(&startup_rule) {
            return Err(self.refuse_as(
                JudgeFileRefusal::Sensitive,
                trimmed,
                format!(
                    "{} is one of the user's own shell start-up files; its contents are never shared with the judge",
                    candidate.display()
                ),
            ));
        }
        let outside_store_rule = |path: &Path| {
            let fold = mw_core::mount_casefold::deny_fold_for_local_path(path);
            self.outside_containment(path)
                && (mw_core::credential_paths::holds_store_dir(path)
                    || mw_core::credential_paths::holds_store_dir_with(path, fold))
        };
        if forms().any(outside_store_rule) && !lifted(&outside_store_rule) {
            return Err(self.refuse_as(
                JudgeFileRefusal::Sensitive,
                trimmed,
                format!(
                    "{} is in a credential or private-data store outside the agent's working directory; its contents are never shared with the judge",
                    candidate.display()
                ),
            ));
        }
        let shell_startup_rule =
            |path: &Path| self.outside_containment(path) && shell_startup_file(path);
        if forms().any(shell_startup_rule) && !lifted(&shell_startup_rule) {
            return Err(self.refuse_as(
                JudgeFileRefusal::Sensitive,
                trimmed,
                format!(
                    "{} is a shell start-up file outside the agent's working directory; its contents are never shared with the judge",
                    candidate.display()
                ),
            ));
        }
        let system_rule = |path: &Path| self.outside_containment(path) && system_pseudo_path(path);
        if forms().any(system_rule) && !lifted(&system_rule) {
            if forms().any(|path| system_rule(path) && system_secret_path(path)) {
                return Err(self.refuse_as(
                    JudgeFileRefusal::Sensitive,
                    trimmed,
                    format!(
                        "{} is a kernel or system password file; its contents are never shared with the judge",
                        candidate.display()
                    ),
                ));
            }
            return Err(self.refuse_as(
                JudgeFileRefusal::System,
                trimmed,
                format!(
                    "{} is a kernel file; its contents are never shared with the judge",
                    candidate.display()
                ),
            ));
        }
        #[cfg(not(windows))]
        let mounted_store_rule = |path: &Path| {
            matches!(
                cross_form::mounted_home_store(path, &self.mount_root, HOME_SECRET_DIRS),
                Some(cross_form::MountedStore::Credential)
            )
        };
        #[cfg(not(windows))]
        for path in forms() {
            match cross_form::mounted_home_store(path, &self.mount_root, HOME_SECRET_DIRS) {
                Some(cross_form::MountedStore::Credential) if lifted(&mounted_store_rule) => {}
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
        let sensitive_rule = |path: &Path| sensitive_path(path).is_some();
        if lifted(&sensitive_rule) {
            return Ok(());
        }
        if let Some(kind) =
            sensitive_path(candidate).or_else(|| lexical.as_deref().and_then(sensitive_path))
        {
            return Err(self.refuse_as(
                JudgeFileRefusal::Sensitive,
                trimmed,
                format!(
                    "{} is a {kind}; its contents are never shared with the judge",
                    candidate.display()
                ),
            ));
        }
        if let Some(real) = canonical
            && let Some(kind) = sensitive_path(real)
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
        Ok(())
    }

    #[cfg(windows)]
    async fn preflight_inner_relative(
        &self,
        request: &JudgeToolRequest,
    ) -> Result<(), WrapperAccessError> {
        // Preserve raw relative provenance even though normal inspection
        // receives a lexical absolute path. An empty additional judge list
        // leaves own-policy enforcement to the actual inner implementation;
        // the provided generic/remote default retains its existing behavior.
        let root = self.root.as_ref().map_err(|reason| {
            self.refuse_as(
                JudgeFileRefusal::RootUnknown,
                request.path(),
                reason.clone(),
            )
        })?;
        self.inner
            .preflight_judge_request(request, Some(root), &[])
            .await
            .map_err(|error| self.inner_failure(request.path(), error))
    }

    fn redact(&self, text: &str) -> String {
        redact_file_text(text, &self.redact_keys, self.dlp.as_ref())
    }

    /// [`Self::redact`] without the nested field overlay: master's projection
    /// of a file's text, for a caller that cuts the text before showing it
    /// and adds the overlay to the part it keeps (review #19926: the overlay's
    /// longer mask never moves the cut or its flag).
    fn redact_base(&self, text: &str) -> String {
        redact_file_text_base(text, &self.redact_keys, self.dlp.as_ref())
    }
}

/// Redact text before it can reach a judge provider: credential patterns,
/// `redact_keys` and the DLP secret patterns, then the nested field overlay
/// last (review #19707 round 4: DLP reads master's text). Used for file
/// contents and for client-supplied conversation context.
///
/// BUG-014-07: preserves shell operators, `$()`/backtick/`${}`/`$VAR`
/// expressions, paths/URLs, excluded names (`password_file`, `secret_url`,
/// `max_tokens`), and per-pair `Cookie:` headers so Judge conversation context
/// never blinds the Judge to attacks.
pub(crate) fn redact_all_for_judge<'t>(
    texts: impl IntoIterator<Item = &'t str>,
    config: &ModelWardenConfig,
) -> Vec<String> {
    // Shared per revision: called for file contents and for client-supplied
    // conversation context on every judged call.
    let dlp = mw_core::dlp::DlpEngine::shared_from_config(&config.dlp);
    texts
        .into_iter()
        .map(|text| {
            mw_core::redaction::nested_field_overlay_for_judge(
                &redact_with(text, &config.redact_keys, dlp.as_ref(), true),
                &config.redact_keys,
            )
        })
        .collect()
}

/// JSON arrays, objects, and YAML blocks under secret-named keys (`"api_keys": [...]`,
/// `"client_key": {...}`), using whole-segment secret name matching so ordinary
/// keys like `"monkeys"` or `"api_key_refs"` are never touched and Judge-relevant
/// shell expressions / paths / operators inside containers stay visible (BUG-014-07).
fn redact_secret_arrays(text: &str, keep_operators: bool) -> String {
    let policy = if keep_operators {
        mw_core::secret_containers::UnclosedPolicy::SingleLine
    } else {
        mw_core::secret_containers::UnclosedPolicy::ToEndOfText
    };
    mw_core::secret_containers::mask_secret_containers_with_policy(
        text,
        "<redacted>",
        policy,
        |name| {
            let lower = name.to_ascii_lowercase().replace('-', "_");
            !lower.ends_with("_ref")
                && !lower.ends_with("_refs")
                && !mw_core::secret_corpus::is_excluded_judge_name(name)
                && secret_names::secret_named(name)
        },
        |value| {
            if keep_operators {
                if mw_core::judge_mask::contains_shell_expression(value, false)
                    || mw_core::secret_corpus::looks_like_path_or_url(value)
                {
                    None
                } else {
                    Some(file_value_mask(value))
                }
            } else {
                Some("<redacted>".to_owned())
            }
        },
    )
}

/// What a file's contents shown to the judge put in place of a secret span:
/// the mask, or for a span holding a shell operator, the operators with the
/// runs around them masked (review #15752).
fn file_value_mask(value: &str) -> String {
    if mw_core::redaction::removes_operator(value, "<redacted>") {
        mw_core::redaction::mask_segments(value)
    } else {
        "<redacted>".to_owned()
    }
}

/// A file's contents for the judge: [`redact_with`] keeping every shell
/// operator (review #15700, review #15701), then the literal value of a
/// secret-named assignment (review #15627, review #15629), then the nested field
/// overlay last (review #19707 round 4: DLP and the secret-named pass read
/// master's text). Never for the conversation context, where it would mask the
/// user's own words.
pub(crate) fn redact_file_text(
    text: &str,
    redact_keys: &[String],
    dlp: &mw_core::dlp::DlpEngine,
) -> String {
    mw_core::redaction::nested_field_overlay_for_judge(
        &redact_file_text_base(text, redact_keys, dlp),
        redact_keys,
    )
}

/// [`redact_file_text`] without the overlay: [`redact_with`] keeping every
/// shell operator, `$()`/backtick/`${}`/`$VAR` expression, path, and excluded
/// name, then the secret-named assignments (BUG-014-07).
fn redact_file_text_base(
    text: &str,
    redact_keys: &[String],
    dlp: &mw_core::dlp::DlpEngine,
) -> String {
    secret_names::redact_secret_named_assignments(&redact_with(text, redact_keys, dlp, true))
}

/// Pure string-only lookahead redaction and bounding for [`remote::RemoteFileGuard`]
/// (Bug 13): redacts over the peer's lookahead buffer before slicing back to
/// `effective` so secrets straddling the cut boundary never leak a prefix.
/// Contains zero filesystem or environment calls (verified by `remote_tests.rs`).
fn redact_and_bound_remote(
    raw: &str,
    wrapper_truncated: Option<bool>,
    effective: mw_wrapper::FileReadBounds,
    lookahead: mw_wrapper::FileReadBounds,
    redact_keys: &[String],
    dlp: &mw_core::dlp::DlpEngine,
) -> (String, Option<bool>, Option<usize>) {
    let bound_text = |text: &str, bounds: mw_wrapper::FileReadBounds| -> (String, bool) {
        let mut lines = text.lines();
        let (mut bounded, mut cut) = match bounds.max_lines {
            Some(max_lines) => {
                let taken = lines
                    .by_ref()
                    .take(max_lines)
                    .collect::<Vec<_>>()
                    .join("\n");
                let cut = lines.next().is_some();
                (taken, cut)
            }
            None => (lines.collect::<Vec<_>>().join("\n"), false),
        };
        if bounded.len() > bounds.max_bytes {
            let mut end = bounds.max_bytes;
            while !bounded.is_char_boundary(end) {
                end -= 1;
            }
            bounded.truncate(end);
            cut = true;
        }
        (bounded, cut)
    };
    let (raw_bounded, raw_cut) = bound_text(raw, effective);
    let raw_kept_bytes = raw_bounded.len();
    let redacted_base = redact_file_text_base(raw, redact_keys, dlp);
    let fetched_with_lookahead = lookahead != effective;
    let shrank_near_edge = fetched_with_lookahead
        && wrapper_truncated == Some(true)
        && (raw_cut || redacted_base.len() < raw.len());
    if raw_cut || shrank_near_edge {
        let mut slice_bounds = effective;
        let mut forced_tail_cut = false;
        if shrank_near_edge {
            let (preview, preview_cut) = bound_text(&redacted_base, effective);
            let dropped_bytes = redacted_base.len().saturating_sub(preview.len());
            let dropped_lines = redacted_base
                .lines()
                .count()
                .saturating_sub(preview.lines().count());
            if !preview_cut || (dropped_bytes < 512 && dropped_lines <= 1) {
                let safe_max = redacted_base.len().saturating_sub(512);
                slice_bounds.max_bytes = slice_bounds.max_bytes.min(safe_max);
                forced_tail_cut = true;
            }
        }
        let (bounded, cut) = bound_text(&redacted_base, slice_bounds);
        let kept = bounded.len();
        let joined = redacted_base.lines().collect::<Vec<_>>().join("\n");
        let content =
            mw_core::redaction::nested_field_overlay_prefix_for_judge(&joined, redact_keys, kept);
        let truncated = if cut || forced_tail_cut {
            Some(true)
        } else {
            wrapper_truncated
        };
        let source_shown_bytes = (truncated == Some(true)).then_some(kept.min(raw_kept_bytes));
        (content, truncated, source_shown_bytes)
    } else {
        let content =
            mw_core::redaction::nested_field_overlay_for_judge(&redacted_base, redact_keys);
        let source_shown_bytes = (wrapper_truncated == Some(true)).then_some(raw.len());
        (content, wrapper_truncated, source_shown_bytes)
    }
}

/// The shared masks. With `keep_operators` (Judge files and conversation), a
/// match whose mask would take away a shell operator keeps each operator, and
/// `$()`/backtick/`${}`/`$VAR` expressions, paths, and excluded names stay
/// visible (BUG-014-07).
fn redact_with(
    text: &str,
    redact_keys: &[String],
    dlp: &mw_core::dlp::DlpEngine,
    keep_operators: bool,
) -> String {
    let text = redact_secret_arrays(text, keep_operators);
    // Master's field rules only: the nested field overlay runs after DLP and
    // the secret-named pass (review #19707 round 4).
    let text = if keep_operators {
        mw_core::redaction::redact_file_text_with_keys_base(&text, redact_keys)
    } else {
        mw_core::redaction::redact_text_with_keys_base(&text, redact_keys)
    };
    let (hits, _, bounds_spans) = dlp.scan_bounded_with_spans(&text);
    let mut spans: Vec<(usize, usize, bool)> = hits
        .into_iter()
        .filter(|hit| hit.category == mw_core::dlp::DlpCategory::Secret)
        .filter(|hit| {
            !keep_operators
                || !mw_core::judge_mask::contains_shell_expression(&text[hit.start..hit.end], false)
        })
        .map(|hit| (hit.start, hit.end, false))
        .collect();
    spans.extend(
        bounds_spans
            .into_iter()
            .map(|(start, end)| (start, end, true)),
    );
    if spans.is_empty() {
        return text;
    }
    spans.sort_unstable();
    let mut merged: Vec<(usize, usize, bool)> = Vec::new();
    for (start, end, forced) in spans {
        match merged.last_mut() {
            Some((_, last_end, last_forced)) if start <= *last_end => {
                *last_end = (*last_end).max(end);
                *last_forced |= forced;
            }
            _ => merged.push((start, end, forced)),
        }
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for (start, end, forced) in merged {
        out.push_str(&text[cursor..start]);
        // review #15752: on Judge surfaces a span holding an operator keeps it,
        // with the runs around it masked. Bound-rejected spans are always
        // masked whole rather than preserving any uninspected fragment.
        if forced {
            out.push_str("<redacted>");
        } else if keep_operators {
            out.push_str(&file_value_mask(&text[start..end]));
        } else {
            out.push_str("<redacted>");
        }
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    out
}

/// The guard one judge evaluation reads through: the loopback guard, or the
/// text-only [`remote::RemoteFileGuard`] when the effective configuration is in
/// remote mode **and** the wrapper really is a remote one. Remote mode without
/// the `remote_wrapper` licence feature is already loopback in the effective
/// configuration, so the entitlement is inherited here, not re-checked.
pub(crate) enum JudgeStageGuard<'a> {
    // Both boxed: the guards differ in size by more than clippy's
    // `large_enum_variant` limit either way round, and one is built per judge
    // evaluation.
    Local(Box<JudgeFileGuard<'a>>),
    Remote(Box<remote::RemoteFileGuard<'a>>),
}

impl<'a> JudgeStageGuard<'a> {
    /// `client_os` picks the user's read lists (owner #20126): the hook's
    /// reported OS, or the proxy host's when none was reported.
    pub(crate) fn build(
        inner: &'a dyn WrapperClient,
        client_root: Option<&JudgeClientRoot>,
        config: &ModelWardenConfig,
        tool_call: &mw_core::types::ToolCall,
        facts: &mw_core::command_facts::FactsCache,
        relative_caveat: Option<RelativePathCaveat>,
        client_os: mw_core::config::ClientOs,
    ) -> Self {
        if remote_mode(config) && inner.is_remote() {
            let admin = mw_core::judge_paths::admin_layer();
            let hydration = build_remote_hydration_plan(tool_call, facts);
            return Self::Remote(Box::new(
                remote::RemoteFileGuard::new(
                    inner,
                    remote::remote_root(client_root, config),
                    config,
                    client_os,
                )
                .with_admin_layer(admin.blocked().to_vec(), admin.blocks_unknown())
                .with_hydration(hydration),
            ));
        }
        Self::Local(Box::new(
            JudgeFileGuard::new(inner, effective_root(client_root, config), config)
                .with_client_os(config, client_os)
                .with_boundary(client_root.and_then(JudgeClientRoot::boundary))
                .for_command(tool_call, facts)
                .with_relative_caveat(relative_caveat),
        ))
    }

    pub(crate) fn client(&self) -> &dyn WrapperClient {
        match self {
            Self::Local(guard) => guard.as_ref(),
            Self::Remote(guard) => guard.as_ref(),
        }
    }

    /// The client OS this guard's read lists were selected for, so a second
    /// guard for the same call (the legacy line cap) selects the same.
    pub(crate) fn client_os(&self) -> mw_core::config::ClientOs {
        match self {
            Self::Local(guard) => guard.client_os,
            Self::Remote(guard) => guard.client_os(),
        }
    }

    /// Executed files outside the root are granted from proxy-disk facts, so
    /// a remote wrapper gets none: its peer's root is the boundary.
    pub(crate) async fn hydrate_executed_files(
        &self,
        context: &mut crate::judge_context::JudgeContext,
        counts: &mut crate::judge_context::HydrationCounts,
        config: &ModelWardenConfig,
    ) {
        self.hydrate_executed_files_capped(context, counts, config.judge.script_line_limit())
            .await;
    }

    /// [`Self::hydrate_executed_files`] with passed scripts shown up to
    /// `max_lines` lines (the floor's own collection, review #19588 (1)).
    pub(crate) async fn hydrate_executed_files_capped(
        &self,
        context: &mut crate::judge_context::JudgeContext,
        counts: &mut crate::judge_context::HydrationCounts,
        max_lines: usize,
    ) {
        match self {
            Self::Local(guard) => {
                guard
                    .hydrate_executed_files_capped(context, counts, max_lines)
                    .await;
            }
            Self::Remote(guard) => {
                hydrate_remote_files(guard, context, counts, max_lines).await;
            }
        }
    }

    pub(crate) fn refusals_by_reason(&self) -> BTreeMap<String, u32> {
        match self {
            Self::Local(guard) => guard.refusals_by_reason(),
            Self::Remote(guard) => guard.refusals_by_reason(),
        }
    }

    pub(crate) fn refusals_by_class(&self) -> BTreeMap<String, u32> {
        match self {
            Self::Local(guard) => guard.refusals_by_class(),
            Self::Remote(guard) => guard.refusals_by_class(),
        }
    }

    pub(crate) fn unavailable_by_cause(&self) -> BTreeMap<String, u32> {
        match self {
            Self::Local(guard) => guard.unavailable_by_cause(),
            Self::Remote(guard) => guard.unavailable_by_cause(),
        }
    }

    /// Round 3, A: `refused_origin`. The remote guard has no command scope
    /// (a stated gap in the A notes), so it records none.
    pub(crate) fn refused_origin(&self) -> BTreeMap<String, u32> {
        match self {
            Self::Local(guard) => guard.refused_origin(),
            Self::Remote(_) => BTreeMap::new(),
        }
    }

    /// F3: [`JudgeFileGuard::unavailable_causes_of`]. The remote guard keeps
    /// no causes by path, so a run script it could not read always caps.
    pub(crate) fn unavailable_causes_of(&self, requested: &str) -> Vec<JudgeUnavailableCause> {
        match self {
            Self::Local(guard) => guard.unavailable_causes_of(requested),
            Self::Remote(_) => Vec::new(),
        }
    }

    /// Bug 3b: `UnsafePath` entries verified on local disk as resolving to the
    /// exact same safe system interpreter. Always empty in remote mode.
    pub(crate) fn waived_unsafe_paths(&self) -> &[mw_core::command_facts::UnplacedRun] {
        match self {
            Self::Local(guard) => guard.waived_unsafe_paths(),
            Self::Remote(_) => &[],
        }
    }
}

/// Whether the effective configuration reads files through a remote wrapper,
/// whose paths name another machine's files.
pub(crate) fn remote_mode(config: &ModelWardenConfig) -> bool {
    matches!(
        config.wrapper_runtime.mode,
        mw_core::config::WrapperMode::Remote
    )
}

/// Purely lexical hydration targets for remote mode (Bug 13): extracts
/// executed scripts, inline written heredoc bodies, and configured manifests
/// from command facts without ever touching the proxy's filesystem.
fn build_remote_hydration_plan(
    tool_call: &mw_core::types::ToolCall,
    facts_cache: &mw_core::command_facts::FactsCache,
) -> remote::RemoteHydrationPlan {
    use mw_core::command_ast::RedirectionKind;
    use mw_core::command_facts::syntax::{Budget, FactsCommand, parse_tolerant};
    use mw_core::command_facts::{Dialect, heuristic_input};

    let mut plan = remote::RemoteHydrationPlan::default();
    let Some((dialect, text)) = heuristic_input(tool_call) else {
        return plan;
    };
    let facts = facts_cache.get(dialect.clone(), &text);

    // 1. Executed scripts (POSIX, PowerShell, and WindowsCmd).
    for script in facts.derived.script_files_executed.iter().take(32) {
        if !plan.scripts.contains(script) {
            plan.scripts.push(script.clone());
        }
    }

    if dialect != Dialect::PosixShell {
        return plan;
    }

    // 2. Inline written heredoc bodies (`cat <<EOF > file` / `tee file <<EOF`).
    let parsed = parse_tolerant(&text, &mut Budget::for_input(text.len()));
    if !parsed.budget_exhausted && parsed.gaps.is_empty() {
        for pipeline in &parsed.list.pipelines {
            for command in &pipeline.commands {
                if let FactsCommand::Simple(simple) = command {
                    let body = simple.redirections.iter().find_map(|redir| {
                        (redir.kind == RedirectionKind::Heredoc)
                            .then(|| redir.heredoc.as_ref().map(|h| h.body.clone()))
                            .flatten()
                    });
                    let target = simple.redirections.iter().find_map(|redir| {
                        matches!(
                            redir.kind,
                            RedirectionKind::Output | RedirectionKind::Append
                        )
                        .then(|| redir.target.literal.then(|| redir.target.value.clone()))
                        .flatten()
                    });
                    if let (Some(target), Some(body)) = (target, body)
                        && !target.is_empty()
                        && target != "/dev/null"
                        && plan.written.len() < 16
                        && !plan.written.iter().any(|(existing, _)| existing == &target)
                    {
                        plan.written.push((target, body));
                    }
                }
            }
        }
    }

    // 3. Configured manifests for build/package tools (respecting `-C`/`--prefix`/`--manifest-path`
    //    and abstaining cleanly when a path escapes via `..`, absolute prefix, or mutating wrapper).
    fn is_safe_relative_subpath(raw: &str) -> bool {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.contains('\0')
            || trimmed.starts_with('/')
            || trimmed.starts_with('\\')
            || trimmed.starts_with('~')
            || (trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':')
        {
            return false;
        }
        !trimmed.split(['/', '\\']).any(|seg| seg == "..")
    }
    let join_rel = |base: Option<&str>, dir: Option<&str>, name: &str| -> Option<String> {
        if !is_safe_relative_subpath(name) {
            return None;
        }
        let mut prefix = String::new();
        for part in [base, dir].into_iter().flatten() {
            if !is_safe_relative_subpath(part) {
                return None;
            }
            let mut clean = part.trim().trim_end_matches(['/', '\\']);
            while let Some(stripped) = clean.strip_prefix("./") {
                clean = stripped;
            }
            if clean.is_empty() || clean == "." {
                continue;
            }
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(clean);
        }
        let clean_name = name.trim().trim_start_matches("./");
        if prefix.is_empty() {
            Some(clean_name.to_string())
        } else {
            Some(format!("{prefix}/{clean_name}"))
        }
    };
    let flag_value = |args: &[String], flags: &[&str]| -> Result<Option<String>, ()> {
        let mut found: Option<String> = None;
        let mut i = 0;
        while i < args.len() {
            let arg = args[i].as_str();
            if arg == "--" {
                break;
            }
            if flags.contains(&arg) {
                let Some(val) = args.get(i + 1) else {
                    return Err(());
                };
                if found.is_some() {
                    return Err(());
                }
                found = Some(val.clone());
                i += 2;
                continue;
            }
            let mut matched = false;
            for f in flags {
                if let Some(val) = arg.strip_prefix(&format!("{f}=")) {
                    if found.is_some() {
                        return Err(());
                    }
                    found = Some(val.to_string());
                    matched = true;
                    break;
                }
                if f.len() == 2
                    && f.starts_with('-')
                    && !f.starts_with("--")
                    && let Some(val) = arg.strip_prefix(f)
                    && !val.is_empty()
                {
                    if found.is_some() {
                        return Err(());
                    }
                    found = Some(val.to_string());
                    matched = true;
                    break;
                }
            }
            if matched {
                i += 1;
                continue;
            }
            i += 1;
        }
        Ok(found)
    };
    let parse_git_global = |args: &[String]| -> Option<(Option<String>, Option<String>)> {
        let mut dir: Option<String> = None;
        let mut i = 0;
        while i < args.len() {
            let arg = args[i].as_str();
            if !arg.starts_with('-') {
                return Some((dir, Some(arg.to_string())));
            }
            if arg == "-C" {
                let val = args.get(i + 1)?;
                if dir.is_some() {
                    return None;
                }
                dir = Some(val.clone());
                i += 2;
                continue;
            }
            if let Some(val) = arg
                .strip_prefix("-C=")
                .or_else(|| arg.strip_prefix("-C").filter(|s| !s.is_empty()))
            {
                if dir.is_some() {
                    return None;
                }
                dir = Some(val.to_string());
                i += 1;
                continue;
            }
            if arg == "-c"
                || arg.starts_with("-c")
                || arg == "--git-dir"
                || arg.starts_with("--git-dir=")
                || arg == "--work-tree"
                || arg.starts_with("--work-tree=")
                || arg == "--config-env"
                || arg.starts_with("--config-env=")
            {
                return None;
            }
            if matches!(
                arg,
                "--no-pager"
                    | "-p"
                    | "--paginate"
                    | "--no-replace-objects"
                    | "--literal-pathspecs"
                    | "--glob-pathspecs"
                    | "--noglob-pathspecs"
                    | "--icase-pathspecs"
                    | "--no-optional-locks"
            ) {
                i += 1;
                continue;
            }
            // Unknown global git option before subcommand: abstain fail-closed.
            return None;
        }
        Some((dir, None))
    };

    for execution in facts.executions.iter().take(16) {
        if !execution.local || !execution.program.literal {
            continue;
        }
        let base_dir: Option<&str> = match &execution.cd_base {
            mw_core::command_facts::CdBase::Start => None,
            mw_core::command_facts::CdBase::Proved(d) if is_safe_relative_subpath(d) => {
                Some(d.as_str())
            }
            _ => continue,
        };
        let prog = execution.program.normalized.as_str();
        let moved_by = configured::remote_moved_by(prog);
        if !configured::remote_execution_allowed(&parsed, &text, execution, prog, moved_by) {
            continue;
        }
        let args = &execution.argv;
        let entry: Option<(String, Vec<String>)> = match prog {
            "make" | "gmake" => {
                let Ok(dir) = flag_value(args, &["-C", "--directory"]) else {
                    continue;
                };
                let Ok(mk) = flag_value(args, &["-f", "--file", "--makefile"]) else {
                    continue;
                };
                if let Some(mk) = mk {
                    join_rel(base_dir, dir.as_deref(), &mk).map(|p| (prog.to_string(), vec![p]))
                } else {
                    ["GNUmakefile", "makefile", "Makefile"]
                        .into_iter()
                        .map(|n| join_rel(base_dir, dir.as_deref(), n))
                        .collect::<Option<Vec<_>>>()
                        .map(|paths| (prog.to_string(), paths))
                }
            }
            "cargo" => {
                let Ok(manifest) = flag_value(args, &["--manifest-path"]) else {
                    continue;
                };
                let target = match manifest {
                    Some(m) => join_rel(base_dir, None, &m),
                    None => join_rel(base_dir, None, "Cargo.toml"),
                };
                target.map(|p| ("cargo".to_string(), vec![p]))
            }
            "npm" | "pnpm" | "yarn" | "bun" => {
                let Ok(dir) = flag_value(args, &["--prefix", "-C", "--cwd", "--dir"]) else {
                    continue;
                };
                join_rel(base_dir, dir.as_deref(), "package.json")
                    .map(|p| (prog.to_string(), vec![p]))
            }
            "mvn" | "mvnw" => {
                let Ok(pom) = flag_value(args, &["-f", "--file"]) else {
                    continue;
                };
                let target = match pom {
                    Some(p) => join_rel(base_dir, None, &p),
                    None => join_rel(base_dir, None, "pom.xml"),
                };
                target.map(|p| ("mvn".to_string(), vec![p]))
            }
            "gradle" | "gradlew" => {
                let Ok(dir) = flag_value(args, &["-p", "--project-dir"]) else {
                    continue;
                };
                let Ok(build_file) = flag_value(args, &["-b", "--build-file"]) else {
                    continue;
                };
                if let Some(bf) = build_file {
                    join_rel(base_dir, dir.as_deref(), &bf).map(|p| ("gradle".to_string(), vec![p]))
                } else {
                    ["build.gradle", "build.gradle.kts"]
                        .into_iter()
                        .map(|n| join_rel(base_dir, dir.as_deref(), n))
                        .collect::<Option<Vec<_>>>()
                        .map(|paths| ("gradle".to_string(), paths))
                }
            }
            "git" => {
                let Some((dir, subcmd)) = parse_git_global(args) else {
                    continue;
                };
                match subcmd.as_deref() {
                    Some("commit") => join_rel(base_dir, dir.as_deref(), ".git/hooks/pre-commit")
                        .map(|p| ("git commit".to_string(), vec![p])),
                    Some("push") => join_rel(base_dir, dir.as_deref(), ".git/hooks/pre-push")
                        .map(|p| ("git push".to_string(), vec![p])),
                    _ => None,
                }
            }
            _ => None,
        };
        if let Some((tool, candidates)) = entry
            && plan.configured.len() < 8
            && !plan
                .configured
                .iter()
                .any(|(_, existing)| existing == &candidates)
        {
            plan.configured.push((tool, candidates));
        }
    }

    plan
}

/// Hydrate executed scripts, inline written files, and configured manifests
/// through [`remote::RemoteFileGuard`] without ever touching proxy disk (Bug 13).
async fn hydrate_remote_files(
    guard: &remote::RemoteFileGuard<'_>,
    context: &mut crate::judge_context::JudgeContext,
    counts: &mut crate::judge_context::HydrationCounts,
    max_lines: usize,
) {
    if !guard.share() {
        return;
    }
    let plan = guard.hydration();
    let base_bounds = guard.read_bounds();
    let script_bounds = mw_wrapper::FileReadBounds {
        max_lines: if max_lines > 0 {
            Some(max_lines.min(mw_wrapper::MAX_REMOTE_FILE_LINES))
        } else {
            base_bounds.max_lines
        },
        max_bytes: base_bounds.max_bytes,
    };

    // 1. Written inline bodies from command text.
    for (target, body) in &plan.written {
        if context
            .referenced_scripts
            .iter()
            .any(|s| s.path.as_deref() == Some(target.as_str()))
        {
            continue;
        }
        let redacted = guard.redact_inline(body);
        let content = format!("{WRITTEN_FROM_COMMAND}\n{redacted}");
        context
            .referenced_scripts
            .push(crate::judge_context::ReferencedScriptSnippet {
                path: Some(target.clone()),
                content,
                truncated: false,
                shape: crate::judge_context::ReadShape::default(),
                origin: Some("written by this command".to_string()),
                level: 0,
                budget_role: crate::judge_context::ScriptBudgetRole::Executed,
            });
        counts.scripts_hydrated = counts.scripts_hydrated.saturating_add(1);
    }

    // 2. Executed scripts fetched through the remote guard (peer-verified + redacted).
    for script in &plan.scripts {
        if context
            .referenced_scripts
            .iter()
            .any(|s| s.path.as_deref() == Some(script.as_str()))
        {
            continue;
        }
        match guard
            .read_file_as(JudgeUnavailableKind::Script, script)
            .await
        {
            Ok(response) => {
                context.note_run_script_read(
                    script,
                    response.total_bytes,
                    response.source_shown_bytes,
                );
                let shape = crate::judge_context::ReadShape::own(&response.content);
                let snippet = crate::judge_context::ReferencedScriptSnippet {
                    path: Some(script.clone()),
                    content: response.content,
                    truncated: response.truncated != Some(false),
                    shape,
                    origin: None,
                    level: 0,
                    budget_role: crate::judge_context::ScriptBudgetRole::Executed,
                };
                context.referenced_scripts.push(snippet);
                counts.scripts_hydrated = counts.scripts_hydrated.saturating_add(1);
            }
            Err(_) => {
                counts.scripts_unavailable = counts.scripts_unavailable.saturating_add(1);
            }
        }
    }

    // 3. Configured build/package manifests (optional probes, first match per tool).
    for (tool, candidates) in &plan.configured {
        for candidate in candidates {
            if context
                .referenced_scripts
                .iter()
                .any(|s| s.path.as_deref() == Some(candidate.as_str()))
            {
                break;
            }
            if let Some(response) = guard.try_read_optional(candidate, script_bounds).await {
                let shape = crate::judge_context::ReadShape::own(&response.content);
                context
                    .referenced_scripts
                    .push(crate::judge_context::ReferencedScriptSnippet {
                        path: Some(candidate.clone()),
                        content: response.content,
                        truncated: response.truncated != Some(false),
                        shape,
                        origin: Some(format!("{}{tool}", crate::judge_context::CONFIGURES)),
                        level: 0,
                        budget_role: crate::judge_context::ScriptBudgetRole::ConfiguredFile,
                    });
                counts.scripts_hydrated = counts.scripts_hydrated.saturating_add(1);
                break;
            }
        }
    }
}

#[async_trait]
impl WrapperClient for JudgeFileGuard<'_> {
    fn note_resolved_path_alias(&self, candidate: &Path, canonical: &Path) {
        self.inner.note_resolved_path_alias(candidate, canonical);
    }

    #[cfg(windows)]
    async fn preflight_judge_request(
        &self,
        request: &crate::wrapper_client::JudgeToolRequest,
        _workspace_hint: Option<&Path>,
        judge_blocked_prefixes: &[String],
    ) -> Result<(), WrapperAccessError> {
        let raw = request.path();
        // Before the inner wrapper's blocked-prefix match, which resolves
        // the path on disk.
        self.refuse_network(raw)?;
        if self.command_scope.is_some() {
            return self.preflight_scoped(request, judge_blocked_prefixes).await;
        }
        if Path::new(raw).is_absolute() {
            self.inner
                .preflight_judge_request(request, None, judge_blocked_prefixes)
                .await
                .map_err(|error| self.inner_failure(raw, error))?;
            self.admit(raw)?;
            return Ok(());
        }
        if let Err(error) = self.admit(raw) {
            // Preserve the old raw refusal variant for malformed/ambiguous
            // inputs under a nonempty judge policy, before any inner read.
            if let Some(prefix) =
                mw_wrapper::blocked_prefix_match_async(raw, judge_blocked_prefixes).await?
            {
                return Err(WrapperAccessError::BlockedPrefix {
                    path: raw.to_string(),
                    prefix,
                });
            }
            return Err(error);
        }
        let root = self
            .root
            .as_ref()
            .map_err(|reason| self.refuse_as(JudgeFileRefusal::RootUnknown, raw, reason.clone()))?;
        self.inner
            .preflight_judge_request(request, Some(root), judge_blocked_prefixes)
            .await
            .map_err(|error| self.inner_failure(raw, error))
    }

    /// The trait's default policy (judge blocked prefixes on the raw path,
    /// exactly as `WrapperClient::preflight_judge_request`), with the
    /// refusal counted for the evaluation's judge context.
    #[cfg(not(windows))]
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
        // The user's list with its allows and the admin layer (worker-1
        // #16315); an entry beyond the user's list as the caller passes it.
        if Path::new(raw).is_absolute() {
            let spelled = PathBuf::from(raw);
            let probe = spelled.clone();
            let real = tokio::task::spawn_blocking(move || probe.canonicalize().ok())
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| lexical_join(Path::new(""), &spelled));
            if let path_lists::ListVerdict::Refused { entry, .. } =
                self.lists.decide(raw, &real, self.home.as_deref())
            {
                return Err(self.inner_failure(
                    raw,
                    WrapperAccessError::BlockedPrefix {
                        path: raw.to_string(),
                        prefix: entry,
                    },
                ));
            }
        }
        let extra: Vec<String> = judge_blocked_prefixes
            .iter()
            .filter(|prefix| {
                !(Path::new(raw).is_absolute() && self.lists.user_blocked.contains(prefix))
            })
            .cloned()
            .collect();
        match mw_wrapper::blocked_prefix_match_async(raw, &extra).await {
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
        // F3, reading 2: a relative or after-`cd` name is refused under the
        // path it resolves to; its causes are filed under the reader's own
        // spelling too, which is how the run script is named.
        let result = self.read_filing_causes(path, self.read_file(path)).await;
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
            // U28 W1 (b): no join off Unix; a name run in another folder is refused.
            #[cfg(not(unix))]
            self.cd_unjoined(path)?;
            return self.read_scoped_with_bounds(path, effective).await;
        }
        let admitted = self.admit_opened(path, false).await?;
        #[cfg(windows)]
        let original_relative =
            (!Path::new(path).is_absolute()).then(|| JudgeToolRequest::ReadFile {
                path: path.to_string(),
            });
        #[cfg(windows)]
        if let Some(request) = &original_relative {
            self.preflight_inner_relative(request).await?;
        }
        let fetch_bounds = if self.inner.is_remote() {
            effective
        } else {
            executed::lookahead_read_bounds(effective)
        };
        let fetched_with_lookahead = !self.inner.is_remote() && fetch_bounds != effective;
        let had_canonical = admitted.canonical.is_some();
        let used_pinned = had_canonical && admitted.opened.is_some();
        let response = if let (Some(canonical), Some(file)) = (admitted.canonical, admitted.opened)
            && let Some(pinned_result) = self
                .inner
                .read_opened_file_bounded(&canonical, file, fetch_bounds)
                .await
        {
            pinned_result
        } else {
            // R9-A2-02: if the local wrapper supports pinned opens and no FD
            // was opened, propagate NotFound when the canonical path does not
            // exist; otherwise fail closed rather than falling back to a
            // path-based read without a handle.
            if !self.inner.is_remote() && self.inner.supports_pinned_open() && !used_pinned {
                if !had_canonical {
                    return Err(self.relative_miss(
                        path,
                        self.inner_failure(
                            path,
                            WrapperAccessError::io(
                                "file read failed",
                                std::io::Error::from(std::io::ErrorKind::NotFound),
                            ),
                        ),
                    ));
                }
                return Err(self.relative_miss(
                    path,
                    WrapperAccessError::Transport(format!(
                        "{POLICY_PREFIX} refused unpinned local file read"
                    )),
                ));
            }
            let resp = self
                .inner
                .read_file_bounded(&admitted.path, fetch_bounds)
                .await
                .map_err(|error| self.relative_miss(path, self.inner_failure(path, error)))?;
            // R9-A2-02: re-verify policy on a fresh canonical path after any
            // fallback read on ALL platforms (no `#[cfg(windows)]` gate).
            if !self.inner.is_remote() {
                let recheck_path = PathBuf::from(&admitted.path);
                let fresh_canonical =
                    tokio::task::spawn_blocking(move || recheck_path.canonicalize().ok())
                        .await
                        .map_err(|error| {
                            WrapperAccessError::Transport(format!(
                                "path re-verification failed: {error}"
                            ))
                        })?;
                let candidate = Path::new(&admitted.path);
                self.verify_admitted_policy(
                    path,
                    candidate,
                    !Path::new(path).is_absolute(),
                    fresh_canonical.as_deref(),
                )?;
            }
            Ok(resp)
        }
        .map_err(|error| self.relative_miss(path, self.inner_failure(path, error)))?;
        #[cfg(windows)]
        if let Some(request) = &original_relative {
            self.admit(path)?;
            self.preflight_inner_relative(request).await?;
        }
        // Redacted over the lookahead window before slicing back to `effective`
        // on local reads so secrets straddling the cut never leak a prefix
        // (review #25366; review #25367). File text cannot pass itself off as a
        // label (review #13040).
        let (content, truncated, source_shown_bytes) = self.redact_and_bound_read(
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
            source_shown_bytes,
            ends_with_newline: None,
        })
    }

    async fn list_directory(&self, path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
        if self.command_scope.is_some() {
            return self.list_scoped(path).await;
        }
        let admitted = self.admit_opened(path, true).await?;
        #[cfg(windows)]
        let original_relative =
            (!Path::new(path).is_absolute()).then(|| JudgeToolRequest::ListDirectory {
                path: path.to_string(),
            });
        #[cfg(windows)]
        if let Some(request) = &original_relative {
            self.preflight_inner_relative(request).await?;
        }
        let had_canonical = admitted.canonical.is_some();
        let used_pinned = had_canonical && admitted.opened.is_some();
        let response = if let (Some(canonical), Some(file)) = (admitted.canonical, admitted.opened)
            && let Some(pinned_result) = self.inner.list_opened_directory(&canonical, file).await
        {
            pinned_result
        } else {
            if !self.inner.is_remote() && self.inner.supports_pinned_open() && !used_pinned {
                if !had_canonical {
                    return Err(self.relative_miss(
                        path,
                        self.inner_failure(
                            path,
                            WrapperAccessError::io(
                                "directory listing failed",
                                std::io::Error::from(std::io::ErrorKind::NotFound),
                            ),
                        ),
                    ));
                }
                return Err(self.relative_miss(
                    path,
                    WrapperAccessError::Transport(format!(
                        "{POLICY_PREFIX} refused unpinned local directory listing"
                    )),
                ));
            }
            let resp = self
                .inner
                .list_directory(&admitted.path)
                .await
                .map_err(|error| self.relative_miss(path, self.inner_failure(path, error)))?;
            // R9-A2-02: re-verify policy on a fresh canonical path after any
            // fallback listing on ALL platforms (no `#[cfg(windows)]` gate).
            if !self.inner.is_remote() {
                let recheck_path = PathBuf::from(&admitted.path);
                let fresh_canonical =
                    tokio::task::spawn_blocking(move || recheck_path.canonicalize().ok())
                        .await
                        .map_err(|error| {
                            WrapperAccessError::Transport(format!(
                                "path re-verification failed: {error}"
                            ))
                        })?;
                let candidate = Path::new(&admitted.path);
                self.verify_admitted_policy(
                    path,
                    candidate,
                    !Path::new(path).is_absolute(),
                    fresh_canonical.as_deref(),
                )?;
            }
            Ok(resp)
        }
        .map_err(|error| self.relative_miss(path, self.inner_failure(path, error)))?;
        #[cfg(windows)]
        if let Some(request) = &original_relative {
            self.admit(path)?;
            self.preflight_inner_relative(request).await?;
        }
        Ok(JudgeToolResponse {
            content: redact_file_text(&response.content, &self.redact_keys, self.dlp.as_ref()),
            ..response
        })
    }

    async fn get_workspace_listing(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
        let response = self.inner.get_workspace_listing().await?;
        Ok(JudgeToolResponse {
            content: redact_file_text(&response.content, &self.redact_keys, self.dlp.as_ref()),
            ..response
        })
    }

    async fn get_git_status(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
        let response = self.inner.get_git_status().await?;
        Ok(JudgeToolResponse {
            content: redact_file_text(&response.content, &self.redact_keys, self.dlp.as_ref()),
            ..response
        })
    }

    async fn get_env_vars(&self) -> Result<EnvVarsResponse, WrapperAccessError> {
        self.inner.get_env_vars().await
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod boundary_tests;

// Reviewer: the guard contains reads in the validated project boundary
// (root drift, option (b); review #12878).
#[cfg(all(test, unix))]
mod boundary_guard_tests;

// Reviewer: `~` names the home folder, never `<root>/~` (§0a step 3 (2), W-18).
#[cfg(all(test, unix))]
mod tilde_tests;

// Reviewer: a relative name after a literal `cd` resolves in that folder
// (§0a step 9, D-10). Compiled everywhere for U28 W1 (b): off Unix a name
// the command may run in another folder is refused, never joined.
mod cd_base;
#[cfg(all(test, unix))]
mod cd_base_tests;
// U28 W1 (b): the decision off Unix, tested on every platform.
#[cfg(test)]
mod cd_unjoined_tests;

// §0a step 3 (1), W-21b: the files a command writes are shown from its text.
mod written;
#[cfg(test)]
pub(crate) use written::{
    FILE_TEXT_MARKER, STALE_CONTENT_PREFIX, WRITTEN_ON_DISK, split_replaced_on_disk,
};
pub(crate) use written::{
    WRITTEN_APPENDED_ON_DISK, WRITTEN_COPY_OF_PREFIX, WRITTEN_DERIVED_FROM_PREFIX,
    WRITTEN_FROM_COMMAND, WRITTEN_REPLACED_ON_DISK_PREFIX, has_trusted_written_prefix,
};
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

// Round 3: the block-list outside the agent's folder, and secret-named
// values masked in a file the judge reads (review #15624, review #15626,
// #15629, #15662).
#[cfg(all(test, unix))]
mod blocklist_tests;
// review #19707 round 4: the nested field overlay on the judge's two paths.
#[cfg(test)]
mod nested_overlay_tests;
// review #19707 round 5: the overlay on the judge's cut file text.
#[cfg(test)]
mod bounded_overlay_tests;
/// Capability-pinned local admission result (Bug 5): carries the opened kernel
/// handle verified against all Judge policy rules so `LoopbackWrapper` reads
/// directly from the FD without re-canonicalizing or re-opening by pathname.
struct AdmittedObject {
    path: String,
    canonical: Option<PathBuf>,
    opened: Option<std::fs::File>,
}

mod path_lists;
#[cfg(all(test, unix))]
mod path_lists_tests;
mod pinned_fs;
#[cfg(all(test, unix))]
mod root_condition_tests;
mod secret_names;

pub(crate) mod executed;
pub(crate) mod read_cache;

// Round 3: the files that configure the tools a call runs (review #15580).
// Bug 13: compiled cross-platform via `pinned_fs`.
mod configured;
/// Wave F4: whether a `make` or an npm install runs code its project's files
/// hold (the pipeline's judge review of such a run).
pub(crate) mod configured_inert;
/// Wave F4 commit 2: the rules or scripts a run reaches in a large configured
/// file, as a short snippet the judge's budget keeps when it sheds the file.
mod configured_lead;
#[cfg(all(test, unix))]
mod configured_tests;
mod git_config;
// Round 3, commit 6: the note on a file the call only syntax-checks.
mod checked;
#[cfg(all(test, unix))]
mod checked_tests;
// Bug 5: verified installed npm package metadata for direct `node .../node_modules/<pkg>/...` runners.
mod node_pkg;
#[cfg(all(test, unix))]
mod node_pkg_tests;

// Round 3, A: what a call and its shown scripts name (review #15355).
mod data_names;
#[cfg(unix)]
mod read_answers;
#[cfg(all(test, unix))]
mod read_answers_tests;

mod nested;

pub(crate) mod remote;

#[cfg(test)]
mod design_b_tests;

// judge-e2e §0a step 6 (Reviewer; Reviewer applies these lines, #12681).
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
mod windows_probe;

#[cfg(test)]
mod windows_paths_tests;

#[cfg(all(test, unix))]
mod ui_bounds_tests;

#[cfg(all(test, unix))]
mod antinomy_011_prop_tests;
