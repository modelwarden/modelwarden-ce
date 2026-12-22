//! The judge file guard for a **remote** wrapper (remote-root r2, review #5122).
//!
//! In remote mode the agent runs on another machine: its working directory and
//! every path it names exist there, not on the proxy. [`super::JudgeFileGuard`]
//! resolves paths on the proxy's own disk (canonical roots, symlink checks,
//! executed-file grants), which would be the wrong machine. This guard works on
//! the **text** alone and never touches the proxy's file system or environment:
//!
//! 1. file contents must be shared with the judge (`judge.share_file_contents`);
//! 2. an empty text, a NUL, or a network share or device spelling is refused;
//! 3. `~` is refused: it names a home on the peer that the proxy cannot resolve;
//! 4. an absolute path (either form) is normalised as written; a relative path
//!    is joined below the agent's reported working directory and may never
//!    climb above it; with no root it is refused (`root_unknown`);
//! 5. key directories and sensitive file names are refused;
//! 6. the proxy's absolute `judge.blocked_prefixes` are matched as text (a `~`
//!    entry names the proxy user's home, which means nothing on the peer);
//! 7. nothing is granted from proxy-disk facts (`read_file_canonical` refused);
//! 8. contents are redacted before the judge sees them.
//!
//! Every request it forwards is one the peer re-checks canonically inside its
//! own configured root, so this guard only ever narrows. The "never touches the
//! disk" property is pinned by a source scan of this file and of every helper
//! it calls outside itself (`remote_tests.rs`).

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use mw_core::config::ModelWardenConfig;
use mw_core::judge_observation::{JudgeFileRefusal, JudgeUnavailableCause, JudgeUnavailableKind};
use mw_wrapper::lexical::{LexicalPath, blocked_prefix_match, is_absolute_text};
use mw_wrapper::{
    EnvVarsResponse, FileReadBounds, JudgeToolRequest, JudgeToolResponse, MAX_REMOTE_FILE_BYTES,
    MAX_REMOTE_FILE_LINES, WrapperAccessError, WrapperClient,
};

use super::{
    JudgeClientRoot, POLICY_PREFIX, RefusalPathClass, RefusalTally, cause_of_error,
    cause_of_reason, redact_and_bound_remote, redact_file_text, role_at, role_index,
};

/// Purely lexical hydration targets computed from command facts for remote
/// sessions (Bug 13): never touches the proxy's filesystem.
#[derive(Debug, Default, Clone)]
pub(crate) struct RemoteHydrationPlan {
    pub(crate) scripts: Vec<String>,
    pub(crate) written: Vec<(String, String)>,
    pub(crate) configured: Vec<(String, Vec<String>)>,
}

/// The message for a relative path with no root, as the loopback guard's.
const NO_ROOT: &str = "the agent's working directory is unknown to ModelWarden for this call \
                       (set wrapper_runtime.workspace_root to the project directory to enable \
                       relative paths)";

/// The agent's working directory for a remote wrapper, as text: the spelling
/// the agent reported (never the proxy's resolution of it), else the operator's
/// `wrapper_runtime.workspace_root`. Never canonicalised.
pub(crate) fn remote_root(
    client: Option<&JudgeClientRoot>,
    config: &ModelWardenConfig,
) -> Result<LexicalPath, String> {
    let lexical = |text: &str| {
        let trimmed = text.trim();
        LexicalPath::parse_absolute(trimmed)
            .or_else(|| LexicalPath::parse_unc_root(trimmed))
            .ok_or_else(|| "the agent's working directory is not a plain absolute path".to_string())
    };
    match client {
        Some(JudgeClientRoot::Reported { raw, .. }) => lexical(raw),
        Some(JudgeClientRoot::Known(root)) => lexical(&root.to_string_lossy()),
        Some(JudgeClientRoot::Unknown(reason)) => Err(reason.clone()),
        None => {
            let configured = config.wrapper_runtime.workspace_root.trim();
            if configured.is_empty() || configured == "." || configured == "./" {
                return Err(NO_ROOT.into());
            }
            lexical(configured)
        }
    }
}

pub(crate) struct RemoteFileGuard<'a> {
    inner: &'a dyn WrapperClient,
    root: Result<LexicalPath, String>,
    share: bool,
    redact_keys: Vec<String>,
    dlp: Arc<mw_core::dlp::DlpEngine>,
    /// The user's blocks for the call's client OS (owner #20126): the proxy
    /// host section's plus the reported OS's, matched as text.
    blocked_prefixes: Vec<String>,
    /// Administrator-configured `judge-paths.json` blocks synced from the
    /// proxy's loaded admin layer without touching disk in this module (Bug 3).
    admin_blocked: Vec<String>,
    /// True when the admin `judge-paths.json` could not be trusted/parsed so
    /// paths outside the agent's root must fail closed (Bug 3).
    admin_blocks_unknown: bool,
    client_os: mw_core::config::ClientOs,
    read_bounds: FileReadBounds,
    refusals: RefusalTally,
    role: AtomicU8,
    hydration: RemoteHydrationPlan,
}

/// Why a text was not turned into a path, before anything is counted.
enum Unresolved {
    Invalid,
    Network,
    Home,
    NoRoot(String),
    Escapes,
}

impl<'a> RemoteFileGuard<'a> {
    pub(crate) fn new(
        inner: &'a dyn WrapperClient,
        root: Result<LexicalPath, String>,
        config: &ModelWardenConfig,
        client_os: mw_core::config::ClientOs,
    ) -> Self {
        Self {
            inner,
            root,
            share: config.judge.share_file_contents,
            redact_keys: config.redact_keys.clone(),
            // Shared per revision: one remote guard is built per judged call.
            dlp: mw_core::dlp::DlpEngine::shared_from_config(&config.dlp),
            // Paths on the client's machine, compared as text: every
            // selected block, another path family's included (review #20477
            // item 5).
            blocked_prefixes: config.judge.read_lists_for(client_os).text_blocked(),
            admin_blocked: Vec::new(),
            admin_blocks_unknown: false,
            client_os,
            read_bounds: FileReadBounds {
                max_lines: if config.judge.script_inspection_lines > 0 {
                    Some((config.judge.script_inspection_lines as usize).min(MAX_REMOTE_FILE_LINES))
                } else {
                    Some(MAX_REMOTE_FILE_LINES)
                },
                max_bytes: (config.judge.context_token_budget as usize)
                    .saturating_mul(4)
                    .clamp(512, MAX_REMOTE_FILE_BYTES),
            },
            refusals: RefusalTally::default(),
            role: AtomicU8::new(role_index(JudgeUnavailableKind::Tool)),
            hydration: RemoteHydrationPlan::default(),
        }
    }

    pub(crate) fn with_admin_layer(
        mut self,
        admin_blocked: Vec<String>,
        admin_blocks_unknown: bool,
    ) -> Self {
        self.admin_blocked = admin_blocked;
        self.admin_blocks_unknown = admin_blocks_unknown;
        self
    }

    pub(crate) fn with_hydration(mut self, hydration: RemoteHydrationPlan) -> Self {
        self.hydration = hydration;
        self
    }

    pub(crate) fn hydration(&self) -> &RemoteHydrationPlan {
        &self.hydration
    }

    pub(crate) fn share(&self) -> bool {
        self.share
    }

    pub(crate) fn read_bounds(&self) -> FileReadBounds {
        self.read_bounds
    }

    pub(crate) fn redact_inline(&self, text: &str) -> String {
        redact_and_bound_remote(
            text,
            Some(false),
            self.read_bounds,
            self.read_bounds,
            &self.redact_keys,
            self.dlp.as_ref(),
        )
        .0
    }

    /// Optional manifest probe for remote configured-file hydration (Bug 13):
    /// checks all policy rules quietly (never polluting refusal counters for
    /// absent optional filenames like `GNUmakefile`), fetches with lookahead,
    /// and redacts before returning.
    pub(crate) async fn try_read_optional(
        &self,
        path: &str,
        bounds: FileReadBounds,
    ) -> Option<JudgeToolResponse> {
        if !self.share {
            return None;
        }
        let resolved = self.resolve(path).ok()?;
        let root = self.root.as_ref().ok()?;
        if !resolved.starts_with(root) {
            return None;
        }
        let rendered = resolved.render();
        if sensitive(&resolved).is_some()
            || resolved.has_sensitive_short_name_alias()
            || blocked_prefix_match(&rendered, &self.admin_blocked).is_some()
            || blocked_prefix_match(&rendered, &self.blocked_prefixes).is_some()
        {
            return None;
        }
        let effective = bounds.clamp_to(self.read_bounds).clamped_remote();
        let lookahead = remote_lookahead_bounds(effective);
        let response = self
            .inner
            .read_file_bounded(&rendered, lookahead)
            .await
            .ok()?;
        let (content, truncated, source_shown_bytes) = redact_and_bound_remote(
            &response.content,
            response.truncated,
            effective,
            lookahead,
            &self.redact_keys,
            self.dlp.as_ref(),
        );
        Some(JudgeToolResponse {
            content,
            truncated,
            source_shown_bytes,
            ..response
        })
    }

    fn peer_is_windows(&self) -> bool {
        match self.inner.peer_os() {
            Some(os) => os.eq_ignore_ascii_case("windows"),
            None => true,
        }
    }

    pub(crate) fn client_os(&self) -> mw_core::config::ClientOs {
        self.client_os
    }

    pub(crate) fn refusals_by_reason(&self) -> std::collections::BTreeMap<String, u32> {
        self.refusals.snapshot()
    }

    pub(crate) fn refusals_by_class(&self) -> std::collections::BTreeMap<String, u32> {
        self.refusals.class_snapshot()
    }

    pub(crate) fn unavailable_by_cause(&self) -> std::collections::BTreeMap<String, u32> {
        self.refusals.cause_snapshot()
    }

    /// The path `requested` names, as text. Counts nothing.
    fn resolve(&self, requested: &str) -> Result<LexicalPath, Unresolved> {
        let trimmed = requested.trim();
        if trimmed.is_empty() || trimmed.contains('\0') {
            return Err(Unresolved::Invalid);
        }
        // Use the peer's reported OS from the registration ack when present
        // (Bug 8), defaulting fail-closed to Windows network-path screening
        // when the peer OS is unknown, while still admitting same-share UNC
        // paths under a legitimate UNC workspace root.
        let windows_peer = self.peer_is_windows();
        let root_rendered = self.root.as_ref().ok().map(LexicalPath::render);
        let root_path = root_rendered.as_deref().map(Path::new);
        if mw_core::network_path::off_root(requested, root_path, windows_peer)
            || mw_core::network_path::off_root(trimmed, root_path, windows_peer)
        {
            return Err(Unresolved::Network);
        }
        if trimmed.starts_with('~') {
            return Err(Unresolved::Home);
        }
        if is_absolute_text(trimmed) {
            return LexicalPath::parse_absolute_for_root(trimmed, self.root.as_ref().ok())
                .ok_or(Unresolved::Escapes);
        }
        let root = self
            .root
            .as_ref()
            .map_err(|reason| Unresolved::NoRoot(reason.clone()))?;
        root.join_relative(trimmed).ok_or(Unresolved::Escapes)
    }

    /// Resolve and police `requested`; the text to forward to the peer.
    fn admit(&self, requested: &str) -> Result<String, WrapperAccessError> {
        let trimmed = requested.trim();
        if !self.share {
            return Err(self.refuse_as(
                JudgeFileRefusal::ShareOff,
                requested,
                "file contents are not shared with the judge (judge.share_file_contents is off)",
            ));
        }
        let path = match self.resolve(requested) {
            Ok(path) => path,
            Err(Unresolved::Invalid) => {
                return Err(self.refuse_requested_as(
                    JudgeFileRefusal::ReadError,
                    requested,
                    format!("path {trimmed:?} is not a valid path"),
                ));
            }
            Err(Unresolved::Network) => {
                return Err(self.refuse_requested_as(
                    JudgeFileRefusal::NetworkPath,
                    requested,
                    format!(
                        "path {requested:?} names a network share or device that is not the agent's working directory; it is never opened for the judge"
                    ),
                ));
            }
            Err(Unresolved::Home) => {
                return Err(self.refuse_as(
                    JudgeFileRefusal::HomeUnset,
                    requested,
                    format!(
                        "path {trimmed:?} not read: `~` names a home directory on the remote wrapper's machine, which ModelWarden does not resolve"
                    ),
                ));
            }
            Err(Unresolved::NoRoot(reason)) => {
                return Err(self.refuse_as(
                    JudgeFileRefusal::RootUnknown,
                    trimmed,
                    format!("relative path {trimmed:?} not read: {reason}"),
                ));
            }
            Err(Unresolved::Escapes) => {
                return Err(self.refuse_requested_as(
                    JudgeFileRefusal::EscapesRoot,
                    trimmed,
                    if is_absolute_text(trimmed) {
                        format!("path {trimmed:?} is not a plain absolute path")
                    } else {
                        format!("relative path {trimmed:?} escapes the agent's working directory")
                    },
                ));
            }
        };
        let rendered = path.render();
        // Bug 3: enforce administrator `judge-paths.json` fail-closed policy
        // before user rules or peer calls.
        if self.admin_blocks_unknown
            && self
                .root
                .as_ref()
                .map_or(true, |root| !path.starts_with(root))
        {
            return Err(self.refuse_as(
                JudgeFileRefusal::BlockedPrefix,
                trimmed,
                format!(
                    "path {trimmed:?} is outside the agent's working directory, and the administrator's judge-paths.json can't be read, so its blocks are unknown"
                ),
            ));
        }
        if let Some(prefix) = blocked_prefix_match(&rendered, &self.admin_blocked) {
            return Err(self.inner_failure(
                trimmed,
                WrapperAccessError::BlockedPrefix {
                    path: trimmed.to_string(),
                    prefix,
                },
            ));
        }
        if let Some(kind) = sensitive(&path) {
            return Err(self.refuse_as(
                JudgeFileRefusal::Sensitive,
                trimmed,
                // The agent's own path text, never the joined path: the reported
                // root reaches only this guard, as the loopback guard's fixed
                // texts keep the resolved path out of the judge prompt.
                format!(
                    "path {trimmed:?} is a {kind}; its contents are never shared with the judge"
                ),
            ));
        }
        if path.has_sensitive_short_name_alias() {
            return Err(self.refuse_as(
                JudgeFileRefusal::Sensitive,
                trimmed,
                format!(
                    "path {trimmed:?} has an NTFS 8.3 short name (like `SSH~1`), which can be another spelling of a protected file; it is not read"
                ),
            ));
        }
        if let Some(prefix) = blocked_prefix_match(&rendered, &self.blocked_prefixes) {
            // Matched on the joined path, reported as the agent's own text: the
            // judge's tool result never carries the reported root (review #5506).
            return Err(self.inner_failure(
                trimmed,
                WrapperAccessError::BlockedPrefix {
                    path: trimmed.to_string(),
                    prefix,
                },
            ));
        }
        Ok(rendered)
    }

    fn role(&self) -> JudgeUnavailableKind {
        role_at(self.role.load(Ordering::Relaxed))
    }

    /// The class a refused `requested` path is counted under, from the text.
    fn class_of(&self, requested: &str) -> RefusalPathClass {
        match (self.resolve(requested), self.root.as_ref()) {
            (Err(Unresolved::NoRoot(_)), _) => RefusalPathClass::Relative,
            (Ok(path), Ok(root)) if path.starts_with(root) => RefusalPathClass::Workspace,
            _ => RefusalPathClass::Other,
        }
    }

    fn note_unavailable(&self, requested: &str, cause: JudgeUnavailableCause) {
        self.refusals
            .note_cause(self.role(), self.class_of(requested), cause);
    }

    fn refuse_as(
        &self,
        reason: JudgeFileRefusal,
        requested: &str,
        message: impl Into<String>,
    ) -> WrapperAccessError {
        self.refusals.note(reason);
        self.note_unavailable(requested, cause_of_reason(reason));
        WrapperAccessError::Transport(format!("{POLICY_PREFIX} {}", message.into()))
    }

    fn refuse_requested_as(
        &self,
        reason: JudgeFileRefusal,
        requested: &str,
        message: impl Into<String>,
    ) -> WrapperAccessError {
        self.refusals.note_class(reason, self.class_of(requested));
        self.refuse_as(reason, requested, message)
    }

    /// Count an error from the peer (or the blocked-prefix check) and pass it
    /// through unchanged.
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
}

/// A key or credential store directory anywhere in the path (synced with
/// `HOME_STORE_DIRS` and `JUDGE_ONLY_STORE_DIRS`, Bug 3), or a sensitive file
/// name, compared the way the peer's file system would match it (case folded;
/// in the Windows form without the trailing dots/spaces and `:stream` Windows
/// ignores).
fn sensitive(path: &LexicalPath) -> Option<&'static str> {
    let parts = path.comparison_parts();
    if parts.iter().any(|part| part == ".ssh" || part == ".gnupg") {
        return Some("key directory");
    }
    let normalized = format!("/{}", parts.join("/"));
    if mw_core::credential_paths::holds_store_dir_with(
        Path::new(&normalized),
        mw_core::credential_paths::DenyFold::UnicodeCaseless,
    ) {
        return Some("credential store");
    }
    let name = path.file_name()?;
    mw_core::credential_paths::sensitive_name(name).or_else(|| {
        mw_core::credential_paths::sensitive_name_with(
            parts.last()?,
            mw_core::credential_paths::DenyFold::UnicodeCaseless,
        )
    })
}

fn remote_lookahead_bounds(effective: FileReadBounds) -> FileReadBounds {
    FileReadBounds {
        max_lines: effective
            .max_lines
            .map(|lines| lines.saturating_add(128).min(MAX_REMOTE_FILE_LINES)),
        max_bytes: effective
            .max_bytes
            .saturating_add(8 * 1024)
            .min(MAX_REMOTE_FILE_BYTES),
    }
}

#[async_trait::async_trait]
impl WrapperClient for RemoteFileGuard<'_> {
    fn is_remote(&self) -> bool {
        true
    }

    /// The judge's blocked prefixes on the path as text; the read itself is
    /// policed again by [`Self::read_file`].
    async fn preflight_judge_request(
        &self,
        request: &JudgeToolRequest,
        _workspace_hint: Option<&Path>,
        judge_blocked_prefixes: &[String],
    ) -> Result<(), WrapperAccessError> {
        let raw = request.path();
        let Ok(path) = self.resolve(raw) else {
            return Ok(());
        };
        let rendered = path.render();
        match blocked_prefix_match(&rendered, judge_blocked_prefixes) {
            Some(prefix) => Err(self.inner_failure(
                raw,
                WrapperAccessError::BlockedPrefix {
                    path: raw.to_string(),
                    prefix,
                },
            )),
            None => Ok(()),
        }
    }

    async fn read_file_as(
        &self,
        kind: JudgeUnavailableKind,
        path: &str,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        let previous = role_at(self.role.swap(role_index(kind), Ordering::Relaxed));
        let result = self.read_file(path).await;
        self.role.store(role_index(previous), Ordering::Relaxed);
        result
    }

    async fn read_file(&self, path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.read_file_bounded(path, self.read_bounds).await
    }

    async fn read_file_bounded(
        &self,
        path: &str,
        bounds: FileReadBounds,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        let admitted = self.admit(path)?;
        let effective = bounds.clamp_to(self.read_bounds).clamped_remote();
        // Bug 13: fetch with a bounded lookahead window so secrets straddling
        // `effective` are masked whole before slicing back to `effective`.
        let lookahead = remote_lookahead_bounds(effective);
        let response = self
            .inner
            .read_file_bounded(&admitted, lookahead)
            .await
            .map_err(|error| self.inner_failure(path, error))?;
        let (content, truncated, source_shown_bytes) = redact_and_bound_remote(
            &response.content,
            response.truncated,
            effective,
            lookahead,
            &self.redact_keys,
            self.dlp.as_ref(),
        );
        // Mark remote wrapper content that mimics a trusted ModelWarden
        // written label so remote peers cannot forge `has_trusted_written_prefix` (R21-A1).
        let content = super::written::mark_file_text(content);
        Ok(JudgeToolResponse {
            content,
            truncated,
            source_shown_bytes,
            ..response
        })
    }

    /// Peer-verified canonical read inside the agent's root (Bug 13). Paths
    /// outside the agent's working directory are never granted from proxy-disk
    /// facts.
    async fn read_file_canonical(
        &self,
        path: &str,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        if let Ok(resolved) = self.resolve(path)
            && let Ok(root) = self.root.as_ref()
            && resolved.starts_with(root)
        {
            return self.read_file_bounded(path, self.read_bounds).await;
        }
        Err(self.refuse_requested_as(
            JudgeFileRefusal::ReadError,
            path,
            "files outside the agent's working directory are not granted for a remote wrapper",
        ))
    }

    async fn list_directory(&self, path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
        let admitted = self.admit(path)?;
        let response = self
            .inner
            .list_directory(&admitted)
            .await
            .map_err(|error| self.inner_failure(path, error))?;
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
#[path = "remote_tests.rs"]
mod tests;
