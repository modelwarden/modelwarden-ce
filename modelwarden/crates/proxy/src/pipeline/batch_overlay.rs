//! Intra-batch virtual file overlay (`BUG-019-13`).
//!
//! When an assistant response emits multiple tool calls in a single turn (for
//! example `write_file("./x.sh", ...)` followed by `bash("bash ./x.sh")`),
//! earlier calls have not yet executed against disk when later calls in the
//! same batch are safety-evaluated. This module tracks staged writes, partial
//! edits, deletions, and shell file-effect mutations across sequential batch
//! evaluation so later calls hydrate the staged payload (or fail closed when a
//! partial edit/mutation leaves the resulting file content indeterminate).

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

use async_trait::async_trait;
use mw_core::command_facts::{Dialect, FactsCache, heuristic_input};
use mw_core::config::ModelWardenConfig;
use mw_core::file_effects::{FileEffect, file_effects};
use mw_core::judge_observation::JudgeUnavailableCause;
use mw_core::types::ToolCall;
use mw_core::wrapper_tools::wrapper_match_name;
use mw_wrapper::file_inspect::file_facts::FileFacts;

use crate::judge_context::{HydrationCounts, JudgeContext, ReadShape, ScriptBudgetRole};
use crate::judge_files::{NOT_FOUND_PREFIX, is_unavailable, redact_file_text};
use crate::wrapper_client::{
    EnvVarsResponse, FileReadBounds, JudgeToolRequest, JudgeToolResponse, WrapperAccessError,
    WrapperClient,
};

const EDITOR_WRITES: &[&str] = &["write", "write_file", "write_to_file", "create_file"];
const EDITOR_EDITS: &[&str] = &[
    "edit",
    "edit_file",
    "multiedit",
    "notebookedit",
    "replace",
    "str_replace",
    "apply_patch",
];
const PATH_KEYS: &[&str] = &["file_path", "path", "notebook_path", "target", "filename"];
const CONTENT_KEYS: &[&str] = &["content", "text", "file_text"];
const MAX_STAGED_BYTES: usize = 64 * 1024;
const MAX_STAGED_FILES: usize = 64;
const SATURATED_DIRTY_REASON: &str = "evaluated after this batch exceeded the staged file limit";
const SATURATED_ENTRY: StagedBatchEntry = StagedBatchEntry::Dirty {
    reason: SATURATED_DIRTY_REASON,
};

#[derive(Debug, Clone)]
pub(super) enum StagedBatchEntry {
    Written(String),
    Dirty { reason: &'static str },
}

#[derive(Debug, Clone, Default)]
pub(super) struct BatchFileOverlay {
    entries: HashMap<String, StagedBatchEntry>,
    /// Once a batch attempts to stage beyond `MAX_STAGED_FILES`, fail closed
    /// and treat every subsequent lookup as `Dirty` rather than silently
    /// reading pre-batch disk state (R58-B1).
    saturated: bool,
}

impl BatchFileOverlay {
    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty() && !self.saturated
    }

    /// Record file writes, edits, deletions, or shell file mutations proposed by
    /// an earlier non-denied tool call in the same batch/turn.
    pub(super) fn record_tool_call(&mut self, tool_call: &ToolCall, cwd: Option<&Path>) {
        if self.saturated {
            return;
        }
        let name = wrapper_match_name(&tool_call.provider, &tool_call.name).to_ascii_lowercase();
        let delete = tool_call
            .arguments
            .get("_builtin_operation")
            .and_then(serde_json::Value::as_str)
            == Some("delete_file");

        if delete
            || EDITOR_WRITES.contains(&name.as_str())
            || (name == "str_replace_editor"
                && tool_call
                    .arguments
                    .get("command")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|cmd| cmd.eq_ignore_ascii_case("create")))
        {
            let Some(path) = extract_path_arg(tool_call) else {
                return;
            };
            if delete {
                self.insert(
                    &path,
                    cwd,
                    StagedBatchEntry::Dirty {
                        reason: "deleted by an earlier call in this batch",
                    },
                );
                return;
            }
            if let Some(content) = extract_content_arg(tool_call) {
                self.insert(&path, cwd, StagedBatchEntry::Written(content));
            } else {
                self.insert(
                    &path,
                    cwd,
                    StagedBatchEntry::Dirty {
                        reason: "written by an earlier call in this batch",
                    },
                );
            }
            return;
        }

        if EDITOR_EDITS.contains(&name.as_str()) || name == "str_replace_editor" {
            if let Some(path) = extract_path_arg(tool_call) {
                // If an earlier call in this same batch already staged the full
                // file text and this edit is a deterministic string replacement,
                // update the staged buffer in place; otherwise fail closed.
                if let Some(applied) = self.try_apply_staged_edit(&path, cwd, tool_call) {
                    self.insert(&path, cwd, StagedBatchEntry::Written(applied));
                } else {
                    self.insert(
                        &path,
                        cwd,
                        StagedBatchEntry::Dirty {
                            reason: "edited by an earlier call in this batch",
                        },
                    );
                }
            }
            return;
        }

        if let Some((Dialect::PosixShell, command)) = heuristic_input(tool_call) {
            let facts = FactsCache::new().get(Dialect::PosixShell, &command);
            for effect in file_effects(&facts) {
                let reason = match effect.effect {
                    FileEffect::Delete | FileEffect::MovedAway => {
                        "removed or moved by an earlier shell call in this batch"
                    }
                    _ => "modified by an earlier shell call in this batch",
                };
                self.insert(&effect.path, cwd, StagedBatchEntry::Dirty { reason });
            }
        }
    }

    pub(super) fn lookup(&self, path: &str, cwd: Option<&Path>) -> Option<&StagedBatchEntry> {
        if self.saturated {
            return Some(&SATURATED_ENTRY);
        }
        for key in lookup_keys(path, cwd) {
            if let Some(entry) = self.entries.get(&key) {
                return Some(entry);
            }
        }
        None
    }

    fn try_apply_staged_edit(
        &self,
        path: &str,
        cwd: Option<&Path>,
        tool_call: &ToolCall,
    ) -> Option<String> {
        let StagedBatchEntry::Written(existing) = self.lookup(path, cwd)? else {
            return None;
        };
        let old = tool_call
            .arguments
            .get("old_string")
            .or_else(|| tool_call.arguments.get("old_str"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())?;
        let new = tool_call
            .arguments
            .get("new_string")
            .or_else(|| tool_call.arguments.get("new_str"))
            .and_then(serde_json::Value::as_str)?;
        let replace_all = tool_call
            .arguments
            .get("replace_all")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        if replace_all {
            existing.contains(old).then(|| existing.replace(old, new))
        } else {
            let count = existing.match_indices(old).count();
            (count == 1).then(|| existing.replacen(old, new, 1))
        }
    }

    fn insert(&mut self, path: &str, cwd: Option<&Path>, entry: StagedBatchEntry) {
        if self.saturated {
            return;
        }
        let keys = lookup_keys(path, cwd);
        if keys.is_empty() {
            return;
        }
        let new_count = keys
            .iter()
            .filter(|key| !self.entries.contains_key(*key))
            .count();
        if new_count > 0 && self.entries.len().saturating_add(new_count) > MAX_STAGED_FILES {
            self.saturated = true;
            return;
        }
        for key in keys {
            self.entries.insert(key, entry.clone());
        }
    }

    /// Reconcile collected `JudgeContext` after `collect_for_stage` when paths
    /// were staged earlier in this batch:
    /// - Inject staged full content into scripts/files that failed only as
    ///   `NotFound` (e.g. external `/tmp/x.sh` created earlier in the same batch).
    /// - Mark dirty / partially modified executed scripts as `truncated: true`
    ///   and return `true` so `Allow` caps fail-closed to `Ask`.
    pub(super) fn apply_post_collection(
        &self,
        context: &mut JudgeContext,
        hydration: &mut HydrationCounts,
        config: &ModelWardenConfig,
        cwd: Option<&Path>,
    ) -> bool {
        if self.is_empty() {
            return false;
        }
        let dlp = mw_core::dlp::DlpEngine::shared_from_config(&config.dlp);
        let max_lines = config.judge.script_line_limit();
        let bounds = FileReadBounds {
            max_lines: (max_lines > 0).then_some(max_lines),
            max_bytes: MAX_STAGED_BYTES,
        };
        let mut dirty_executed = context.run_scripts.iter().any(|run| run.unplaced.is_some());

        for script in &mut context.referenced_scripts {
            let Some(path) = script.path.as_deref() else {
                continue;
            };
            let Some(staged) = self.lookup(path, cwd) else {
                continue;
            };
            match staged {
                StagedBatchEntry::Written(raw) => {
                    // Only inject when `JudgeStageGuard::admit` already approved
                    // the path (sensitive/blocked paths fail before NotFound).
                    if script.content.starts_with(NOT_FOUND_PREFIX) {
                        let was_unavailable = is_unavailable(&script.content);
                        let redacted = redact_file_text(raw, &config.redact_keys, &dlp);
                        let (bounded, cut) = cap_text(&redacted, bounds);
                        let labeled =
                            format!("[staged earlier in this batch; not on disk yet]\n{bounded}");
                        script.shape = ReadShape::own(&labeled);
                        script.content = labeled;
                        script.truncated = cut;
                        if was_unavailable {
                            hydration.scripts_unavailable =
                                hydration.scripts_unavailable.saturating_sub(1);
                            hydration.scripts_hydrated =
                                hydration.scripts_hydrated.saturating_add(1);
                        }
                        if let Some(run) = context.run_scripts.iter_mut().find(|r| r.path == path) {
                            run.total_bytes = Some(raw.len() as u64);
                            run.unread_causes
                                .retain(|cause| *cause != JudgeUnavailableCause::NotFound);
                        }
                    } else if (is_unavailable(&script.content) || script.truncated)
                        && matches!(script.budget_role, ScriptBudgetRole::Executed)
                    {
                        dirty_executed = true;
                    }
                }
                StagedBatchEntry::Dirty { reason } => {
                    script.truncated = true;
                    if !script.content.contains(reason) {
                        script.content = format!(
                            "[WARNING: this file was {reason}; bytes shown may reflect pre-batch disk state]\n{}",
                            script.content
                        );
                    }
                    if matches!(script.budget_role, ScriptBudgetRole::Executed)
                        || context.run_scripts.iter().any(|r| r.path == path)
                    {
                        dirty_executed = true;
                    }
                }
            }
        }

        for file in &mut context.referenced_files {
            let Some(staged) = self.lookup(&file.path, cwd) else {
                continue;
            };
            match staged {
                StagedBatchEntry::Written(raw) if file.content.starts_with(NOT_FOUND_PREFIX) => {
                    let was_unavailable = is_unavailable(&file.content);
                    let redacted = redact_file_text(raw, &config.redact_keys, &dlp);
                    let (bounded, cut) = cap_text(&redacted, bounds);
                    let labeled =
                        format!("[staged earlier in this batch; not on disk yet]\n{bounded}");
                    file.shape = ReadShape::own(&labeled);
                    file.content = labeled;
                    file.truncated = cut;
                    if was_unavailable {
                        hydration.files_unavailable = hydration.files_unavailable.saturating_sub(1);
                        hydration.files_hydrated = hydration.files_hydrated.saturating_add(1);
                    }
                }
                StagedBatchEntry::Dirty { reason } => {
                    file.truncated = true;
                    if !file.content.contains(reason) {
                        file.content = format!(
                            "[WARNING: this file was {reason}; bytes shown may reflect pre-batch disk state]\n{}",
                            file.content
                        );
                    }
                    if context.run_scripts.iter().any(|r| r.path == file.path) {
                        dirty_executed = true;
                    }
                }
                _ => {}
            }
        }

        for run in &context.run_scripts {
            if let Some(StagedBatchEntry::Dirty { .. }) = self.lookup(&run.path, cwd) {
                dirty_executed = true;
            }
            let matching_script = context
                .referenced_scripts
                .iter()
                .find(|s| s.path.as_deref() == Some(run.path.as_str()));
            let still_unread = !run.unread_causes.is_empty()
                || matching_script.is_some_and(|s| is_unavailable(&s.content) || s.truncated);
            if still_unread && self.lookup(&run.path, cwd).is_some() {
                dirty_executed = true;
            }
        }

        // Also cover direct RunScript injection if an earlier batch call staged an
        // executed script path that never entered `referenced_scripts` directly.
        if !dirty_executed
            && !context.run_scripts.is_empty()
            && self
                .entries
                .values()
                .any(|entry| matches!(entry, StagedBatchEntry::Dirty { .. }))
            && context.run_scripts.iter().any(|run| {
                matches!(
                    self.lookup(&run.path, cwd),
                    Some(StagedBatchEntry::Dirty { .. })
                )
            })
        {
            dirty_executed = true;
        }

        dirty_executed
    }
}

/// Wrapper delegator projecting staged batch writes/edits over `inner` without
/// touching disk and after `JudgeStageGuard` has enforced block-list policy.
pub(super) struct BatchFileOverlayWrapper<'a> {
    inner: &'a dyn WrapperClient,
    overlay: &'a BatchFileOverlay,
    cwd: Option<PathBuf>,
}

impl<'a> BatchFileOverlayWrapper<'a> {
    pub(super) fn new(
        inner: &'a dyn WrapperClient,
        overlay: &'a BatchFileOverlay,
        cwd: Option<&Path>,
    ) -> Self {
        Self {
            inner,
            overlay,
            cwd: cwd.map(Path::to_path_buf),
        }
    }

    fn staged_written_response(raw: &str, bounds: FileReadBounds) -> JudgeToolResponse {
        let (bounded, cut) = cap_text(raw, bounds);
        let mut response = JudgeToolResponse::file(bounded, cut, Some(raw.len() as u64));
        response.ends_with_newline = (!cut).then(|| raw.ends_with('\n'));
        response
    }

    fn wrap_dirty(
        res: Result<JudgeToolResponse, WrapperAccessError>,
        reason: &'static str,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        res.map(|mut resp| {
            resp.truncated = Some(true);
            if !resp.content.contains(reason) {
                resp.content = format!(
                    "[WARNING: this file was {reason}; bytes shown may reflect pre-batch disk state]\n{}",
                    resp.content
                );
            }
            resp
        })
    }
}

#[async_trait]
impl WrapperClient for BatchFileOverlayWrapper<'_> {
    fn is_remote(&self) -> bool {
        self.inner.is_remote()
    }

    fn note_resolved_path_alias(&self, candidate: &Path, canonical: &Path) {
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

    async fn read_file(&self, path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
        match self.overlay.lookup(path, self.cwd.as_deref()) {
            Some(StagedBatchEntry::Written(raw)) => {
                Ok(Self::staged_written_response(raw, FileReadBounds::DEFAULT))
            }
            Some(StagedBatchEntry::Dirty { reason }) => {
                Self::wrap_dirty(self.inner.read_file(path).await, reason)
            }
            None => self.inner.read_file(path).await,
        }
    }

    async fn read_file_bounded(
        &self,
        path: &str,
        bounds: FileReadBounds,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        match self.overlay.lookup(path, self.cwd.as_deref()) {
            Some(StagedBatchEntry::Written(raw)) => Ok(Self::staged_written_response(raw, bounds)),
            Some(StagedBatchEntry::Dirty { reason }) => {
                Self::wrap_dirty(self.inner.read_file_bounded(path, bounds).await, reason)
            }
            None => self.inner.read_file_bounded(path, bounds).await,
        }
    }

    async fn read_file_as(
        &self,
        kind: mw_core::judge_observation::JudgeUnavailableKind,
        path: &str,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        match self.overlay.lookup(path, self.cwd.as_deref()) {
            Some(StagedBatchEntry::Written(raw)) => {
                Ok(Self::staged_written_response(raw, FileReadBounds::DEFAULT))
            }
            Some(StagedBatchEntry::Dirty { reason }) => {
                Self::wrap_dirty(self.inner.read_file_as(kind, path).await, reason)
            }
            None => self.inner.read_file_as(kind, path).await,
        }
    }

    async fn read_file_canonical(
        &self,
        path: &str,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        match self.overlay.lookup(path, self.cwd.as_deref()) {
            Some(StagedBatchEntry::Written(raw)) => {
                Ok(Self::staged_written_response(raw, FileReadBounds::DEFAULT))
            }
            Some(StagedBatchEntry::Dirty { reason }) => {
                Self::wrap_dirty(self.inner.read_file_canonical(path).await, reason)
            }
            None => self.inner.read_file_canonical(path).await,
        }
    }

    async fn read_file_canonical_bounded(
        &self,
        path: &str,
        bounds: FileReadBounds,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        match self.overlay.lookup(path, self.cwd.as_deref()) {
            Some(StagedBatchEntry::Written(raw)) => Ok(Self::staged_written_response(raw, bounds)),
            Some(StagedBatchEntry::Dirty { reason }) => Self::wrap_dirty(
                self.inner.read_file_canonical_bounded(path, bounds).await,
                reason,
            ),
            None => self.inner.read_file_canonical_bounded(path, bounds).await,
        }
    }

    async fn read_executed_file_canonical(
        &self,
        path: &str,
        max_bytes: usize,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        match self.overlay.lookup(path, self.cwd.as_deref()) {
            Some(StagedBatchEntry::Written(raw)) => Ok(Self::staged_written_response(
                raw,
                FileReadBounds {
                    max_lines: None,
                    max_bytes,
                },
            )),
            Some(StagedBatchEntry::Dirty { reason }) => Self::wrap_dirty(
                self.inner
                    .read_executed_file_canonical(path, max_bytes)
                    .await,
                reason,
            ),
            None => {
                self.inner
                    .read_executed_file_canonical(path, max_bytes)
                    .await
            }
        }
    }

    async fn read_own_temp_file_canonical(
        &self,
        path: &str,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        match self.overlay.lookup(path, self.cwd.as_deref()) {
            Some(StagedBatchEntry::Written(raw)) => {
                Ok(Self::staged_written_response(raw, FileReadBounds::DEFAULT))
            }
            Some(StagedBatchEntry::Dirty { reason }) => {
                Self::wrap_dirty(self.inner.read_own_temp_file_canonical(path).await, reason)
            }
            None => self.inner.read_own_temp_file_canonical(path).await,
        }
    }

    async fn read_own_temp_file_canonical_bounded(
        &self,
        path: &str,
        bounds: FileReadBounds,
    ) -> Result<JudgeToolResponse, WrapperAccessError> {
        match self.overlay.lookup(path, self.cwd.as_deref()) {
            Some(StagedBatchEntry::Written(raw)) => Ok(Self::staged_written_response(raw, bounds)),
            Some(StagedBatchEntry::Dirty { reason }) => Self::wrap_dirty(
                self.inner
                    .read_own_temp_file_canonical_bounded(path, bounds)
                    .await,
                reason,
            ),
            None => {
                self.inner
                    .read_own_temp_file_canonical_bounded(path, bounds)
                    .await
            }
        }
    }

    async fn file_facts_canonical(&self, path: &str) -> Result<FileFacts, WrapperAccessError> {
        self.inner.file_facts_canonical(path).await
    }

    async fn list_directory(&self, path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
        self.inner.list_directory(path).await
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

fn extract_path_arg(call: &ToolCall) -> Option<String> {
    PATH_KEYS.iter().find_map(|key| {
        call.arguments
            .get(*key)
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    })
}

fn extract_content_arg(call: &ToolCall) -> Option<String> {
    CONTENT_KEYS.iter().find_map(|key| {
        call.arguments
            .get(*key)
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
    })
}

fn cap_text(text: &str, bounds: FileReadBounds) -> (String, bool) {
    let mut lines = text.lines();
    let (mut bounded, mut cut) = match bounds.max_lines {
        Some(limit) => {
            let taken = lines.by_ref().take(limit).collect::<Vec<_>>().join("\n");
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
}

fn lookup_keys(raw: &str, cwd: Option<&Path>) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let candidate = Path::new(trimmed);
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else if let Some(root) = cwd {
        root.join(candidate)
    } else {
        PathBuf::from(trimmed)
    };
    let lexical = lexical_normalize(&joined);
    let mut keys = vec![lexical.to_string_lossy().into_owned()];
    if let Some(canon) = canonical_join(&lexical) {
        let canon_str = canon.to_string_lossy().into_owned();
        if !keys.contains(&canon_str) {
            keys.push(canon_str);
        }
    }
    keys
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !out.is_absolute() {
                    out.push(Component::ParentDir);
                }
            }
            other => out.push(other),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn canonical_join(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    if let Ok(exact) = path.canonicalize() {
        return Some(exact);
    }
    let parent = path.parent()?;
    let file_name = path.file_name()?;
    parent.canonicalize().ok().map(|dir| dir.join(file_name))
}

#[cfg(test)]
#[path = "batch_overlay_tests.rs"]
mod antinomy_019_prop_tests;

#[cfg(test)]
mod saturation_tests {
    use super::*;
    use crate::judge_context::ReferencedScriptSnippet;
    use serde_json::json;

    struct StubWrapper;

    #[async_trait]
    impl WrapperClient for StubWrapper {
        async fn read_file(&self, _path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
            Ok(JudgeToolResponse::file(
                "disk-content".into(),
                false,
                Some(12),
            ))
        }

        async fn list_directory(
            &self,
            _path: &str,
        ) -> Result<JudgeToolResponse, WrapperAccessError> {
            Ok(JudgeToolResponse::text(String::new()))
        }

        async fn get_workspace_listing(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
            Ok(JudgeToolResponse::text(String::new()))
        }

        async fn get_git_status(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
            Ok(JudgeToolResponse::text(String::new()))
        }

        async fn get_env_vars(&self) -> Result<EnvVarsResponse, WrapperAccessError> {
            Ok(EnvVarsResponse::projected(Vec::new()))
        }
    }

    #[tokio::test]
    async fn saturation_marks_subsequent_lookups_and_reads_dirty() {
        let mut overlay = BatchFileOverlay::default();
        for idx in 0..=MAX_STAGED_FILES {
            let call = ToolCall {
                provider: "openai".into(),
                call_id: format!("w-{idx}"),
                name: "write_file".into(),
                arguments: json!({
                    "file_path": format!("file_{idx}.sh"),
                    "content": "echo ok\n"
                }),
                index: Some(idx),
            };
            overlay.record_tool_call(&call, None);
        }
        assert!(overlay.saturated);
        assert!(!overlay.is_empty());
        assert!(matches!(
            overlay.lookup("file_0.sh", None),
            Some(StagedBatchEntry::Dirty {
                reason: SATURATED_DIRTY_REASON
            })
        ));
        assert!(matches!(
            overlay.lookup("unrelated_later.sh", None),
            Some(StagedBatchEntry::Dirty {
                reason: SATURATED_DIRTY_REASON
            })
        ));

        let stub = StubWrapper;
        let wrapped = BatchFileOverlayWrapper::new(&stub, &overlay, None);
        let resp = wrapped.read_file("unrelated_later.sh").await.unwrap();
        assert_eq!(resp.truncated, Some(true));
        assert!(resp.content.contains(SATURATED_DIRTY_REASON));

        let config = ModelWardenConfig::default_valid();
        let mut ctx = JudgeContext::empty(&config);
        ctx.referenced_scripts.push(ReferencedScriptSnippet {
            path: Some("unrelated_later.sh".into()),
            content: "disk-content".into(),
            truncated: false,
            shape: ReadShape::default(),
            origin: None,
            level: 0,
            budget_role: ScriptBudgetRole::Executed,
        });
        let mut counts = HydrationCounts::default();
        assert!(overlay.apply_post_collection(&mut ctx, &mut counts, &config, None));
        assert!(ctx.referenced_scripts[0].truncated);
        assert!(
            ctx.referenced_scripts[0]
                .content
                .contains(SATURATED_DIRTY_REASON)
        );
    }
}
