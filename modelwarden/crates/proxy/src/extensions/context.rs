//! Generic client correlation context, normalized action classification,
//! canonical target-path resolution, and session-health events for extensions.
//!
//! Strictly portable across any customer environment or host harness.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use axum::http::HeaderMap;
use mw_core::command_facts::{FactsCache, heuristic_input};
use mw_core::file_effects::file_effects;
use mw_core::types::{ClientContext, ToolCall};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const HEADER_TERMINAL_ID: &str = "x-modelwarden-terminal-id";
pub const HEADER_TERMINAL_GENERATION: &str = "x-modelwarden-terminal-generation";
pub const HEADER_PARENT_SESSION_ID: &str = "x-modelwarden-parent-session-id";
pub const HEADER_RUN_ID: &str = "x-modelwarden-run-id";
pub const HEADER_AGENT_LABEL: &str = "x-modelwarden-agent-label";
pub const HEADER_CLIENT_PID: &str = "x-modelwarden-client-pid";
pub const HEADER_TTY_DEV: &str = "x-modelwarden-tty-dev";

/// Extract optional generic [`ClientContext`] from standard `X-ModelWarden-*`
/// HTTP headers. Returns `None` when none of the headers are set.
pub fn client_context_from_headers(headers: &HeaderMap) -> Option<ClientContext> {
    let header_str = |name: &str| -> Option<String> {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let client_pid = header_str(HEADER_CLIENT_PID).and_then(|s| s.parse::<u32>().ok());
    ClientContext {
        terminal_id: header_str(HEADER_TERMINAL_ID),
        terminal_generation: header_str(HEADER_TERMINAL_GENERATION),
        parent_session_id: header_str(HEADER_PARENT_SESSION_ID),
        run_id: header_str(HEADER_RUN_ID),
        agent_label: header_str(HEADER_AGENT_LABEL),
        client_pid,
        tty_dev: header_str(HEADER_TTY_DEV),
    }
    .sanitized()
}

/// Normalized action category for `pre_tool_evaluate` payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    ReadFile,
    WriteFile,
    Shell,
    McpCall,
    Web,
    Other,
}

impl ActionKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadFile => "read_file",
            Self::WriteFile => "write_file",
            Self::Shell => "shell",
            Self::McpCall => "mcp_call",
            Self::Web => "web",
            Self::Other => "other",
        }
    }
}

/// Classify a [`ToolCall`] into a normalized [`ActionKind`].
pub fn classify_action_kind(tool_call: &ToolCall) -> ActionKind {
    let raw = tool_call.name.trim();
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("mcp:") || lower.starts_with("mcp__") || tool_call.provider == "mcp" {
        return ActionKind::McpCall;
    }
    if matches!(
        lower.as_str(),
        "bash"
            | "shell"
            | "exec"
            | "execute"
            | "run_command"
            | "run_shell_command"
            | "terminal"
            | "local_shell_call"
            | "powershell"
            | "cmd"
            | "sh"
            | "zsh"
    ) || heuristic_input(tool_call).is_some()
    {
        return ActionKind::Shell;
    }
    if matches!(
        lower.as_str(),
        "read"
            | "read_file"
            | "view_file"
            | "view_file_outline"
            | "view_code_item"
            | "list_dir"
            | "list_directory"
            | "glob"
            | "grep"
            | "grep_search"
            | "find_by_name"
            | "ls"
            | "cat"
            | "search_files"
            | "notebookread"
    ) {
        return ActionKind::ReadFile;
    }
    if matches!(
        lower.as_str(),
        "write"
            | "write_file"
            | "write_to_file"
            | "edit"
            | "edit_file"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "multiedit"
            | "apply_patch"
            | "apply_patch_call"
            | "create_file"
            | "delete_file"
            | "remove_file"
            | "notebookedit"
            | "str_replace_editor"
    ) {
        return ActionKind::WriteFile;
    }
    if matches!(
        lower.as_str(),
        "webfetch"
            | "web_fetch"
            | "websearch"
            | "web_search"
            | "search_web"
            | "fetch_url"
            | "read_url_content"
            | "http_request"
            | "curl"
            | "web_search_call"
    ) || lower.contains("web_search")
        || lower.contains("webfetch")
    {
        return ActionKind::Web;
    }
    ActionKind::Other
}

/// Hard cap on raw structured path elements extracted from tool arguments.
const MAX_RAW_ARG_PATHS: usize = 128;
/// Hard cap on `canonicalize_target_path` filesystem calls per tool call.
const MAX_CANONICALIZE_CALLS: usize = 64;

/// Extract pre-resolved canonical target paths from a [`ToolCall`] using
/// ModelWarden's existing command facts and file-effect analysis plus structured
/// tool path arguments (resolved against `cwd` when relative, lexically
/// normalized + symlink-canonicalized when the path exists on disk).
pub fn resolve_target_paths(
    tool_call: &ToolCall,
    facts: &FactsCache,
    cwd: Option<&Path>,
) -> Vec<String> {
    let mut raw_paths: Vec<String> = Vec::new();

    // 1. Direct structured file/directory arguments on non-shell tools.
    extract_arg_paths(&tool_call.arguments, &mut raw_paths);

    // 2. Shell command facts (write targets, moves/deletes, redirects, readers).
    if raw_paths.len() < MAX_RAW_ARG_PATHS
        && let Some((dialect, text)) = heuristic_input(tool_call)
    {
        let cmd_facts = facts.get(dialect, &text);
        for target in file_effects(&cmd_facts) {
            if raw_paths.len() >= MAX_RAW_ARG_PATHS {
                break;
            }
            if !target.path.trim().is_empty() {
                raw_paths.push(target.path);
            }
            if raw_paths.len() < MAX_RAW_ARG_PATHS
                && let Some(dest) = target.destination
                && !dest.trim().is_empty()
            {
                raw_paths.push(dest);
            }
        }
        for read_path in &cmd_facts.derived.files_read {
            if raw_paths.len() >= MAX_RAW_ARG_PATHS {
                break;
            }
            if !read_path.trim().is_empty() {
                raw_paths.push(read_path.clone());
            }
        }
        for script in &cmd_facts.derived.script_files_executed {
            if raw_paths.len() >= MAX_RAW_ARG_PATHS {
                break;
            }
            if !script.trim().is_empty() {
                raw_paths.push(script.clone());
            }
        }
        for redirect in &cmd_facts.derived.redirect_targets {
            if raw_paths.len() >= MAX_RAW_ARG_PATHS {
                break;
            }
            if !redirect.target.trim().is_empty()
                && redirect.target != "-"
                && !redirect.target.bytes().all(|b| b.is_ascii_digit())
            {
                raw_paths.push(redirect.target.clone());
            }
        }
    }

    let mut raw_seen = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut resolved = Vec::new();
    let mut canonicalize_calls = 0usize;
    for raw in raw_paths {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('-')
            || trimmed.contains("://")
            || trimmed == "/dev/null"
        {
            continue;
        }
        if !raw_seen.insert(trimmed.to_string()) {
            continue;
        }
        if canonicalize_calls >= MAX_CANONICALIZE_CALLS {
            break;
        }
        canonicalize_calls += 1;
        let canonical = canonicalize_target_path(trimmed, cwd);
        if seen.insert(canonical.clone()) {
            resolved.push(canonical);
        }
        if resolved.len() >= MAX_CANONICALIZE_CALLS {
            break;
        }
    }
    resolved
}

fn extract_arg_paths(args: &Value, out: &mut Vec<String>) {
    const PATH_KEYS: &[&str] = &[
        "path",
        "file_path",
        "filepath",
        "target_file",
        "TargetFile",
        "AbsolutePath",
        "DirectoryPath",
        "SearchPath",
        "directory",
        "dir",
        "src",
        "dst",
        "source",
        "destination",
        "notebook_path",
        "filename",
    ];
    let Some(obj) = args.as_object() else {
        return;
    };
    for key in PATH_KEYS {
        if out.len() >= MAX_RAW_ARG_PATHS {
            return;
        }
        if let Some(val) = obj.get(*key) {
            match val {
                Value::String(s) if !s.trim().is_empty() => out.push(s.clone()),
                Value::Array(items) => {
                    for item in items {
                        if out.len() >= MAX_RAW_ARG_PATHS {
                            return;
                        }
                        if let Some(s) = item.as_str()
                            && !s.trim().is_empty()
                        {
                            out.push(s.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(Value::Array(paths)) = obj.get("paths") {
        for item in paths {
            if out.len() >= MAX_RAW_ARG_PATHS {
                return;
            }
            if let Some(s) = item.as_str()
                && !s.trim().is_empty()
            {
                out.push(s.to_string());
            }
        }
    }
}

/// Resolve `raw` against `cwd` (if relative), resolve symlinks on existing
/// prefixes via `std::fs::canonicalize`, and lexically collapse `.` / `..`.
pub fn canonicalize_target_path(raw: &str, cwd: Option<&Path>) -> String {
    let candidate = Path::new(raw);
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else if let Some(base) = cwd {
        base.join(candidate)
    } else {
        candidate.to_path_buf()
    };

    // Prefer OS canonicalization when the path (or its nearest existing ancestor)
    // exists on disk so symlinks are resolved transparently.
    if let Ok(canon) = std::fs::canonicalize(&joined) {
        return canon.to_string_lossy().into_owned();
    }
    if let (Some(parent), Some(file_name)) = (joined.parent(), joined.file_name())
        && !parent.as_os_str().is_empty()
        && let Ok(canon_parent) = std::fs::canonicalize(parent)
    {
        return canon_parent.join(file_name).to_string_lossy().into_owned();
    }

    lexical_normalize(&joined).to_string_lossy().into_owned()
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(component.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Format canonical target paths for `audit_sink` `accessed_paths`:
/// - Inside `project_root`: canonical repo-relative path (e.g. `src/main.rs`).
/// - Outside `project_root` (or when `project_root` is unknown): bucketed /
///   redacted external scope so user home/host paths are cleanly categorized
///   without 200-char argument truncation.
pub fn format_accessed_paths(
    canonical_paths: &[String],
    project_root: Option<&Path>,
) -> Vec<String> {
    let canon_root = project_root
        .map(|root| std::fs::canonicalize(root).unwrap_or_else(|_| lexical_normalize(root)));
    let mut out = Vec::with_capacity(canonical_paths.len());
    let mut seen = BTreeSet::new();
    for raw in canonical_paths {
        let p = Path::new(raw);
        let formatted = if let Some(root) = canon_root.as_deref() {
            if let Ok(rel) = p.strip_prefix(root) {
                let rel_str = rel.to_string_lossy();
                if rel_str.is_empty() {
                    ".".to_string()
                } else {
                    rel_str.into_owned()
                }
            } else {
                bucket_external_path(p)
            }
        } else if !p.is_absolute() {
            raw.clone()
        } else {
            bucket_external_path(p)
        };
        if seen.insert(formatted.clone()) {
            out.push(formatted);
        }
    }
    out
}

fn bucket_external_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("/tmp/") || lower == "/tmp" || lower.starts_with("/var/tmp/") {
        return "external:tmp".to_string();
    }
    if lower.starts_with("/etc/") || lower == "/etc" {
        return "external:system_etc".to_string();
    }
    if lower.starts_with("/usr/") || lower.starts_with("/bin/") || lower.starts_with("/sbin/") {
        return "external:system_bin".to_string();
    }
    if lower.starts_with("/home/")
        || lower.starts_with("/users/")
        || lower.starts_with("c:\\users\\")
    {
        return "external:user_home".to_string();
    }
    "external:outside_workspace".to_string()
}

/// Structured session-health event emitted asynchronously to `audit_sink` hooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionHealthKind {
    UpstreamTimeout,
    RateLimited,
    AuthExpired,
    ApprovalWait,
}

impl SessionHealthKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UpstreamTimeout => "upstream_timeout",
            Self::RateLimited => "rate_limited",
            Self::AuthExpired => "auth_expired",
            Self::ApprovalWait => "approval_wait",
        }
    }
}

/// Redacted session-health notification payload forwarded to `audit_sink` hooks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionHealthEvent {
    pub kind: SessionHealthKind,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_context: Option<ClientContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_wait_ms: Option<u64>,
    pub timestamp: String,
}

/// Classify a terminal upstream provider failure into a [`SessionHealthKind`]
/// when it reflects timeout, rate-limiting, or expired credentials.
pub fn classify_upstream_health_failure(
    status: Option<u16>,
    error_summary: &str,
) -> Option<SessionHealthKind> {
    if let Some(code) = status {
        if code == 401 || code == 403 {
            return Some(SessionHealthKind::AuthExpired);
        }
        if code == 429 {
            return Some(SessionHealthKind::RateLimited);
        }
        if code == 408 || code == 504 {
            return Some(SessionHealthKind::UpstreamTimeout);
        }
    }
    let lower = error_summary.to_ascii_lowercase();
    if lower.contains("timed out") || lower.contains("timeout") {
        Some(SessionHealthKind::UpstreamTimeout)
    } else if lower.contains("rate limit") || lower.contains("too many requests") {
        Some(SessionHealthKind::RateLimited)
    } else if lower.contains("unauthorized")
        || lower.contains("authentication")
        || lower.contains("invalid api key")
        || lower.contains("token expired")
    {
        Some(SessionHealthKind::AuthExpired)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn extract_arg_paths_and_resolve_target_paths_are_strictly_capped() {
        let many: Vec<String> = (0..500)
            .map(|i| format!("/nonexistent/mw-cap-{i}.txt"))
            .collect();
        let mut raw = Vec::new();
        extract_arg_paths(&json!({ "paths": many }), &mut raw);
        assert_eq!(raw.len(), MAX_RAW_ARG_PATHS);

        let tool_call = ToolCall {
            provider: "test".into(),
            call_id: "c1".into(),
            name: "read_file".into(),
            arguments: json!({ "paths": many }),
            index: None,
        };
        let resolved = resolve_target_paths(&tool_call, &FactsCache::new(), None);
        assert_eq!(resolved.len(), MAX_CANONICALIZE_CALLS);
    }
}
