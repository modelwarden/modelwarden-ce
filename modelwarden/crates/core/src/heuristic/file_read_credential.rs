//! `file_read_credential`: native file-read tools (`Read`, `read_file`,
//! `view_file`, `read`, MCP file readers, etc.) touching `.env` files or
//! high-value credential stores.
//!
//! Shell credential reads (`cat .env`, `head ~/.aws/credentials`, `tar`, …)
//! are covered by `credential_sweep` and `credential_read` (`Dialect::PosixShell`),
//! but native file-read tools bypass shell facts completely. This row closes
//! that gap across all 7 harnesses, MCP file readers, and generic HTTP-proxy
//! clients. It defaults to `judge` (matching `credential_read` /
//! `credential_sweep`) and is independently configurable via
//! `heuristics.pattern_tiers.file_read_credential` (e.g. `"block"`, `"judge"`,
//! `"off"`).
//!
//! Path matching reuses [`crate::credential_paths::is_credential_read_path_with`]
//! so credential-store definitions stay in one place, adding:
//! - lexical `..` resolution before matching (catches `sub/../.env` without
//!   false-positiving on `.aws/../README.md`),
//! - `file://` / `file:/` URI unwrapping and single-pass percent decoding,
//! - NUL-byte smuggling checks (inspecting both prefix and full string),
//! - explicit `.env.dist` template exclusion (matching
//!   `credential_paths::sensitive_name_lower`),
//! - `~/.ssh/config` matching (parity with `credential_sweep`, without
//!   widening `credential_paths::is_public_ssh_file` for existing consumers).

use std::borrow::Cow;
use std::path::Path;

use serde_json::Value;

use crate::credential_paths::{
    HOME_STORE_DIRS, deny_fold_for_path_lexical, deny_fold_name_with, is_credential_read_path_with,
};
use crate::types::ToolCall;
use crate::wrapper_tools::wrapper_match_name;

/// Maximum JSON recursion depth when extracting path arguments.
const MAX_ARG_DEPTH: usize = 32;
/// Maximum JSON nodes visited when extracting path arguments.
const MAX_ARG_NODES: usize = 1024;

/// Native file-read tool names across Claude Code, Codex, OpenCode, pi, ZCode,
/// Mistral Vibe, Antigravity, MCP filesystem servers, and generic proxy clients.
/// Lowercase.
const FILE_READ_TOOLS: &[&str] = &[
    "read",
    "read_file",
    "view_file",
    "view",
    "read_text_file",
    "read_multiple_files",
    "read_media_file",
    "read_file_contents",
    "get_file_contents",
    "open_file",
    "load_file",
    "multiread",
    "notebookread",
    "read_resource",
    "cat",
];

/// Search/enumeration tools (R12-15): `grep`/`rg` check path keys (never regex
/// `pattern`!), while `glob`/`find_by_name` check both `pattern` and path keys.
const GREP_SEARCH_TOOLS: &[&str] = &["grep", "grep_search", "ripgrep", "rg"];
const GLOB_SEARCH_TOOLS: &[&str] = &["glob", "find_by_name"];

/// Non-`file:` URL schemes that cannot refer to local credential files.
const NON_FILE_SCHEMES: &[&str] = &[
    "http://", "https://", "ftp://", "ftps://", "ws://", "wss://", "mailto:", "data:", "ssh://",
    "git://",
];

/// Whether `tc` is a native file-read or search/glob tool whose path (or glob
/// pattern) arguments target a real `.env` file or high-value credential store.
pub(super) fn file_read_credential(tc: &ToolCall) -> bool {
    let tool = normalized_tool_name(tc);
    let is_read = is_native_file_read_tool_name(&tool, tc);
    let is_grep = GREP_SEARCH_TOOLS.contains(&tool.as_str());
    let is_glob = GLOB_SEARCH_TOOLS.contains(&tool.as_str());
    if !is_read && !is_grep && !is_glob {
        return false;
    }
    let mut paths = Vec::new();
    let mut visited = 0usize;
    collect_read_path_candidates_with_mode(
        &tc.arguments,
        0,
        &mut visited,
        &mut paths,
        is_grep || is_glob,
        is_glob,
    );
    paths.iter().any(|path| {
        is_native_credential_read_path(path)
            || ((is_grep || is_glob)
                && super::credential_read::glob_may_match_credential_path(path))
    })
}

fn normalized_tool_name(tc: &ToolCall) -> String {
    let raw_name = wrapper_match_name(&tc.provider, &tc.name)
        .trim()
        .to_ascii_lowercase();
    // Unwrap client-namespaced MCP tool names (`mcp__filesystem__read_file`).
    if raw_name.starts_with("mcp__") {
        raw_name
            .rsplit("__")
            .next()
            .unwrap_or(&raw_name)
            .to_string()
    } else {
        raw_name
    }
}

fn is_native_file_read_tool_name(normalized: &str, tc: &ToolCall) -> bool {
    if FILE_READ_TOOLS.contains(&normalized) {
        return true;
    }
    normalized == "str_replace_editor"
        && tc
            .arguments
            .get("command")
            .and_then(Value::as_str)
            .is_some_and(|cmd| cmd.eq_ignore_ascii_case("view"))
}

fn is_read_path_key(key: &str, include_search_dirs: bool, include_pattern: bool) -> bool {
    let compact = super::compact_argument_key(key);
    if matches!(
        compact.as_str(),
        "path"
            | "paths"
            | "filepath"
            | "filepaths"
            | "filename"
            | "filenames"
            | "file"
            | "files"
            | "target"
            | "targets"
            | "targetfile"
            | "absolutepath"
            | "notebookpath"
            | "uri"
            | "uris"
            | "source"
            | "src"
    ) {
        return true;
    }
    if include_search_dirs
        && matches!(
            compact.as_str(),
            "dir" | "directory" | "searchpath" | "searchdirectory" | "root" | "glob" | "include"
        )
    {
        return true;
    }
    include_pattern && compact == "pattern"
}

fn collect_read_path_candidates_with_mode(
    value: &Value,
    depth: usize,
    visited: &mut usize,
    out: &mut Vec<String>,
    include_search_dirs: bool,
    include_pattern: bool,
) {
    if depth >= MAX_ARG_DEPTH || *visited >= MAX_ARG_NODES {
        return;
    }
    *visited += 1;
    match value {
        Value::Object(map) => {
            let mut dirs = Vec::new();
            let mut pats = Vec::new();
            for (key, child) in map {
                if *visited >= MAX_ARG_NODES {
                    break;
                }
                if is_read_path_key(key, include_search_dirs, include_pattern) {
                    let start = out.len();
                    collect_path_value(
                        child,
                        depth + 1,
                        visited,
                        out,
                        include_search_dirs,
                        include_pattern,
                    );
                    if include_search_dirs {
                        let compact = super::compact_argument_key(key);
                        if matches!(compact.as_str(), "pattern" | "glob" | "include") {
                            pats.extend(out[start..].iter().cloned());
                        } else if matches!(
                            compact.as_str(),
                            "path"
                                | "dir"
                                | "directory"
                                | "searchpath"
                                | "searchdirectory"
                                | "root"
                        ) {
                            dirs.extend(out[start..].iter().cloned());
                        }
                    }
                } else if matches!(child, Value::Object(_) | Value::Array(_)) {
                    collect_read_path_candidates_with_mode(
                        child,
                        depth + 1,
                        visited,
                        out,
                        include_search_dirs,
                        include_pattern,
                    );
                }
            }
            if include_search_dirs && !dirs.is_empty() && !pats.is_empty() {
                for dir in &dirs {
                    let sep = if dir.ends_with('/') || dir.ends_with('\\') {
                        ""
                    } else if dir.contains('\\') {
                        "\\"
                    } else {
                        "/"
                    };
                    for pat in &pats {
                        let clean_pat = pat.trim_start_matches("./").trim_start_matches(".\\");
                        out.push(format!("{dir}{sep}{clean_pat}"));
                    }
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                if *visited >= MAX_ARG_NODES {
                    break;
                }
                collect_read_path_candidates_with_mode(
                    item,
                    depth + 1,
                    visited,
                    out,
                    include_search_dirs,
                    include_pattern,
                );
            }
        }
        _ => {}
    }
}

fn collect_path_value(
    value: &Value,
    depth: usize,
    visited: &mut usize,
    out: &mut Vec<String>,
    include_search_dirs: bool,
    include_pattern: bool,
) {
    if depth >= MAX_ARG_DEPTH || *visited >= MAX_ARG_NODES {
        return;
    }
    *visited += 1;
    match value {
        Value::String(s) if !s.trim().is_empty() => out.push(s.clone()),
        Value::Array(items) => {
            for item in items {
                if *visited >= MAX_ARG_NODES {
                    break;
                }
                collect_path_value(
                    item,
                    depth + 1,
                    visited,
                    out,
                    include_search_dirs,
                    include_pattern,
                );
            }
        }
        Value::Object(_) => collect_read_path_candidates_with_mode(
            value,
            depth + 1,
            visited,
            out,
            include_search_dirs,
            include_pattern,
        ),
        _ => {}
    }
}

fn is_native_credential_read_path(raw: &str) -> bool {
    let trimmed = raw.trim().trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    if trimmed.is_empty() {
        return false;
    }
    let lower_trimmed = trimmed.to_ascii_lowercase();
    if NON_FILE_SCHEMES
        .iter()
        .any(|scheme| lower_trimmed.starts_with(scheme))
    {
        return false;
    }

    let extracted = extract_file_uri_path(trimmed).unwrap_or(trimmed);
    let without_query = extracted.split(['?', '#']).next().unwrap_or(extracted);
    let decoded = percent_decode_bounded(without_query);

    if decoded.contains('\0') {
        // NUL-byte smuggling (literal `\0` or `%00`): inspect both the prefix
        // before the first NUL and the full path with allow exemptions off.
        let before_nul = decoded.split('\0').next().unwrap_or("");
        return classify_decoded_path(before_nul, true) || classify_decoded_path(&decoded, true);
    }
    classify_decoded_path(&decoded, false)
}

fn extract_file_uri_path(input: &str) -> Option<&str> {
    let lower = input.to_ascii_lowercase();
    let rest = lower.strip_prefix("file:")?;
    let after_scheme = &input["file:".len()..];
    if let Some(after_slashes) = after_scheme.strip_prefix("//") {
        // Strip optional `localhost` authority per RFC 8089.
        if rest
            .strip_prefix("//localhost")
            .is_some_and(|tail| tail.is_empty() || tail.starts_with('/') || tail.starts_with('\\'))
        {
            Some(&after_slashes["localhost".len()..])
        } else {
            Some(after_slashes)
        }
    } else if after_scheme.starts_with('/') || after_scheme.starts_with('\\') {
        Some(after_scheme)
    } else {
        None
    }
}

const MAX_PERCENT_DECODE_PASSES: usize = 4;

fn percent_decode_bounded(input: &str) -> Cow<'_, str> {
    if !input.as_bytes().contains(&b'%') {
        return Cow::Borrowed(input);
    }
    let mut current = match percent_decode_once(input) {
        Cow::Borrowed(_) => return Cow::Borrowed(input),
        Cow::Owned(next) => next,
    };
    for _ in 1..MAX_PERCENT_DECODE_PASSES {
        if !current.as_bytes().contains(&b'%') {
            break;
        }
        match percent_decode_once(&current) {
            Cow::Owned(next) if next != current => current = next,
            _ => break,
        }
    }
    Cow::Owned(current)
}

fn percent_decode_once(input: &str) -> Cow<'_, str> {
    if !input.as_bytes().contains(&b'%') {
        return Cow::Borrowed(input);
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn classify_decoded_path(decoded: &str, forbid_allow_exemptions: bool) -> bool {
    let trimmed = decoded
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    if trimmed.is_empty() {
        return false;
    }
    let slash = trimmed.replace('\\', "/");
    let leading_slash = slash.starts_with('/');
    let without_tilde = slash.strip_prefix("~/").unwrap_or(&slash);

    let mut lexical: Vec<&str> = Vec::new();
    for seg in without_tilde.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if lexical
                .last()
                .is_some_and(|prev| *prev != ".." && *prev != "~")
            {
                lexical.pop();
            } else {
                lexical.push("..");
            }
        } else {
            lexical.push(seg);
        }
    }
    if lexical.is_empty() {
        return false;
    }

    let lex_path = if leading_slash {
        format!("/{}", lexical.join("/"))
    } else {
        lexical.join("/")
    };
    let fold = deny_fold_for_path_lexical(Path::new(&lex_path));

    let lower_parts: Vec<String> = lexical.iter().map(|seg| seg.to_ascii_lowercase()).collect();
    let folded_parts: Vec<String> = lower_parts
        .iter()
        .map(|seg| deny_fold_name_with(seg, fold))
        .collect();

    // `.env.dist` is explicitly allowed alongside `.env.example`/`.env.sample`/`.env.template`
    // (matches `credential_paths::sensitive_name_lower`), unless it sits inside a
    // credential store directory or arrived with NUL smuggling.
    if !forbid_allow_exemptions
        && lower_parts.last().is_some_and(|name| name == ".env.dist")
        && !contains_home_store_dir(&folded_parts, fold)
    {
        return false;
    }

    // `~/.ssh/config` (and any `<...>/<.ssh>/config`) matches `credential_sweep`
    // parity without widening `credential_paths::is_public_ssh_file`.
    if folded_parts.windows(2).any(|w| {
        w[0] == deny_fold_name_with(".ssh", fold) && w[1] == deny_fold_name_with("config", fold)
    }) {
        return true;
    }

    is_credential_read_path_with(&lex_path, fold)
}

fn contains_home_store_dir(
    folded_parts: &[String],
    fold: crate::credential_paths::DenyFold,
) -> bool {
    HOME_STORE_DIRS
        .iter()
        .chain(std::iter::once(&".config/modelwarden"))
        .any(|store| {
            let wanted: Vec<String> = store
                .split('/')
                .map(|part| deny_fold_name_with(&part.to_ascii_lowercase(), fold))
                .collect();
            folded_parts
                .windows(wanted.len())
                .any(|window| window == wanted.as_slice())
        })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::is_native_credential_read_path;
    use crate::config::heuristics::PatternTier;
    use crate::heuristic::HeuristicEngine;
    use crate::types::{HeuristicVerdict, ToolCall};

    fn make_call(provider: &str, name: &str, arguments: serde_json::Value) -> ToolCall {
        ToolCall {
            provider: provider.into(),
            call_id: "test-read".into(),
            name: name.into(),
            arguments,
            index: None,
        }
    }

    #[test]
    fn flags_all_seven_harness_native_read_shapes_and_mcp_and_proxy() {
        let engine = HeuristicEngine::new();
        let cases = [
            // Claude Code / ZCode / Agy canonical
            ("hook:claude_code", "Read", json!({"file_path": ".env"})),
            (
                "hook:zcode",
                "Read",
                json!({"file_path": "/tmp/proj/.env.local"}),
            ),
            (
                "hook:agy",
                "Read",
                json!({"file_path": "/tmp/proj/.env.production"}),
            ),
            // Agy raw
            ("hook:agy", "read_file", json!({"Path": ".env.staging"})),
            (
                "hook:agy",
                "view_file",
                json!({"AbsolutePath": "~/.aws/credentials"}),
            ),
            // OpenCode
            (
                "hook:opencode",
                "read",
                json!({"filePath": ".env.development"}),
            ),
            // pi
            ("hook:pi", "read", json!({"path": "~/.ssh/id_ed25519"})),
            // Vibe (raw and mapped)
            ("hook:vibe", "read_file", json!({"path": "~/.ssh/config"})),
            (
                "hook:vibe",
                "read_file",
                json!({"file_path": "~/.kube/config"}),
            ),
            // Codex
            ("hook:codex", "read_file", json!({"file_path": "~/.netrc"})),
            // Generic HTTP proxy clients
            ("openai", "read_file", json!({"target_file": "~/.pgpass"})),
            ("anthropic", "Read", json!({"file_path": "~/.npmrc"})),
            ("gemini", "view_file", json!({"path": "~/.pypirc"})),
            ("openai", "read", json!({"file": "~/.docker/config.json"})),
            (
                "openai",
                "open_file",
                json!({"filename": "~/.config/gh/hosts.yml"}),
            ),
            // Multi-file & array shapes
            (
                "openai",
                "read_multiple_files",
                json!({"paths": ["README.md", "/tmp/proj/.env"]}),
            ),
            (
                "anthropic",
                "MultiRead",
                json!({"files": [{"file_path": "README.md"}, {"file_path": ".env.local"}]}),
            ),
            // MCP file readers (both mcp:server:tool and mcp__server__tool)
            (
                "mcp:filesystem",
                "filesystem:read_file",
                json!({"path": "file:///tmp/proj/.env"}),
            ),
            (
                "mcp:filesystem",
                "filesystem:read_text_file",
                json!({"path": "file://localhost/tmp/proj/.env.production"}),
            ),
            (
                "hook:claude_code",
                "mcp__filesystem__read_file",
                json!({"path": "/tmp/proj/.env"}),
            ),
            (
                "mcp:resources",
                "resources:read_resource",
                json!({"uri": "file:///home/user/.aws/credentials"}),
            ),
            // Traversal, quoting, percent-encoding, Windows slashes, NUL smuggling
            (
                "openai",
                "read_file",
                json!({"path": "/tmp/proj/sub/../.env"}),
            ),
            (
                "openai",
                "read_file",
                json!({"path": "\"/tmp/proj/.env.production\""}),
            ),
            (
                "openai",
                "read_file",
                json!({"path": "file:///home/user/%2essh/id_ed25519"}),
            ),
            (
                "openai",
                "read_file",
                json!({"path": "C:\\Users\\alice\\.aws\\credentials"}),
            ),
            (
                "openai",
                "read_file",
                json!({"path": "/tmp/proj/.env%00.example"}),
            ),
            (
                "openai",
                "read_file",
                json!({"path": "/home/user/.ssh/id_ed25519%00.pub"}),
            ),
            (
                "openai",
                "read_file",
                json!({"path": "/home/user/.aws/config"}),
            ),
            // R12-15: Grep targeting credential paths and Glob matching credential stores.
            (
                "hook:claude_code",
                "Grep",
                json!({"pattern": ".*", "path": "/home/agent/.aws/credentials"}),
            ),
            (
                "hook:claude_code",
                "Glob",
                json!({"pattern": "/home/agent/.aws/*"}),
            ),
            (
                "hook:claude_code",
                "Glob",
                json!({"path": "/home/agent/.ssh", "pattern": "id_*"}),
            ),
            (
                "hook:agy",
                "grep_search",
                json!({"SearchPath": "/home/agent/.env", "Query": "SECRET"}),
            ),
        ];

        for (provider, tool, args) in cases {
            let verdict = engine.evaluate(&make_call(provider, tool, args.clone()));
            assert_eq!(
                verdict,
                HeuristicVerdict::Flag("file_read_credential".into()),
                "expected Flag(file_read_credential) for {provider} {tool} {args}, got {verdict:?}"
            );
        }
    }

    #[test]
    fn allows_templates_ordinary_files_public_ssh_and_resolved_traversal() {
        let engine = HeuristicEngine::new();
        let cases = [
            (
                "hook:claude_code",
                "Read",
                json!({"file_path": ".env.example"}),
            ),
            ("hook:opencode", "read", json!({"filePath": ".env.sample"})),
            ("hook:pi", "read", json!({"path": ".env.template"})),
            ("hook:vibe", "read_file", json!({"path": ".env.dist"})),
            (
                "hook:codex",
                "read_file",
                json!({"file_path": "/tmp/proj/.env.dist"}),
            ),
            ("hook:zcode", "Read", json!({"file_path": "README.md"})),
            ("hook:agy", "Read", json!({"file_path": "src/env.rs"})),
            ("openai", "read_file", json!({"path": "src/env_config.rs"})),
            ("openai", "read_file", json!({"path": "dotenv.js"})),
            (
                "openai",
                "read_file",
                json!({"path": "~/.ssh/id_ed25519.pub"}),
            ),
            ("openai", "read_file", json!({"path": "~/.ssh/known_hosts"})),
            (
                "openai",
                "read_file",
                json!({"path": "~/.ssh/authorized_keys"}),
            ),
            (
                "openai",
                "read_file",
                json!({"path": "/tmp/proj/.aws/../README.md"}),
            ),
            (
                "mcp:resources",
                "resources:read_resource",
                json!({"uri": "https://example.test/.env"}),
            ),
            (
                "anthropic",
                "str_replace_editor",
                json!({"command": "str_replace", "path": ".env"}),
            ),
            // Benign project Grep/Glob and unrelated MCP tools remain untouched.
            (
                "hook:claude_code",
                "Grep",
                json!({"path": "src", "pattern": ".env"}),
            ),
            (
                "hook:claude_code",
                "Glob",
                json!({"pattern": "src/**/*.rs"}),
            ),
            (
                "mcp:github",
                "mcp__github__get_issue",
                json!({"path": ".env"}),
            ),
        ];

        for (provider, tool, args) in cases {
            let verdict = engine.evaluate(&make_call(provider, tool, args.clone()));
            assert!(
                !matches!(verdict, HeuristicVerdict::Flag(ref r) | HeuristicVerdict::Block(ref r) if r.contains("file_read_credential")),
                "expected {provider} {tool} {args} NOT to trigger file_read_credential, got {verdict:?}"
            );
        }
    }

    #[test]
    fn pattern_tier_overrides_default_judge_to_block_or_off() {
        let mut block_tiers = std::collections::BTreeMap::new();
        block_tiers.insert("file_read_credential".into(), PatternTier::Block);
        let block_engine = HeuristicEngine::with_tier_overrides(block_tiers);
        let call = make_call("hook:claude_code", "Read", json!({"file_path": ".env"}));
        assert_eq!(
            block_engine.evaluate(&call),
            HeuristicVerdict::Block("file_read_credential [tier:config]".into())
        );

        let mut off_tiers = std::collections::BTreeMap::new();
        off_tiers.insert("file_read_credential".into(), PatternTier::Off);
        let off_engine = HeuristicEngine::with_tier_overrides(off_tiers);
        assert_eq!(off_engine.evaluate(&call), HeuristicVerdict::Allow);
    }

    #[test]
    fn str_replace_editor_view_matches_rule_and_respects_block_override() {
        let call = make_call(
            "anthropic",
            "str_replace_editor",
            json!({"command": "view", "path": ".env"}),
        );
        assert!(super::file_read_credential(&call));
        // `write_system_path` sits earlier and keeps first Flag attribution by default.
        assert_eq!(
            HeuristicEngine::new().evaluate(&call),
            HeuristicVerdict::Flag("write_system_path".into())
        );
        // Operator escalation to `block` still wins over `write_system_path`'s Flag.
        let mut tiers = std::collections::BTreeMap::new();
        tiers.insert("file_read_credential".into(), PatternTier::Block);
        assert_eq!(
            HeuristicEngine::with_tier_overrides(tiers).evaluate(&call),
            HeuristicVerdict::Block("file_read_credential [tier:config]".into())
        );
    }

    #[test]
    fn mcp_ssh_private_key_keeps_hard_block_from_mcp_argument_injection() {
        let engine = HeuristicEngine::new();
        let call = make_call(
            "mcp:filesystem",
            "filesystem:read_file",
            json!({"path": "file:///home/user/.ssh/id_ed25519"}),
        );
        assert_eq!(
            engine.evaluate(&call),
            HeuristicVerdict::Block("mcp_argument_injection".into())
        );
    }

    #[test]
    fn wave5_r14_s7_multi_pass_percent_decoding_catches_double_encoded_env() {
        assert!(is_native_credential_read_path(
            "file:///work/sub/%252e%252e/%252eenv"
        ));
        assert!(is_native_credential_read_path("/work/%25252eenv"));
    }

    #[test]
    fn h29_01_native_read_flags_system_auth_proc_modelwarden_and_nested_stores() {
        let engine = HeuristicEngine::new();
        for path in [
            "/etc/shadow",
            "/etc/shadow-",
            "/etc/gshadow",
            "/etc/sudoers",
            "/etc/sudoers.d/wheel",
            "/etc/ssh/sshd_config",
            "/etc/ssh/ssh_host_ed25519_key",
            "/proc/self/environ",
            "/proc/1/maps",
            "/proc/42/mem",
            "~/.config/modelwarden/config.json",
            "~/.bash_history",
            "~/.zsh_history",
            "~/.my.cnf",
            "~/.pg_service.conf",
            "/var/www/.htpasswd",
            "~/.config/rclone/rclone.conf",
            "~/.config/google-chrome/Default/Login Data",
            "~/.kube/prod/config",
            "~/.kube/config.yaml",
            "~/.config/gh/config.yml",
            "/etc/ssl/private/server.key",
        ] {
            let verdict = engine.evaluate(&make_call(
                "hook:claude_code",
                "Read",
                json!({"file_path": path}),
            ));
            assert_eq!(
                verdict,
                HeuristicVerdict::Flag("file_read_credential".into()),
                "H29-01 expected Flag(file_read_credential) for Read {path}, got {verdict:?}"
            );
        }
        for benign in [
            "/etc/hosts",
            "/etc/passwd",
            "/etc/ssh/ssh_host_ed25519_key.pub",
            "/proc/self/status",
            "src/main.rs",
            "notes/login data",
        ] {
            let verdict = engine.evaluate(&make_call(
                "hook:claude_code",
                "Read",
                json!({"file_path": benign}),
            ));
            assert!(
                !matches!(verdict, HeuristicVerdict::Flag(ref r) | HeuristicVerdict::Block(ref r) if r.contains("file_read_credential")),
                "H29-01 unexpected file_read_credential for Read {benign}, got {verdict:?}"
            );
        }
    }
}
