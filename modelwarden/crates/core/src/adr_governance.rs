//! Chochin (`#16b`) universal path-scoped JIT ADR & cold-edit pause engine.
//!
//! Discovers YAML-frontmatter Markdown rules from three portable project
//! locations under a workspace root:
//! - `<root>/docs/chochin/adr/*.md`
//! - `<root>/.agents/rules/*.md`
//! - `<root>/.claude/rules/*.md`
//!
//! Security & hygiene invariants:
//! - Bounded file count ([`MAX_ADR_FILES_PER_ROOT`]) and per-file byte limit
//!   ([`MAX_ADR_FILE_BYTES`]) with `Read::take` enforcement.
//! - Rejects symlinks and path-traversal escapes (`..`) on both rule roots,
//!   rule files, and incoming `target_paths`.
//! - Tracks per-session delivery by `(session_id, adr_id, sha256)` inside a
//!   bounded LRU table ([`MAX_ADR_SESSIONS`]) so unchanged ADRs are briefed
//!   at most once per session, content updates trigger fresh re-briefing, and
//!   cold edits pause once with actionable remediation before allowing the
//!   informed retry.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

/// Maximum sessions tracked in memory by [`AdrSessionTracker`] (LRU eviction).
pub const MAX_ADR_SESSIONS: usize = 256;
/// Maximum ADR/rule markdown files loaded from a single workspace root.
pub const MAX_ADR_FILES_PER_ROOT: usize = 128;
/// Maximum raw bytes read from any single ADR/rule markdown file (64 KiB).
pub const MAX_ADR_FILE_BYTES: usize = 64 * 1024;
/// Maximum distinct ADR delivery entries retained per session.
pub const MAX_BRIEFINGS_PER_SESSION: usize = 256;
/// Maximum distinct read file paths retained per session.
pub const MAX_READ_FILES_PER_SESSION: usize = 512;
/// Maximum summary length stored in [`AdrDocument`] / [`AdrBriefing`].
pub const MAX_ADR_SUMMARY_CHARS: usize = 240;
/// Maximum title length stored in [`AdrDocument`] / [`AdrBriefing`].
pub const MAX_ADR_TITLE_CHARS: usize = 160;
/// Maximum relative path length stored in [`AdrDocument`] / [`AdrBriefing`].
pub const MAX_ADR_PATH_CHARS: usize = 256;

/// Standard relative directories scanned under a workspace root.
pub const ADR_RULE_DIRS: &[&str] = &["docs/chochin/adr", ".agents/rules", ".claude/rules"];

/// Parsed path-scoped ADR or rule document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdrDocument {
    /// Stable identifier (frontmatter `id` if provided, otherwise normalized
    /// [`Self::relative_path`]).
    pub id: String,
    /// Normalized workspace-relative path using `/` separators.
    pub relative_path: String,
    /// Human-readable rule/ADR title.
    pub title: String,
    /// Concise 1-line actionable summary of the rule.
    pub summary: String,
    /// Lowercased frontmatter status (defaults to `"active"`).
    pub status: String,
    /// Whether this document is active and enforced.
    pub active: bool,
    /// Normalized path glob patterns (`paths:` and/or `globs:`).
    pub globs: Vec<String>,
    /// Lowercase hex SHA-256 of the raw file bytes.
    pub sha256: String,
}

impl AdrDocument {
    /// True when `normalized_rel_path` matches at least one configured glob.
    pub fn matches_path(&self, normalized_rel_path: &str) -> bool {
        self.globs
            .iter()
            .any(|pattern| glob_matches(pattern, normalized_rel_path))
    }

    /// Render a single-line JIT briefing for this ADR.
    pub fn to_briefing(&self, matched_paths: Vec<String>) -> AdrBriefing {
        let relative_path = sanitize_adr_field(&self.relative_path, MAX_ADR_PATH_CHARS);
        let title = sanitize_adr_field(&self.title, MAX_ADR_TITLE_CHARS);
        let summary = sanitize_adr_field(&self.summary, MAX_ADR_SUMMARY_CHARS);
        let one_line = format!("[ADR {relative_path}] {title}: {summary}");
        AdrBriefing {
            adr_id: self.id.clone(),
            relative_path,
            title,
            summary,
            sha256: self.sha256.clone(),
            matched_paths,
            one_line,
        }
    }
}

/// Concise 1-line JIT briefing emitted for a matched active ADR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdrBriefing {
    pub adr_id: String,
    pub relative_path: String,
    pub title: String,
    pub summary: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_paths: Vec<String>,
    pub one_line: String,
}

/// Decision returned by [`AdrSessionTracker::evaluate_write`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum AdrWriteDecision {
    Allow,
    PauseColdEdit {
        adrs: Vec<AdrBriefing>,
        message: String,
    },
}

/// Discover and parse all safe, bounded ADR/rule markdown documents under
/// `root` across [`ADR_RULE_DIRS`].
///
/// Rejects symlinks (at any intermediate directory component or on the rule
/// file itself), canonical-root escapes, and files larger than
/// [`MAX_ADR_FILE_BYTES`]. Returns documents sorted deterministically by
/// `relative_path`.
pub fn discover_adrs(root: &Path) -> Vec<AdrDocument> {
    let Ok(canonical_root) = fs::canonicalize(root) else {
        return Vec::new();
    };
    if !canonical_root.is_dir() {
        return Vec::new();
    }

    let mut docs = Vec::new();
    for rel_dir in ADR_RULE_DIRS {
        if docs.len() >= MAX_ADR_FILES_PER_ROOT {
            break;
        }
        let Some(dir_path) = resolve_safe_subdir(&canonical_root, rel_dir) else {
            continue;
        };
        let Ok(entries) = fs::read_dir(&dir_path) else {
            continue;
        };
        let mut candidates: Vec<(String, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            if !name_str.to_ascii_lowercase().ends_with(".md") {
                continue;
            }
            candidates.push((name_str.to_string(), entry.path()));
        }
        candidates.sort_by(|a, b| a.0.cmp(&b.0));

        for (file_name, path) in candidates {
            if docs.len() >= MAX_ADR_FILES_PER_ROOT {
                break;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                continue;
            }
            let Ok(canon_file) = fs::canonicalize(&path) else {
                continue;
            };
            if !canon_file.starts_with(&canonical_root) {
                continue;
            }
            let Some(bytes) = read_bounded_file(&canon_file, MAX_ADR_FILE_BYTES) else {
                continue;
            };
            let rel_path = format!("{rel_dir}/{file_name}");
            if let Some(doc) = parse_adr_markdown(&rel_path, &bytes) {
                docs.push(doc);
            }
        }
    }

    docs.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    docs
}

fn resolve_safe_subdir(canonical_root: &Path, rel_dir: &str) -> Option<PathBuf> {
    let mut current = canonical_root.to_path_buf();
    for part in rel_dir.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return None;
        }
        current.push(part);
        let meta = fs::symlink_metadata(&current).ok()?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return None;
        }
    }
    let canon = fs::canonicalize(&current).ok()?;
    if !canon.starts_with(canonical_root) || !canon.is_dir() {
        return None;
    }
    Some(canon)
}

fn read_bounded_file(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(max_bytes as u64 + 1).read_to_end(&mut buf).ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    Some(buf)
}

/// Parse a single Markdown file with YAML frontmatter into an [`AdrDocument`].
///
/// Returns `None` if `raw_bytes` is empty, exceeds [`MAX_ADR_FILE_BYTES`], is
/// not valid UTF-8, or lacks a delimited YAML frontmatter header (`---` ... `---`).
pub fn parse_adr_markdown(relative_path: &str, raw_bytes: &[u8]) -> Option<AdrDocument> {
    if raw_bytes.is_empty() || raw_bytes.len() > MAX_ADR_FILE_BYTES {
        return None;
    }
    let text = std::str::from_utf8(raw_bytes).ok()?;
    let sha256 = sha256_hex(raw_bytes);
    let clean_text = text.strip_prefix('\u{feff}').unwrap_or(text);

    let (frontmatter, body) = split_yaml_frontmatter(clean_text)?;
    let parsed = parse_frontmatter_fields(frontmatter);

    let norm_rel = sanitize_adr_field(&normalize_slash_path(relative_path), MAX_ADR_PATH_CHARS);
    let fallback_title = first_markdown_heading(body)
        .or_else(|| {
            Path::new(&norm_rel)
                .file_stem()
                .and_then(|s| s.to_str())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| norm_rel.clone());
    let raw_title = parsed
        .title
        .map(|t| sanitize_adr_field(&t, MAX_ADR_TITLE_CHARS))
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| sanitize_adr_field(&fallback_title, MAX_ADR_TITLE_CHARS));
    let title = if raw_title.is_empty() {
        norm_rel.clone()
    } else {
        raw_title
    };

    let fallback_summary = first_body_summary_line(body).unwrap_or_else(|| title.clone());
    let raw_summary = parsed
        .summary
        .map(|s| sanitize_adr_field(&s, MAX_ADR_SUMMARY_CHARS))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| sanitize_adr_field(&fallback_summary, MAX_ADR_SUMMARY_CHARS));
    let summary = if raw_summary.is_empty() {
        title.clone()
    } else {
        raw_summary
    };

    let status = parsed
        .status
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "active".to_string());
    let active = matches!(
        status.as_str(),
        "active" | "accepted" | "enforced" | "mandatory"
    );

    let id = parsed
        .id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| norm_rel.clone());

    let mut globs = Vec::new();
    for raw_glob in parsed.globs {
        let g = normalize_glob_pattern(&raw_glob);
        if !g.is_empty() && !globs.contains(&g) {
            globs.push(g);
        }
    }

    Some(AdrDocument {
        id,
        relative_path: norm_rel,
        title,
        summary,
        status,
        active,
        globs,
        sha256,
    })
}

fn split_yaml_frontmatter(text: &str) -> Option<(&str, &str)> {
    let mut lines = text.split_inclusive('\n');
    let first = lines.next()?;
    if first.trim_end_matches(['\r', '\n']) != "---" {
        return None;
    }
    let fm_start = first.len();
    let mut offset = fm_start;
    for line in lines {
        let trimmed = line.trim_end_matches(['\r', '\n']).trim();
        if trimmed == "---" || trimmed == "..." {
            let fm_end = offset;
            let body_start = offset + line.len();
            return Some((&text[fm_start..fm_end], &text[body_start..]));
        }
        offset += line.len();
    }
    None
}

#[derive(Default)]
struct FrontmatterFields {
    id: Option<String>,
    title: Option<String>,
    summary: Option<String>,
    status: Option<String>,
    globs: Vec<String>,
}

fn parse_frontmatter_fields(frontmatter: &str) -> FrontmatterFields {
    let mut out = FrontmatterFields::default();
    let mut active_list_key: Option<&'static str> = None;

    for raw_line in frontmatter.lines() {
        let trimmed_end = raw_line.trim_end_matches('\r');
        let stripped = trimmed_end.trim();
        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }

        if let Some(rest) = stripped.strip_prefix("- ") {
            if active_list_key == Some("globs") {
                let item = unquote_yaml_scalar(strip_unquoted_comment(rest));
                if !item.is_empty() {
                    out.globs.push(item);
                }
            }
            continue;
        }

        // Indented continuation of non-list field or unrecognized list: keep only
        // top-level `key: value` lines for key transitions.
        let is_indented = trimmed_end.starts_with(' ') || trimmed_end.starts_with('\t');
        if is_indented {
            continue;
        }

        active_list_key = None;
        let Some((raw_key, raw_val)) = stripped.split_once(':') else {
            continue;
        };
        let key = raw_key.trim().to_ascii_lowercase();
        let val = strip_unquoted_comment(raw_val).trim();

        match key.as_str() {
            "id" => {
                let v = unquote_yaml_scalar(val);
                if !v.is_empty() {
                    out.id = Some(v);
                }
            }
            "title" => {
                let v = unquote_yaml_scalar(val);
                if !v.is_empty() {
                    out.title = Some(v);
                }
            }
            "summary" | "description" => {
                let v = unquote_yaml_scalar(val);
                if !v.is_empty() && (key == "summary" || out.summary.is_none()) {
                    out.summary = Some(v);
                }
            }
            "status" => {
                let v = unquote_yaml_scalar(val);
                if !v.is_empty() {
                    out.status = Some(v);
                }
            }
            "paths" | "globs" => {
                if val.is_empty() {
                    active_list_key = Some("globs");
                } else if val.starts_with('[') && val.ends_with(']') {
                    for item in split_yaml_flow_list(&val[1..val.len() - 1]) {
                        let cleaned = unquote_yaml_scalar(item.trim());
                        if !cleaned.is_empty() {
                            out.globs.push(cleaned);
                        }
                    }
                } else {
                    let v = unquote_yaml_scalar(val);
                    if !v.is_empty() {
                        out.globs.push(v);
                    }
                }
            }
            _ => {}
        }
    }

    out
}

fn strip_unquoted_comment(s: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut prev_ws = true;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            prev_ws = false;
            continue;
        }
        match ch {
            '\\' if in_double => {
                escaped = true;
                prev_ws = false;
            }
            '\'' if !in_double => {
                in_single = !in_single;
                prev_ws = false;
            }
            '"' if !in_single => {
                in_double = !in_double;
                prev_ws = false;
            }
            '#' if !in_single && !in_double && prev_ws => {
                return &s[..idx];
            }
            _ => {
                prev_ws = ch.is_whitespace();
            }
        }
    }
    s
}

fn split_yaml_flow_list(inner: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in inner.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            ',' if !in_single && !in_double => {
                parts.push(&inner[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&inner[start..]);
    parts
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\'
                && let Some(next) = chars.next()
            {
                match next {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push(' '),
                    't' => out.push(' '),
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                }
            } else {
                out.push(ch);
            }
        }
        return out.trim().to_string();
    }
    if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        let inner = &trimmed[1..trimmed.len() - 1];
        return inner.replace("''", "'").trim().to_string();
    }
    trimmed.to_string()
}

fn first_markdown_heading(body: &str) -> Option<String> {
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("# ") {
            let clean = rest.trim();
            if !clean.is_empty() {
                return Some(clean.to_string());
            }
        }
    }
    None
}

fn first_body_summary_line(body: &str) -> Option<String> {
    let mut in_fence = false;
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence || trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        return Some(trimmed.to_string());
    }
    None
}

/// Match a workspace-relative path against a glob supporting `**`, `*`, and `?`.
///
/// Uses bounded segment + character dynamic programming so adversarial globs
/// cannot cause exponential backtracking.
pub fn glob_matches(pattern: &str, path: &str) -> bool {
    let norm_pat = normalize_glob_pattern(pattern);
    let norm_path = normalize_slash_path(path);
    if norm_pat.is_empty() || norm_path.is_empty() {
        return false;
    }

    let pat_segs: Vec<&str> = norm_pat.split('/').filter(|s| !s.is_empty()).collect();
    let path_segs: Vec<&str> = norm_path.split('/').filter(|s| !s.is_empty()).collect();
    if pat_segs.is_empty() || path_segs.is_empty() {
        return false;
    }

    let p_len = pat_segs.len();
    let s_len = path_segs.len();
    // DP over pattern segments × path segments.
    let mut prev = vec![false; s_len + 1];
    let mut curr = vec![false; s_len + 1];
    prev[0] = true;

    for pat_seg in &pat_segs {
        curr.fill(false);
        if *pat_seg == "**" {
            // `**` matches zero or more path segments.
            curr[0] = prev[0];
            for j in 1..=s_len {
                curr[j] = prev[j] || curr[j - 1];
            }
        } else {
            for j in 1..=s_len {
                if prev[j - 1] && segment_glob_matches(pat_seg, path_segs[j - 1]) {
                    curr[j] = true;
                }
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }

    let _ = p_len;
    prev[s_len]
}

fn segment_glob_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut prev = vec![false; t.len() + 1];
    let mut curr = vec![false; t.len() + 1];
    prev[0] = true;

    for &pc in &p {
        curr.fill(false);
        if pc == '*' {
            curr[0] = prev[0];
            for j in 1..=t.len() {
                curr[j] = prev[j] || curr[j - 1];
            }
        } else {
            for j in 1..=t.len() {
                if prev[j - 1] && (pc == '?' || pc == t[j - 1]) {
                    curr[j] = true;
                }
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }

    prev[t.len()]
}

fn normalize_glob_pattern(raw: &str) -> String {
    let s = raw.trim().replace('\\', "/");
    let mut s = s.as_str();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    s.trim_start_matches('/').to_string()
}

fn normalize_slash_path(raw: &str) -> String {
    let s = raw.trim().replace('\\', "/");
    let mut s = s.as_str();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    s.trim_start_matches('/').to_string()
}

/// Normalize a candidate target path relative to `root`, rejecting traversal
/// escapes (`..` escaping root), symlinks pointing outside `root`, and
/// absolute paths outside `root`.
///
/// Walks raw relative components step-by-step against `canonical_root` before
/// collapsing `..` across symlinks (`H4-05`): whenever an intermediate
/// component or target is an in-root symlink, remaps the accumulated path to
/// `canon.strip_prefix(canonical_root)` so symlink aliases trigger matching
/// ADR globs while escaping or dangling symlinks return `None`.
fn normalize_target_path(root: &Path, canonical_root: &Path, raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains("://")
        || trimmed.chars().any(char::is_control)
    {
        return None;
    }

    let normalized_slashes = trimmed.replace('\\', "/");
    let candidate = Path::new(&normalized_slashes);

    let raw_rel: &Path = if candidate.is_absolute() {
        candidate
            .strip_prefix(canonical_root)
            .or_else(|_| candidate.strip_prefix(root))
            .ok()?
    } else {
        candidate
    };

    let mut accumulated = PathBuf::new();
    for comp in raw_rel.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !accumulated.pop() {
                    return None;
                }
            }
            Component::Normal(part) => {
                accumulated.push(part);
                let probe = canonical_root.join(&accumulated);
                if let Ok(meta) = fs::symlink_metadata(&probe)
                    && meta.file_type().is_symlink()
                {
                    let canon = fs::canonicalize(&probe).ok()?;
                    let remapped = canon.strip_prefix(canonical_root).ok()?;
                    accumulated = remapped.to_path_buf();
                }
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }

    if accumulated.as_os_str().is_empty() {
        return None;
    }

    let joined = accumulated
        .components()
        .filter_map(|c| match c {
            Component::Normal(os) => os.to_str(),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/");
    (!joined.is_empty()).then_some(joined)
}

/// Sanitize untrusted ADR metadata fields (`title`, `summary`, `relative_path`)
/// before storing or rendering into JIT briefings / cold-edit pauses (`H4-04`).
pub fn sanitize_adr_field(raw: &str, max_chars: usize) -> String {
    let mut cleaned = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                while chars.peek().is_some_and(|&c| ('0'..='?').contains(&c)) {
                    chars.next();
                }
                while chars.peek().is_some_and(|&c| (' '..='/').contains(&c)) {
                    chars.next();
                }
                if chars.peek().is_some_and(|&c| ('@'..='~').contains(&c)) {
                    chars.next();
                }
            }
            continue;
        }
        if matches!(
            ch,
            '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
        ) {
            continue;
        }
        if ch.is_whitespace() {
            cleaned.push(' ');
            continue;
        }
        if ch.is_control() || ch == '`' {
            continue;
        }
        cleaned.push(ch);
    }
    let collapsed = single_line(&cleaned);
    let stripped = collapsed.trim_start_matches(|c: char| c == '#' || c.is_whitespace());
    truncate_chars(stripped, max_chars)
}

fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn single_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => format!("{}…", &s[..idx]),
        None => s.to_string(),
    }
}

fn normalize_session_key(session_id: &str) -> String {
    const MAX_SESSION_KEY_CHARS: usize = 256;
    let cleaned: String = session_id
        .trim()
        .nfkc()
        .filter(|c| !c.is_control())
        .collect();
    if cleaned.chars().count() <= MAX_SESSION_KEY_CHARS {
        cleaned
    } else {
        format!("sha256:{}", sha256_hex(cleaned.as_bytes()))
    }
}

#[derive(Debug, Default)]
struct SessionAdrState {
    used_tick: u64,
    read_files: HashSet<String>,
    read_files_order: VecDeque<String>,
    /// Maps `adr_id -> sha256` for every ADR delivered/surfaced in this session.
    surfaced_adrs: HashMap<String, String>,
    surfaced_order: VecDeque<String>,
}

impl SessionAdrState {
    fn mark_read_file(&mut self, rel_path: &str) {
        if self.read_files.contains(rel_path) {
            return;
        }
        if self.read_files_order.len() >= MAX_READ_FILES_PER_SESSION
            && let Some(evicted) = self.read_files_order.pop_front()
        {
            self.read_files.remove(&evicted);
        }
        self.read_files.insert(rel_path.to_string());
        self.read_files_order.push_back(rel_path.to_string());
    }

    fn has_read_file(&self, rel_path: &str) -> bool {
        self.read_files.contains(rel_path)
    }

    fn has_surfaced(&self, adr_id: &str, sha256: &str) -> bool {
        self.surfaced_adrs.get(adr_id).map(String::as_str) == Some(sha256)
    }

    fn mark_surfaced(&mut self, adr_id: &str, sha256: &str) {
        if let Some(existing) = self.surfaced_adrs.get_mut(adr_id) {
            if existing != sha256 {
                *existing = sha256.to_string();
            }
            return;
        }
        if self.surfaced_order.len() >= MAX_BRIEFINGS_PER_SESSION
            && let Some(evicted) = self.surfaced_order.pop_front()
        {
            self.surfaced_adrs.remove(&evicted);
        }
        self.surfaced_adrs
            .insert(adr_id.to_string(), sha256.to_string());
        self.surfaced_order.push_back(adr_id.to_string());
    }
}

#[derive(Debug)]
struct TrackerInner {
    max_sessions: usize,
    tick: u64,
    sessions: HashMap<String, SessionAdrState>,
}

impl TrackerInner {
    fn new(max_sessions: usize) -> Self {
        Self {
            max_sessions: max_sessions.max(1),
            tick: 0,
            sessions: HashMap::new(),
        }
    }

    fn get_or_create(&mut self, key: &str) -> &mut SessionAdrState {
        if !self.sessions.contains_key(key)
            && self.sessions.len() >= self.max_sessions
            && let Some(oldest_key) = self
                .sessions
                .iter()
                .min_by_key(|(_, st)| st.used_tick)
                .map(|(k, _)| k.clone())
        {
            self.sessions.remove(&oldest_key);
        }
        self.tick = self.tick.saturating_add(1);
        let tick = self.tick;
        let state = self.sessions.entry(key.to_string()).or_default();
        state.used_tick = tick;
        state
    }
}

/// Thread-safe, bounded LRU tracker for per-session JIT ADR briefings and
/// cold-edit pauses (`#16b chochin`).
pub struct AdrSessionTracker {
    inner: Mutex<TrackerInner>,
}

impl Default for AdrSessionTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl AdrSessionTracker {
    pub fn new() -> Self {
        Self::with_max_sessions(MAX_ADR_SESSIONS)
    }

    pub fn with_max_sessions(max_sessions: usize) -> Self {
        Self {
            inner: Mutex::new(TrackerInner::new(max_sessions)),
        }
    }

    /// Record file reads for `session_id` under workspace `root`, returning
    /// newly matched 1-line JIT ADR briefings not yet delivered for
    /// `(session_id, adr_id, sha256)` and marking those ADRs and files as read.
    pub fn record_read(
        &self,
        session_id: &str,
        root: &Path,
        target_paths: &[String],
    ) -> Vec<AdrBriefing> {
        let key = normalize_session_key(session_id);
        if key.is_empty() || target_paths.is_empty() {
            return Vec::new();
        }
        let Ok(canonical_root) = fs::canonicalize(root) else {
            return Vec::new();
        };
        let norm_targets: Vec<String> = target_paths
            .iter()
            .filter_map(|p| normalize_target_path(root, &canonical_root, p))
            .collect();
        if norm_targets.is_empty() {
            return Vec::new();
        }

        let active_adrs: Vec<AdrDocument> = discover_adrs(&canonical_root)
            .into_iter()
            .filter(|doc| doc.active)
            .collect();

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let state = inner.get_or_create(&key);

        for target in &norm_targets {
            state.mark_read_file(target);
            // Reading an ADR file directly satisfies that ADR in this session.
            for doc in &active_adrs {
                if doc.relative_path == *target {
                    state.mark_surfaced(&doc.id, &doc.sha256);
                }
            }
        }

        let mut briefings = Vec::new();
        for doc in &active_adrs {
            let mut matched_paths = Vec::new();
            for target in &norm_targets {
                if *target != doc.relative_path
                    && doc.matches_path(target)
                    && !matched_paths.contains(target)
                {
                    matched_paths.push(target.clone());
                }
            }
            if !matched_paths.is_empty() && !state.has_surfaced(&doc.id, &doc.sha256) {
                state.mark_surfaced(&doc.id, &doc.sha256);
                briefings.push(doc.to_briefing(matched_paths));
            }
        }

        briefings
    }

    /// Evaluate a write/edit against active path-scoped ADRs for `session_id`.
    ///
    /// Returns [`AdrWriteDecision::Allow`] if no matching active ADR applies OR
    /// if either the target file or all matching ADRs were already read/surfaced
    /// in this session. Otherwise returns [`AdrWriteDecision::PauseColdEdit`]
    /// naming each ADR file path and rule summary and instructing the caller to
    /// read the ADR first and retry the edit — marking those ADRs surfaced so
    /// the informed retry returns `Allow`.
    pub fn evaluate_write(
        &self,
        session_id: &str,
        root: &Path,
        target_paths: &[String],
    ) -> AdrWriteDecision {
        let key = normalize_session_key(session_id);
        if key.is_empty() || target_paths.is_empty() {
            return AdrWriteDecision::Allow;
        }
        let Ok(canonical_root) = fs::canonicalize(root) else {
            return AdrWriteDecision::Allow;
        };
        let norm_targets: Vec<String> = target_paths
            .iter()
            .filter_map(|p| normalize_target_path(root, &canonical_root, p))
            .collect();
        if norm_targets.is_empty() {
            return AdrWriteDecision::Allow;
        }

        let active_adrs: Vec<AdrDocument> = discover_adrs(&canonical_root)
            .into_iter()
            .filter(|doc| doc.active)
            .collect();
        if active_adrs.is_empty() {
            return AdrWriteDecision::Allow;
        }

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let state = inner.get_or_create(&key);

        let mut pending: Vec<AdrBriefing> = Vec::new();
        for doc in &active_adrs {
            if state.has_surfaced(&doc.id, &doc.sha256) {
                continue;
            }
            let mut cold_matches = Vec::new();
            for target in &norm_targets {
                if state.has_read_file(target) || *target == doc.relative_path {
                    continue;
                }
                if doc.matches_path(target) && !cold_matches.contains(target) {
                    cold_matches.push(target.clone());
                }
            }
            if !cold_matches.is_empty() {
                pending.push(doc.to_briefing(cold_matches));
            }
        }

        if pending.is_empty() {
            return AdrWriteDecision::Allow;
        }

        for briefing in &pending {
            state.mark_surfaced(&briefing.adr_id, &briefing.sha256);
        }

        let mut lines = Vec::with_capacity(pending.len() + 2);
        lines.push(if pending.len() == 1 {
            "Cold-edit pause: a matching ADR governs this path and has not been read in this session:".to_string()
        } else {
            "Cold-edit pause: matching ADRs govern this path and have not been read in this session:".to_string()
        });
        for b in &pending {
            lines.push(format!(
                "- `{}` ({}): {}",
                b.relative_path, b.title, b.summary
            ));
        }
        let read_paths = pending
            .iter()
            .map(|b| format!("`{}`", b.relative_path))
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!("Read {read_paths} first and retry the edit."));

        AdrWriteDecision::PauseColdEdit {
            adrs: pending,
            message: lines.join("\n"),
        }
    }

    /// Remove all tracked state for `session_id`.
    pub fn reset_session(&self, session_id: &str) {
        let key = normalize_session_key(session_id);
        if key.is_empty() {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.sessions.remove(&key);
    }

    /// Number of active sessions currently retained in memory.
    pub fn tracked_session_count(&self) -> usize {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.sessions.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn write_file(root: &Path, rel: &str, content: &str) {
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&full, content).expect("write fixture file");
    }

    #[test]
    fn yaml_frontmatter_parses_paths_globs_title_summary_status_and_sha256() {
        let raw = r#"---
id: adr-0001
title: "Pure-Rust Crypto Floor"
status: active
summary: "Enforce pure-Rust rustls + ring + fips203 with zero OpenSSL or RSA."
paths:
  - "crates/core/src/tls**"
  - crates/proxy/src/tls*
globs: ["deny.toml", "crates/core/src/tls**"]
---
# Ignored Heading Because Title Is Set
Body details here.
"#;
        let doc = parse_adr_markdown("docs/chochin/adr/0001-crypto.md", raw.as_bytes())
            .expect("valid ADR");
        assert_eq!(doc.id, "adr-0001");
        assert_eq!(doc.relative_path, "docs/chochin/adr/0001-crypto.md");
        assert_eq!(doc.title, "Pure-Rust Crypto Floor");
        assert!(doc.summary.contains("rustls"));
        assert_eq!(doc.status, "active");
        assert!(doc.active);
        assert_eq!(
            doc.globs,
            vec![
                "crates/core/src/tls**",
                "crates/proxy/src/tls*",
                "deny.toml"
            ]
        );
        assert_eq!(doc.sha256.len(), 64);

        // Inactive statuses (draft/deprecated/superseded) are parsed as active=false.
        let draft = "---\ntitle: Draft Rule\nstatus: deprecated\npaths: [\"src/**\"]\n---\nDraft.";
        let draft_doc = parse_adr_markdown(".agents/rules/draft.md", draft.as_bytes()).unwrap();
        assert!(!draft_doc.active);
        assert_eq!(draft_doc.status, "deprecated");

        // Missing frontmatter returns None.
        assert!(parse_adr_markdown("docs/chochin/adr/plain.md", b"# No frontmatter").is_none());
    }

    #[test]
    fn glob_matching_handles_double_star_single_star_and_boundaries() {
        assert!(glob_matches("crates/core/**", "crates/core/src/tls.rs"));
        assert!(glob_matches("crates/core/**", "crates/core/Cargo.toml"));
        assert!(!glob_matches(
            "crates/core/**",
            "crates/core-extra/src/lib.rs"
        ));
        assert!(glob_matches("**/core/**", "crates/core/src/lib.rs"));
        assert!(glob_matches(
            "**/core/**",
            "modelwarden/crates/core/src/lib.rs"
        ));
        assert!(glob_matches("**/core/**", "core/lib.rs"));
        assert!(glob_matches("docs/*.md", "docs/readme.md"));
        assert!(!glob_matches("docs/*.md", "docs/sub/readme.md"));
        assert!(glob_matches("docs/**/*.md", "docs/readme.md"));
        assert!(glob_matches("docs/**/*.md", "docs/a/b/readme.md"));
        assert!(glob_matches("src/file?.rs", "src/file1.rs"));
        assert!(!glob_matches("src/file?.rs", "src/file12.rs"));
        assert!(glob_matches("crates\\core\\**", "./crates/core/src/tls.rs"));
    }

    #[test]
    fn discovers_across_all_three_roots_and_deduplicates_jit_briefings() {
        let dir = tempdir().unwrap();
        write_file(
            dir.path(),
            "docs/chochin/adr/0001-crypto.md",
            "---\ntitle: Crypto Rule\nstatus: active\nsummary: Keep pure-Rust TLS.\npaths:\n  - crates/crypto/**\n---\nDetails\n",
        );
        write_file(
            dir.path(),
            ".agents/rules/portability.md",
            "---\ntitle: Portability\nstatus: active\nsummary: Use example.test only.\nglobs: [\"plugins/**\"]\n---\nDetails\n",
        );
        write_file(
            dir.path(),
            ".claude/rules/hooks.md",
            "---\ntitle: Hook Fail Closed\nstatus: accepted\nsummary: Unknown options fail closed.\npaths: [\"crates/core/src/command_facts/**\"]\n---\nDetails\n",
        );

        let discovered = discover_adrs(dir.path());
        assert_eq!(discovered.len(), 3);

        let tracker = AdrSessionTracker::new();
        let b1 = tracker.record_read(
            "sess-1",
            dir.path(),
            &["crates/crypto/src/tls.rs".to_string()],
        );
        assert_eq!(b1.len(), 1);
        assert_eq!(b1[0].relative_path, "docs/chochin/adr/0001-crypto.md");
        assert!(b1[0].one_line.contains("Crypto Rule"));
        assert!(b1[0].one_line.contains("Keep pure-Rust TLS."));

        // Second read of another file covered by the same unchanged ADR returns empty (deduped).
        let b2 = tracker.record_read(
            "sess-1",
            dir.path(),
            &["crates/crypto/src/verify.rs".to_string()],
        );
        assert!(
            b2.is_empty(),
            "unchanged ADR must not re-brief in same session"
        );

        // Another session gets its own briefing independently.
        let b_other = tracker.record_read(
            "sess-2",
            dir.path(),
            &["plugins/hermes_plugin/install.py".to_string()],
        );
        assert_eq!(b_other.len(), 1);
        assert_eq!(b_other[0].relative_path, ".agents/rules/portability.md");

        // Editing the ADR content changes its SHA-256 and triggers re-briefing in sess-1.
        write_file(
            dir.path(),
            "docs/chochin/adr/0001-crypto.md",
            "---\ntitle: Crypto Rule v2\nstatus: active\nsummary: Updated TLS rule.\npaths:\n  - crates/crypto/**\n---\nUpdated\n",
        );
        let b3 = tracker.record_read(
            "sess-1",
            dir.path(),
            &["crates/crypto/src/tls.rs".to_string()],
        );
        assert_eq!(b3.len(), 1, "content-changed ADR must re-brief");
        assert_eq!(b3[0].title, "Crypto Rule v2");
        assert_ne!(b3[0].sha256, b1[0].sha256);
    }

    #[test]
    fn cold_edit_pauses_once_with_remediation_and_allows_informed_retry() {
        let dir = tempdir().unwrap();
        write_file(
            dir.path(),
            "docs/chochin/adr/0001-crypto.md",
            "---\ntitle: Crypto Dependency Floor\nstatus: active\nsummary: Reject OpenSSL and RSA crates.\npaths: [\"crates/crypto/**\"]\n---\nBody\n",
        );

        let tracker = AdrSessionTracker::new();
        let target = vec!["crates/crypto/src/tls.rs".to_string()];

        // 1. Unmatched path is always allowed immediately.
        assert_eq!(
            tracker.evaluate_write("sess-cold", dir.path(), &["README.md".to_string()]),
            AdrWriteDecision::Allow
        );

        // 2. First cold edit to governed path pauses with actionable remediation.
        let d1 = tracker.evaluate_write("sess-cold", dir.path(), &target);
        match d1 {
            AdrWriteDecision::PauseColdEdit { adrs, message } => {
                assert_eq!(adrs.len(), 1);
                assert_eq!(adrs[0].relative_path, "docs/chochin/adr/0001-crypto.md");
                assert!(message.contains("docs/chochin/adr/0001-crypto.md"));
                assert!(message.contains("Reject OpenSSL and RSA crates."));
                assert!(
                    message.contains(
                        "Read `docs/chochin/adr/0001-crypto.md` first and retry the edit."
                    )
                );
            }
            AdrWriteDecision::Allow => panic!("first cold edit must pause"),
        }

        // 3. Informed retry in the same session returns Allow!
        assert_eq!(
            tracker.evaluate_write("sess-cold", dir.path(), &target),
            AdrWriteDecision::Allow
        );

        // 4. Warm edit (file already read) returns Allow immediately.
        let _ = tracker.record_read("sess-warm", dir.path(), &target);
        assert_eq!(
            tracker.evaluate_write("sess-warm", dir.path(), &target),
            AdrWriteDecision::Allow
        );

        // 5. Reading the ADR file directly also clears cold-edit pause for any file it governs.
        let direct_read = tracker.record_read(
            "sess-adr-read",
            dir.path(),
            &["docs/chochin/adr/0001-crypto.md".to_string()],
        );
        assert!(direct_read.is_empty());
        assert_eq!(
            tracker.evaluate_write("sess-adr-read", dir.path(), &target),
            AdrWriteDecision::Allow
        );
    }

    #[test]
    fn rejects_traversal_oversized_files_and_symlinks() {
        let dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        write_file(
            outside.path(),
            "secret-adr.md",
            "---\ntitle: Outside\nstatus: active\nsummary: Must never load.\npaths: [\"**\"]\n---\n",
        );
        write_file(
            dir.path(),
            "docs/chochin/adr/0001-valid.md",
            "---\ntitle: Valid\nstatus: active\nsummary: Safe rule.\npaths: [\"src/**\"]\n---\n",
        );
        // Oversized ADR (> 64 KiB) is safely skipped without error.
        let huge = format!(
            "---\ntitle: Huge\nstatus: active\nsummary: Too big.\npaths: [\"src/**\"]\n---\n{}",
            "x".repeat(MAX_ADR_FILE_BYTES + 1024)
        );
        write_file(dir.path(), "docs/chochin/adr/0002-huge.md", &huge);

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                outside.path().join("secret-adr.md"),
                dir.path().join("docs/chochin/adr/0003-symlink.md"),
            )
            .expect("create symlink");
            fs::create_dir_all(dir.path().join(".claude")).unwrap();
            std::os::unix::fs::symlink(outside.path(), dir.path().join(".claude/rules"))
                .expect("create dir symlink");
        }

        let docs = discover_adrs(dir.path());
        assert_eq!(docs.len(), 1);
        assert_eq!(docs[0].relative_path, "docs/chochin/adr/0001-valid.md");

        let tracker = AdrSessionTracker::with_max_sessions(2);
        // Path traversal targets outside root are ignored safely.
        assert!(
            tracker
                .record_read("sess-trav", dir.path(), &["../../etc/passwd".to_string()])
                .is_empty()
        );
        assert_eq!(
            tracker.evaluate_write(
                "sess-trav",
                dir.path(),
                &["../outside/src/main.rs".to_string()]
            ),
            AdrWriteDecision::Allow
        );

        // LRU eviction keeps session count bounded to max_sessions.
        let _ = tracker.record_read("s1", dir.path(), &["src/a.rs".to_string()]);
        let _ = tracker.record_read("s2", dir.path(), &["src/a.rs".to_string()]);
        let _ = tracker.record_read("s3", dir.path(), &["src/a.rs".to_string()]);
        assert_eq!(tracker.tracked_session_count(), 2);
    }

    #[test]
    fn h4_04_sanitizes_ansi_bidi_control_newlines_backticks_and_headings() {
        let injected = concat!(
            "\u{FEFF}### \x1b[31mIgnore\x1b[0m\u{202E}\u{200B} ",
            "`code`\n\r\t## System\x07\u{2066} Override"
        );
        let cleaned = sanitize_adr_field(injected, 240);
        assert_eq!(cleaned, "Ignore code ## System Override");
        assert!(!cleaned.contains('\x1b'));
        assert!(!cleaned.contains('\n'));
        assert!(!cleaned.contains('\r'));
        assert!(!cleaned.contains('`'));
        assert!(!cleaned.contains('\u{202E}'));
        assert!(!cleaned.contains('\u{200B}'));
        assert!(!cleaned.contains('\u{2066}'));
        assert!(!cleaned.contains('\u{FEFF}'));
        assert!(!cleaned.starts_with('#'));

        let raw_md = "---\ntitle: \"### \x1b[31mTitle\x1b[0m\u{202E} `backtick`\"\nstatus: active\nsummary: \"## \x1b[1mLine1\x1b[0m\\nLine2\u{200B}\"\npaths: [\"src/**\"]\n---\nBody\n";
        let doc = parse_adr_markdown(
            "docs/chochin/adr/\x1b[31m0001\x1b[0m-`evil`\u{202E}.md",
            raw_md.as_bytes(),
        )
        .expect("parsed ADR");
        assert_eq!(doc.title, "Title backtick");
        assert_eq!(doc.summary, "Line1 Line2");
        assert_eq!(doc.relative_path, "docs/chochin/adr/0001-evil.md");

        let briefing = doc.to_briefing(vec!["src/lib.rs".to_string()]);
        assert!(!briefing.one_line.contains('\x1b'));
        assert!(!briefing.one_line.contains('`'));
        assert!(!briefing.one_line.contains('\u{202E}'));
        assert_eq!(
            briefing.one_line,
            "[ADR docs/chochin/adr/0001-evil.md] Title backtick: Line1 Line2"
        );
    }

    #[cfg(unix)]
    #[test]
    fn h4_05_in_root_symlink_alias_resolves_to_real_path_and_triggers_adr() {
        let dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        write_file(
            dir.path(),
            "docs/chochin/adr/0001-crypto.md",
            "---\ntitle: Crypto Rule\nstatus: active\nsummary: Guard crypto crate.\npaths:\n  - crates/crypto/**\n---\nBody\n",
        );
        write_file(
            dir.path(),
            "crates/crypto/src/lib.rs",
            "pub fn verify() {}\n",
        );
        write_file(outside.path(), "secret.rs", "pub fn nope() {}\n");

        // In-root file symlink alias -> governed path.
        std::os::unix::fs::symlink(
            dir.path().join("crates/crypto/src/lib.rs"),
            dir.path().join("alias.rs"),
        )
        .expect("create in-root file symlink");
        // In-root dir symlink -> governed directory.
        std::os::unix::fs::symlink(
            dir.path().join("crates/crypto/src"),
            dir.path().join("crypto_dir"),
        )
        .expect("create in-root dir symlink");
        // Out-of-root symlink -> must still be rejected.
        std::os::unix::fs::symlink(
            outside.path().join("secret.rs"),
            dir.path().join("escape.rs"),
        )
        .expect("create escaping file symlink");
        std::os::unix::fs::symlink(outside.path(), dir.path().join("escape_dir"))
            .expect("create escaping dir symlink");

        let canonical_root = fs::canonicalize(dir.path()).unwrap();
        assert_eq!(
            normalize_target_path(dir.path(), &canonical_root, "alias.rs").as_deref(),
            Some("crates/crypto/src/lib.rs")
        );
        assert_eq!(
            normalize_target_path(dir.path(), &canonical_root, "crypto_dir/new.rs").as_deref(),
            Some("crates/crypto/src/new.rs")
        );
        assert_eq!(
            normalize_target_path(dir.path(), &canonical_root, "escape.rs"),
            None
        );
        assert_eq!(
            normalize_target_path(
                dir.path(),
                &canonical_root,
                "escape_dir/../crates/crypto/src/lib.rs"
            ),
            None
        );

        let tracker = AdrSessionTracker::new();
        match tracker.evaluate_write("sess-sym", dir.path(), &["alias.rs".to_string()]) {
            AdrWriteDecision::PauseColdEdit { adrs, .. } => {
                assert_eq!(adrs.len(), 1);
                assert_eq!(adrs[0].relative_path, "docs/chochin/adr/0001-crypto.md");
                assert_eq!(adrs[0].matched_paths, vec!["crates/crypto/src/lib.rs"]);
            }
            AdrWriteDecision::Allow => {
                panic!("cold edit through in-root symlink alias must trigger ADR pause")
            }
        }
    }
}
