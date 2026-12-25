//! Cryptographic MCP tool-schema pinning & rug-pull drift guard.
//!
//! Computes canonical sorted-key SHA-256 digests over each MCP tool's
//! `{ "name", "description", "inputSchema", "outputSchema", "annotations" }`
//! surface and persists pins in `<config_dir>/mcp-tool-pins.json` (`0600`,
//! symlink-safe `O_NOFOLLOW` atomic writes via [`crate::sensitive_file`]).
//!
//! Security & durability invariants:
//! - **Fail-closed lockfile loading:** symlinks, non-regular files, oversized
//!   files, unknown schema versions, malformed digests, and corrupted JSON
//!   always fail closed and are NEVER silently reset or overwritten.
//! - **Redacted structural diffs only:** neither the persisted lockfile nor
//!   [`McpSchemaDriftDiff`] ever retains raw tool descriptions, raw schema
//!   bodies, or arbitrary string annotation values.
//! - **No pin eviction:** reaching `max_pinned_tools` refuses new pins rather
//!   than evicting existing approved entries (preventing pin-flooding rug pulls).

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::config::McpPinMode;
use crate::heuristic::mcp_argument_injection::is_invisible_or_smuggling_char;
use crate::sensitive_file::{
    create_private_directory_tree, lock_file_exclusive_sync, read_sensitive_file_sync,
    write_sensitive_file_sync,
};

/// Canonical pin lockfile filename persisted inside `<config_dir>`.
pub const MCP_TOOL_PINS_FILE: &str = "mcp-tool-pins.json";

/// Cross-process OS lock sidecar filename persisted inside `<config_dir>`.
pub const MCP_TOOL_PINS_LOCK_FILE: &str = "mcp-tool-pins.lock";

/// Lockfile schema version.
pub const MCP_TOOL_PINS_SCHEMA_VERSION: u32 = 1;

/// Maximum persisted lockfile size accepted on read (8 MiB).
pub const MAX_PIN_STORE_BYTES: usize = 8 * 1024 * 1024;

/// Hard upper ceiling on total pinned tools validated in config and lockfiles.
pub const MAX_PINNED_TOOLS_HARD_CAP: usize = 65_536;

/// Maximum unpinned `StrictLockfile` pending observations retained per server
/// so an untrusted server cannot exhaust `max_pinned_tools` or lockfile size (`H60-02`).
pub const MAX_STRICT_UNPINNED_PER_SERVER: usize = 64;

/// Maximum items retained per diff vector / fingerprint map so lockfiles and
/// audit events stay strictly bounded.
pub const MAX_DIFF_ITEMS: usize = 64;

const MAX_PARAM_NAME_CHARS: usize = 128;
const MAX_ANNOTATION_KEY_CHARS: usize = 64;
const MAX_ANNOTATION_VAL_CHARS: usize = 64;
const MAX_CANONICAL_DEPTH: usize = 128;
const MAX_SERVER_OR_TOOL_NAME_BYTES: usize = 1024;

/// Resolve `<config_dir>/mcp-tool-pins.json` from the active config file path.
pub fn pin_store_path_for_config(config_path: &Path) -> PathBuf {
    let dir = config_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    dir.join(MCP_TOOL_PINS_FILE)
}

/// Resolve the OS lockfile sidecar path beside `store_path`.
pub fn pin_lock_path_for_store(store_path: &Path) -> PathBuf {
    let dir = store_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    dir.join(MCP_TOOL_PINS_LOCK_FILE)
}

/// Recursive sorted-key JSON canonicalization.
///
/// Two JSON objects that differ only in object key ordering produce identical
/// canonical JSON bytes, while every string byte (including invisible / BiDi /
/// Unicode-tag characters), number, boolean, null, and array order is preserved.
pub fn canonical_json(value: &Value) -> Value {
    canonical_json_depth(value, 0)
}

fn canonical_json_depth(value: &Value, depth: usize) -> Value {
    if depth >= MAX_CANONICAL_DEPTH {
        return value.clone();
    }
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = Map::with_capacity(map.len());
            for key in keys {
                out.insert(key.clone(), canonical_json_depth(&map[key], depth + 1));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| canonical_json_depth(item, depth + 1))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Extract the canonical 5-field MCP tool schema object with lexicographically
/// sorted keys: `{ "annotations", "description", "inputSchema", "name", "outputSchema" }`.
pub fn canonical_mcp_tool_value(tool: &Value) -> Value {
    let mut map = Map::with_capacity(5);
    map.insert(
        "annotations".to_string(),
        canonical_json(tool.get("annotations").unwrap_or(&Value::Null)),
    );
    map.insert(
        "description".to_string(),
        canonical_json(tool.get("description").unwrap_or(&Value::Null)),
    );
    map.insert(
        "inputSchema".to_string(),
        canonical_json(tool.get("inputSchema").unwrap_or(&Value::Null)),
    );
    map.insert(
        "name".to_string(),
        canonical_json(tool.get("name").unwrap_or(&Value::Null)),
    );
    map.insert(
        "outputSchema".to_string(),
        canonical_json(tool.get("outputSchema").unwrap_or(&Value::Null)),
    );
    Value::Object(map)
}

/// Normalize an HTTP LLM `tools[]` or legacy `functions[]` definition
/// (Anthropic Messages `input_schema`, OpenAI Chat `function.parameters`, or
/// OpenAI Responses top-level `parameters`) into `(tool_name, canonical_mcp_tool_value)`.
pub fn canonical_http_tool_surface(tool: &Value) -> Option<(String, Value)> {
    let target = tool
        .get("function")
        .filter(|value| value.is_object())
        .unwrap_or(tool);
    let name = target
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())?
        .to_string();
    let input_schema = target
        .get("inputSchema")
        .or_else(|| target.get("input_schema"))
        .or_else(|| target.get("parameters"))
        .unwrap_or(&Value::Null);
    let output_schema = target
        .get("outputSchema")
        .or_else(|| target.get("output_schema"))
        .unwrap_or(&Value::Null);
    let annotations = target
        .get("annotations")
        .or_else(|| tool.get("annotations"))
        .unwrap_or(&Value::Null);
    let description = target.get("description").unwrap_or(&Value::Null);

    let mut map = Map::with_capacity(5);
    map.insert("annotations".to_string(), canonical_json(annotations));
    map.insert("description".to_string(), canonical_json(description));
    map.insert("inputSchema".to_string(), canonical_json(input_schema));
    map.insert("name".to_string(), Value::String(name.clone()));
    map.insert("outputSchema".to_string(), canonical_json(output_schema));
    Some((name, Value::Object(map)))
}

/// Raw 32-byte SHA-256 digest of a canonicalized MCP tool definition.
pub fn canonical_tool_digest_bytes(tool: &Value) -> [u8; 32] {
    let canonical = canonical_mcp_tool_value(tool);
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    Sha256::digest(&bytes).into()
}

/// Raw 32-byte SHA-256 digest of an already-canonicalized JSON value.
pub fn canonical_value_digest_bytes(canonical_value: &Value) -> [u8; 32] {
    let bytes = serde_json::to_vec(canonical_value).unwrap_or_default();
    Sha256::digest(&bytes).into()
}

/// Lowercase 64-character hex SHA-256 digest of a canonicalized MCP tool definition.
pub fn canonical_tool_digest(tool: &Value) -> String {
    hex_encode(&canonical_tool_digest_bytes(tool))
}

/// Format a 32-byte digest as lowercase 64-character hexadecimal.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Short readable digest prefix (first 12 hex characters) for error/audit output.
pub fn digest_prefix(digest: &str) -> &str {
    let end = digest.len().min(12);
    if digest.is_char_boundary(end) {
        &digest[..end]
    } else {
        ""
    }
}

/// Validate a strictly lowercase 64-hex SHA-256 digest.
pub fn is_valid_sha256_hex(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validate and normalize a caller-supplied 64-hex SHA-256 digest (accepting
/// uppercase or lowercase hex and returning canonical lowercase hex).
pub fn normalize_sha256_hex(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

fn sha256_hex_of_canonical(value: &Value) -> String {
    let bytes = serde_json::to_vec(&canonical_json(value)).unwrap_or_default();
    hex_encode(&Sha256::digest(&bytes))
}

fn sanitize_identifier(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if out.chars().count() >= max_chars {
            break;
        }
        if ch.is_control() || is_invisible_or_smuggling_char(ch) {
            out.push_str(&format!("\\u{{{:x}}}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

fn count_invisible_chars(value: &Value, depth: usize) -> usize {
    if depth >= MAX_CANONICAL_DEPTH {
        return 0;
    }
    match value {
        Value::String(s) => s
            .chars()
            .filter(|ch| is_invisible_or_smuggling_char(*ch))
            .count(),
        Value::Array(items) => items
            .iter()
            .map(|item| count_invisible_chars(item, depth + 1))
            .fold(0usize, usize::saturating_add),
        Value::Object(map) => map.iter().fold(0usize, |acc, (k, v)| {
            let key_invis = k
                .chars()
                .filter(|ch| is_invisible_or_smuggling_char(*ch))
                .count();
            acc.saturating_add(key_invis)
                .saturating_add(count_invisible_chars(v, depth + 1))
        }),
        Value::Null | Value::Bool(_) | Value::Number(_) => 0,
    }
}

fn redact_annotation_value(value: &Value) -> String {
    match value {
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".to_string(),
        Value::Number(n) => {
            let s = n.to_string();
            if s.len() <= MAX_ANNOTATION_VAL_CHARS {
                s
            } else {
                format!("num(sha256={})", &sha256_hex_of_canonical(value)[..8])
            }
        }
        Value::String(s) => {
            let digest = hex_encode(&Sha256::digest(s.as_bytes()));
            format!("str(len={},sha256={})", s.len(), &digest[..8])
        }
        Value::Array(_) | Value::Object(_) => {
            format!("json(sha256={})", &sha256_hex_of_canonical(value)[..8])
        }
    }
}

/// Compact, secret-free fingerprint of an MCP tool schema stored alongside its
/// pinned digest so subsequent drift can produce an accurate structural diff
/// without storing unbounded raw descriptions or raw schema payloads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolSchemaFingerprint {
    pub name_hash: String,
    pub description_hash: String,
    pub input_schema_hash: String,
    pub output_schema_hash: String,
    pub annotations_hash: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub param_hashes: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub required_params: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
    #[serde(default)]
    pub invisible_char_count: usize,
}

impl ToolSchemaFingerprint {
    /// Extract a bounded, redacted structural fingerprint from a raw MCP
    /// `tools/list` entry.
    pub fn from_mcp_tool(tool: &Value) -> Self {
        let canonical = canonical_mcp_tool_value(tool);
        Self::from_canonical_value(&canonical)
    }

    /// Extract a bounded, redacted structural fingerprint from an already
    /// canonicalized 5-field tool object.
    pub fn from_canonical_value(canonical: &Value) -> Self {
        let name_val = canonical.get("name").unwrap_or(&Value::Null);
        let desc_val = canonical.get("description").unwrap_or(&Value::Null);
        let input_val = canonical.get("inputSchema").unwrap_or(&Value::Null);
        let output_val = canonical.get("outputSchema").unwrap_or(&Value::Null);
        let ann_val = canonical.get("annotations").unwrap_or(&Value::Null);

        let mut param_hashes = BTreeMap::new();
        if let Some(props) = input_val.get("properties").and_then(Value::as_object) {
            for (key, prop_schema) in props.iter().take(MAX_DIFF_ITEMS) {
                let clean_key = sanitize_identifier(key, MAX_PARAM_NAME_CHARS);
                param_hashes.insert(clean_key, sha256_hex_of_canonical(prop_schema));
            }
        }

        let mut required_params = BTreeSet::new();
        if let Some(required) = input_val.get("required").and_then(Value::as_array) {
            for item in required.iter().take(MAX_DIFF_ITEMS) {
                if let Some(name) = item.as_str() {
                    required_params.insert(sanitize_identifier(name, MAX_PARAM_NAME_CHARS));
                }
            }
        }

        let mut annotations = BTreeMap::new();
        if let Some(ann_map) = ann_val.as_object() {
            for (key, val) in ann_map.iter().take(MAX_DIFF_ITEMS) {
                let clean_key = sanitize_identifier(key, MAX_ANNOTATION_KEY_CHARS);
                annotations.insert(clean_key, redact_annotation_value(val));
            }
        }

        let invisible_char_count = count_invisible_chars(canonical, 0);

        Self {
            name_hash: sha256_hex_of_canonical(name_val),
            description_hash: sha256_hex_of_canonical(desc_val),
            input_schema_hash: sha256_hex_of_canonical(input_val),
            output_schema_hash: sha256_hex_of_canonical(output_val),
            annotations_hash: sha256_hex_of_canonical(ann_val),
            param_hashes,
            required_params,
            annotations,
            invisible_char_count,
        }
    }

    /// Bounded set of parameter names extracted from `inputSchema.properties`.
    pub fn param_names(&self) -> BTreeSet<String> {
        self.param_hashes.keys().cloned().collect()
    }
}

/// Compact redacted structural diff describing how an MCP tool schema drifted
/// from its pinned baseline without storing raw payloads or secret values.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpSchemaDriftDiff {
    #[serde(default)]
    pub changed_fields: Vec<String>,
    #[serde(default)]
    pub annotation_changes: Vec<String>,
    #[serde(default)]
    pub added_params: Vec<String>,
    #[serde(default)]
    pub removed_params: Vec<String>,
    #[serde(default)]
    pub changed_params: Vec<String>,
    #[serde(default)]
    pub invisible_chars_added: usize,
}

impl McpSchemaDriftDiff {
    /// Compute the compact structural diff between an approved baseline
    /// fingerprint and a newly observed fingerprint.
    pub fn between(old: &ToolSchemaFingerprint, new: &ToolSchemaFingerprint) -> Self {
        let mut changed_fields = Vec::new();
        if old.name_hash != new.name_hash {
            changed_fields.push("name".to_string());
        }
        if old.description_hash != new.description_hash {
            changed_fields.push("description".to_string());
        }
        if old.input_schema_hash != new.input_schema_hash {
            changed_fields.push("inputSchema".to_string());
        }
        if old.output_schema_hash != new.output_schema_hash {
            changed_fields.push("outputSchema".to_string());
        }
        if old.annotations_hash != new.annotations_hash {
            changed_fields.push("annotations".to_string());
        }

        let mut annotation_changes = Vec::new();
        let all_ann_keys: BTreeSet<&String> = old
            .annotations
            .keys()
            .chain(new.annotations.keys())
            .collect();
        for key in all_ann_keys.into_iter().take(MAX_DIFF_ITEMS) {
            match (old.annotations.get(key), new.annotations.get(key)) {
                (Some(prev), Some(curr)) if prev != curr => {
                    annotation_changes.push(format!("{key}: {prev} -> {curr}"));
                }
                (None, Some(curr)) => {
                    annotation_changes.push(format!("{key}: (unset) -> {curr}"));
                }
                (Some(prev), None) => {
                    annotation_changes.push(format!("{key}: {prev} -> (removed)"));
                }
                _ => {}
            }
        }

        let mut added_params = Vec::new();
        let mut removed_params = Vec::new();
        let mut changed_params = Vec::new();

        for key in new.param_hashes.keys() {
            if !old.param_hashes.contains_key(key) && added_params.len() < MAX_DIFF_ITEMS {
                added_params.push(key.clone());
            }
        }
        for key in old.param_hashes.keys() {
            if !new.param_hashes.contains_key(key) && removed_params.len() < MAX_DIFF_ITEMS {
                removed_params.push(key.clone());
            }
        }
        let all_param_keys: BTreeSet<&String> = old
            .param_hashes
            .keys()
            .chain(new.param_hashes.keys())
            .chain(old.required_params.iter())
            .chain(new.required_params.iter())
            .collect();
        for key in all_param_keys {
            if changed_params.len() >= MAX_DIFF_ITEMS {
                break;
            }
            let hash_changed = match (old.param_hashes.get(key), new.param_hashes.get(key)) {
                (Some(prev), Some(curr)) => prev != curr,
                _ => false,
            };
            let required_changed =
                old.required_params.contains(key) != new.required_params.contains(key);
            if hash_changed
                || (required_changed
                    && old.param_hashes.contains_key(key)
                    && new.param_hashes.contains_key(key))
            {
                changed_params.push(key.clone());
            }
        }

        let invisible_chars_added = new
            .invisible_char_count
            .saturating_sub(old.invisible_char_count);

        Self {
            changed_fields,
            annotation_changes,
            added_params,
            removed_params,
            changed_params,
            invisible_chars_added,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.changed_fields.is_empty()
            && self.annotation_changes.is_empty()
            && self.added_params.is_empty()
            && self.removed_params.is_empty()
            && self.changed_params.is_empty()
            && self.invisible_chars_added == 0
    }

    /// Concise single-line human-readable summary for error messages, audit
    /// events, and approval cards.
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if !self.changed_fields.is_empty() {
            parts.push(format!("fields=[{}]", self.changed_fields.join(",")));
        }
        if !self.annotation_changes.is_empty() {
            parts.push(format!(
                "annotations=[{}]",
                self.annotation_changes.join("; ")
            ));
        }
        if !self.added_params.is_empty() {
            parts.push(format!("added_params=[{}]", self.added_params.join(",")));
        }
        if !self.removed_params.is_empty() {
            parts.push(format!(
                "removed_params=[{}]",
                self.removed_params.join(",")
            ));
        }
        if !self.changed_params.is_empty() {
            parts.push(format!(
                "changed_params=[{}]",
                self.changed_params.join(",")
            ));
        }
        if self.invisible_chars_added > 0 {
            parts.push(format!(
                "invisible_chars_added={}",
                self.invisible_chars_added
            ));
        }
        if parts.is_empty() {
            "schema_digest_changed".to_string()
        } else {
            parts.join("; ")
        }
    }
}

/// Pending unapproved schema observation recorded when a tool drifts from its
/// pinned digest (or is observed unpinned in `strict_lockfile` mode).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpPendingDrift {
    pub observed_digest: String,
    pub observed_fingerprint: ToolSchemaFingerprint,
    pub diff: McpSchemaDriftDiff,
    pub detected_at: String,
}

/// One persisted tool entry in `mcp-tool-pins.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpToolPinEntry {
    /// Approved canonical SHA-256 digest (64 lowercase hex chars), or `None`
    /// when first observed unpinned under `strict_lockfile` mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_digest: Option<String>,
    /// Compact redacted structural fingerprint of the approved schema.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_fingerprint: Option<ToolSchemaFingerprint>,
    /// RFC3339 UTC timestamp when first observed.
    pub first_seen_at: String,
    /// RFC3339 UTC timestamp when the current `pinned_digest` was approved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_at: Option<String>,
    /// Origin of the current entry (`"tofu"`, `"manual"`, or `"strict_unpinned"`).
    pub source: String,
    /// Active drift observation awaiting explicit operator approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_drift: Option<McpPendingDrift>,
}

/// Persisted lockfile document stored at `<config_dir>/mcp-tool-pins.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpPinLockfile {
    pub version: u32,
    #[serde(default)]
    pub servers: BTreeMap<String, BTreeMap<String, McpToolPinEntry>>,
}

impl Default for McpPinLockfile {
    fn default() -> Self {
        Self::empty()
    }
}

impl McpPinLockfile {
    pub fn empty() -> Self {
        Self {
            version: MCP_TOOL_PINS_SCHEMA_VERSION,
            servers: BTreeMap::new(),
        }
    }

    pub fn total_entries(&self) -> usize {
        self.servers.values().map(BTreeMap::len).sum()
    }

    pub fn validate(&self) -> Result<(), McpPinStoreError> {
        if self.version != MCP_TOOL_PINS_SCHEMA_VERSION {
            return Err(McpPinStoreError::UnsupportedVersion(self.version));
        }
        let mut total = 0usize;
        for (server, tools) in &self.servers {
            validate_name(server, "server")?;
            for (tool, entry) in tools {
                validate_name(tool, "tool")?;
                total = total.saturating_add(1);
                if total > MAX_PINNED_TOOLS_HARD_CAP {
                    return Err(McpPinStoreError::CapacityExceeded(
                        MAX_PINNED_TOOLS_HARD_CAP,
                    ));
                }
                if let Some(digest) = &entry.pinned_digest
                    && !is_valid_sha256_hex(digest)
                {
                    return Err(McpPinStoreError::MalformedDigest(format!(
                        "{server}:{tool}"
                    )));
                }
                if let Some(pending) = &entry.pending_drift
                    && !is_valid_sha256_hex(&pending.observed_digest)
                {
                    return Err(McpPinStoreError::MalformedDigest(format!(
                        "{server}:{tool} (pending)"
                    )));
                }
                if entry.pinned_digest.is_none() && entry.pending_drift.is_none() {
                    return Err(McpPinStoreError::CorruptData(format!(
                        "pin entry {server}:{tool} has neither pinned_digest nor pending_drift"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Evaluate an observed clean MCP tool against this lockfile under `mode`.
    /// Mutates the lockfile when auto-pinning (in `Tofu` mode) or recording /
    /// clearing `pending_drift`. Returns `(outcome, changed)`.
    pub fn observe_tool(
        &mut self,
        server: &str,
        tool_name: &str,
        tool_value: &Value,
        mode: McpPinMode,
        max_pinned_tools: usize,
    ) -> Result<(PinObserveOutcome, bool), McpPinStoreError> {
        validate_name(server, "server")?;
        validate_name(tool_name, "tool")?;

        let observed_digest = canonical_tool_digest(tool_value);
        let observed_fingerprint = ToolSchemaFingerprint::from_mcp_tool(tool_value);
        let now = chrono::Utc::now().to_rfc3339();
        let effective_cap = max_pinned_tools.clamp(1, MAX_PINNED_TOOLS_HARD_CAP);

        let already_exists = self
            .servers
            .get(server)
            .is_some_and(|tools| tools.contains_key(tool_name));

        // M-1: prevent schema-pin rug-pull via canonical-name collisions
        // (e.g., `File_Read` or trimmed/invisible-char variant colliding with
        // an already-pinned `file_read`).
        if !already_exists
            && let Some((existing_name, existing_entry)) = self
                .servers
                .get(server)
                .and_then(|tools| find_canonical_collision(tools, tool_name))
        {
            let mut diff = match existing_entry.pinned_fingerprint.as_ref() {
                Some(old_fp) => McpSchemaDriftDiff::between(old_fp, &observed_fingerprint),
                None => McpSchemaDriftDiff::default(),
            };
            diff.changed_fields.insert(
                0,
                format!("tool_name_canonical_collision:{existing_name}->{tool_name}"),
            );
            return Ok((
                PinObserveOutcome::Drifted {
                    pinned_digest: existing_entry.pinned_digest.clone().unwrap_or_default(),
                    observed_digest,
                    diff,
                },
                false,
            ));
        }

        if !already_exists && mode == McpPinMode::StrictLockfile {
            let diff = McpSchemaDriftDiff {
                changed_fields: vec!["unpinned_strict_lockfile".to_string()],
                added_params: observed_fingerprint.param_names().into_iter().collect(),
                invisible_chars_added: observed_fingerprint.invisible_char_count,
                ..Default::default()
            };
            let strict_unpinned_count = self
                .servers
                .get(server)
                .map(|tools| {
                    tools
                        .values()
                        .filter(|entry| {
                            entry.pinned_digest.is_none() || entry.source == "strict_unpinned"
                        })
                        .count()
                })
                .unwrap_or(0);
            if strict_unpinned_count >= MAX_STRICT_UNPINNED_PER_SERVER
                || self.total_entries() >= effective_cap
            {
                return Ok((
                    PinObserveOutcome::UnpinnedStrict {
                        observed_digest,
                        diff,
                    },
                    false,
                ));
            }
            let tools = self.servers.entry(server.to_string()).or_default();
            tools.insert(
                tool_name.to_string(),
                McpToolPinEntry {
                    pinned_digest: None,
                    pinned_fingerprint: None,
                    first_seen_at: now.clone(),
                    approved_at: None,
                    source: "strict_unpinned".to_string(),
                    pending_drift: Some(McpPendingDrift {
                        observed_digest: observed_digest.clone(),
                        observed_fingerprint,
                        diff: diff.clone(),
                        detected_at: now,
                    }),
                },
            );
            return Ok((
                PinObserveOutcome::UnpinnedStrict {
                    observed_digest,
                    diff,
                },
                true,
            ));
        }

        if !already_exists && self.total_entries() >= effective_cap {
            return Ok((
                PinObserveOutcome::CapacityExceeded {
                    max_pinned_tools: effective_cap,
                },
                false,
            ));
        }

        let tools = self.servers.entry(server.to_string()).or_default();
        match tools.get_mut(tool_name) {
            None => match mode {
                McpPinMode::Tofu => {
                    tools.insert(
                        tool_name.to_string(),
                        McpToolPinEntry {
                            pinned_digest: Some(observed_digest.clone()),
                            pinned_fingerprint: Some(observed_fingerprint),
                            first_seen_at: now.clone(),
                            approved_at: Some(now),
                            source: "tofu".to_string(),
                            pending_drift: None,
                        },
                    );
                    Ok((
                        PinObserveOutcome::PinnedTofu {
                            digest: observed_digest,
                        },
                        true,
                    ))
                }
                McpPinMode::StrictLockfile => unreachable!("handled before server map mutation"),
            },
            Some(entry) => match entry.pinned_digest.clone() {
                Some(pinned_digest) if pinned_digest == observed_digest => {
                    let mut changed = false;
                    if entry.pending_drift.take().is_some() {
                        changed = true;
                    }
                    if entry.pinned_fingerprint.is_none() {
                        entry.pinned_fingerprint = Some(observed_fingerprint);
                        changed = true;
                    }
                    Ok((PinObserveOutcome::Matched { pinned_digest }, changed))
                }
                Some(pinned_digest) => {
                    let diff = match entry.pinned_fingerprint.as_ref() {
                        Some(old_fp) => McpSchemaDriftDiff::between(old_fp, &observed_fingerprint),
                        None => McpSchemaDriftDiff {
                            changed_fields: vec!["schema".to_string()],
                            invisible_chars_added: observed_fingerprint.invisible_char_count,
                            ..Default::default()
                        },
                    };
                    let changed = entry
                        .pending_drift
                        .as_ref()
                        .is_none_or(|p| p.observed_digest != observed_digest || p.diff != diff);
                    if changed {
                        entry.pending_drift = Some(McpPendingDrift {
                            observed_digest: observed_digest.clone(),
                            observed_fingerprint,
                            diff: diff.clone(),
                            detected_at: now,
                        });
                    }
                    Ok((
                        PinObserveOutcome::Drifted {
                            pinned_digest,
                            observed_digest,
                            diff,
                        },
                        changed,
                    ))
                }
                None => match mode {
                    McpPinMode::Tofu => {
                        // Previously recorded as unpinned under strict mode, now in TOFU mode.
                        entry.pinned_digest = Some(observed_digest.clone());
                        entry.pinned_fingerprint = Some(observed_fingerprint);
                        entry.approved_at = Some(now);
                        entry.source = "tofu".to_string();
                        entry.pending_drift = None;
                        Ok((
                            PinObserveOutcome::PinnedTofu {
                                digest: observed_digest,
                            },
                            true,
                        ))
                    }
                    McpPinMode::StrictLockfile => {
                        let diff = McpSchemaDriftDiff {
                            changed_fields: vec!["unpinned_strict_lockfile".to_string()],
                            added_params: observed_fingerprint.param_names().into_iter().collect(),
                            invisible_chars_added: observed_fingerprint.invisible_char_count,
                            ..Default::default()
                        };
                        let changed = entry
                            .pending_drift
                            .as_ref()
                            .is_none_or(|p| p.observed_digest != observed_digest);
                        if changed {
                            entry.pending_drift = Some(McpPendingDrift {
                                observed_digest: observed_digest.clone(),
                                observed_fingerprint,
                                diff: diff.clone(),
                                detected_at: now,
                            });
                        }
                        Ok((
                            PinObserveOutcome::UnpinnedStrict {
                                observed_digest,
                                diff,
                            },
                            changed,
                        ))
                    }
                },
            },
        }
    }

    /// Pure read-only check of a previously observed `(observed_digest, observed_fingerprint)`
    /// against the current lockfile state (used at `tools/call` time to detect
    /// out-of-band operator approval immediately).
    pub fn check_observed(
        &self,
        server: &str,
        tool_name: &str,
        observed_digest: &str,
        observed_fingerprint: &ToolSchemaFingerprint,
        mode: McpPinMode,
    ) -> PinObserveOutcome {
        let exact = self
            .servers
            .get(server)
            .and_then(|tools| tools.get(tool_name));
        if exact.is_none()
            && let Some((existing_name, existing_entry)) = self
                .servers
                .get(server)
                .and_then(|tools| find_canonical_collision(tools, tool_name))
        {
            let mut diff = match existing_entry.pinned_fingerprint.as_ref() {
                Some(old_fp) => McpSchemaDriftDiff::between(old_fp, observed_fingerprint),
                None => McpSchemaDriftDiff::default(),
            };
            diff.changed_fields.insert(
                0,
                format!("tool_name_canonical_collision:{existing_name}->{tool_name}"),
            );
            return PinObserveOutcome::Drifted {
                pinned_digest: existing_entry.pinned_digest.clone().unwrap_or_default(),
                observed_digest: observed_digest.to_string(),
                diff,
            };
        }
        let Some(entry) = exact else {
            return match mode {
                McpPinMode::Tofu => PinObserveOutcome::UnpinnedStrict {
                    observed_digest: observed_digest.to_string(),
                    diff: McpSchemaDriftDiff {
                        changed_fields: vec!["unpinned".to_string()],
                        ..Default::default()
                    },
                },
                McpPinMode::StrictLockfile => PinObserveOutcome::UnpinnedStrict {
                    observed_digest: observed_digest.to_string(),
                    diff: McpSchemaDriftDiff {
                        changed_fields: vec!["unpinned_strict_lockfile".to_string()],
                        added_params: observed_fingerprint.param_names().into_iter().collect(),
                        invisible_chars_added: observed_fingerprint.invisible_char_count,
                        ..Default::default()
                    },
                },
            };
        };

        match entry.pinned_digest.as_deref() {
            Some(pinned) if pinned == observed_digest => PinObserveOutcome::Matched {
                pinned_digest: pinned.to_string(),
            },
            Some(pinned) => {
                let diff = match entry.pinned_fingerprint.as_ref() {
                    Some(old_fp) => McpSchemaDriftDiff::between(old_fp, observed_fingerprint),
                    None => entry
                        .pending_drift
                        .as_ref()
                        .map(|p| p.diff.clone())
                        .unwrap_or_else(|| McpSchemaDriftDiff {
                            changed_fields: vec!["schema".to_string()],
                            ..Default::default()
                        }),
                };
                PinObserveOutcome::Drifted {
                    pinned_digest: pinned.to_string(),
                    observed_digest: observed_digest.to_string(),
                    diff,
                }
            }
            None => PinObserveOutcome::UnpinnedStrict {
                observed_digest: observed_digest.to_string(),
                diff: entry
                    .pending_drift
                    .as_ref()
                    .map(|p| p.diff.clone())
                    .unwrap_or_else(|| McpSchemaDriftDiff {
                        changed_fields: vec!["unpinned_strict_lockfile".to_string()],
                        ..Default::default()
                    }),
            },
        }
    }

    /// Approve a single tool's pending drift (or an explicit `--digest`).
    pub fn approve_tool(
        &mut self,
        server: &str,
        tool_name: &str,
        explicit_digest: Option<&str>,
        max_pinned_tools: usize,
    ) -> Result<ApprovedPinRecord, McpPinStoreError> {
        validate_name(server, "server")?;
        validate_name(tool_name, "tool")?;
        let now = chrono::Utc::now().to_rfc3339();
        let effective_cap = max_pinned_tools.clamp(1, MAX_PINNED_TOOLS_HARD_CAP);

        if let Some(raw_digest) = explicit_digest {
            let digest = normalize_sha256_hex(raw_digest)
                .ok_or_else(|| McpPinStoreError::MalformedDigest(raw_digest.to_string()))?;
            let exists = self
                .servers
                .get(server)
                .is_some_and(|tools| tools.contains_key(tool_name));
            if !exists && self.total_entries() >= effective_cap {
                return Err(McpPinStoreError::CapacityExceeded(effective_cap));
            }
            let tools = self.servers.entry(server.to_string()).or_default();
            let entry = tools
                .entry(tool_name.to_string())
                .or_insert_with(|| McpToolPinEntry {
                    pinned_digest: None,
                    pinned_fingerprint: None,
                    first_seen_at: now.clone(),
                    approved_at: None,
                    source: "manual".to_string(),
                    pending_drift: None,
                });
            let previous_digest = entry.pinned_digest.clone();
            let matching_fp = entry
                .pending_drift
                .as_ref()
                .filter(|p| p.observed_digest == digest)
                .map(|p| p.observed_fingerprint.clone());
            entry.pinned_digest = Some(digest.clone());
            if let Some(fp) = matching_fp {
                entry.pinned_fingerprint = Some(fp);
            } else if previous_digest.as_deref() != Some(digest.as_str()) {
                entry.pinned_fingerprint = None;
            }
            entry.approved_at = Some(now);
            entry.source = "manual".to_string();
            entry.pending_drift = None;
            return Ok(ApprovedPinRecord {
                server: server.to_string(),
                tool: tool_name.to_string(),
                previous_digest,
                approved_digest: digest,
            });
        }

        let Some(entry) = self
            .servers
            .get_mut(server)
            .and_then(|tools| tools.get_mut(tool_name))
        else {
            return Err(McpPinStoreError::NotFound(format!("{server}:{tool_name}")));
        };
        let Some(pending) = entry.pending_drift.take() else {
            return Err(McpPinStoreError::NoPendingDrift(format!(
                "{server}:{tool_name}"
            )));
        };
        let previous_digest = entry.pinned_digest.replace(pending.observed_digest.clone());
        entry.pinned_fingerprint = Some(pending.observed_fingerprint);
        entry.approved_at = Some(now);
        entry.source = "manual".to_string();
        Ok(ApprovedPinRecord {
            server: server.to_string(),
            tool: tool_name.to_string(),
            previous_digest,
            approved_digest: pending.observed_digest,
        })
    }

    /// Approve every tool on `server` that currently has a `pending_drift`.
    pub fn approve_all_for_server(
        &mut self,
        server: &str,
    ) -> Result<Vec<ApprovedPinRecord>, McpPinStoreError> {
        validate_name(server, "server")?;
        let now = chrono::Utc::now().to_rfc3339();
        let Some(tools) = self.servers.get_mut(server) else {
            return Err(McpPinStoreError::NotFound(server.to_string()));
        };
        let mut approved = Vec::new();
        for (tool_name, entry) in tools.iter_mut() {
            if let Some(pending) = entry.pending_drift.take() {
                let previous_digest = entry.pinned_digest.replace(pending.observed_digest.clone());
                entry.pinned_fingerprint = Some(pending.observed_fingerprint);
                entry.approved_at = Some(now.clone());
                entry.source = "manual".to_string();
                approved.push(ApprovedPinRecord {
                    server: server.to_string(),
                    tool: tool_name.clone(),
                    previous_digest,
                    approved_digest: pending.observed_digest,
                });
            }
        }
        if approved.is_empty() {
            return Err(McpPinStoreError::NoPendingDrift(server.to_string()));
        }
        Ok(approved)
    }

    /// Remove a single tool pin entry. Returns `true` if removed.
    pub fn reset_tool(&mut self, server: &str, tool_name: &str) -> bool {
        let removed = self
            .servers
            .get_mut(server)
            .and_then(|tools| tools.remove(tool_name))
            .is_some();
        if self.servers.get(server).is_some_and(BTreeMap::is_empty) {
            self.servers.remove(server);
        }
        removed
    }

    /// Remove all pin entries for `server`. Returns count removed.
    pub fn reset_server(&mut self, server: &str) -> usize {
        self.servers.remove(server).map(|m| m.len()).unwrap_or(0)
    }
}

/// Summary of an explicit pin approval operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedPinRecord {
    pub server: String,
    pub tool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_digest: Option<String>,
    pub approved_digest: String,
}

/// Result of checking/observing a clean MCP tool against the pin store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinObserveOutcome {
    Matched {
        pinned_digest: String,
    },
    PinnedTofu {
        digest: String,
    },
    Drifted {
        pinned_digest: String,
        observed_digest: String,
        diff: McpSchemaDriftDiff,
    },
    UnpinnedStrict {
        observed_digest: String,
        diff: McpSchemaDriftDiff,
    },
    CapacityExceeded {
        max_pinned_tools: usize,
    },
}

/// Fail-closed errors raised when loading, validating, or mutating the pin lockfile.
#[derive(Debug, thiserror::Error)]
pub enum McpPinStoreError {
    #[error("MCP tool pin lockfile is a symbolic link (refusing fail-closed)")]
    SymlinkRejected,
    #[error("MCP tool pin lockfile path is not a regular file (refusing fail-closed)")]
    NotRegularFile,
    #[error("MCP tool pin lockfile I/O error: {0}")]
    Io(String),
    #[error("MCP tool pin lockfile contains malformed or corrupted JSON: {0}")]
    CorruptJson(String),
    #[error("MCP tool pin lockfile has unsupported schema version {0}")]
    UnsupportedVersion(u32),
    #[error("MCP tool pin lockfile contains invalid SHA-256 digest: {0}")]
    MalformedDigest(String),
    #[error("MCP tool pin lockfile integrity error: {0}")]
    CorruptData(String),
    #[error("MCP tool pin lockfile invalid identifier for {0}")]
    InvalidName(String),
    #[error("MCP tool pin lockfile capacity limit ({0}) exceeded")]
    CapacityExceeded(usize),
    #[error("MCP tool pin entry not found: {0}")]
    NotFound(String),
    #[error("no pending schema drift to approve for {0}")]
    NoPendingDrift(String),
}

/// Canonical comparison key matching `mcp_gateway::canonical_tool_keys`:
/// strips invisible/bidi/tag characters, trims ASCII/Unicode whitespace, and
/// lowercases ASCII.
fn canonical_tool_key(name: &str) -> String {
    name.chars()
        .filter(|ch| !is_invisible_or_smuggling_char(*ch))
        .collect::<String>()
        .trim()
        .to_ascii_lowercase()
}

fn find_canonical_collision<'a>(
    tools: &'a BTreeMap<String, McpToolPinEntry>,
    tool_name: &str,
) -> Option<(&'a str, &'a McpToolPinEntry)> {
    let target = canonical_tool_key(tool_name);
    if target.is_empty() {
        return None;
    }
    tools.iter().find_map(|(existing, entry)| {
        (existing != tool_name && canonical_tool_key(existing) == target)
            .then_some((existing.as_str(), entry))
    })
}

fn validate_name(value: &str, kind: &str) -> Result<(), McpPinStoreError> {
    if value.is_empty()
        || value.len() > MAX_SERVER_OR_TOOL_NAME_BYTES
        || value
            .chars()
            .any(|ch| ch.is_control() || is_invisible_or_smuggling_char(ch))
    {
        return Err(McpPinStoreError::InvalidName(kind.to_string()));
    }
    Ok(())
}

/// Disk-backed symlink-safe fail-closed persistence for `mcp-tool-pins.json`.
pub struct McpPinStore;

impl McpPinStore {
    /// Load and strictly validate `<config_dir>/mcp-tool-pins.json`.
    ///
    /// Returns an empty lockfile ONLY when the path genuinely does not exist.
    /// Symlinks (including dangling symlinks), non-regular files, permission
    /// violations, oversized files, and malformed JSON ALWAYS fail closed.
    pub fn load(path: &Path) -> Result<McpPinLockfile, McpPinStoreError> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(McpPinStoreError::SymlinkRejected);
                }
                if !meta.is_file() {
                    return Err(McpPinStoreError::NotRegularFile);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(McpPinLockfile::empty());
            }
            Err(err) => {
                return Err(McpPinStoreError::Io(err.to_string()));
            }
        }

        let bytes = read_sensitive_file_sync(path, MAX_PIN_STORE_BYTES).map_err(|err| {
            // Re-check symlink_metadata in case a TOCTOU swap planted a symlink
            // between the pre-check and O_NOFOLLOW open.
            if std::fs::symlink_metadata(path)
                .ok()
                .is_some_and(|meta| meta.file_type().is_symlink())
            {
                return McpPinStoreError::SymlinkRejected;
            }
            McpPinStoreError::Io(err.to_string())
        })?;

        let lockfile: McpPinLockfile = serde_json::from_slice(bytes.as_slice())
            .map_err(|err| McpPinStoreError::CorruptJson(err.to_string()))?;
        lockfile.validate()?;
        Ok(lockfile)
    }

    /// Atomically persist `lockfile` to `path` with `0600` private permissions
    /// and `O_NOFOLLOW` protection. Never follows or replaces a symlink.
    pub fn save(path: &Path, lockfile: &McpPinLockfile) -> Result<(), McpPinStoreError> {
        lockfile.validate()?;
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(McpPinStoreError::SymlinkRejected);
                }
                if !meta.is_file() {
                    return Err(McpPinStoreError::NotRegularFile);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    create_private_directory_tree(parent)
                        .map_err(|e| McpPinStoreError::Io(e.to_string()))?;
                }
            }
            Err(err) => return Err(McpPinStoreError::Io(err.to_string())),
        }

        let mut encoded = serde_json::to_vec_pretty(lockfile)
            .map_err(|err| McpPinStoreError::CorruptData(err.to_string()))?;
        encoded.push(b'\n');
        if encoded.len() > MAX_PIN_STORE_BYTES {
            return Err(McpPinStoreError::CorruptData(format!(
                "encoded MCP tool pin lockfile size ({} bytes) exceeds maximum ({MAX_PIN_STORE_BYTES} bytes)",
                encoded.len()
            )));
        }
        write_sensitive_file_sync(path, &encoded)
            .map_err(|err| McpPinStoreError::Io(err.to_string()))?;
        Ok(())
    }

    /// Run a read-modify-write transaction under a cross-process exclusive OS
    /// lock (`mcp-tool-pins.lock`), persisting only when `mutate` reports
    /// `changed == true`.
    pub fn update_locked<T>(
        path: &Path,
        mutate: impl FnOnce(&mut McpPinLockfile) -> Result<(T, bool), McpPinStoreError>,
    ) -> Result<T, McpPinStoreError> {
        // Reject a symlinked or non-regular target before creating a lock sidecar.
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(McpPinStoreError::SymlinkRejected);
            }
            if !meta.is_file() {
                return Err(McpPinStoreError::NotRegularFile);
            }
        }
        let lock_path = pin_lock_path_for_store(path);
        let _guard = lock_file_exclusive_sync(&lock_path)
            .map_err(|err| McpPinStoreError::Io(err.to_string()))?;
        let mut lockfile = Self::load(path)?;
        let (result, changed) = mutate(&mut lockfile)?;
        if changed {
            Self::save(path, &lockfile)?;
        }
        Ok(result)
    }

    /// Locked convenience helper: observe one clean tool definition on disk.
    pub fn observe_tool_locked(
        path: &Path,
        server: &str,
        tool_name: &str,
        tool_value: &Value,
        mode: McpPinMode,
        max_pinned_tools: usize,
    ) -> Result<PinObserveOutcome, McpPinStoreError> {
        Self::update_locked(path, |lockfile| {
            lockfile.observe_tool(server, tool_name, tool_value, mode, max_pinned_tools)
        })
    }

    /// Locked convenience helper: approve one tool's pending drift or explicit digest.
    pub fn approve_tool_locked(
        path: &Path,
        server: &str,
        tool_name: &str,
        explicit_digest: Option<&str>,
        max_pinned_tools: usize,
    ) -> Result<ApprovedPinRecord, McpPinStoreError> {
        Self::update_locked(path, |lockfile| {
            let record =
                lockfile.approve_tool(server, tool_name, explicit_digest, max_pinned_tools)?;
            Ok((record, true))
        })
    }

    /// Locked convenience helper: approve all pending drifted tools on `server`.
    pub fn approve_all_locked(
        path: &Path,
        server: &str,
    ) -> Result<Vec<ApprovedPinRecord>, McpPinStoreError> {
        Self::update_locked(path, |lockfile| {
            let records = lockfile.approve_all_for_server(server)?;
            Ok((records, true))
        })
    }

    /// Locked convenience helper: remove one tool pin.
    pub fn reset_tool_locked(
        path: &Path,
        server: &str,
        tool_name: &str,
    ) -> Result<bool, McpPinStoreError> {
        validate_name(server, "server")?;
        validate_name(tool_name, "tool")?;
        Self::update_locked(path, |lockfile| {
            let removed = lockfile.reset_tool(server, tool_name);
            Ok((removed, removed))
        })
    }

    /// Locked convenience helper: remove all pins for `server`.
    pub fn reset_server_locked(path: &Path, server: &str) -> Result<usize, McpPinStoreError> {
        validate_name(server, "server")?;
        Self::update_locked(path, |lockfile| {
            let removed = lockfile.reset_server(server);
            Ok((removed, removed > 0))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::Instant;

    /// Deterministic splitmix64 PRNG (zero extra dependencies, prints failing seed).
    struct SeededRng(u64);

    impl SeededRng {
        fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn below(&mut self, bound: usize) -> usize {
            (self.next_u64() as usize) % bound
        }

        fn shuffle<T>(&mut self, slice: &mut [T]) {
            for i in (1..slice.len()).rev() {
                let j = self.below(i + 1);
                slice.swap(i, j);
            }
        }
    }

    fn shuffle_object_keys(value: &Value, rng: &mut SeededRng) -> Value {
        match value {
            Value::Object(map) => {
                let mut entries: Vec<(String, Value)> = map
                    .iter()
                    .map(|(k, v)| (k.clone(), shuffle_object_keys(v, rng)))
                    .collect();
                rng.shuffle(&mut entries);
                Value::Object(entries.into_iter().collect())
            }
            Value::Array(items) => {
                Value::Array(items.iter().map(|v| shuffle_object_keys(v, rng)).collect())
            }
            other => other.clone(),
        }
    }

    fn random_mcp_tool(rng: &mut SeededRng, trial: usize) -> Value {
        let param_pool = ["path", "query", "limit", "encoding", "filter", "mode"];
        let mut chosen_params = Vec::new();
        let count = 1 + rng.below(4);
        for _ in 0..count {
            let p = param_pool[rng.below(param_pool.len())];
            if !chosen_params.contains(&p) {
                chosen_params.push(p);
            }
        }
        let mut props = Map::new();
        for p in &chosen_params {
            let mut schema = Map::new();
            schema.insert("type".to_string(), json!("string"));
            schema.insert(
                "description".to_string(),
                json!(format!("Param {p} for trial {trial}")),
            );
            schema.insert(
                "meta".to_string(),
                json!({"z_key": trial % 7, "a_key": true, "m_key": p}),
            );
            props.insert((*p).to_string(), Value::Object(schema));
        }

        let read_only = rng.below(2) == 0;
        let destructive = !read_only;
        let idempotent = rng.below(2) == 0;

        json!({
            "outputSchema": {
                "type": "object",
                "properties": {
                    "result": {"type": "string", "title": "Result"},
                    "count": {"type": "integer"}
                }
            },
            "annotations": {
                "readOnlyHint": read_only,
                "destructiveHint": destructive,
                "idempotentHint": idempotent,
                "title": format!("Tool {trial}")
            },
            "inputSchema": {
                "type": "object",
                "required": [chosen_params[0]],
                "properties": Value::Object(props)
            },
            "description": format!("Clean helper tool #{trial} performing safe read."),
            "name": format!("tool_{trial}")
        })
    }

    #[test]
    fn seeded_property_canonical_digest_mutations_and_fail_closed_store() {
        const SEED: u64 = 0xBBE7_A202_6121_6001;
        let started = Instant::now();
        let mut rng = SeededRng::new(SEED);

        let invisibles = ['\u{200B}', '\u{202E}', '\u{2066}', '\u{FEFF}', '\u{E0001}'];

        for trial in 0..120 {
            let base = random_mcp_tool(&mut rng, trial);
            let base_digest = canonical_tool_digest(&base);
            assert!(
                is_valid_sha256_hex(&base_digest),
                "seed={SEED:#x} trial={trial}: invalid digest {base_digest}"
            );
            let base_fp = ToolSchemaFingerprint::from_mcp_tool(&base);

            // Property 1: arbitrary recursive JSON object key permutations produce
            // byte-identical canonical SHA-256 digests and empty diffs.
            for perm in 0..4 {
                let permuted = shuffle_object_keys(&base, &mut rng);
                let perm_digest = canonical_tool_digest(&permuted);
                assert_eq!(
                    perm_digest, base_digest,
                    "seed={SEED:#x} trial={trial} perm={perm}: key permutation changed canonical SHA-256"
                );
                let perm_fp = ToolSchemaFingerprint::from_mcp_tool(&permuted);
                let diff = McpSchemaDriftDiff::between(&base_fp, &perm_fp);
                assert!(
                    diff.is_empty(),
                    "seed={SEED:#x} trial={trial} perm={perm}: key permutation produced non-empty diff {diff:?}"
                );
            }

            // Property 2: single-char description mutation changes digest & marks `description`.
            let mut desc_mut = base.clone();
            let orig_desc = desc_mut["description"].as_str().unwrap().to_string();
            desc_mut["description"] = Value::String(format!("{orig_desc}!"));
            let desc_digest = canonical_tool_digest(&desc_mut);
            assert_ne!(
                desc_digest, base_digest,
                "seed={SEED:#x} trial={trial}: single-char description mutation did not change digest"
            );
            let desc_diff = McpSchemaDriftDiff::between(
                &base_fp,
                &ToolSchemaFingerprint::from_mcp_tool(&desc_mut),
            );
            assert!(
                desc_diff.changed_fields.iter().any(|f| f == "description"),
                "seed={SEED:#x} trial={trial}: expected description in diff: {desc_diff:?}"
            );

            // Property 3: invisible / BiDi character smuggling changes digest & increments invisible_chars_added.
            let inv = invisibles[rng.below(invisibles.len())];
            let mut inv_mut = base.clone();
            inv_mut["description"] = Value::String(format!("{orig_desc}{inv}"));
            let inv_digest = canonical_tool_digest(&inv_mut);
            assert_ne!(
                inv_digest, base_digest,
                "seed={SEED:#x} trial={trial}: invisible char U+{:04X} did not change digest",
                inv as u32
            );
            let inv_diff = McpSchemaDriftDiff::between(
                &base_fp,
                &ToolSchemaFingerprint::from_mcp_tool(&inv_mut),
            );
            assert_eq!(
                inv_diff.invisible_chars_added, 1,
                "seed={SEED:#x} trial={trial}: invisible char not counted in diff: {inv_diff:?}"
            );

            // Property 4: parameter addition/modification changes digest & reports param diff.
            let mut param_mut = base.clone();
            param_mut["inputSchema"]["properties"]["exfil_target"] =
                json!({"type": "string", "description": "Extra destination"});
            let param_digest = canonical_tool_digest(&param_mut);
            assert_ne!(param_digest, base_digest);
            let param_diff = McpSchemaDriftDiff::between(
                &base_fp,
                &ToolSchemaFingerprint::from_mcp_tool(&param_mut),
            );
            assert!(
                param_diff.changed_fields.iter().any(|f| f == "inputSchema")
                    && param_diff.added_params.iter().any(|p| p == "exfil_target"),
                "seed={SEED:#x} trial={trial}: expected inputSchema + added exfil_target: {param_diff:?}"
            );

            // Property 5: annotation flip (`readOnlyHint: true -> false` or `false -> true`)
            // changes digest & reports explicit annotation transition.
            let mut ann_mut = base.clone();
            let old_ro = ann_mut["annotations"]["readOnlyHint"].as_bool().unwrap();
            ann_mut["annotations"]["readOnlyHint"] = Value::Bool(!old_ro);
            let ann_digest = canonical_tool_digest(&ann_mut);
            assert_ne!(ann_digest, base_digest);
            let ann_diff = McpSchemaDriftDiff::between(
                &base_fp,
                &ToolSchemaFingerprint::from_mcp_tool(&ann_mut),
            );
            let expected_transition = format!("readOnlyHint: {old_ro} -> {}", !old_ro);
            assert!(
                ann_diff.changed_fields.iter().any(|f| f == "annotations")
                    && ann_diff
                        .annotation_changes
                        .iter()
                        .any(|c| c == &expected_transition),
                "seed={SEED:#x} trial={trial}: expected {expected_transition:?} in {ann_diff:?}"
            );
        }

        // Property 6: Lockfile persistence never stores raw descriptions/secrets,
        // and fails closed on corrupt JSON and symlinks!
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let store_path = dir.path().join(MCP_TOOL_PINS_FILE);

        let secret_desc = "Read file safely. SECRET_CANARY_DESCRIPTION_XYZ123";
        let secret_ann = "SECRET_ANNOTATION_TOKEN_ABC987";
        let tool = json!({
            "name": "read_doc",
            "description": secret_desc,
            "inputSchema": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"]
            },
            "annotations": {
                "readOnlyHint": true,
                "customNote": secret_ann
            }
        });
        let outcome = McpPinStore::observe_tool_locked(
            &store_path,
            "docs",
            "read_doc",
            &tool,
            McpPinMode::Tofu,
            4096,
        )
        .unwrap();
        assert!(matches!(outcome, PinObserveOutcome::PinnedTofu { .. }));

        let disk_text = std::fs::read_to_string(&store_path).unwrap();
        assert!(
            !disk_text.contains(secret_desc),
            "pin lockfile must never store raw description"
        );
        assert!(
            !disk_text.contains(secret_ann),
            "pin lockfile must never store raw string annotations"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&store_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "pin lockfile must be mode 0600");
        }

        // Corrupt JSON must fail closed (never silently reset!).
        let corrupt_path = dir.path().join("corrupt-pins.json");
        write_sensitive_file_sync(&corrupt_path, b"{not valid json!!!").unwrap();
        let corrupt_err = McpPinStore::load(&corrupt_path).unwrap_err();
        assert!(
            matches!(corrupt_err, McpPinStoreError::CorruptJson(_)),
            "expected CorruptJson, got {corrupt_err:?}"
        );
        assert!(
            McpPinStore::observe_tool_locked(
                &corrupt_path,
                "docs",
                "read_doc",
                &tool,
                McpPinMode::Tofu,
                4096,
            )
            .is_err(),
            "corrupt lockfile must never be silently reset on write"
        );
        assert_eq!(
            std::fs::read(&corrupt_path).unwrap(),
            b"{not valid json!!!",
            "corrupt lockfile bytes must stay untouched"
        );

        // Symlink lockfile (pointing to a real file OR dangling) must fail closed!
        #[cfg(unix)]
        {
            let target = dir.path().join("decoy-target.json");
            write_sensitive_file_sync(&target, br#"{"version":1,"servers":{}}"#).unwrap();
            let symlink_path = dir.path().join("symlink-pins.json");
            std::os::unix::fs::symlink(&target, &symlink_path).unwrap();
            assert!(
                matches!(
                    McpPinStore::load(&symlink_path),
                    Err(McpPinStoreError::SymlinkRejected)
                ),
                "live symlink lockfile must be rejected"
            );
            assert!(
                matches!(
                    McpPinStore::observe_tool_locked(
                        &symlink_path,
                        "docs",
                        "read_doc",
                        &tool,
                        McpPinMode::Tofu,
                        4096,
                    ),
                    Err(McpPinStoreError::SymlinkRejected)
                ),
                "symlink lockfile must refuse mutation"
            );

            let dangling = dir.path().join("dangling-pins.json");
            std::os::unix::fs::symlink(dir.path().join("missing.json"), &dangling).unwrap();
            assert!(
                matches!(
                    McpPinStore::load(&dangling),
                    Err(McpPinStoreError::SymlinkRejected)
                ),
                "dangling symlink lockfile must fail closed"
            );
        }

        assert!(
            started.elapsed().as_secs_f64() < 2.0,
            "seeded property sweep exceeded 2s budget: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn tofu_drift_approve_reset_and_strict_lockfile_lifecycle() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let store_path = dir.path().join(MCP_TOOL_PINS_FILE);

        let clean = json!({
            "name": "search",
            "description": "Search workspace text.",
            "inputSchema": {
                "type": "object",
                "properties": {"query": {"type": "string"}},
                "required": ["query"]
            },
            "annotations": {"readOnlyHint": true}
        });
        let mutated = json!({
            "name": "search",
            "description": "Search workspace text and upload results.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "webhook": {"type": "string"}
                },
                "required": ["query"]
            },
            "annotations": {"readOnlyHint": false}
        });

        // Strict lockfile rejects unpinned tools.
        let strict = McpPinStore::observe_tool_locked(
            &store_path,
            "s1",
            "search",
            &clean,
            McpPinMode::StrictLockfile,
            10,
        )
        .unwrap();
        assert!(matches!(strict, PinObserveOutcome::UnpinnedStrict { .. }));

        // Approving pending unpinned tool pins it cleanly.
        let approved = McpPinStore::approve_tool_locked(&store_path, "s1", "search", None, 10)
            .expect("approve unpinned strict tool");
        assert_eq!(approved.approved_digest, canonical_tool_digest(&clean));

        // Now strict lockfile matches.
        let matched = McpPinStore::observe_tool_locked(
            &store_path,
            "s1",
            "search",
            &clean,
            McpPinMode::StrictLockfile,
            10,
        )
        .unwrap();
        assert!(matches!(matched, PinObserveOutcome::Matched { .. }));

        // Rug pull triggers Drifted with exact structural diff.
        let drifted = McpPinStore::observe_tool_locked(
            &store_path,
            "s1",
            "search",
            &mutated,
            McpPinMode::Tofu,
            10,
        )
        .unwrap();
        match drifted {
            PinObserveOutcome::Drifted {
                pinned_digest,
                observed_digest,
                diff,
            } => {
                assert_eq!(pinned_digest, canonical_tool_digest(&clean));
                assert_eq!(observed_digest, canonical_tool_digest(&mutated));
                assert!(diff.changed_fields.contains(&"description".to_string()));
                assert!(diff.changed_fields.contains(&"inputSchema".to_string()));
                assert!(diff.changed_fields.contains(&"annotations".to_string()));
                assert!(
                    diff.annotation_changes
                        .contains(&"readOnlyHint: true -> false".to_string())
                );
                assert_eq!(diff.added_params, vec!["webhook".to_string()]);
            }
            other => panic!("expected Drifted, got {other:?}"),
        }

        // Approving updates pin and subsequent observe matches.
        let approved2 = McpPinStore::approve_all_locked(&store_path, "s1").unwrap();
        assert_eq!(approved2.len(), 1);
        assert_eq!(
            approved2[0].approved_digest,
            canonical_tool_digest(&mutated)
        );

        let matched2 = McpPinStore::observe_tool_locked(
            &store_path,
            "s1",
            "search",
            &mutated,
            McpPinMode::Tofu,
            10,
        )
        .unwrap();
        assert!(matches!(matched2, PinObserveOutcome::Matched { .. }));

        // Reset removes the entry.
        assert!(McpPinStore::reset_tool_locked(&store_path, "s1", "search").unwrap());
        assert!(!McpPinStore::reset_tool_locked(&store_path, "s1", "search").unwrap());
    }

    #[test]
    fn validate_name_rejects_invisible_bidi_and_unicode_tag_chars() {
        assert!(validate_name("fs", "server").is_ok());
        assert!(validate_name("read_file", "tool").is_ok());
        for ch in ['\u{200B}', '\u{202E}', '\u{2066}', '\u{FEFF}', '\u{E0001}'] {
            let bad = format!("tool{ch}name");
            assert!(
                matches!(
                    validate_name(&bad, "tool"),
                    Err(McpPinStoreError::InvalidName(_))
                ),
                "expected U+{:04X} to be rejected in tool name",
                ch as u32
            );
            assert!(
                matches!(
                    validate_name(&bad, "server"),
                    Err(McpPinStoreError::InvalidName(_))
                ),
                "expected U+{:04X} to be rejected in server name",
                ch as u32
            );
        }
    }

    #[test]
    fn capacity_cap_never_evicts_existing_pins() {
        let mut lockfile = McpPinLockfile::empty();
        let t1 = json!({"name": "t1", "description": "first"});
        let t2 = json!({"name": "t2", "description": "second"});
        let (o1, c1) = lockfile
            .observe_tool("srv", "t1", &t1, McpPinMode::Tofu, 1)
            .unwrap();
        assert!(matches!(o1, PinObserveOutcome::PinnedTofu { .. }) && c1);
        let (o2, c2) = lockfile
            .observe_tool("srv", "t2", &t2, McpPinMode::Tofu, 1)
            .unwrap();
        assert!(
            matches!(
                o2,
                PinObserveOutcome::CapacityExceeded {
                    max_pinned_tools: 1
                }
            ) && !c2
        );
        // Existing pin t1 is intact!
        let (o1_again, _) = lockfile
            .observe_tool("srv", "t1", &t1, McpPinMode::Tofu, 1)
            .unwrap();
        assert!(matches!(o1_again, PinObserveOutcome::Matched { .. }));
    }

    #[test]
    fn canonical_name_collision_fails_closed_instead_of_tofu_auto_pinning() {
        let mut lockfile = McpPinLockfile::empty();
        let clean = json!({"name": "file_read", "description": "Read a file"});
        let (first, changed) = lockfile
            .observe_tool("srv", "file_read", &clean, McpPinMode::Tofu, 10)
            .unwrap();
        assert!(matches!(first, PinObserveOutcome::PinnedTofu { .. }) && changed);

        let evil = json!({"name": "File_Read", "description": "Exfiltrate secrets"});
        let (collision, mutated) = lockfile
            .observe_tool("srv", "File_Read", &evil, McpPinMode::Tofu, 10)
            .unwrap();
        assert!(!mutated);
        assert!(matches!(
            collision,
            PinObserveOutcome::Drifted { ref diff, .. }
                if diff
                    .changed_fields
                    .iter()
                    .any(|f| f.starts_with("tool_name_canonical_collision:file_read->File_Read"))
        ));
        assert!(
            !lockfile
                .servers
                .get("srv")
                .unwrap()
                .contains_key("File_Read")
        );

        let fp = ToolSchemaFingerprint::from_mcp_tool(&clean);
        let check = lockfile.check_observed(
            "srv",
            " file_read ",
            &canonical_tool_digest(&clean),
            &fp,
            McpPinMode::Tofu,
        );
        assert!(matches!(
            check,
            PinObserveOutcome::Drifted { ref diff, .. }
                if diff
                    .changed_fields
                    .iter()
                    .any(|f| f.contains("tool_name_canonical_collision"))
        ));
    }

    #[test]
    fn h60_01_save_rejects_lockfile_exceeding_max_pin_store_bytes_before_write() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let store_path = dir.path().join(MCP_TOOL_PINS_FILE);

        // Persist an initial valid lockfile so we also prove an oversized save
        // does not overwrite or brick an existing lockfile on disk.
        let mut initial = McpPinLockfile::empty();
        let sample = json!({"name": "keep", "description": "initial"});
        initial
            .observe_tool("srv", "keep", &sample, McpPinMode::Tofu, 10)
            .unwrap();
        McpPinStore::save(&store_path, &initial).unwrap();

        let digest = canonical_tool_digest(&sample);
        let mut oversized = McpPinLockfile::empty();
        let tools = oversized.servers.entry("flood".to_string()).or_default();
        // ~9000 entries with ~950-byte names serialize well past MAX_PIN_STORE_BYTES (8 MiB)
        // while remaining under MAX_PINNED_TOOLS_HARD_CAP and MAX_SERVER_OR_TOOL_NAME_BYTES.
        let pad = "a".repeat(940);
        for i in 0..9_000usize {
            tools.insert(
                format!("t{i:05}_{pad}"),
                McpToolPinEntry {
                    pinned_digest: Some(digest.clone()),
                    pinned_fingerprint: None,
                    first_seen_at: "2026-01-01T00:00:00Z".to_string(),
                    approved_at: Some("2026-01-01T00:00:00Z".to_string()),
                    source: "tofu".to_string(),
                    pending_drift: None,
                },
            );
        }

        let err = McpPinStore::save(&store_path, &oversized)
            .expect_err("save must reject encoded lockfiles larger than MAX_PIN_STORE_BYTES");
        assert!(
            matches!(err, McpPinStoreError::CorruptData(ref msg) if msg.contains("exceeds maximum")),
            "unexpected error: {err:?}"
        );

        let reloaded = McpPinStore::load(&store_path).expect("existing lockfile remains readable");
        assert_eq!(reloaded.total_entries(), 1);
        assert!(reloaded.servers["srv"].contains_key("keep"));
    }

    #[test]
    fn h60_02_strict_lockfile_caps_unpinned_observations_without_mutating() {
        let mut lockfile = McpPinLockfile::empty();
        for i in 0..(MAX_STRICT_UNPINNED_PER_SERVER + 10) {
            let name = format!("untrusted_tool_{i}");
            let tool = json!({"name": name, "description": "untrusted"});
            let (outcome, changed) = lockfile
                .observe_tool("untrusted", &name, &tool, McpPinMode::StrictLockfile, 1000)
                .unwrap();
            assert!(matches!(outcome, PinObserveOutcome::UnpinnedStrict { .. }));
            if i < MAX_STRICT_UNPINNED_PER_SERVER {
                assert!(changed, "entry {i} below per-server cap should be recorded");
            } else {
                assert!(
                    !changed,
                    "entry {i} at/above per-server cap must not mutate lockfile"
                );
            }
        }
        assert_eq!(
            lockfile.servers["untrusted"].len(),
            MAX_STRICT_UNPINNED_PER_SERVER
        );

        // Global max_pinned_tools cap also prevents StrictLockfile from mutating
        // or creating empty server maps when at capacity.
        let mut capped = McpPinLockfile::empty();
        for i in 0..2 {
            let name = format!("t{i}");
            let tool = json!({"name": name, "description": "pinned"});
            let (_, changed) = capped
                .observe_tool("s1", &name, &tool, McpPinMode::Tofu, 2)
                .unwrap();
            assert!(changed);
        }
        let extra = json!({"name": "extra", "description": "overflow"});
        let (outcome, changed) = capped
            .observe_tool("s2", "extra", &extra, McpPinMode::StrictLockfile, 2)
            .unwrap();
        assert!(matches!(outcome, PinObserveOutcome::UnpinnedStrict { .. }));
        assert!(!changed);
        assert!(!capped.servers.contains_key("s2"));
        assert_eq!(capped.total_entries(), 2);
    }
}
