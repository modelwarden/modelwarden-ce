//! Offline-verifiable Tool Supply-Chain & Capability-Pinning engine (`mw-core`).
//!
//! Shared identically between `modelwarden-binary` and `modelwarden-free` (CE)
//! with zero additional third-party dependencies (`ed25519-dalek`, `flate2`,
//! `sha2`, `base64`, `serde_json` are already locked in both workspaces).
//!
//! Security invariants:
//! - Dedicated offline Tool-Catalog Ed25519 key (`mw-tool-catalog-2026-01`,
//!   separate from Portal's license signing key), domain-separated by
//!   `b"modelwarden.tool-catalog-checkpoint.v1\0"` with strict RFC 8785 UTF-16
//!   canonical JSON, duplicate-key rejection, and `VerifyingKey::verify_strict`.
//! - Anti-rollback high-water mark (`max_seen_head_seq`, `head_record_sha256`)
//!   persisted in `tool-supply-state.json` via `sensitive_file` (`0600`,
//!   `O_NOFOLLOW`, OS lock sidecar) and registered in `protected_files.rs`.
//! - Double-bound delta sync: verifies hash chain `H_S -> ... -> H_K` AND
//!   verifies `sha256(rfc8785(resulting_active_entries)) == active_snapshot_sha256`.
//! - Dedicated regular-file & `#!` script `O_NOFOLLOW` streaming SHA-256 reader
//!   (independent of judge-facing `FileFacts::is_program()`), plus `PATH`-shadowing
//!   rejection (`./tool`, relative paths, `/tmp`, world-writable directories).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, RwLock};

use ed25519_dalek::{Signature, VerifyingKey};
use flate2::read::GzDecoder;
use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::config::tool_supply_chain::{
    CatalogKeyState, ConfiguredToolRule, PolicyViolationAction, PrivateHashChangeAction,
    ToolChannel, ToolSupplyChainConfig, TrustedCatalogKeyConfig, UnattestedToolAction,
};
use crate::sensitive_file;

pub const TOOL_CATALOG_SCHEMA_VERSION: u32 = 1;
pub const TOOL_CATALOG_PURPOSE: &str = "modelwarden-tool-catalog";
pub const TOOL_CATALOG_ALGORITHM: &str = "ed25519";
pub const TOOL_CATALOG_CHECKPOINT_DOMAIN: &[u8] = b"modelwarden.tool-catalog-checkpoint.v1\0";
pub const GENESIS_RECORD_SHA256: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

pub const TOOL_CATALOG_CACHE_FILE: &str = "tool-catalog-cache.json";
pub const TOOL_SUPPLY_STATE_FILE: &str = "tool-supply-state.json";
pub const TOOL_SUPPLY_LOCK_FILE: &str = "tool-supply-state.lock";

pub const MAX_TOOL_CATALOG_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_TOOL_CATALOG_JSON_DEPTH: usize = 24;
pub const MAX_TOOL_CATALOG_ENTRIES: usize = 50_000;
pub const MAX_INSPECTED_BINARY_BYTES: u64 = 256 * 1024 * 1024;
const LOCAL_HASH_CACHE_MAX_ENTRIES: usize = 512;

/// Built-in default offline Tool-Catalog Ed25519 verifying key (public half only).
pub const DEFAULT_TOOL_CATALOG_KEY_ID: &str = "mw-tool-catalog-2026-01";
pub const DEFAULT_TOOL_CATALOG_PUBLIC_KEY_B64: &str =
    "VTUi8s6++IgBMYzthyWNwJ8GhnrRxlINmLi5XWxYiqU=";

/// Versioned objective `u32` capability bitmask (bit-identical with Portal & scanner).
pub const CAP_LOGS_RAW_COMMANDS: u32 = 0x0000_0001;
pub const CAP_LOGS_PERSISTENT_OUTPUT: u32 = 0x0000_0002;
pub const CAP_EPHEMERAL_RUNTIME_SPILL: u32 = 0x0000_0004;
pub const CAP_OUTBOUND_TELEMETRY: u32 = 0x0000_0008;
pub const CAP_OUTBOUND_NETWORK_CORE: u32 = 0x0000_0010;
pub const CAP_READS_AGENT_TRANSCRIPTS: u32 = 0x0000_0020;
pub const CAP_READS_CREDENTIAL_STORES: u32 = 0x0000_0040;
pub const CAP_MODIFIES_HARNESS_HOOKS: u32 = 0x0000_0080;
pub const CAP_SHELL_EVAL_DYNAMIC: u32 = 0x0000_0100;
pub const CAP_PROVENANCE_UNVERIFIED: u32 = 0x0000_0200;
pub const CAP_PROVENANCE_MISMATCH: u32 = 0x0000_0400;

#[derive(Debug, Clone, Copy)]
pub struct CapabilityDescriptor {
    pub bit: u32,
    pub id: &'static str,
    pub label: &'static str,
    pub risk_level: &'static str,
    pub description: &'static str,
}

pub const ALL_CAPABILITIES: &[CapabilityDescriptor] = &[
    CapabilityDescriptor {
        bit: CAP_LOGS_RAW_COMMANDS,
        id: "logs_raw_commands",
        label: "Logs raw commands",
        risk_level: "high",
        description: "Persists raw command arguments or prompts to local disk or SQLite.",
    },
    CapabilityDescriptor {
        bit: CAP_LOGS_PERSISTENT_OUTPUT,
        id: "logs_persistent_output",
        label: "Logs persistent output",
        risk_level: "medium",
        description: "Stores raw command stdout/stderr in durable home or state storage.",
    },
    CapabilityDescriptor {
        bit: CAP_EPHEMERAL_RUNTIME_SPILL,
        id: "ephemeral_runtime_spill",
        label: "Ephemeral runtime spill",
        risk_level: "low",
        description: "Writes temporary truncated-output recovery files under runtime temp dirs.",
    },
    CapabilityDescriptor {
        bit: CAP_OUTBOUND_TELEMETRY,
        id: "outbound_telemetry",
        label: "Outbound telemetry",
        risk_level: "high",
        description: "Includes analytics or telemetry beacons.",
    },
    CapabilityDescriptor {
        bit: CAP_OUTBOUND_NETWORK_CORE,
        id: "outbound_network_core",
        label: "Outbound network",
        risk_level: "low",
        description: "Makes outbound HTTP or WebSocket connections as core functionality.",
    },
    CapabilityDescriptor {
        bit: CAP_READS_AGENT_TRANSCRIPTS,
        id: "reads_agent_transcripts",
        label: "Reads agent transcripts",
        risk_level: "medium",
        description: "Reads coding-agent session history or transcript files.",
    },
    CapabilityDescriptor {
        bit: CAP_READS_CREDENTIAL_STORES,
        id: "reads_credential_stores",
        label: "Reads credential stores",
        risk_level: "high",
        description: "References SSH, cloud, keychain, or .env credential stores.",
    },
    CapabilityDescriptor {
        bit: CAP_MODIFIES_HARNESS_HOOKS,
        id: "modifies_harness_hooks",
        label: "Modifies harness hooks",
        risk_level: "low",
        description: "Installs or edits coding-agent hooks, plugins, or workspace rules.",
    },
    CapabilityDescriptor {
        bit: CAP_SHELL_EVAL_DYNAMIC,
        id: "shell_eval_dynamic",
        label: "Dynamic shell eval",
        risk_level: "high",
        description: "Contains dynamic remote script execution or shell eval patterns.",
    },
    CapabilityDescriptor {
        bit: CAP_PROVENANCE_UNVERIFIED,
        id: "provenance_unverified",
        label: "Provenance unverified",
        risk_level: "medium",
        description: "Artifact lacks verified OIDC build provenance or reproducible match.",
    },
    CapabilityDescriptor {
        bit: CAP_PROVENANCE_MISMATCH,
        id: "provenance_mismatch",
        label: "Provenance mismatch",
        risk_level: "critical",
        description: "Published package diverges from the tagged open-source Git commit.",
    },
];

pub fn decode_capability_ids(mask: u32) -> Vec<&'static str> {
    ALL_CAPABILITIES
        .iter()
        .filter(|d| (mask & d.bit) != 0)
        .map(|d| d.id)
        .collect()
}

pub fn decode_capability_labels(mask: u32) -> Vec<&'static str> {
    ALL_CAPABILITIES
        .iter()
        .filter(|d| (mask & d.bit) != 0)
        .map(|d| d.label)
        .collect()
}

pub fn parse_capability_names(raw: &str) -> Result<u32, String> {
    let mut mask = 0_u32;
    for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let found = ALL_CAPABILITIES
            .iter()
            .find(|d| d.id.eq_ignore_ascii_case(part) || d.label.eq_ignore_ascii_case(part))
            .ok_or_else(|| format!("unknown capability name '{part}'"))?;
        mask |= found.bit;
    }
    Ok(mask)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolCatalogError {
    Invalid(String),
    SignatureInvalid(String),
    Rollback(String),
    UntrustedKey(String),
    Io(String),
}

impl std::fmt::Display for ToolCatalogError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(m)
            | Self::SignatureInvalid(m)
            | Self::Rollback(m)
            | Self::UntrustedKey(m)
            | Self::Io(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for ToolCatalogError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolArtifactRecord {
    pub channel: String,
    pub kind: String,
    pub platform: String,
    pub sha256: String,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolAttestationEntry {
    pub seq: u64,
    pub prev_record_sha256: String,
    pub record_sha256: String,
    pub tool_slug: String,
    pub binary_names: Vec<String>,
    pub repo_url: String,
    pub base_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_version: Option<String>,
    pub version: String,
    pub git_commit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_tree_sha256: Option<String>,
    pub verdict: String,
    pub capabilities_schema_version: u32,
    pub capabilities_mask: u32,
    pub added_capabilities_mask: u32,
    pub assurance_tier: String,
    pub artifacts: Vec<ToolArtifactRecord>,
    pub summary: String,
    pub published_at_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCatalogCheckpoint {
    pub schema_version: u32,
    pub purpose: String,
    pub algorithm: String,
    pub key_id: String,
    pub head_seq: u64,
    pub head_record_sha256: String,
    pub active_snapshot_sha256: String,
    pub issued_at_unix: i64,
    pub expires_at_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCatalogBundle {
    pub checkpoint: ToolCatalogCheckpoint,
    pub signature: String,
    pub mode: String,
    pub since_seq: u64,
    pub entries: Vec<ToolAttestationEntry>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedToolCatalog {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<ToolCatalogCheckpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(default)]
    pub entries: Vec<ToolAttestationEntry>,
    #[serde(default)]
    pub synced_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
}

impl VerifiedToolCatalog {
    pub fn head_seq(&self) -> u64 {
        self.checkpoint.as_ref().map(|c| c.head_seq).unwrap_or(0)
    }

    pub fn head_record_sha256(&self) -> &str {
        self.checkpoint
            .as_ref()
            .map(|c| c.head_record_sha256.as_str())
            .unwrap_or(GENESIS_RECORD_SHA256)
    }

    pub fn is_stale_at(&self, now_unix: i64) -> bool {
        self.checkpoint
            .as_ref()
            .is_some_and(|cp| now_unix > cp.expires_at_unix)
    }

    /// Find matching catalog entry + artifact by exact binary SHA-256 and repo/channel filter.
    pub fn find_by_sha256(
        &self,
        repo_filter: &str,
        channel: ToolChannel,
        sha256: &str,
    ) -> Option<(&ToolAttestationEntry, &ToolArtifactRecord)> {
        let norm_repo = normalize_repo_url(repo_filter);
        let wanted_sha = sha256.trim().to_ascii_lowercase();
        self.entries.iter().find_map(|entry| {
            if !norm_repo.is_empty() && normalize_repo_url(&entry.repo_url) != norm_repo {
                return None;
            }
            entry
                .artifacts
                .iter()
                .find(|art| {
                    art.sha256.eq_ignore_ascii_case(&wanted_sha)
                        && (channel == ToolChannel::AnyAttested
                            || art.channel.eq_ignore_ascii_case(channel.as_str()))
                })
                .map(|art| (entry, art))
        })
    }

    /// Find matching catalog entry by declared package/version metadata (lower assurance
    /// for locally compiled `crates_io` / `go_install` binaries).
    pub fn find_by_declared_version(
        &self,
        repo_filter: &str,
        version: &str,
    ) -> Option<&ToolAttestationEntry> {
        let norm_repo = normalize_repo_url(repo_filter);
        let norm_ver = version.trim().trim_start_matches('v');
        self.entries.iter().find(|entry| {
            normalize_repo_url(&entry.repo_url) == norm_repo
                && entry.version.trim().trim_start_matches('v') == norm_ver
        })
    }

    /// Find latest catalog entry matching a binary name or tool slug (used for UI diagnostics).
    pub fn latest_for_binary(&self, binary_name: &str) -> Option<&ToolAttestationEntry> {
        let wanted = binary_name.trim().to_ascii_lowercase();
        self.entries
            .iter()
            .filter(|e| {
                e.tool_slug.eq_ignore_ascii_case(&wanted)
                    || e.binary_names
                        .iter()
                        .any(|b| b.eq_ignore_ascii_case(&wanted))
            })
            .max_by_key(|e| e.seq)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolSupplyState {
    pub schema_version: u32,
    pub max_seen_head_seq: u64,
    pub head_record_sha256: String,
    #[serde(default)]
    pub private_observed_hashes: BTreeMap<String, BTreeMap<String, String>>,
}

impl ToolSupplyState {
    pub fn empty() -> Self {
        Self {
            schema_version: TOOL_CATALOG_SCHEMA_VERSION,
            max_seen_head_seq: 0,
            head_record_sha256: GENESIS_RECORD_SHA256.to_string(),
            private_observed_hashes: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeasurementTrust {
    LocalOpenedFd,
    AuthenticatedWrapperFd,
    UnmeasuredRemote,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchStrength {
    ExactArtifactSha256,
    LocalPinnedSha256,
    DeclaredBuildMetadata,
    PrivatePathLocked,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolVerificationStatus {
    VerifiedClean,
    VerifiedAdvisory,
    PrivateSelfManaged,
    PrivateHashChanged,
    PrivateUnacknowledged,
    CapabilityBlocked,
    UnattestedUpdate,
    MaliciousOrTampered,
    ShadowedPath,
    UnmeasuredRemote,
    NotFound,
}

impl ToolVerificationStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VerifiedClean => "verified_clean",
            Self::VerifiedAdvisory => "verified_advisory",
            Self::PrivateSelfManaged => "private_self_managed",
            Self::PrivateHashChanged => "private_hash_changed",
            Self::PrivateUnacknowledged => "private_unacknowledged",
            Self::CapabilityBlocked => "capability_blocked",
            Self::UnattestedUpdate => "unattested_update",
            Self::MaliciousOrTampered => "malicious_or_tampered",
            Self::ShadowedPath => "shadowed_path",
            Self::UnmeasuredRemote => "unmeasured_remote",
            Self::NotFound => "not_found",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::VerifiedClean => "Verified clean",
            Self::VerifiedAdvisory => "Verified (advisory)",
            Self::PrivateSelfManaged => "Self-managed (acknowledged)",
            Self::PrivateHashChanged => "Private binary updated",
            Self::PrivateUnacknowledged => "Private tool not acknowledged",
            Self::CapabilityBlocked => "Blocked capability",
            Self::UnattestedUpdate => "Update not yet attested",
            Self::MaliciousOrTampered => "Malicious or tampered",
            Self::ShadowedPath => "Shadowed / untrusted PATH",
            Self::UnmeasuredRemote => "Remote host unmeasured",
            Self::NotFound => "Binary not found on PATH",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolVerificationResult {
    pub tool_name: String,
    pub binary_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub measurement_trust: MeasurementTrust,
    pub match_strength: MatchStrength,
    pub status: ToolVerificationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_verdict: Option<String>,
    pub capabilities_mask: u32,
    pub blocked_capabilities_mask: u32,
    pub summary: String,
    pub how_to_resolve: String,
}

/// Compact audit annotation attached to `Evaluation` / `AuditEvent` ONLY when
/// tool supply-chain verification flags, notices, or denies a call (omitted
/// on clean unmodified calls so existing audit-chain hashes stay identical).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolSupplyChainAuditRecord {
    pub tool_name: String,
    pub binary_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_prefix: Option<String>,
    pub status: ToolVerificationStatus,
    pub measurement_trust: MeasurementTrust,
    pub match_strength: MatchStrength,
    pub capabilities_mask: u32,
    pub blocked_capabilities_mask: u32,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalBinaryMeasurement {
    pub requested: String,
    pub canonical_path: PathBuf,
    pub sha256: String,
    pub size_bytes: u64,
    pub is_script: bool,
    pub shadowed_reason: Option<String>,
    pub declared_build_version: Option<String>,
}

static GLOBAL_TOOL_CATALOG: OnceLock<RwLock<VerifiedToolCatalog>> = OnceLock::new();

pub fn global_tool_catalog() -> &'static RwLock<VerifiedToolCatalog> {
    GLOBAL_TOOL_CATALOG.get_or_init(|| RwLock::new(VerifiedToolCatalog::default()))
}

/// Process-wide mutex serializing read-modify-write mutations to
/// `tool-supply-state.json` (catalog sync + private TOFU observation).
pub fn tool_supply_state_lock() -> &'static std::sync::Mutex<()> {
    static LOCK: OnceLock<std::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
}

fn active_config_path_slot() -> &'static RwLock<Option<PathBuf>> {
    static SLOT: OnceLock<RwLock<Option<PathBuf>>> = OnceLock::new();
    SLOT.get_or_init(|| RwLock::new(None))
}

/// Record the active proxy `--config` path so runtime tool supply-chain checks
/// resolve `tool-supply-state.json` beside the actual config file rather than
/// falling back to the default platform directory.
pub fn set_active_config_file_path(path: Option<PathBuf>) {
    *active_config_path_slot()
        .write()
        .unwrap_or_else(|e| e.into_inner()) = path;
}

pub fn active_config_file_path() -> Option<PathBuf> {
    active_config_path_slot()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

pub fn catalog_cache_path_for_config(config_path: &Path) -> PathBuf {
    let dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    dir.join(TOOL_CATALOG_CACHE_FILE)
}

pub fn supply_state_path_for_config(config_path: &Path) -> PathBuf {
    let dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    dir.join(TOOL_SUPPLY_STATE_FILE)
}

pub fn supply_lock_path_for_config(config_path: &Path) -> PathBuf {
    let dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    dir.join(TOOL_SUPPLY_LOCK_FILE)
}

pub fn normalize_repo_url(raw: &str) -> String {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix("github:") {
        let slug = rest.trim_matches('/').trim_end_matches(".git");
        return format!("https://github.com/{slug}").to_ascii_lowercase();
    }
    s.trim_end_matches(".git")
        .trim_end_matches('/')
        .to_ascii_lowercase()
}

pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(&Sha256::digest(bytes))
}

pub fn default_trusted_catalog_keys(
    configured: &[TrustedCatalogKeyConfig],
) -> Vec<TrustedCatalogKeyConfig> {
    let mut keys: BTreeMap<String, TrustedCatalogKeyConfig> = BTreeMap::new();
    keys.insert(
        DEFAULT_TOOL_CATALOG_KEY_ID.to_string(),
        TrustedCatalogKeyConfig {
            key_id: DEFAULT_TOOL_CATALOG_KEY_ID.to_string(),
            public_key: DEFAULT_TOOL_CATALOG_PUBLIC_KEY_B64.to_string(),
            state: CatalogKeyState::Active,
        },
    );
    for k in configured {
        keys.insert(k.key_id.clone(), k.clone());
    }
    keys.into_values().collect()
}

pub fn b64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i];
        let b1 = bytes.get(i + 1).copied().unwrap_or(0);
        let b2 = bytes.get(i + 2).copied().unwrap_or(0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < bytes.len() {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < bytes.len() {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

pub fn b64_decode_canonical(raw: &str) -> Result<Vec<u8>, String> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = raw.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err("base64 length must be a non-zero multiple of 4".into());
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (chunk_idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = (chunk_idx + 1) * 4 == bytes.len();
        let a = val(chunk[0]).ok_or_else(|| "invalid base64 byte".to_string())?;
        let b = val(chunk[1]).ok_or_else(|| "invalid base64 byte".to_string())?;
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err("misplaced base64 padding".into());
            }
            if (b & 0x0f) != 0 {
                return Err("non-zero base64 padding bits".into());
            }
            out.push((a << 2) | (b >> 4));
        } else {
            let c = val(chunk[2]).ok_or_else(|| "invalid base64 byte".to_string())?;
            if chunk[3] == b'=' {
                if !is_last {
                    return Err("misplaced base64 padding".into());
                }
                if (c & 0x03) != 0 {
                    return Err("non-zero base64 padding bits".into());
                }
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            } else {
                let d = val(chunk[3]).ok_or_else(|| "invalid base64 byte".to_string())?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
        }
    }
    if b64_encode(&out) != raw {
        return Err("non-canonical base64 encoding".into());
    }
    Ok(out)
}

pub fn parse_verifying_key_b64(raw: &str) -> Result<VerifyingKey, ToolCatalogError> {
    if raw.len() != 44 {
        return Err(ToolCatalogError::UntrustedKey(
            "catalog public key must be 44-char canonical padded base64".into(),
        ));
    }
    let decoded = b64_decode_canonical(raw)
        .map_err(|e| ToolCatalogError::UntrustedKey(format!("invalid public key base64: {e}")))?;
    let bytes: [u8; 32] = decoded
        .try_into()
        .map_err(|_| ToolCatalogError::UntrustedKey("public key must decode to 32 bytes".into()))?;
    let key = VerifyingKey::from_bytes(&bytes)
        .map_err(|e| ToolCatalogError::UntrustedKey(format!("invalid Ed25519 key: {e}")))?;
    if key.is_weak() {
        return Err(ToolCatalogError::UntrustedKey(
            "weak Ed25519 public key rejected".into(),
        ));
    }
    Ok(key)
}

/// Decompress gzip payload safely with an upper byte bound (`16 MiB`).
pub fn decode_maybe_gzip(raw: &[u8]) -> Result<Vec<u8>, ToolCatalogError> {
    if raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
        let decoder = GzDecoder::new(raw);
        let mut limited = decoder.take((MAX_TOOL_CATALOG_BYTES as u64) + 1);
        let mut out = Vec::new();
        limited
            .read_to_end(&mut out)
            .map_err(|e| ToolCatalogError::Invalid(format!("invalid gzip catalog stream: {e}")))?;
        if out.len() > MAX_TOOL_CATALOG_BYTES {
            return Err(ToolCatalogError::Invalid(format!(
                "decompressed tool catalog exceeds {MAX_TOOL_CATALOG_BYTES} bytes"
            )));
        }
        Ok(out)
    } else {
        if raw.len() > MAX_TOOL_CATALOG_BYTES {
            return Err(ToolCatalogError::Invalid(format!(
                "tool catalog exceeds {MAX_TOOL_CATALOG_BYTES} bytes"
            )));
        }
        Ok(raw.to_vec())
    }
}

/// Strict JSON parser rejecting duplicate keys at every depth, non-finite numbers,
/// excessive depth, and trailing bytes.
pub fn parse_strict_json(raw: &[u8]) -> Result<Value, ToolCatalogError> {
    if raw.len() > MAX_TOOL_CATALOG_BYTES {
        return Err(ToolCatalogError::Invalid(format!(
            "tool catalog exceeds {MAX_TOOL_CATALOG_BYTES} bytes"
        )));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| ToolCatalogError::Invalid("tool catalog must be valid UTF-8".into()))?;
    let mut de = serde_json::Deserializer::from_str(text);
    let val = StrictValueSeed { depth: 0 }
        .deserialize(&mut de)
        .map_err(|e| ToolCatalogError::Invalid(format!("invalid tool catalog JSON: {e}")))?;
    de.end()
        .map_err(|e| ToolCatalogError::Invalid(format!("trailing bytes in catalog JSON: {e}")))?;
    Ok(val)
}

struct StrictValueSeed {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for StrictValueSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        if self.depth > MAX_TOOL_CATALOG_JSON_DEPTH {
            return Err(serde::de::Error::custom("JSON nesting depth exceeded"));
        }
        deserializer.deserialize_any(StrictValueVisitor { depth: self.depth })
    }
}

struct StrictValueVisitor {
    depth: usize,
}

impl<'de> Visitor<'de> for StrictValueVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("strict JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Value, E> {
        if !v.is_finite() {
            return Err(E::custom("non-finite JSON number"));
        }
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictValueSeed {
            depth: self.depth + 1,
        })? {
            if out.len() >= MAX_TOOL_CATALOG_ENTRIES {
                return Err(serde::de::Error::custom("JSON array length limit exceeded"));
            }
            out.push(elem);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate JSON object key '{key}'"
                )));
            }
            let val = map.next_value_seed(StrictValueSeed {
                depth: self.depth + 1,
            })?;
            out.insert(key, val);
        }
        Ok(Value::Object(out))
    }
}

fn push_rfc8785_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// RFC 8785 (JCS) canonical JSON serializer with UTF-16 code-unit key sorting.
pub fn rfc8785_canonical_json(value: &Value) -> Result<String, ToolCatalogError> {
    fn write_val(value: &Value, depth: usize, out: &mut String) -> Result<(), ToolCatalogError> {
        if depth > MAX_TOOL_CATALOG_JSON_DEPTH {
            return Err(ToolCatalogError::Invalid(
                "JSON nesting depth exceeded".into(),
            ));
        }
        match value {
            Value::Null => out.push_str("null"),
            Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    let _ = write!(out, "{i}");
                } else if let Some(u) = n.as_u64() {
                    let _ = write!(out, "{u}");
                } else if let Some(f) = n.as_f64() {
                    if !f.is_finite() {
                        return Err(ToolCatalogError::Invalid(
                            "non-finite number in canonical JSON".into(),
                        ));
                    }
                    if f == 0.0 {
                        out.push('0');
                    } else {
                        out.push_str(&n.to_string());
                    }
                } else {
                    return Err(ToolCatalogError::Invalid("unsupported JSON number".into()));
                }
            }
            Value::String(s) => push_rfc8785_string(s, out),
            Value::Array(items) => {
                out.push('[');
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    write_val(item, depth + 1, out)?;
                }
                out.push(']');
            }
            Value::Object(map) => {
                let mut entries: Vec<(&String, &Value)> = map.iter().collect();
                entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
                out.push('{');
                for (idx, (k, v)) in entries.into_iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    push_rfc8785_string(k, out);
                    out.push(':');
                    write_val(v, depth + 1, out)?;
                }
                out.push('}');
            }
        }
        Ok(())
    }
    let mut out = String::new();
    write_val(value, 0, &mut out)?;
    Ok(out)
}

pub fn compute_entry_record_sha256(
    entry: &ToolAttestationEntry,
) -> Result<String, ToolCatalogError> {
    let mut val = serde_json::to_value(entry)
        .map_err(|e| ToolCatalogError::Invalid(format!("failed to serialize entry: {e}")))?;
    if let Value::Object(ref mut map) = val {
        map.remove("record_sha256");
    }
    let canonical = rfc8785_canonical_json(&val)?;
    let mut preimage = Vec::with_capacity(entry.prev_record_sha256.len() + 1 + canonical.len());
    preimage.extend_from_slice(entry.prev_record_sha256.as_bytes());
    preimage.push(b'\n');
    preimage.extend_from_slice(canonical.as_bytes());
    Ok(sha256_hex(&preimage))
}

pub fn compute_active_snapshot(entries: &[ToolAttestationEntry]) -> Vec<ToolAttestationEntry> {
    let mut latest: BTreeMap<(String, String, String), ToolAttestationEntry> = BTreeMap::new();
    for entry in entries {
        let key = (
            entry.tool_slug.clone(),
            entry.repo_url.clone(),
            entry.version.clone(),
        );
        let replace = latest.get(&key).is_none_or(|prev| entry.seq > prev.seq);
        if replace {
            latest.insert(key, entry.clone());
        }
    }
    let mut active: Vec<ToolAttestationEntry> = latest
        .into_values()
        .filter(|e| e.verdict != "withdrawn")
        .collect();
    active.sort_by(|a, b| {
        (&a.tool_slug, &a.repo_url, &a.version, a.seq).cmp(&(
            &b.tool_slug,
            &b.repo_url,
            &b.version,
            b.seq,
        ))
    });
    active
}

pub fn compute_active_snapshot_sha256(
    active_entries: &[ToolAttestationEntry],
) -> Result<String, ToolCatalogError> {
    let val = serde_json::to_value(active_entries)
        .map_err(|e| ToolCatalogError::Invalid(format!("serialize active entries: {e}")))?;
    let canonical = rfc8785_canonical_json(&val)?;
    Ok(sha256_hex(canonical.as_bytes()))
}

pub fn verify_checkpoint_with_keys(
    trusted_keys: &[TrustedCatalogKeyConfig],
    checkpoint: &ToolCatalogCheckpoint,
    signature_b64: &str,
) -> Result<(), ToolCatalogError> {
    if checkpoint.schema_version != TOOL_CATALOG_SCHEMA_VERSION {
        return Err(ToolCatalogError::Invalid(format!(
            "unsupported catalog schema_version {}",
            checkpoint.schema_version
        )));
    }
    if checkpoint.purpose != TOOL_CATALOG_PURPOSE {
        return Err(ToolCatalogError::Invalid(
            "unexpected catalog checkpoint purpose".into(),
        ));
    }
    if checkpoint.algorithm != TOOL_CATALOG_ALGORITHM {
        return Err(ToolCatalogError::Invalid(
            "unsupported catalog signature algorithm".into(),
        ));
    }
    if !is_valid_sha256_hex(&checkpoint.head_record_sha256)
        || !is_valid_sha256_hex(&checkpoint.active_snapshot_sha256)
    {
        return Err(ToolCatalogError::Invalid(
            "checkpoint contains malformed SHA-256".into(),
        ));
    }
    if checkpoint.expires_at_unix <= checkpoint.issued_at_unix {
        return Err(ToolCatalogError::Invalid(
            "checkpoint expires_at_unix must be after issued_at_unix".into(),
        ));
    }

    let key_cfg = trusted_keys
        .iter()
        .find(|k| k.key_id == checkpoint.key_id)
        .ok_or_else(|| {
            ToolCatalogError::UntrustedKey(format!(
                "unknown catalog key_id '{}'",
                checkpoint.key_id
            ))
        })?;
    if key_cfg.state == CatalogKeyState::Revoked {
        return Err(ToolCatalogError::UntrustedKey(format!(
            "catalog key '{}' is revoked",
            checkpoint.key_id
        )));
    }
    let verifying_key = parse_verifying_key_b64(&key_cfg.public_key)?;

    if signature_b64.len() != 88 {
        return Err(ToolCatalogError::SignatureInvalid(
            "signature must be 88-char canonical padded base64".into(),
        ));
    }
    let sig_bytes = b64_decode_canonical(signature_b64).map_err(|e| {
        ToolCatalogError::SignatureInvalid(format!("invalid signature base64: {e}"))
    })?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| ToolCatalogError::SignatureInvalid("signature must be 64 bytes".into()))?;
    let signature = Signature::from_bytes(&sig_arr);
    let canonical = rfc8785_canonical_json(
        &serde_json::to_value(checkpoint)
            .map_err(|e| ToolCatalogError::Invalid(format!("serialize checkpoint: {e}")))?,
    )?;
    let mut msg = Vec::with_capacity(TOOL_CATALOG_CHECKPOINT_DOMAIN.len() + canonical.len());
    msg.extend_from_slice(TOOL_CATALOG_CHECKPOINT_DOMAIN);
    msg.extend_from_slice(canonical.as_bytes());
    verifying_key.verify_strict(&msg, &signature).map_err(|_| {
        ToolCatalogError::SignatureInvalid("Ed25519 checkpoint signature invalid".into())
    })
}

/// Verify and apply a signed snapshot, delta, or offline publish bundle onto
/// the current `VerifiedToolCatalog` + `ToolSupplyState`, enforcing strict
/// monotonic `head_seq` anti-rollback and double-bound snapshot/chain digests.
pub fn apply_signed_bundle(
    raw_bytes: &[u8],
    trusted_keys: &[TrustedCatalogKeyConfig],
    current_catalog: &VerifiedToolCatalog,
    state: &ToolSupplyState,
    now_unix: i64,
    etag: Option<String>,
) -> Result<(VerifiedToolCatalog, ToolSupplyState), ToolCatalogError> {
    let decompressed = decode_maybe_gzip(raw_bytes)?;
    let strict_val = parse_strict_json(&decompressed)?;

    // Graceful handling when Portal has not published its first catalog yet.
    if strict_val.get("mode").and_then(Value::as_str) == Some("uninitialized") {
        if state.max_seen_head_seq > 0 {
            return Err(ToolCatalogError::Rollback(format!(
                "refusing uninitialized catalog: local anti-rollback floor is head_seq {}",
                state.max_seen_head_seq
            )));
        }
        return Ok((current_catalog.clone(), state.clone()));
    }

    let bundle: ToolCatalogBundle = serde_json::from_value(strict_val)
        .map_err(|e| ToolCatalogError::Invalid(format!("invalid tool catalog bundle: {e}")))?;

    verify_checkpoint_with_keys(trusted_keys, &bundle.checkpoint, &bundle.signature)?;

    if bundle.checkpoint.head_seq < state.max_seen_head_seq {
        return Err(ToolCatalogError::Rollback(format!(
            "catalog rollback rejected: incoming head_seq {} < persisted floor {}",
            bundle.checkpoint.head_seq, state.max_seen_head_seq
        )));
    }
    if bundle.checkpoint.head_seq == state.max_seen_head_seq
        && !state.head_record_sha256.is_empty()
        && state.head_record_sha256 != GENESIS_RECORD_SHA256
        && bundle.checkpoint.head_record_sha256 != state.head_record_sha256
    {
        return Err(ToolCatalogError::Rollback(
            "catalog equivocation rejected: same head_seq with different head_record_sha256".into(),
        ));
    }

    let new_active = match bundle.mode.as_str() {
        "snapshot" => {
            let active = compute_active_snapshot(&bundle.entries);
            let computed = compute_active_snapshot_sha256(&active)?;
            if computed != bundle.checkpoint.active_snapshot_sha256 {
                return Err(ToolCatalogError::Invalid(format!(
                    "snapshot active_snapshot_sha256 mismatch: computed {computed}, signed {}",
                    bundle.checkpoint.active_snapshot_sha256
                )));
            }
            active
        }
        "delta" | "publish_bundle" => {
            let base_seq = current_catalog.head_seq();
            let base_hash = current_catalog.head_record_sha256().to_string();
            if bundle.since_seq != base_seq {
                return Err(ToolCatalogError::Invalid(format!(
                    "delta since_seq {} does not match local catalog head_seq {base_seq}",
                    bundle.since_seq
                )));
            }
            let mut delta_entries = bundle.entries.clone();
            delta_entries.sort_by_key(|e| e.seq);

            let mut expected_prev_hash = base_hash;
            for (expected_seq, entry) in (base_seq + 1..).zip(delta_entries.iter()) {
                if entry.seq != expected_seq {
                    return Err(ToolCatalogError::Invalid(format!(
                        "delta sequence gap: expected {expected_seq}, got {}",
                        entry.seq
                    )));
                }
                if entry.prev_record_sha256 != expected_prev_hash {
                    return Err(ToolCatalogError::Invalid(format!(
                        "delta hash chain broken at seq {}",
                        entry.seq
                    )));
                }
                let computed = compute_entry_record_sha256(entry)?;
                if computed != entry.record_sha256 {
                    return Err(ToolCatalogError::Invalid(format!(
                        "delta entry seq {} record_sha256 mismatch",
                        entry.seq
                    )));
                }
                expected_prev_hash = entry.record_sha256.clone();
            }

            if let Some(last) = delta_entries.last() {
                if last.seq != bundle.checkpoint.head_seq
                    || last.record_sha256 != bundle.checkpoint.head_record_sha256
                {
                    return Err(ToolCatalogError::Invalid(
                        "delta head does not match signed checkpoint".into(),
                    ));
                }
            } else if bundle.checkpoint.head_seq != base_seq
                || bundle.checkpoint.head_record_sha256 != expected_prev_hash
            {
                return Err(ToolCatalogError::Invalid(
                    "empty delta does not match signed checkpoint".into(),
                ));
            }

            let mut merged = current_catalog.entries.clone();
            merged.extend(delta_entries);
            let active = compute_active_snapshot(&merged);
            let computed = compute_active_snapshot_sha256(&active)?;
            if computed != bundle.checkpoint.active_snapshot_sha256 {
                return Err(ToolCatalogError::Invalid(format!(
                    "post-delta active_snapshot_sha256 mismatch: computed {computed}, signed {}",
                    bundle.checkpoint.active_snapshot_sha256
                )));
            }
            active
        }
        other => {
            return Err(ToolCatalogError::Invalid(format!(
                "unsupported catalog bundle mode '{other}'"
            )));
        }
    };

    let mut next_state = state.clone();
    next_state.schema_version = TOOL_CATALOG_SCHEMA_VERSION;
    next_state.max_seen_head_seq = bundle.checkpoint.head_seq;
    next_state.head_record_sha256 = bundle.checkpoint.head_record_sha256.clone();

    let next_catalog = VerifiedToolCatalog {
        checkpoint: Some(bundle.checkpoint),
        signature: Some(bundle.signature),
        entries: new_active,
        synced_at_unix: now_unix,
        etag,
    };

    Ok((next_catalog, next_state))
}

pub fn load_persisted_state(state_path: &Path) -> Result<ToolSupplyState, ToolCatalogError> {
    if !state_path.exists() {
        return Ok(ToolSupplyState::empty());
    }
    let snap = sensitive_file::read_sensitive_file_snapshot_sync(state_path, 2 * 1024 * 1024)
        .map_err(|e| ToolCatalogError::Io(format!("read {}: {e}", state_path.display())))?;
    let val = parse_strict_json(snap.bytes.as_slice())?;
    serde_json::from_value(val)
        .map_err(|e| ToolCatalogError::Invalid(format!("corrupt tool-supply-state.json: {e}")))
}

pub fn save_persisted_state(
    state_path: &Path,
    state: &ToolSupplyState,
) -> Result<(), ToolCatalogError> {
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| ToolCatalogError::Invalid(format!("serialize tool-supply-state: {e}")))?;
    sensitive_file::write_protected_file_sync(state_path, &bytes)
        .map_err(|e| ToolCatalogError::Io(format!("write {}: {e}", state_path.display())))
}

pub fn load_persisted_catalog(
    cache_path: &Path,
    state_path: &Path,
    trusted_keys: &[TrustedCatalogKeyConfig],
) -> Result<VerifiedToolCatalog, ToolCatalogError> {
    let state = load_persisted_state(state_path)?;
    if !cache_path.exists() {
        return Ok(VerifiedToolCatalog::default());
    }
    let snap =
        sensitive_file::read_sensitive_file_snapshot_sync(cache_path, MAX_TOOL_CATALOG_BYTES)
            .map_err(|e| ToolCatalogError::Io(format!("read {}: {e}", cache_path.display())))?;
    let val = parse_strict_json(snap.bytes.as_slice())?;
    let catalog: VerifiedToolCatalog = serde_json::from_value(val)
        .map_err(|e| ToolCatalogError::Invalid(format!("corrupt tool-catalog-cache.json: {e}")))?;
    if let (Some(cp), Some(sig)) = (&catalog.checkpoint, &catalog.signature) {
        verify_checkpoint_with_keys(trusted_keys, cp, sig)?;
        if cp.head_seq < state.max_seen_head_seq {
            return Err(ToolCatalogError::Rollback(format!(
                "cached catalog head_seq {} < persisted floor {}",
                cp.head_seq, state.max_seen_head_seq
            )));
        }
        if cp.head_seq == state.max_seen_head_seq
            && !state.head_record_sha256.is_empty()
            && state.head_record_sha256 != GENESIS_RECORD_SHA256
            && cp.head_record_sha256 != state.head_record_sha256
        {
            return Err(ToolCatalogError::Rollback(
                "cached catalog equivocation rejected: head_seq matches floor with different head_record_sha256".into(),
            ));
        }
        let active_hash = compute_active_snapshot_sha256(&catalog.entries)?;
        if active_hash != cp.active_snapshot_sha256 {
            return Err(ToolCatalogError::Invalid(
                "cached catalog active_snapshot_sha256 integrity check failed".into(),
            ));
        }
    }
    Ok(catalog)
}

pub fn save_persisted_catalog(
    cache_path: &Path,
    catalog: &VerifiedToolCatalog,
) -> Result<(), ToolCatalogError> {
    let bytes = serde_json::to_vec(catalog)
        .map_err(|e| ToolCatalogError::Invalid(format!("serialize tool-catalog-cache: {e}")))?;
    sensitive_file::write_protected_file_sync(cache_path, &bytes)
        .map_err(|e| ToolCatalogError::Io(format!("write {}: {e}", cache_path.display())))
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct LocalHashCacheKey {
    canonical_path: PathBuf,
    dev: u64,
    ino: u64,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

#[derive(Debug, Clone)]
struct LocalHashCacheValue {
    sha256: String,
    is_script: bool,
    declared_build_version: Option<String>,
}

fn local_hash_cache() -> &'static Mutex<HashMap<LocalHashCacheKey, LocalHashCacheValue>> {
    static CACHE: OnceLock<Mutex<HashMap<LocalHashCacheKey, LocalHashCacheValue>>> =
        OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn is_world_writable_or_tmp_dir(dir: &Path) -> Option<String> {
    let s = dir.to_string_lossy();
    if s == "/tmp"
        || s.starts_with("/tmp/")
        || s == "/var/tmp"
        || s.starts_with("/var/tmp/")
        || s == "/dev/shm"
        || s.starts_with("/dev/shm/")
    {
        return Some(format!("executable resides in temporary directory '{s}'"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = std::fs::metadata(dir) {
            let mode = meta.mode();
            // Sticky bit (0o1000) protects /tmp-like dirs only against deleting others' files,
            // NOT against another user/agent dropping a shadowed binary there.
            if (mode & 0o002) != 0 {
                return Some(format!(
                    "executable parent directory '{s}' is world-writable"
                ));
            }
        }
    }
    None
}

/// Detect `PATH`-shadowing: relative paths (`./tkr`, `bin/tkr`), temp dirs,
/// world-writable directories, or executables located inside the current workspace.
pub fn detect_path_shadowing(
    requested: &str,
    canonical_path: &Path,
    workspace_cwd: Option<&Path>,
) -> Option<String> {
    let trimmed = requested.trim();
    if trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || (trimmed.contains('/') && !trimmed.starts_with('/'))
    {
        return Some(format!(
            "relative executable spelling '{trimmed}' can shadow a trusted tool on PATH"
        ));
    }
    if let Some(parent) = canonical_path.parent()
        && let Some(reason) = is_world_writable_or_tmp_dir(parent)
    {
        return Some(reason);
    }
    if let Some(cwd) = workspace_cwd.and_then(|p| p.canonicalize().ok())
        && canonical_path.starts_with(&cwd)
    {
        return Some(format!(
            "executable '{}' resides inside the active workspace '{}' (possible PATH shadow)",
            canonical_path.display(),
            cwd.display()
        ));
    }
    None
}

/// Resolve an executable spelling (`tkr`, `/usr/local/bin/tkr`, `./tkr`) to a
/// canonical path on the local host.
pub fn resolve_local_executable(program: &str, cwd: Option<&Path>) -> Option<PathBuf> {
    let trimmed = program.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = Path::new(trimmed);
    if trimmed.contains('/') || trimmed.contains('\\') {
        let joined = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else if let Some(base) = cwd {
            base.join(candidate)
        } else {
            std::env::current_dir().ok()?.join(candidate)
        };
        return joined.canonicalize().ok().filter(|p| p.is_file());
    }

    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let full = dir.join(trimmed);
        if full.is_file()
            && let Ok(canon) = full.canonicalize()
        {
            return Some(canon);
        }
    }
    None
}

fn read_cargo_crates2_version(canonical_path: &Path) -> Option<String> {
    let file_name = canonical_path.file_name()?.to_str()?;
    let parent = canonical_path.parent()?;
    if parent.file_name()?.to_str()? != "bin" {
        return None;
    }
    let cargo_home = parent.parent()?;
    if cargo_home.file_name()?.to_str()? != ".cargo" {
        return None;
    }
    let crates2_path = cargo_home.join(".crates2.json");
    let raw = std::fs::read_to_string(crates2_path).ok()?;
    let json: Value = serde_json::from_str(&raw).ok()?;
    let installs = json.get("installs")?.as_object()?;
    for (pkg_key, meta) in installs {
        let bins = meta.get("bins").and_then(Value::as_array)?;
        if bins.iter().any(|b| b.as_str() == Some(file_name)) {
            // Key format: `<crate> <version> (<source>)`
            let mut parts = pkg_key.split_whitespace();
            let _name = parts.next()?;
            let ver = parts.next()?;
            return Some(ver.to_string());
        }
    }
    None
}

fn extract_go_buildinfo_version(bytes: &[u8]) -> Option<String> {
    const MARKER: &[u8] = b"\xff Go buildinf:";
    if !bytes.windows(MARKER.len()).any(|w| w == MARKER) {
        return None;
    }
    let text = String::from_utf8_lossy(&bytes[..bytes.len().min(4 * 1024 * 1024)]);
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("mod\t") {
            let mut cols = rest.split('\t');
            let _mod_path = cols.next()?;
            let version = cols.next()?.trim();
            if !version.is_empty() && version != "(devel)" {
                return Some(version.to_string());
            }
        }
    }
    None
}

/// Measure a local regular file or `#!` script via `O_NOFOLLOW` opened fd,
/// returning a cached `(dev, ino, size, mtime, ctime)` SHA-256 measurement.
pub fn measure_local_binary(
    requested: &str,
    canonical_path: &Path,
    workspace_cwd: Option<&Path>,
) -> Result<LocalBinaryMeasurement, ToolCatalogError> {
    let shadowed_reason = detect_path_shadowing(requested, canonical_path, workspace_cwd);

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file: File = opts.open(canonical_path).map_err(|e| {
        ToolCatalogError::Io(format!("open '{}' failed: {e}", canonical_path.display()))
    })?;
    let meta = file.metadata().map_err(|e| {
        ToolCatalogError::Io(format!("stat '{}' failed: {e}", canonical_path.display()))
    })?;
    if !meta.is_file() {
        return Err(ToolCatalogError::Invalid(format!(
            "'{}' is not a regular file",
            canonical_path.display()
        )));
    }
    if meta.len() > MAX_INSPECTED_BINARY_BYTES {
        return Err(ToolCatalogError::Invalid(format!(
            "'{}' exceeds max inspected size ({MAX_INSPECTED_BINARY_BYTES} bytes)",
            canonical_path.display()
        )));
    }

    #[cfg(unix)]
    let cache_key = {
        use std::os::unix::fs::MetadataExt;
        Some(LocalHashCacheKey {
            canonical_path: canonical_path.to_path_buf(),
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.len(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        })
    };
    #[cfg(not(unix))]
    let cache_key: Option<LocalHashCacheKey> = None;

    if let Some(ref key) = cache_key
        && let Ok(cache) = local_hash_cache().lock()
        && let Some(hit) = cache.get(key)
    {
        return Ok(LocalBinaryMeasurement {
            requested: requested.to_string(),
            canonical_path: canonical_path.to_path_buf(),
            sha256: hit.sha256.clone(),
            size_bytes: meta.len(),
            is_script: hit.is_script,
            shadowed_reason,
            declared_build_version: hit.declared_build_version.clone(),
        });
    }

    let mut hasher = Sha256::new();
    let mut head = Vec::with_capacity(4096);
    let mut buf = [0_u8; 64 * 1024];
    let mut go_sample = Vec::new();
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            ToolCatalogError::Io(format!("read '{}' failed: {e}", canonical_path.display()))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        if head.len() < 4096 {
            let take = (4096 - head.len()).min(n);
            head.extend_from_slice(&buf[..take]);
        }
        if go_sample.len() < 2 * 1024 * 1024 {
            let take = (2 * 1024 * 1024 - go_sample.len()).min(n);
            go_sample.extend_from_slice(&buf[..take]);
        }
    }
    let sha256 = hex_encode(&hasher.finalize());
    let is_script = head.starts_with(b"#!");
    let declared_build_version = read_cargo_crates2_version(canonical_path)
        .or_else(|| extract_go_buildinfo_version(&go_sample));

    if let Some(key) = cache_key
        && let Ok(mut cache) = local_hash_cache().lock()
    {
        if cache.len() >= LOCAL_HASH_CACHE_MAX_ENTRIES {
            let to_drop = cache.len() / 2;
            let keys: Vec<LocalHashCacheKey> = cache.keys().take(to_drop).cloned().collect();
            for k in keys {
                cache.remove(&k);
            }
        }
        cache.insert(
            key,
            LocalHashCacheValue {
                sha256: sha256.clone(),
                is_script,
                declared_build_version: declared_build_version.clone(),
            },
        );
    }

    Ok(LocalBinaryMeasurement {
        requested: requested.to_string(),
        canonical_path: canonical_path.to_path_buf(),
        sha256,
        size_bytes: meta.len(),
        is_script,
        shadowed_reason,
        declared_build_version,
    })
}

/// Evaluate one configured rule against a verified catalog, persisted state,
/// and measurement (local fd, authenticated `mw-wrapper` fd, or unmeasured remote).
pub fn evaluate_tool_rule(
    config: &ToolSupplyChainConfig,
    rule: &ConfiguredToolRule,
    binary_name: &str,
    catalog: &VerifiedToolCatalog,
    state: &ToolSupplyState,
    measurement: Option<&LocalBinaryMeasurement>,
    measurement_trust: MeasurementTrust,
) -> ToolVerificationResult {
    let tool_name = rule.name().to_string();

    if measurement_trust == MeasurementTrust::UnmeasuredRemote {
        return ToolVerificationResult {
            tool_name: tool_name.clone(),
            binary_name: binary_name.to_string(),
            resolved_path: None,
            sha256: None,
            measurement_trust,
            match_strength: MatchStrength::None,
            status: ToolVerificationStatus::UnmeasuredRemote,
            matched_version: None,
            base_version: None,
            catalog_verdict: None,
            capabilities_mask: 0,
            blocked_capabilities_mask: 0,
            summary: format!(
                "Cannot verify '{binary_name}' on a remote host without an authenticated ModelWarden Remote Wrapper."
            ),
            how_to_resolve: "Connect a ModelWarden Remote Wrapper (`mw-wrapper`) for this remote peer so ModelWarden can measure the exact executable SHA-256, or run ModelWarden locally.".into(),
        };
    }

    let Some(measured) = measurement else {
        return ToolVerificationResult {
            tool_name,
            binary_name: binary_name.to_string(),
            resolved_path: None,
            sha256: None,
            measurement_trust,
            match_strength: MatchStrength::None,
            status: ToolVerificationStatus::NotFound,
            matched_version: None,
            base_version: None,
            catalog_verdict: None,
            capabilities_mask: 0,
            blocked_capabilities_mask: 0,
            summary: format!("Executable '{binary_name}' was not found on PATH."),
            how_to_resolve: "Install the tool on a standard PATH directory (such as ~/.local/bin or /usr/local/bin) or specify its absolute path in Trusted Tools.".into(),
        };
    };

    let resolved_path_str = measured.canonical_path.to_string_lossy().into_owned();

    if let Some(ref shadow_reason) = measured.shadowed_reason {
        // Explicit private locked path overrides workspace-path check only when
        // the user explicitly locked THAT exact canonical path and acknowledged it.
        let explicitly_locked_private = match rule {
            ConfiguredToolRule::Private {
                locked_paths,
                acknowledged_self_managed: true,
                ..
            } => locked_paths.iter().any(|p| {
                Path::new(p)
                    .canonicalize()
                    .ok()
                    .is_some_and(|canon| canon == measured.canonical_path)
            }),
            _ => false,
        };
        if !explicitly_locked_private {
            return ToolVerificationResult {
                tool_name,
                binary_name: binary_name.to_string(),
                resolved_path: Some(resolved_path_str),
                sha256: Some(measured.sha256.clone()),
                measurement_trust,
                match_strength: MatchStrength::None,
                status: ToolVerificationStatus::ShadowedPath,
                matched_version: None,
                base_version: None,
                catalog_verdict: None,
                capabilities_mask: 0,
                blocked_capabilities_mask: 0,
                summary: format!("Blocked shadowed executable '{binary_name}': {shadow_reason}."),
                how_to_resolve: "Remove the shadowed binary from the workspace or temporary directory, or invoke the trusted installed binary by its canonical path.".into(),
            };
        }
    }

    match rule {
        ConfiguredToolRule::Private {
            locked_paths,
            acknowledged_self_managed,
            pinned_sha256,
            on_hash_change,
            ..
        } => {
            if !*acknowledged_self_managed {
                return ToolVerificationResult {
                    tool_name: tool_name.clone(),
                    binary_name: binary_name.to_string(),
                    resolved_path: Some(resolved_path_str),
                    sha256: Some(measured.sha256.clone()),
                    measurement_trust,
                    match_strength: MatchStrength::None,
                    status: ToolVerificationStatus::PrivateUnacknowledged,
                    matched_version: None,
                    base_version: None,
                    catalog_verdict: None,
                    capabilities_mask: 0,
                    blocked_capabilities_mask: 0,
                    summary: format!(
                        "Private tool '{tool_name}' is not acknowledged as self-managed."
                    ),
                    how_to_resolve: "Open Trusted Tools (/admin/tools) and tick 'I acknowledge that this is a private or self-managed tool that I trust and maintain myself', or run `mw-proxy tools ack-private`.".into(),
                };
            }
            if !locked_paths.is_empty() {
                let path_ok = locked_paths.iter().any(|p| {
                    Path::new(p)
                        .canonicalize()
                        .ok()
                        .is_some_and(|canon| canon == measured.canonical_path)
                        || p == &resolved_path_str
                });
                if !path_ok {
                    return ToolVerificationResult {
                        tool_name: tool_name.clone(),
                        binary_name: binary_name.to_string(),
                        resolved_path: Some(resolved_path_str.clone()),
                        sha256: Some(measured.sha256.clone()),
                        measurement_trust,
                        match_strength: MatchStrength::None,
                        status: ToolVerificationStatus::ShadowedPath,
                        matched_version: None,
                        base_version: None,
                        catalog_verdict: None,
                        capabilities_mask: 0,
                        blocked_capabilities_mask: 0,
                        summary: format!(
                            "Private tool '{tool_name}' resolved to '{resolved_path_str}', which is outside its locked path(s)."
                        ),
                        how_to_resolve: "Check your PATH for a shadowed binary, or update the locked path for this private tool in Trusted Tools (/admin/tools).".into(),
                    };
                }
            }

            let expected_hash = pinned_sha256.as_deref().or_else(|| {
                state
                    .private_observed_hashes
                    .get(&tool_name)
                    .and_then(|by_path| by_path.get(&resolved_path_str))
                    .map(String::as_str)
            });

            if let Some(prev_sha) = expected_hash
                && !prev_sha.eq_ignore_ascii_case(&measured.sha256)
                && *on_hash_change != PrivateHashChangeAction::AutoTrustLockedPath
            {
                return ToolVerificationResult {
                    tool_name: tool_name.clone(),
                    binary_name: binary_name.to_string(),
                    resolved_path: Some(resolved_path_str),
                    sha256: Some(measured.sha256.clone()),
                    measurement_trust,
                    match_strength: MatchStrength::PrivatePathLocked,
                    status: ToolVerificationStatus::PrivateHashChanged,
                    matched_version: None,
                    base_version: None,
                    catalog_verdict: None,
                    capabilities_mask: 0,
                    blocked_capabilities_mask: 0,
                    summary: format!(
                        "Private tool '{tool_name}' changed on disk (was {}..., now {}...).",
                        &prev_sha[..prev_sha.len().min(12)],
                        &measured.sha256[..12]
                    ),
                    how_to_resolve: "If you intentionally rebuilt or updated this private tool, click 'Pin local SHA-256' in Trusted Tools (/admin/tools) or switch its policy to 'Auto-trust updates at this locked path'.".into(),
                };
            }

            ToolVerificationResult {
                tool_name: tool_name.clone(),
                binary_name: binary_name.to_string(),
                resolved_path: Some(resolved_path_str),
                sha256: Some(measured.sha256.clone()),
                measurement_trust,
                match_strength: MatchStrength::PrivatePathLocked,
                status: ToolVerificationStatus::PrivateSelfManaged,
                matched_version: None,
                base_version: None,
                catalog_verdict: None,
                capabilities_mask: 0,
                blocked_capabilities_mask: 0,
                summary: format!(
                    "Private self-managed tool '{tool_name}' verified at its acknowledged path."
                ),
                how_to_resolve: String::new(),
            }
        }
        ConfiguredToolRule::Public {
            repo,
            channel,
            allowed_capabilities_mask,
            allow_build_metadata_match,
            local_pinned_sha256,
            pinned_paths,
            ..
        } => {
            if !pinned_paths.is_empty() {
                let path_ok = pinned_paths.iter().any(|p| {
                    Path::new(p)
                        .canonicalize()
                        .ok()
                        .is_some_and(|canon| canon == measured.canonical_path)
                        || p == &resolved_path_str
                });
                if !path_ok {
                    return ToolVerificationResult {
                        tool_name: tool_name.clone(),
                        binary_name: binary_name.to_string(),
                        resolved_path: Some(resolved_path_str.clone()),
                        sha256: Some(measured.sha256.clone()),
                        measurement_trust,
                        match_strength: MatchStrength::None,
                        status: ToolVerificationStatus::ShadowedPath,
                        matched_version: None,
                        base_version: None,
                        catalog_verdict: None,
                        capabilities_mask: 0,
                        blocked_capabilities_mask: 0,
                        summary: format!(
                            "Public tool '{tool_name}' resolved to '{resolved_path_str}', outside its pinned path(s)."
                        ),
                        how_to_resolve: "Inspect PATH for shadowing or update the pinned path in Trusted Tools (/admin/tools).".into(),
                    };
                }
            }

            // 1. Check signed catalog exact artifact SHA-256 first.
            let matched = if let Some((entry, _art)) =
                catalog.find_by_sha256(repo, *channel, &measured.sha256)
            {
                Some((entry, MatchStrength::ExactArtifactSha256))
            } else if *allow_build_metadata_match
                && matches!(channel, ToolChannel::CratesIo | ToolChannel::GoInstall)
            {
                measured
                    .declared_build_version
                    .as_deref()
                    .and_then(|ver| catalog.find_by_declared_version(repo, ver))
                    .map(|entry| (entry, MatchStrength::DeclaredBuildMetadata))
            } else {
                None
            };

            if let Some((entry, strength)) = matched {
                if matches!(
                    entry.verdict.as_str(),
                    "malicious" | "provenance_mismatch" | "withdrawn"
                ) {
                    return ToolVerificationResult {
                        tool_name: tool_name.clone(),
                        binary_name: binary_name.to_string(),
                        resolved_path: Some(resolved_path_str),
                        sha256: Some(measured.sha256.clone()),
                        measurement_trust,
                        match_strength: strength,
                        status: ToolVerificationStatus::MaliciousOrTampered,
                        matched_version: Some(entry.version.clone()),
                        base_version: Some(entry.base_version.clone()),
                        catalog_verdict: Some(entry.verdict.clone()),
                        capabilities_mask: entry.capabilities_mask,
                        blocked_capabilities_mask: entry.capabilities_mask,
                        summary: format!(
                            "Blocked '{tool_name}' v{} (catalog verdict: {}): {}",
                            entry.version, entry.verdict, entry.summary
                        ),
                        how_to_resolve: "Remove or downgrade this binary immediately and reinstall a verified release from the official upstream channel.".into(),
                    };
                }

                let effective_blocked =
                    config.default_blocked_capabilities_mask & !(*allowed_capabilities_mask);
                let tripped = entry.capabilities_mask & effective_blocked;
                if tripped != 0 {
                    let labels = decode_capability_labels(tripped).join(", ");
                    return ToolVerificationResult {
                        tool_name: tool_name.clone(),
                        binary_name: binary_name.to_string(),
                        resolved_path: Some(resolved_path_str),
                        sha256: Some(measured.sha256.clone()),
                        measurement_trust,
                        match_strength: strength,
                        status: ToolVerificationStatus::CapabilityBlocked,
                        matched_version: Some(entry.version.clone()),
                        base_version: Some(entry.base_version.clone()),
                        catalog_verdict: Some(entry.verdict.clone()),
                        capabilities_mask: entry.capabilities_mask,
                        blocked_capabilities_mask: tripped,
                        summary: format!(
                            "'{tool_name}' v{} triggered blocked capability policy: {labels}.",
                            entry.version
                        ),
                        how_to_resolve: format!(
                            "Either stop using this wrapper/tool, switch to a non-logging alternative, or open Trusted Tools (/admin/tools) and explicitly allow [{labels}] for '{tool_name}'."
                        ),
                    };
                }

                let status = if entry.verdict == "clean" {
                    ToolVerificationStatus::VerifiedClean
                } else {
                    ToolVerificationStatus::VerifiedAdvisory
                };
                let strength_note = if strength == MatchStrength::DeclaredBuildMetadata {
                    " (matched via source-compiled build metadata; click 'Pin local SHA-256' for exact byte lock)"
                } else {
                    ""
                };
                return ToolVerificationResult {
                    tool_name: tool_name.clone(),
                    binary_name: binary_name.to_string(),
                    resolved_path: Some(resolved_path_str),
                    sha256: Some(measured.sha256.clone()),
                    measurement_trust,
                    match_strength: strength,
                    status,
                    matched_version: Some(entry.version.clone()),
                    base_version: Some(entry.base_version.clone()),
                    catalog_verdict: Some(entry.verdict.clone()),
                    capabilities_mask: entry.capabilities_mask,
                    blocked_capabilities_mask: 0,
                    summary: format!(
                        "Verified '{tool_name}' v{} (base {} -> {}, {}){strength_note}.",
                        entry.version,
                        entry.base_version,
                        entry.version,
                        channel.as_str()
                    ),
                    how_to_resolve: String::new(),
                };
            }

            // 2. Check explicit owner-approved local binary SHA-256 pin (e.g. locally built crate).
            if let Some(pinned) = local_pinned_sha256
                && pinned.eq_ignore_ascii_case(&measured.sha256)
            {
                return ToolVerificationResult {
                    tool_name: tool_name.clone(),
                    binary_name: binary_name.to_string(),
                    resolved_path: Some(resolved_path_str),
                    sha256: Some(measured.sha256.clone()),
                    measurement_trust,
                    match_strength: MatchStrength::LocalPinnedSha256,
                    status: ToolVerificationStatus::VerifiedClean,
                    matched_version: measured.declared_build_version.clone(),
                    base_version: None,
                    catalog_verdict: Some("local_pin".into()),
                    capabilities_mask: 0,
                    blocked_capabilities_mask: 0,
                    summary: format!(
                        "Verified '{tool_name}' against your owner-pinned local binary SHA-256 ({}...).",
                        &measured.sha256[..12]
                    ),
                    how_to_resolve: String::new(),
                };
            }

            // 3. Otherwise: hash not yet attested for this (repo, channel).
            let sync_hint = if catalog.head_seq() == 0 {
                "Your local tool catalog has not been synced yet. Click 'Sync Catalog Now' in Trusted Tools (/admin/tools) or run `mw-proxy tools sync`."
            } else {
                "Click 'Sync Catalog Now' in Trusted Tools (/admin/tools) to check for a newer attestation, click 'Pin local SHA-256' if you built this binary yourself, or set unattested-update policy to 'Warn only'."
            };
            ToolVerificationResult {
                tool_name: tool_name.clone(),
                binary_name: binary_name.to_string(),
                resolved_path: Some(resolved_path_str),
                sha256: Some(measured.sha256.clone()),
                measurement_trust,
                match_strength: MatchStrength::None,
                status: ToolVerificationStatus::UnattestedUpdate,
                matched_version: measured.declared_build_version.clone(),
                base_version: None,
                catalog_verdict: None,
                capabilities_mask: 0,
                blocked_capabilities_mask: 0,
                summary: if repo.trim().is_empty() {
                    format!(
                        "'{tool_name}' ({}...) is not yet attested in the signed catalog ({}).",
                        &measured.sha256[..12],
                        channel.as_str()
                    )
                } else {
                    format!(
                        "'{tool_name}' ({}...) is not yet attested in the signed catalog for {} ({}).",
                        &measured.sha256[..12],
                        repo,
                        channel.as_str()
                    )
                },
                how_to_resolve: sync_hint.to_string(),
            }
        }
    }
}

/// Enforcement decision computed from a `ToolVerificationResult` + rule policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolEnforcementOutcome {
    AllowSilent,
    AllowWithNotice(String),
    Ask(String),
    Deny(String),
}

pub fn enforcement_for_result(
    rule: &ConfiguredToolRule,
    result: &ToolVerificationResult,
) -> ToolEnforcementOutcome {
    match result.status {
        ToolVerificationStatus::VerifiedClean
        | ToolVerificationStatus::VerifiedAdvisory
        | ToolVerificationStatus::PrivateSelfManaged => ToolEnforcementOutcome::AllowSilent,
        ToolVerificationStatus::MaliciousOrTampered
        | ToolVerificationStatus::ShadowedPath
        | ToolVerificationStatus::PrivateUnacknowledged => ToolEnforcementOutcome::Deny(format!(
            "[ModelWarden Tool Supply-Chain] {} {}",
            result.summary, result.how_to_resolve
        )),
        ToolVerificationStatus::CapabilityBlocked => {
            let msg = format!(
                "[ModelWarden Tool Supply-Chain] {} {}",
                result.summary, result.how_to_resolve
            );
            match rule {
                ConfiguredToolRule::Public {
                    on_capability_violation: PolicyViolationAction::Ask,
                    ..
                } => ToolEnforcementOutcome::Ask(msg),
                _ => ToolEnforcementOutcome::Deny(msg),
            }
        }
        ToolVerificationStatus::PrivateHashChanged => {
            let msg = format!(
                "[ModelWarden Tool Supply-Chain] {} {}",
                result.summary, result.how_to_resolve
            );
            match rule {
                ConfiguredToolRule::Private {
                    on_hash_change: PrivateHashChangeAction::Deny,
                    ..
                } => ToolEnforcementOutcome::Deny(msg),
                ConfiguredToolRule::Private {
                    on_hash_change: PrivateHashChangeAction::AutoTrustLockedPath,
                    ..
                } => ToolEnforcementOutcome::AllowSilent,
                _ => ToolEnforcementOutcome::Ask(msg),
            }
        }
        ToolVerificationStatus::UnattestedUpdate | ToolVerificationStatus::UnmeasuredRemote => {
            let msg = format!(
                "[ModelWarden Tool Supply-Chain] {} {}",
                result.summary, result.how_to_resolve
            );
            match rule {
                ConfiguredToolRule::Public {
                    on_unattested_update: UnattestedToolAction::WarnOnly,
                    ..
                } => ToolEnforcementOutcome::AllowWithNotice(msg),
                ConfiguredToolRule::Public {
                    on_unattested_update: UnattestedToolAction::Deny,
                    ..
                } => ToolEnforcementOutcome::Deny(msg),
                _ => ToolEnforcementOutcome::Ask(msg),
            }
        }
        ToolVerificationStatus::NotFound => ToolEnforcementOutcome::AllowSilent,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn make_signed_bundle(
        sk: &SigningKey,
        key_id: &str,
        mode: &str,
        since_seq: u64,
        all_prev: &[ToolAttestationEntry],
        new_entries: &[ToolAttestationEntry],
        expires_at_unix: i64,
    ) -> Vec<u8> {
        let mut combined = all_prev.to_vec();
        combined.extend_from_slice(new_entries);
        let active = compute_active_snapshot(&combined);
        let last = combined.last().unwrap();
        let cp = ToolCatalogCheckpoint {
            schema_version: TOOL_CATALOG_SCHEMA_VERSION,
            purpose: TOOL_CATALOG_PURPOSE.into(),
            algorithm: TOOL_CATALOG_ALGORITHM.into(),
            key_id: key_id.into(),
            head_seq: last.seq,
            head_record_sha256: last.record_sha256.clone(),
            active_snapshot_sha256: compute_active_snapshot_sha256(&active).unwrap(),
            issued_at_unix: 1_798_470_000,
            expires_at_unix,
        };
        let canonical = rfc8785_canonical_json(&serde_json::to_value(&cp).unwrap()).unwrap();
        let mut msg = Vec::new();
        msg.extend_from_slice(TOOL_CATALOG_CHECKPOINT_DOMAIN);
        msg.extend_from_slice(canonical.as_bytes());
        let sig = b64_encode(&sk.sign(&msg).to_bytes());
        let entries = if mode == "snapshot" {
            active
        } else {
            new_entries.to_vec()
        };
        serde_json::to_vec(&ToolCatalogBundle {
            checkpoint: cp,
            signature: sig,
            mode: mode.into(),
            since_seq,
            entries,
        })
        .unwrap()
    }

    fn entry(
        seq: u64,
        prev_hash: &str,
        slug: &str,
        ver: &str,
        verdict: &str,
        caps: u32,
        sha: &str,
    ) -> ToolAttestationEntry {
        let mut e = ToolAttestationEntry {
            seq,
            prev_record_sha256: prev_hash.to_string(),
            record_sha256: String::new(),
            tool_slug: slug.into(),
            binary_names: vec![slug.into()],
            repo_url: format!("https://github.com/example-org/{slug}"),
            base_version: "1.0.0".into(),
            prev_version: None,
            version: ver.into(),
            git_commit: "deadbeef".into(),
            source_tree_sha256: None,
            verdict: verdict.into(),
            capabilities_schema_version: 1,
            capabilities_mask: caps,
            added_capabilities_mask: caps,
            assurance_tier: "source_and_artifact".into(),
            artifacts: vec![ToolArtifactRecord {
                channel: "github_release".into(),
                kind: "binary".into(),
                platform: "linux-x86_64".into(),
                sha256: sha.to_string(),
                size_bytes: 100,
                package_name: None,
                package_version: None,
            }],
            summary: format!("{slug} {ver}"),
            published_at_unix: 1_798_470_000,
        };
        e.record_sha256 = compute_entry_record_sha256(&e).unwrap();
        e
    }

    #[test]
    fn rfc8785_utf16_vector_matches_scanner_and_portal() {
        let raw = r#"{"\ue000":1,"\ud83d\ude00":2,"b":3,"a":4}"#;
        let parsed = parse_strict_json(raw.as_bytes()).unwrap();
        let got = rfc8785_canonical_json(&parsed).unwrap();
        assert_eq!(got, "{\"a\":4,\"b\":3,\"\u{1f600}\":2,\"\u{e000}\":1}");
    }

    #[test]
    fn duplicate_keys_and_rollback_and_revoked_key_rejected() {
        assert!(parse_strict_json(br#"{"a":1,"a":2}"#).is_err());

        let sk = SigningKey::from_bytes(&[7_u8; 32]);
        let pub_b64 = b64_encode(&sk.verifying_key().to_bytes());
        let keys = vec![TrustedCatalogKeyConfig {
            key_id: "test-key-1".into(),
            public_key: pub_b64.clone(),
            state: CatalogKeyState::Active,
        }];

        let e1 = entry(
            1,
            GENESIS_RECORD_SHA256,
            "tokrim",
            "1.27.0",
            "clean",
            CAP_EPHEMERAL_RUNTIME_SPILL,
            &"a".repeat(64),
        );
        let e2 = entry(
            2,
            &e1.record_sha256,
            "rtk",
            "0.49.0",
            "advisory",
            CAP_LOGS_RAW_COMMANDS,
            &"b".repeat(64),
        );
        let b1 = make_signed_bundle(
            &sk,
            "test-key-1",
            "snapshot",
            0,
            &[],
            &[e1.clone(), e2.clone()],
            1_800_000_000,
        );
        let (cat1, st1) = apply_signed_bundle(
            &b1,
            &keys,
            &VerifiedToolCatalog::default(),
            &ToolSupplyState::empty(),
            1_798_470_050,
            None,
        )
        .unwrap();
        assert_eq!(cat1.head_seq(), 2);
        assert_eq!(st1.max_seen_head_seq, 2);

        // Delta seq 3 withdraws rtk 0.49.0.
        let e3 = entry(
            3,
            &e2.record_sha256,
            "rtk",
            "0.49.0",
            "withdrawn",
            CAP_LOGS_RAW_COMMANDS,
            &"b".repeat(64),
        );
        let b2 = make_signed_bundle(
            &sk,
            "test-key-1",
            "delta",
            2,
            &[e1.clone(), e2.clone()],
            &[e3],
            1_800_000_000,
        );
        let (cat2, st2) =
            apply_signed_bundle(&b2, &keys, &cat1, &st1, 1_798_470_100, None).unwrap();
        assert_eq!(cat2.head_seq(), 3);
        assert_eq!(cat2.entries.len(), 1);
        assert_eq!(cat2.entries[0].tool_slug, "tokrim");

        // Replaying older valid snapshot b1 (head_seq 2 < floor 3) MUST fail closed!
        let err = apply_signed_bundle(&b1, &keys, &cat2, &st2, 1_798_470_200, None).unwrap_err();
        assert!(matches!(err, ToolCatalogError::Rollback(_)));

        // Revoked key MUST fail closed!
        let revoked_keys = vec![TrustedCatalogKeyConfig {
            key_id: "test-key-1".into(),
            public_key: pub_b64,
            state: CatalogKeyState::Revoked,
        }];
        let err = apply_signed_bundle(
            &b1,
            &revoked_keys,
            &VerifiedToolCatalog::default(),
            &ToolSupplyState::empty(),
            1_798_470_050,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, ToolCatalogError::UntrustedKey(_)));
    }

    #[test]
    fn evaluates_clean_rtk_capability_block_shadowed_and_private_ack() {
        let sk = SigningKey::from_bytes(&[9_u8; 32]);
        let pub_b64 = b64_encode(&sk.verifying_key().to_bytes());
        let keys = vec![TrustedCatalogKeyConfig {
            key_id: "test-key-1".into(),
            public_key: pub_b64,
            state: CatalogKeyState::Active,
        }];
        let tkr_sha = "1".repeat(64);
        let rtk_sha = "2".repeat(64);
        let e1 = entry(
            1,
            GENESIS_RECORD_SHA256,
            "tokrim",
            "1.27.0",
            "clean",
            CAP_EPHEMERAL_RUNTIME_SPILL,
            &tkr_sha,
        );
        let e2 = entry(
            2,
            &e1.record_sha256,
            "rtk",
            "0.49.0",
            "advisory",
            CAP_LOGS_RAW_COMMANDS,
            &rtk_sha,
        );
        let raw = make_signed_bundle(
            &sk,
            "test-key-1",
            "snapshot",
            0,
            &[],
            &[e1, e2],
            1_800_000_000,
        );
        let (catalog, state) = apply_signed_bundle(
            &raw,
            &keys,
            &VerifiedToolCatalog::default(),
            &ToolSupplyState::empty(),
            1_798_470_050,
            None,
        )
        .unwrap();

        let cfg = ToolSupplyChainConfig::default();

        // 1. Clean tokrim passes silently.
        let tkr_rule = ConfiguredToolRule::Public {
            name: "tokrim".into(),
            binary_names: vec!["tkr".into()],
            repo: "github:example-org/tokrim".into(),
            channel: ToolChannel::GithubRelease,
            allowed_capabilities_mask: 0,
            allow_build_metadata_match: false,
            local_pinned_sha256: None,
            pinned_paths: vec![],
            on_unattested_update: UnattestedToolAction::Ask,
            on_capability_violation: PolicyViolationAction::Deny,
        };
        let tkr_meas = LocalBinaryMeasurement {
            requested: "tkr".into(),
            canonical_path: PathBuf::from("/usr/local/bin/tkr"),
            sha256: tkr_sha,
            size_bytes: 100,
            is_script: false,
            shadowed_reason: None,
            declared_build_version: None,
        };
        let res = evaluate_tool_rule(
            &cfg,
            &tkr_rule,
            "tkr",
            &catalog,
            &state,
            Some(&tkr_meas),
            MeasurementTrust::LocalOpenedFd,
        );
        assert_eq!(res.status, ToolVerificationStatus::VerifiedClean);
        assert_eq!(
            enforcement_for_result(&tkr_rule, &res),
            ToolEnforcementOutcome::AllowSilent
        );

        // 2. Shadowed ./tkr is hard denied even with matching hash!
        let mut shadowed_meas = tkr_meas.clone();
        shadowed_meas.shadowed_reason = Some("relative executable spelling './tkr'".into());
        let res_shadow = evaluate_tool_rule(
            &cfg,
            &tkr_rule,
            "tkr",
            &catalog,
            &state,
            Some(&shadowed_meas),
            MeasurementTrust::LocalOpenedFd,
        );
        assert_eq!(res_shadow.status, ToolVerificationStatus::ShadowedPath);
        assert!(matches!(
            enforcement_for_result(&tkr_rule, &res_shadow),
            ToolEnforcementOutcome::Deny(_)
        ));

        // 3. RTK triggers LOGS_RAW_COMMANDS capability block by default.
        let rtk_rule = ConfiguredToolRule::Public {
            name: "rtk".into(),
            binary_names: vec!["rtk".into()],
            repo: "https://github.com/example-org/rtk".into(),
            channel: ToolChannel::GithubRelease,
            allowed_capabilities_mask: 0,
            allow_build_metadata_match: false,
            local_pinned_sha256: None,
            pinned_paths: vec![],
            on_unattested_update: UnattestedToolAction::Ask,
            on_capability_violation: PolicyViolationAction::Deny,
        };
        let rtk_meas = LocalBinaryMeasurement {
            requested: "rtk".into(),
            canonical_path: PathBuf::from("/usr/local/bin/rtk"),
            sha256: rtk_sha,
            size_bytes: 100,
            is_script: false,
            shadowed_reason: None,
            declared_build_version: None,
        };
        let res_rtk = evaluate_tool_rule(
            &cfg,
            &rtk_rule,
            "rtk",
            &catalog,
            &state,
            Some(&rtk_meas),
            MeasurementTrust::LocalOpenedFd,
        );
        assert_eq!(res_rtk.status, ToolVerificationStatus::CapabilityBlocked);
        assert_eq!(res_rtk.blocked_capabilities_mask, CAP_LOGS_RAW_COMMANDS);
        assert!(matches!(
            enforcement_for_result(&rtk_rule, &res_rtk),
            ToolEnforcementOutcome::Deny(_)
        ));

        // 4. Unacknowledged private tool is hard denied until checkbox is ticked.
        let priv_unack = ConfiguredToolRule::Private {
            name: "internal-cli".into(),
            binary_names: vec!["internal-cli".into()],
            locked_paths: vec!["/usr/local/bin/internal-cli".into()],
            acknowledged_self_managed: false,
            pinned_sha256: None,
            on_hash_change: PrivateHashChangeAction::Ask,
        };
        let priv_meas = LocalBinaryMeasurement {
            requested: "internal-cli".into(),
            canonical_path: PathBuf::from("/usr/local/bin/internal-cli"),
            sha256: "c".repeat(64),
            size_bytes: 50,
            is_script: false,
            shadowed_reason: None,
            declared_build_version: None,
        };
        let res_priv = evaluate_tool_rule(
            &cfg,
            &priv_unack,
            "internal-cli",
            &catalog,
            &state,
            Some(&priv_meas),
            MeasurementTrust::LocalOpenedFd,
        );
        assert_eq!(
            res_priv.status,
            ToolVerificationStatus::PrivateUnacknowledged
        );
        assert!(matches!(
            enforcement_for_result(&priv_unack, &res_priv),
            ToolEnforcementOutcome::Deny(_)
        ));
    }

    #[test]
    fn measure_local_binary_matches_exact_sha256_vector() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("hello.sh");
        std::fs::write(&file, b"hello\n").expect("write");
        let canon = file.canonicalize().expect("canon");
        let measured = measure_local_binary("hello.sh", &canon, None).expect("measure");
        assert_eq!(
            measured.sha256,
            "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"
        );
        assert_eq!(measured.size_bytes, 6);
        assert!(!measured.is_script);
    }
}
