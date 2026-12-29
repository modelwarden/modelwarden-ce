use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::heuristics::HeuristicsConfig;
use super::output_leakage::OutputLeakageConfig;
use super::{
    BuiltinOverride, CommandNormalizerConfig, ContextSinksConfig, DangerTierConfig, DlpConfig,
    EnforcementLevel, ExemptionConfig, FileLeaseConfig, JudgeConfig, LoopPreventionConfig,
    ModelLimitConfig, ModelWardenConfig, PathPolicyConfig, PricingConfig, PromptCachingConfig,
    ProviderAccountConfig, ProviderAuthStyle, ProviderConfig, ProviderModelConfig,
    ProviderSecurityConfig, ScheduleRuleSet, StageExclusionsConfig, ThresholdConfig,
    ToolAccessConfig, ToolChainConfig,
};

/// Default filename for the peer-cluster shared HMAC/bearer secret, anchored
/// beside `config.json` unless `proxy.peer_cluster.shared_secret_file` is set.
pub const PEER_CLUSTER_SECRET_FILE: &str = "peer-cluster.secret";

/// Persistent peer-cluster sync state sidecar anchored beside `config.json`.
pub const PEER_CLUSTER_STATE_FILE: &str = "peer-cluster-state.json";

/// Prefix for portable cert-pinned one-time pairing codes (`mwpair_<base64url>`).
pub const PEER_PAIRING_CODE_PREFIX: &str = "mwpair_";

/// Maximum accepted character length of an encoded `mwpair_...` pairing code.
pub const PEER_PAIRING_CODE_MAX_LEN: usize = 4096;

/// Built-in owner-only heuristic rows that are NEVER exported in portable
/// config bundles and NEVER overwritten during inbound peer sync.
pub const PEER_SYNC_OWNER_ONLY_ROWS: [&str; 3] = [
    "session_mode_command",
    "modelwarden_protected_file",
    "modelwarden_config_writer_launch",
];

fn default_true() -> bool {
    true
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn default_peer_priority() -> u32 {
    2
}

/// Direction of configuration synchronization across configured cluster peers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerSyncTopology {
    /// No config sync (runtime session coordination may still run if enabled).
    #[default]
    Off,
    /// Authoritative primary: pushes config updates to replicas and rejects
    /// inbound config pushes.
    Primary,
    /// Passive replica: accepts pushed config updates from the primary.
    Replica,
    /// Multi-primary bidirectional sync with deterministic divergence/conflict
    /// detection.
    Bidirectional,
}

impl PeerSyncTopology {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Primary => "primary",
            Self::Replica => "replica",
            Self::Bidirectional => "bidirectional",
        }
    }
}

/// Explicit opt-in scopes governing what data may be synchronized across peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerSyncScopes {
    /// Replicate ephemeral runtime session state (goals, modes, leases, pre-grants).
    #[serde(default = "default_true")]
    pub runtime_sessions: bool,
    /// Sync routes, aliases, schedules, provider inventory, pricing, caching,
    /// and portable routing flags.
    #[serde(default = "default_true")]
    pub routes_and_providers: bool,
    /// Sync safety rules, heuristics (excluding owner-only rows), DLP, judge
    /// settings (excluding `trusted_programs`), and file-lease policy.
    #[serde(default = "default_true")]
    pub safety_and_judge: bool,
    /// Opt-in sync of inline provider/judge API credentials. Disabled by
    /// default and strictly gated on HTTPS transport.
    #[serde(default)]
    pub provider_credentials: bool,
}

impl Default for PeerSyncScopes {
    fn default() -> Self {
        Self {
            runtime_sessions: true,
            routes_and_providers: true,
            safety_and_judge: true,
            provider_credentials: false,
        }
    }
}

impl PeerSyncScopes {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Compute the effective scope intersection between two peers.
    ///
    /// Fail-closed: `provider_credentials` is strictly stripped whenever
    /// `transport_is_tls` is `false`.
    pub fn intersect(&self, other: &Self, transport_is_tls: bool) -> Self {
        Self {
            runtime_sessions: self.runtime_sessions && other.runtime_sessions,
            routes_and_providers: self.routes_and_providers && other.routes_and_providers,
            safety_and_judge: self.safety_and_judge && other.safety_and_judge,
            provider_credentials: self.provider_credentials
                && other.provider_credentials
                && transport_is_tls,
        }
    }
}

/// One remote ModelWarden proxy peer in the cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerNodeConfig {
    /// Stable node identifier (`[A-Za-z0-9._-]{1,64}`, unique across peers).
    pub id: String,
    /// Base HTTP(S) URL of the peer proxy (no whitespace, control chars, or
    /// embedded userinfo).
    pub base_url: String,
    /// Failover priority (`>= 1`; `1` = load-balanced with primary, `2+` =
    /// ordered standby failover).
    #[serde(default = "default_peer_priority")]
    pub priority: u32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_api_key_file: Option<PathBuf>,
    /// Optional SHA-256 hex fingerprint (64 hex chars) pinning the peer's TLS
    /// leaf certificate DER (populated automatically by `mwpair_...` pairing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_cert_sha256: Option<String>,
    /// Opt-in flag to mirror pending approval prompts to/from this peer.
    #[serde(default, skip_serializing_if = "is_false")]
    pub share_approvals: bool,
}

impl PeerNodeConfig {
    /// True when this peer's `base_url` uses HTTPS transport.
    pub fn is_tls(&self) -> bool {
        self.base_url.starts_with("https://")
    }
}

/// Multi-proxy peer cluster coordination and configurable config sync settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerClusterConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default)]
    pub sync_topology: PeerSyncTopology,
    #[serde(default = "default_true")]
    pub forward_edits_to_primary: bool,
    #[serde(default = "default_true")]
    pub auto_publish_client_discovery: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_secret_file: Option<PathBuf>,
    #[serde(default)]
    pub scopes: PeerSyncScopes,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<PeerNodeConfig>,
    /// Inbound-only peer node IDs explicitly opted in for linked pending approvals.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub share_approvals_inbound_peers: Vec<String>,
}

impl Default for PeerClusterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            node_id: None,
            sync_topology: PeerSyncTopology::Off,
            forward_edits_to_primary: true,
            auto_publish_client_discovery: true,
            shared_secret_file: None,
            scopes: PeerSyncScopes::default(),
            peers: Vec::new(),
            share_approvals_inbound_peers: Vec::new(),
        }
    }
}

/// Validate a cluster `node_id` or `peer.id`: 1..=64 ASCII `[A-Za-z0-9._-]`.
pub fn is_valid_peer_node_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Validate a 64-character hexadecimal SHA-256 digest / 256-bit hex secret.
pub fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Generate a 256-bit (64 lowercase hex char) CSPRNG secret for peer-cluster
/// HMAC auth or one-time pairing codes.
pub fn generate_peer_hex_secret() -> Result<zeroize::Zeroizing<String>, String> {
    let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(bytes.as_mut())
        .map_err(|error| format!("OS CSPRNG unavailable for peer secret generation: {error}"))?;
    let mut out = String::with_capacity(64);
    for byte in bytes.iter() {
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(zeroize::Zeroizing::new(out))
}

/// Portable one-time pairing payload encoded inside `mwpair_<base64url(JSON)>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerPairingTokenPayload {
    /// Format version (currently `1`).
    pub v: u8,
    /// Reachable `http://` or `https://` base URL of the receiving peer proxy.
    pub u: String,
    /// Stable node identifier of the receiving peer proxy.
    pub n: String,
    /// Optional 64-hex SHA-256 fingerprint of the receiver's active TLS leaf
    /// certificate DER (present whenever receiver listens on `https://`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fp: Option<String>,
    /// 256-bit (64-hex) single-use pairing secret held in receiver RAM.
    pub t: String,
    /// Expiration timestamp in Unix epoch seconds.
    pub exp: u64,
}

fn validate_pairing_base_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("pairing URL must not be empty".into());
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err("pairing URL must not contain whitespace or control characters".into());
    }
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
        return Err("pairing URL must start with http:// or https://".into());
    }
    let parsed =
        url::Url::parse(trimmed).map_err(|_| "pairing URL is not valid HTTP(S)".to_string())?;
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err("pairing URL must include a non-empty host".into());
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || url_authority_has_userinfo(trimmed)
    {
        return Err("pairing URL must not contain embedded credentials".into());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("pairing URL must not include a query string or fragment".into());
    }
    Ok(trimmed.to_string())
}

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn encode_base64url_nopad(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut chunks = input.chunks_exact(3);
    for chunk in &mut chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[(n & 0x3f) as usize] as char);
    }
    match chunks.remainder() {
        [a] => {
            let n = (*a as u32) << 16;
            out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
            out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        }
        [a, b] => {
            let n = ((*a as u32) << 16) | ((*b as u32) << 8);
            out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
            out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
            out.push(B64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        }
        _ => {}
    }
    out
}

fn decode_base64url_char(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn decode_base64url(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim_end_matches('=');
    let pad_len = input.len() - trimmed.len();
    if pad_len > 2 {
        return Err("invalid base64url padding".into());
    }
    if pad_len > 0 && !input.len().is_multiple_of(4) {
        return Err("invalid padded base64url length".into());
    }
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 == 1 {
        return Err("invalid base64url length".into());
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut chunks = bytes.chunks_exact(4);
    for chunk in &mut chunks {
        let a = decode_base64url_char(chunk[0]).ok_or("invalid base64url character")?;
        let b = decode_base64url_char(chunk[1]).ok_or("invalid base64url character")?;
        let c = decode_base64url_char(chunk[2]).ok_or("invalid base64url character")?;
        let d = decode_base64url_char(chunk[3]).ok_or("invalid base64url character")?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
    }
    match chunks.remainder() {
        [] => {}
        [c0, c1] => {
            let a = decode_base64url_char(*c0).ok_or("invalid base64url character")?;
            let b = decode_base64url_char(*c1).ok_or("invalid base64url character")?;
            if (b & 0x0f) != 0 {
                return Err("non-canonical trailing base64url bits".into());
            }
            out.push((a << 2) | (b >> 4));
        }
        [c0, c1, c2] => {
            let a = decode_base64url_char(*c0).ok_or("invalid base64url character")?;
            let b = decode_base64url_char(*c1).ok_or("invalid base64url character")?;
            let c = decode_base64url_char(*c2).ok_or("invalid base64url character")?;
            if (c & 0x03) != 0 {
                return Err("non-canonical trailing base64url bits".into());
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        }
        _ => return Err("invalid base64url length".into()),
    }
    Ok(out)
}

impl PeerPairingTokenPayload {
    /// Validate and normalize fields in place (lowercase hex for `fp` and `t`,
    /// stripped trailing `/` on `u`).
    pub fn validate_and_normalize(&mut self) -> Result<(), String> {
        if self.v != 1 {
            return Err(format!("unsupported pairing code version {}", self.v));
        }
        self.u = validate_pairing_base_url(&self.u)?;
        let node = self.n.trim().to_string();
        if !is_valid_peer_node_id(&node) {
            return Err("pairing node_id must be 1..=64 ASCII [A-Za-z0-9._-] characters".into());
        }
        self.n = node;
        if let Some(fp) = &self.fp {
            let clean_fp = fp.trim();
            if !is_valid_sha256_hex(clean_fp) {
                return Err("pairing certificate fingerprint must be 64 hex characters".into());
            }
            if !self.u.starts_with("https://") {
                return Err("pairing certificate fingerprint requires an https:// URL".into());
            }
            self.fp = Some(clean_fp.to_ascii_lowercase());
        }
        let clean_t = self.t.trim();
        if !is_valid_sha256_hex(clean_t) {
            return Err("pairing one-time secret must be 64 hex characters".into());
        }
        self.t = clean_t.to_ascii_lowercase();
        if self.exp == 0 {
            return Err("pairing expiration timestamp must be non-zero".into());
        }
        Ok(())
    }

    /// Encode this pairing payload into a canonical `mwpair_<base64url>` string.
    pub fn encode(&self) -> Result<String, String> {
        let mut normalized = self.clone();
        normalized.validate_and_normalize()?;
        let json_bytes = serde_json::to_vec(&normalized)
            .map_err(|error| format!("failed to serialize pairing code: {error}"))?;
        let encoded = format!(
            "{PEER_PAIRING_CODE_PREFIX}{}",
            encode_base64url_nopad(&json_bytes)
        );
        if encoded.len() > PEER_PAIRING_CODE_MAX_LEN {
            return Err("encoded pairing code exceeds maximum allowed length".into());
        }
        Ok(encoded)
    }

    /// Decode and validate a `mwpair_...` pairing code string.
    pub fn decode(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("pairing code is empty".into());
        }
        if trimmed.len() > PEER_PAIRING_CODE_MAX_LEN {
            return Err("pairing code exceeds maximum allowed length".into());
        }
        let body = trimmed
            .strip_prefix(PEER_PAIRING_CODE_PREFIX)
            .ok_or_else(|| format!("pairing code must start with '{PEER_PAIRING_CODE_PREFIX}'"))?;
        let json_bytes = decode_base64url(body)?;
        let mut payload: Self = serde_json::from_slice(&json_bytes)
            .map_err(|error| format!("invalid pairing code payload: {error}"))?;
        payload.validate_and_normalize()?;
        Ok(payload)
    }
}

fn is_empty_or_invalid_path(path: &Path) -> bool {
    path.as_os_str().is_empty()
        || path
            .to_str()
            .is_some_and(|text| text.trim().is_empty() || text.contains('\0'))
}

fn url_authority_has_userinfo(raw_url: &str) -> bool {
    let Some((_, rest)) = raw_url.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    authority.contains('@')
}

impl PeerClusterConfig {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// True when this proxy has opted in to linked approvals for the given peer
    /// (checking enabled outbound peers first, then inbound-only opt-ins).
    /// Always `false` when `self.enabled` is `false`.
    pub fn shares_approvals_with(&self, peer_id: Option<&str>, remote_node_id: &str) -> bool {
        self.shares_approvals_with_alias(peer_id, remote_node_id, None)
    }

    /// Like [`Self::shares_approvals_with`], also considering a recorded
    /// `remote_node_id -> local_peer_id` alias.
    pub fn shares_approvals_with_alias(
        &self,
        peer_id: Option<&str>,
        remote_node_id: &str,
        alias_peer_id: Option<&str>,
    ) -> bool {
        if !self.enabled {
            return false;
        }
        let outbound_match = self.peers.iter().any(|peer| {
            peer.enabled
                && peer.share_approvals
                && (peer_id.is_some_and(|id| peer.id == id)
                    || alias_peer_id.is_some_and(|id| peer.id == id)
                    || (!remote_node_id.is_empty() && peer.id == remote_node_id))
        });
        if outbound_match {
            return true;
        }
        !remote_node_id.is_empty()
            && self
                .share_approvals_inbound_peers
                .iter()
                .any(|id| id == remote_node_id)
    }

    /// True when peer coordination is enabled and at least one outbound or
    /// inbound-only peer has linked approvals enabled.
    pub fn any_approval_link_enabled(&self) -> bool {
        self.enabled
            && (self.peers.iter().any(|p| p.enabled && p.share_approvals)
                || !self.share_approvals_inbound_peers.is_empty())
    }

    /// Resolve the shared cluster secret file path: uses `shared_secret_file`
    /// when configured (resolved relative to `config_dir` if relative), or
    /// `config_dir.join(PEER_CLUSTER_SECRET_FILE)` by default.
    pub fn effective_secret_path(&self, config_dir: &Path) -> PathBuf {
        match &self.shared_secret_file {
            Some(path) if path.is_absolute() => path.clone(),
            Some(path) => config_dir.join(path),
            None => config_dir.join(PEER_CLUSTER_SECRET_FILE),
        }
    }

    /// Resolve the persistent peer-cluster sync state file path beside `config_dir`.
    pub fn state_path(config_dir: &Path) -> PathBuf {
        config_dir.join(PEER_CLUSTER_STATE_FILE)
    }

    /// Structural and security validation for `proxy.peer_cluster`.
    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if let Some(node_id) = &self.node_id
            && !is_valid_peer_node_id(node_id)
        {
            errors.push(
                "proxy.peer_cluster.node_id must be 1..=64 ASCII [A-Za-z0-9._-] characters".into(),
            );
        }
        if let Some(secret_file) = &self.shared_secret_file
            && is_empty_or_invalid_path(secret_file)
        {
            errors.push(
                "proxy.peer_cluster.shared_secret_file must not be empty or contain NUL".into(),
            );
        }
        let mut seen_ids = HashSet::new();
        for (index, peer) in self.peers.iter().enumerate() {
            let prefix = format!("proxy.peer_cluster.peers[{index}]");
            if !is_valid_peer_node_id(&peer.id) {
                errors.push(format!(
                    "{prefix}.id must be 1..=64 ASCII [A-Za-z0-9._-] characters"
                ));
            } else if !seen_ids.insert(peer.id.as_str()) {
                errors.push(format!("{prefix}.id {:?} is duplicated", peer.id));
            }
            if peer.priority == 0 {
                errors.push(format!("{prefix}.priority must be >= 1"));
            }
            if peer
                .base_url
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
            {
                errors.push(format!(
                    "{prefix}.base_url must not contain whitespace or control characters"
                ));
            } else if !(peer.base_url.starts_with("http://")
                || peer.base_url.starts_with("https://"))
            {
                errors.push(format!(
                    "{prefix}.base_url must start with http:// or https://"
                ));
            } else {
                match url::Url::parse(&peer.base_url) {
                    Ok(parsed) => {
                        if parsed.host_str().is_none_or(str::is_empty) {
                            errors.push(format!("{prefix}.base_url must include a non-empty host"));
                        }
                        if !parsed.username().is_empty()
                            || parsed.password().is_some()
                            || url_authority_has_userinfo(&peer.base_url)
                        {
                            errors.push(format!(
                                "{prefix}.base_url must not contain embedded credentials"
                            ));
                        }
                    }
                    Err(_) => {
                        errors.push(format!("{prefix}.base_url is not a valid HTTP(S) URL"));
                    }
                }
                if self.enabled
                    && self.scopes.provider_credentials
                    && peer.enabled
                    && !peer.base_url.starts_with("https://")
                {
                    errors.push(format!(
                        "{prefix}.base_url must use https:// when proxy.peer_cluster.scopes.provider_credentials is enabled"
                    ));
                }
            }
            if let Some(ca_cert_path) = &peer.ca_cert_path
                && is_empty_or_invalid_path(ca_cert_path)
            {
                errors.push(format!("{prefix}.ca_cert_path must not be empty"));
            }
            if let Some(api_key_file) = &peer.client_api_key_file
                && is_empty_or_invalid_path(api_key_file)
            {
                errors.push(format!("{prefix}.client_api_key_file must not be empty"));
            }
            if let Some(fp) = &peer.pinned_cert_sha256 {
                if !is_valid_sha256_hex(fp) {
                    errors.push(format!(
                        "{prefix}.pinned_cert_sha256 must be 64 hexadecimal SHA-256 characters"
                    ));
                }
                if !peer.base_url.starts_with("https://") {
                    errors.push(format!(
                        "{prefix}.pinned_cert_sha256 requires an https:// base_url"
                    ));
                }
            }
        }
        if self.share_approvals_inbound_peers.len() > 64 {
            errors.push(
                "proxy.peer_cluster.share_approvals_inbound_peers must contain at most 64 entries"
                    .into(),
            );
        }
        let mut seen_inbound_share = HashSet::new();
        for (index, inbound_id) in self.share_approvals_inbound_peers.iter().enumerate() {
            let prefix = format!("proxy.peer_cluster.share_approvals_inbound_peers[{index}]");
            if !is_valid_peer_node_id(inbound_id) {
                errors.push(format!(
                    "{prefix} must be 1..=64 ASCII [A-Za-z0-9._-] characters"
                ));
            } else if !seen_inbound_share.insert(inbound_id.as_str()) {
                errors.push(format!("{prefix} {inbound_id:?} is duplicated"));
            }
        }
        errors
    }
}

/// Portable routes, provider inventory, pricing, caching, and routing flags.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableRoutesProviders {
    #[serde(
        default,
        serialize_with = "super::serialization::serialize_hashmap_sorted"
    )]
    pub route: HashMap<String, Vec<ProviderConfig>>,
    #[serde(
        default,
        deserialize_with = "super::model_aliases::deny_duplicate_keys",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub model_aliases: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    #[serde(
        default,
        deserialize_with = "super::provider_schedules::deny_duplicate_schedule_keys",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub provider_schedules: BTreeMap<String, BTreeMap<String, ScheduleRuleSet>>,
    #[serde(default)]
    pub provider_config_version: u32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub provider_accounts: BTreeMap<String, ProviderAccountConfig>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub provider_models: BTreeMap<String, ProviderModelConfig>,
    #[serde(
        default,
        serialize_with = "super::serialization::serialize_hashmap_sorted"
    )]
    pub model_limits: HashMap<String, ModelLimitConfig>,
    #[serde(
        default,
        serialize_with = "super::serialization::serialize_hashmap_sorted",
        skip_serializing_if = "HashMap::is_empty"
    )]
    pub route_judge_policies: HashMap<String, super::RouteJudgePolicy>,
    #[serde(default)]
    pub provider_security: ProviderSecurityConfig,
    #[serde(default)]
    pub pricing: PricingConfig,
    #[serde(default)]
    pub prompt_caching: PromptCachingConfig,
    #[serde(default)]
    pub prefer_native_thinking_on_failover: bool,
    #[serde(default)]
    pub native_thinking_budgets: bool,
    #[serde(default)]
    pub expose_cost_headers: bool,
}

/// Portable safety policy, heuristics (without owner-only rows), DLP, judge
/// settings (without `trusted_programs`), and file-lease policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableSafetyJudge {
    #[serde(default = "super::defaults::default_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub heuristics_only: bool,
    #[serde(default)]
    pub heuristics: HeuristicsConfig,
    #[serde(default)]
    pub judge: JudgeConfig,
    #[serde(default)]
    pub dlp: DlpConfig,
    #[serde(default = "super::defaults::default_thresholds")]
    pub thresholds: ThresholdConfig,
    #[serde(default)]
    pub allowlist: Vec<String>,
    #[serde(default)]
    pub denylist: Vec<String>,
    #[serde(default)]
    pub tool_access: ToolAccessConfig,
    #[serde(default)]
    pub output_leakage: OutputLeakageConfig,
    #[serde(default)]
    pub safe_bash_commands: Vec<String>,
    #[serde(default)]
    pub trusted_directories: Vec<String>,
    #[serde(default)]
    pub loop_prevention: LoopPreventionConfig,
    #[serde(default = "super::defaults::default_on_error")]
    pub on_error: String,
    #[serde(default)]
    pub redact_keys: Vec<String>,
    #[serde(
        default,
        serialize_with = "super::serialization::serialize_hashmap_sorted"
    )]
    pub builtin_overrides: HashMap<String, BuiltinOverride>,
    #[serde(default)]
    pub blocklist_patterns: Vec<serde_json::Value>,
    #[serde(default)]
    pub heuristic_patterns: Vec<serde_json::Value>,
    #[serde(
        default,
        serialize_with = "super::serialization::serialize_hashmap_sorted"
    )]
    pub tool_categories: HashMap<String, String>,
    #[serde(default = "super::defaults::default_policy_profile")]
    pub policy_profile: String,
    #[serde(default)]
    pub context_sinks: ContextSinksConfig,
    #[serde(default)]
    pub tool_chains: ToolChainConfig,
    #[serde(default)]
    pub command_normalizer: CommandNormalizerConfig,
    #[serde(default)]
    pub enforcement: EnforcementLevel,
    #[serde(default)]
    pub stage_exclusions: StageExclusionsConfig,
    #[serde(default)]
    pub path_policy: PathPolicyConfig,
    #[serde(default)]
    pub policy_exemptions: ExemptionConfig,
    #[serde(default)]
    pub danger_tiers: DangerTierConfig,
    #[serde(default)]
    pub file_leases: FileLeaseConfig,
}

/// Scoped portable configuration snapshot exchanged between cluster peers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableConfigBundle {
    pub scopes: PeerSyncScopes,
    pub credentials_included: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routes_and_providers: Option<PortableRoutesProviders>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safety_and_judge: Option<PortableSafetyJudge>,
}

fn is_owner_only_row_name(name: &str) -> bool {
    let trimmed = name.trim();
    PEER_SYNC_OWNER_ONLY_ROWS
        .iter()
        .any(|row| row.eq_ignore_ascii_case(trimmed))
}

fn is_owner_only_heuristic_pattern(value: &serde_json::Value) -> bool {
    value
        .get("name")
        .and_then(serde_json::Value::as_str)
        .is_some_and(is_owner_only_row_name)
}

fn strip_account_credentials(account: &mut ProviderAccountConfig) {
    account.api_key.clear();
    account.api_keys.clear();
    account.api_key_ref = None;
    account.api_key_refs.clear();
}

fn strip_route_provider_credentials(provider: &mut ProviderConfig) {
    provider.api_key.clear();
    provider.api_keys.clear();
    provider.api_key_ref = None;
}

fn strip_judge_provider_credentials(slot: &mut super::JudgeProvider) {
    slot.api_key.clear();
    slot.api_key_ref = None;
}

/// Extract a scoped portable configuration bundle from `config`.
///
/// Always strips `PEER_SYNC_OWNER_ONLY_ROWS` from `heuristic_patterns` and
/// `heuristics.pattern_tiers`, and always clears `judge.trusted_programs`.
/// When `!scopes.provider_credentials`, strips all inline API keys and secret
/// references from `provider_accounts`, `route` providers, and
/// `judge.provider_chain`.
pub fn extract_portable_bundle(
    config: &ModelWardenConfig,
    scopes: &PeerSyncScopes,
) -> PortableConfigBundle {
    let routes_and_providers = if scopes.routes_and_providers {
        let mut route = config.route.clone();
        let mut provider_accounts = config.provider_accounts.clone();
        if !scopes.provider_credentials {
            for account in provider_accounts.values_mut() {
                strip_account_credentials(account);
            }
            for providers in route.values_mut() {
                for provider in providers.iter_mut() {
                    strip_route_provider_credentials(provider);
                }
            }
        }
        Some(PortableRoutesProviders {
            route,
            model_aliases: config.model_aliases.clone(),
            timezone: config.timezone.clone(),
            provider_schedules: config.provider_schedules.clone(),
            provider_config_version: config.provider_config_version,
            provider_accounts,
            provider_models: config.provider_models.clone(),
            model_limits: config.model_limits.clone(),
            route_judge_policies: config.route_judge_policies.clone(),
            provider_security: config.provider_security.clone(),
            pricing: config.pricing.clone(),
            prompt_caching: config.prompt_caching.clone(),
            prefer_native_thinking_on_failover: config.proxy.prefer_native_thinking_on_failover,
            native_thinking_budgets: config.proxy.native_thinking_budgets,
            expose_cost_headers: config.proxy.expose_cost_headers,
        })
    } else {
        None
    };

    let safety_and_judge = if scopes.safety_and_judge {
        let mut heuristics = config.heuristics.clone();
        heuristics
            .pattern_tiers
            .retain(|name, _| !is_owner_only_row_name(name));

        let heuristic_patterns = config
            .heuristic_patterns
            .iter()
            .filter(|value| !is_owner_only_heuristic_pattern(value))
            .cloned()
            .collect();

        let mut judge = config.judge.clone();
        judge.trusted_programs.clear();
        if !scopes.provider_credentials {
            for slot in &mut judge.provider_chain {
                strip_judge_provider_credentials(slot);
            }
        }

        Some(PortableSafetyJudge {
            enabled: config.enabled,
            heuristics_only: config.heuristics_only,
            heuristics,
            judge,
            dlp: config.dlp.clone(),
            thresholds: config.thresholds.clone(),
            allowlist: config.allowlist.clone(),
            denylist: config.denylist.clone(),
            tool_access: config.tool_access.clone(),
            output_leakage: config.output_leakage.clone(),
            safe_bash_commands: config.safe_bash_commands.clone(),
            trusted_directories: config.trusted_directories.clone(),
            loop_prevention: config.loop_prevention.clone(),
            on_error: config.on_error.clone(),
            redact_keys: config.redact_keys.clone(),
            builtin_overrides: config.builtin_overrides.clone(),
            blocklist_patterns: config.blocklist_patterns.clone(),
            heuristic_patterns,
            tool_categories: config.tool_categories.clone(),
            policy_profile: config.policy_profile.clone(),
            context_sinks: config.context_sinks.clone(),
            tool_chains: config.tool_chains.clone(),
            command_normalizer: config.command_normalizer.clone(),
            enforcement: config.enforcement,
            stage_exclusions: config.stage_exclusions.clone(),
            path_policy: config.path_policy.clone(),
            policy_exemptions: config.policy_exemptions.clone(),
            danger_tiers: config.danger_tiers.clone(),
            file_leases: config.file_leases.clone(),
        })
    } else {
        None
    };

    PortableConfigBundle {
        scopes: *scopes,
        credentials_included: scopes.provider_credentials,
        routes_and_providers,
        safety_and_judge,
    }
}

fn canonicalize_json_value(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(String, serde_json::Value)> = map
                .into_iter()
                .map(|(k, v)| (k, canonicalize_json_value(v)))
                .collect();
            entries.sort_by(|(a, _), (b, _)| a.cmp(b));
            let mut sorted = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                sorted.insert(k, v);
            }
            serde_json::Value::Object(sorted)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.into_iter().map(canonicalize_json_value).collect())
        }
        other => other,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

#[derive(Serialize)]
struct CanonicalDigestPayload<'a> {
    credentials_included: bool,
    routes_and_providers: Option<&'a PortableRoutesProviders>,
    safety_and_judge: Option<&'a PortableSafetyJudge>,
}

/// Compute the deterministic canonical SHA-256 hex digest of a portable bundle
/// (recursively sorting all JSON object keys).
pub fn bundle_digest(bundle: &PortableConfigBundle) -> String {
    let payload = CanonicalDigestPayload {
        credentials_included: bundle.credentials_included,
        routes_and_providers: bundle.routes_and_providers.as_ref(),
        safety_and_judge: bundle.safety_and_judge.as_ref(),
    };
    let value = serde_json::to_value(&payload).unwrap_or(serde_json::Value::Null);
    let canonical = canonicalize_json_value(value);
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    sha256_hex(&bytes)
}

/// Extract the portable bundle for `scopes` and compute its canonical SHA-256
/// hex digest.
pub fn portable_digest(config: &ModelWardenConfig, scopes: &PeerSyncScopes) -> String {
    let bundle = extract_portable_bundle(config, scopes);
    bundle_digest(&bundle)
}

fn find_matching_local_route_provider(
    incoming: &ProviderConfig,
    local_providers: &[ProviderConfig],
    used: &[bool],
) -> Option<usize> {
    if !incoming.name.is_empty()
        && let Some(idx) = local_providers.iter().enumerate().find_map(|(i, lp)| {
            (!used[i]
                && lp.provider_ref.is_none()
                && lp.name == incoming.name
                && lp.endpoint == incoming.endpoint
                && lp.model == incoming.model)
                .then_some(i)
        })
    {
        return Some(idx);
    }
    if !incoming.endpoint.is_empty()
        && let Some(idx) = local_providers.iter().enumerate().find_map(|(i, lp)| {
            (!used[i]
                && lp.provider_ref.is_none()
                && lp.endpoint == incoming.endpoint
                && lp.model == incoming.model)
                .then_some(i)
        })
    {
        return Some(idx);
    }
    if !incoming.name.is_empty()
        && let Some(idx) = local_providers.iter().enumerate().find_map(|(i, lp)| {
            (!used[i] && lp.provider_ref.is_none() && lp.name == incoming.name).then_some(i)
        })
    {
        return Some(idx);
    }
    None
}

fn find_matching_local_judge_slot(
    incoming: &super::JudgeProvider,
    local_chain: &[super::JudgeProvider],
    used: &[bool],
) -> Option<usize> {
    if (!incoming.endpoint.is_empty() || !incoming.model.is_empty())
        && let Some(idx) = local_chain.iter().enumerate().find_map(|(i, ls)| {
            (!used[i]
                && ls.provider_ref.is_none()
                && ls.license_provider.is_none()
                && ls.endpoint == incoming.endpoint
                && ls.model == incoming.model)
                .then_some(i)
        })
    {
        return Some(idx);
    }
    if !incoming.endpoint.is_empty()
        && let Some(idx) = local_chain.iter().enumerate().find_map(|(i, ls)| {
            (!used[i]
                && ls.provider_ref.is_none()
                && ls.license_provider.is_none()
                && ls.endpoint == incoming.endpoint)
                .then_some(i)
        })
    {
        return Some(idx);
    }
    if !incoming.model.is_empty()
        && let Some(idx) = local_chain.iter().enumerate().find_map(|(i, ls)| {
            (!used[i]
                && ls.provider_ref.is_none()
                && ls.license_provider.is_none()
                && ls.model == incoming.model)
                .then_some(i)
        })
    {
        return Some(idx);
    }
    None
}

/// Fail-closed merge of an inbound `PortableConfigBundle` onto `local` under
/// `effective_scopes`.
///
/// Guarantees:
/// - All machine-local and owner-only fields remain strictly identical to `local`.
/// - Scopes not enabled in `effective_scopes` never mutate `local`.
/// - `judge.trusted_programs` and `PEER_SYNC_OWNER_ONLY_ROWS` entries in
///   `heuristics.pattern_tiers` / `heuristic_patterns` always remain identical
///   to `local`.
/// - Whenever `!(effective_scopes.provider_credentials && bundle.credentials_included)`,
///   no credentials from `bundle` are ever accepted and all existing local
///   credentials on matching accounts/routes/judge slots are preserved.
pub fn merge_portable_bundle(
    local: &ModelWardenConfig,
    bundle: &PortableConfigBundle,
    effective_scopes: &PeerSyncScopes,
) -> ModelWardenConfig {
    let mut merged = local.clone();
    let sync_creds = effective_scopes.provider_credentials && bundle.credentials_included;

    if effective_scopes.routes_and_providers
        && let Some(incoming) = &bundle.routes_and_providers
    {
        let mut accounts = incoming.provider_accounts.clone();
        if !sync_creds {
            for (account_id, account) in &mut accounts {
                strip_account_credentials(account);
                let incoming_uses_non_key_auth = account.auth.is_some()
                    || account
                        .transports
                        .values()
                        .any(|t| t.auth_style == ProviderAuthStyle::ClaudeClientLogin);
                if !incoming_uses_non_key_auth
                    && let Some(local_account) = local.provider_accounts.get(account_id)
                {
                    account.api_key = local_account.api_key.clone();
                    account.api_keys = local_account.api_keys.clone();
                    account.api_key_ref = local_account.api_key_ref.clone();
                    account.api_key_refs = local_account.api_key_refs.clone();
                }
            }
        }

        let mut route = incoming.route.clone();
        if !sync_creds {
            for (route_name, providers) in &mut route {
                for provider in providers.iter_mut() {
                    strip_route_provider_credentials(provider);
                }
                if let Some(local_providers) = local.route.get(route_name) {
                    let mut used = vec![false; local_providers.len()];
                    for provider in providers.iter_mut() {
                        if provider.provider_ref.is_some()
                            || provider.auth.is_some()
                            || provider.auth_style == Some(ProviderAuthStyle::ClaudeClientLogin)
                        {
                            continue;
                        }
                        if let Some(idx) =
                            find_matching_local_route_provider(provider, local_providers, &used)
                        {
                            used[idx] = true;
                            provider.api_key = local_providers[idx].api_key.clone();
                            provider.api_keys = local_providers[idx].api_keys.clone();
                            provider.api_key_ref = local_providers[idx].api_key_ref.clone();
                        }
                    }
                }
            }
        }

        merged.route = route;
        merged.model_aliases = incoming.model_aliases.clone();
        merged.timezone = incoming.timezone.clone();
        merged.provider_schedules = incoming.provider_schedules.clone();
        merged.provider_config_version = incoming.provider_config_version;
        merged.provider_accounts = accounts;
        merged.provider_models = incoming.provider_models.clone();
        merged.model_limits = incoming.model_limits.clone();
        merged.route_judge_policies = incoming.route_judge_policies.clone();
        merged.provider_security = incoming.provider_security.clone();
        merged.pricing = incoming.pricing.clone();
        merged.prompt_caching = incoming.prompt_caching.clone();
        merged.proxy.prefer_native_thinking_on_failover =
            incoming.prefer_native_thinking_on_failover;
        merged.proxy.native_thinking_budgets = incoming.native_thinking_budgets;
        merged.proxy.expose_cost_headers = incoming.expose_cost_headers;
    }

    if effective_scopes.safety_and_judge
        && let Some(incoming) = &bundle.safety_and_judge
    {
        let mut heuristics = incoming.heuristics.clone();
        heuristics
            .pattern_tiers
            .retain(|name, _| !is_owner_only_row_name(name));
        for (name, tier) in &local.heuristics.pattern_tiers {
            if is_owner_only_row_name(name) {
                heuristics.pattern_tiers.insert(name.clone(), *tier);
            }
        }

        let mut heuristic_patterns: Vec<serde_json::Value> = incoming
            .heuristic_patterns
            .iter()
            .filter(|value| !is_owner_only_heuristic_pattern(value))
            .cloned()
            .collect();
        for row in &local.heuristic_patterns {
            if is_owner_only_heuristic_pattern(row) {
                heuristic_patterns.push(row.clone());
            }
        }

        let mut judge = incoming.judge.clone();
        judge.trusted_programs = local.judge.trusted_programs.clone();
        if !sync_creds {
            for slot in &mut judge.provider_chain {
                strip_judge_provider_credentials(slot);
            }
            let mut used = vec![false; local.judge.provider_chain.len()];
            for slot in &mut judge.provider_chain {
                if slot.provider_ref.is_some() || slot.license_provider.is_some() {
                    continue;
                }
                if let Some(idx) =
                    find_matching_local_judge_slot(slot, &local.judge.provider_chain, &used)
                {
                    used[idx] = true;
                    slot.api_key = local.judge.provider_chain[idx].api_key.clone();
                    slot.api_key_ref = local.judge.provider_chain[idx].api_key_ref.clone();
                }
            }
        }

        merged.enabled = incoming.enabled;
        merged.heuristics_only = incoming.heuristics_only;
        merged.heuristics = heuristics;
        merged.judge = judge;
        merged.dlp = incoming.dlp.clone();
        merged.thresholds = incoming.thresholds.clone();
        merged.allowlist = incoming.allowlist.clone();
        merged.denylist = incoming.denylist.clone();
        merged.tool_access = incoming.tool_access.clone();
        merged.output_leakage = incoming.output_leakage.clone();
        merged.safe_bash_commands = incoming.safe_bash_commands.clone();
        merged.trusted_directories = incoming.trusted_directories.clone();
        merged.loop_prevention = incoming.loop_prevention.clone();
        merged.on_error = incoming.on_error.clone();
        merged.redact_keys = incoming.redact_keys.clone();
        merged.builtin_overrides = incoming.builtin_overrides.clone();
        merged.blocklist_patterns = incoming.blocklist_patterns.clone();
        merged.heuristic_patterns = heuristic_patterns;
        merged.tool_categories = incoming.tool_categories.clone();
        merged.policy_profile = incoming.policy_profile.clone();
        merged.context_sinks = incoming.context_sinks.clone();
        merged.tool_chains = incoming.tool_chains.clone();
        merged.command_normalizer = incoming.command_normalizer.clone();
        merged.enforcement = incoming.enforcement;
        merged.stage_exclusions = incoming.stage_exclusions.clone();
        merged.path_policy = incoming.path_policy.clone();
        merged.policy_exemptions = incoming.policy_exemptions.clone();
        merged.danger_tiers = incoming.danger_tiers.clone();
        merged.file_leases = incoming.file_leases.clone();
    }

    merged
}

/// Operator resolution choice when bidirectional sync is paused on conflict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerConflictResolution {
    KeepLocal,
    AcceptRemote,
}

/// Maximum number of inbound-paired peer records retained in `PeerSyncState`
/// so rotating peer headers cannot grow `peer-cluster-state.json` unboundedly.
pub const MAX_TRACKED_INBOUND_PEERS: usize = 32;

/// Persisted/live record of a paired peer that dials into this node (for example,
/// a loopback-bound workstation `127.0.0.1:3758` reverse-polling a LAN/NAS proxy).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundPeerRecord {
    pub node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_topology: Option<PeerSyncTopology>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_in_sync: Option<bool>,
    #[serde(default)]
    pub last_seen_epoch_secs: u64,
    #[serde(default)]
    pub paired_at_epoch_secs: u64,
    #[serde(default)]
    pub over_tls: bool,
}

/// Compact summary of one locally routable route advertised by a peer proxy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeerRouteSummary {
    pub route: String,
    pub owner_node_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    pub active_provider_count: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub formats: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_limits: Option<ModelLimitConfig>,
    #[serde(default)]
    pub updated_at_epoch_secs: u64,
}

/// Persisted synchronization cursor and conflict state for a cluster node.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PeerSyncState {
    #[serde(default)]
    pub sync_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_digest: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub peer_synced_digests: BTreeMap<String, String>,
    /// Maps a remote node's self-reported `node_id` to the configured local
    /// `PeerNodeConfig::id` so alternating inbound/outbound sync updates the
    /// same peer cursor even when `peer.id != remote.node_id`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub peer_node_aliases: BTreeMap<String, String>,
    /// Authenticated peers that dial into this proxy (capped at
    /// `MAX_TRACKED_INBOUND_PEERS` by oldest `last_seen_epoch_secs`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub inbound_peers: BTreeMap<String, InboundPeerRecord>,
    /// Persisted federated catalog of routes advertised by each peer profile.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub peer_routes: BTreeMap<String, Vec<PeerRouteSummary>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync_at_epoch_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync_peer_id: Option<String>,
    #[serde(default)]
    pub conflict_paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_remote_node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_remote_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_remote_bundle: Option<PortableConfigBundle>,
}

impl PeerSyncState {
    /// Return the last agreed canonical digest for `peer_id` (falling back to
    /// `last_synced_digest` when no peer-specific cursor has been recorded yet).
    pub fn base_digest_for_peer(&self, peer_id: &str) -> Option<&str> {
        self.peer_synced_digests
            .get(peer_id)
            .map(String::as_str)
            .or(self.last_synced_digest.as_deref())
    }

    /// Record a `remote_node_id -> local_peer_id` alias so inbound pushes
    /// addressed by `remote_node_id` keep `local_peer_id`'s cursor fresh.
    pub fn record_peer_alias(
        &mut self,
        remote_node_id: impl Into<String>,
        local_peer_id: impl Into<String>,
    ) {
        let remote = remote_node_id.into();
        let local = local_peer_id.into();
        if !remote.is_empty() && !local.is_empty() && remote != local {
            self.peer_node_aliases.insert(remote, local);
        }
    }

    /// Record the agreed canonical digest for a specific peer (and any aliased
    /// configured local peer ID) without changing conflict state or revisions.
    pub fn record_peer_digest(&mut self, peer_id: impl Into<String>, digest: impl Into<String>) {
        let peer_id = peer_id.into();
        let digest = digest.into();
        if let Some(local_peer_id) = self.peer_node_aliases.get(&peer_id).cloned() {
            self.peer_synced_digests
                .insert(local_peer_id, digest.clone());
        }
        self.peer_synced_digests.insert(peer_id, digest);
    }

    /// Record a successfully applied (or verified converged) sync transition and
    /// clear any prior conflict pause.
    pub fn record_sync_applied(
        &mut self,
        digest: impl Into<String>,
        peer_id: Option<String>,
        now_epoch_secs: u64,
    ) {
        let digest = digest.into();
        self.sync_revision = self.sync_revision.saturating_add(1);
        if let Some(ref id) = peer_id {
            self.record_peer_digest(id.clone(), digest.clone());
        }
        self.last_synced_digest = Some(digest);
        self.last_sync_at_epoch_secs = Some(now_epoch_secs);
        self.last_sync_peer_id = peer_id;
        self.conflict_paused = false;
        self.conflict_remote_node_id = None;
        self.conflict_remote_digest = None;
        self.conflict_remote_bundle = None;
    }

    /// Pause bidirectional sync on divergence and retain the remote peer's
    /// conflicting bundle for explicit operator resolution.
    pub fn record_conflict(
        &mut self,
        remote_node_id: impl Into<String>,
        remote_digest: impl Into<String>,
        remote_bundle: PortableConfigBundle,
    ) {
        self.conflict_paused = true;
        self.conflict_remote_node_id = Some(remote_node_id.into());
        self.conflict_remote_digest = Some(remote_digest.into());
        self.conflict_remote_bundle = Some(remote_bundle);
    }

    /// Clear conflict pause after explicit operator resolution (`KeepLocal` or
    /// `AcceptRemote`) and advance the sync cursor to `resolved_digest`.
    pub fn clear_conflict_resolved(
        &mut self,
        resolved_digest: impl Into<String>,
        peer_id: Option<String>,
        now_epoch_secs: u64,
    ) {
        self.record_sync_applied(resolved_digest, peer_id, now_epoch_secs);
    }

    /// Record or refresh an authenticated inbound peer while bounding
    /// `inbound_peers` to `MAX_TRACKED_INBOUND_PEERS`. Returns `true` if a new
    /// peer was inserted or non-timestamp metadata changed.
    pub fn upsert_inbound_peer(
        &mut self,
        node_id: impl Into<String>,
        remote_version: Option<String>,
        remote_topology: Option<PeerSyncTopology>,
        last_in_sync: Option<bool>,
        over_tls: bool,
        now_epoch_secs: u64,
    ) -> bool {
        let id = node_id.into();
        if !is_valid_peer_node_id(&id) {
            return false;
        }
        if let Some(existing) = self.inbound_peers.get_mut(&id) {
            let mut changed = false;
            if let Some(ver) = remote_version
                && existing.remote_version.as_deref() != Some(ver.as_str())
            {
                existing.remote_version = Some(ver);
                changed = true;
            }
            if let Some(top) = remote_topology
                && existing.remote_topology != Some(top)
            {
                existing.remote_topology = Some(top);
                changed = true;
            }
            if let Some(in_sync) = last_in_sync
                && existing.last_in_sync != Some(in_sync)
            {
                existing.last_in_sync = Some(in_sync);
                changed = true;
            }
            if existing.over_tls != over_tls {
                existing.over_tls = over_tls;
                changed = true;
            }
            existing.last_seen_epoch_secs = existing.last_seen_epoch_secs.max(now_epoch_secs);
            if existing.paired_at_epoch_secs == 0 {
                existing.paired_at_epoch_secs = now_epoch_secs;
                changed = true;
            }
            return changed;
        }

        if self.inbound_peers.len() >= MAX_TRACKED_INBOUND_PEERS
            && let Some(oldest_key) = self
                .inbound_peers
                .iter()
                .min_by_key(|(k, v)| (v.last_seen_epoch_secs, k.as_str()))
                .map(|(k, _)| k.clone())
        {
            self.inbound_peers.remove(&oldest_key);
        }

        self.inbound_peers.insert(
            id.clone(),
            InboundPeerRecord {
                node_id: id,
                remote_version,
                remote_topology,
                last_in_sync,
                last_seen_epoch_secs: now_epoch_secs,
                paired_at_epoch_secs: now_epoch_secs,
                over_tls,
            },
        );
        true
    }

    /// Migrate inbound peer metadata and sync cursor when a connected peer
    /// changes its configured `node_id`.
    pub fn rename_inbound_peer(&mut self, prev_node_id: &str, new_node_id: &str) -> bool {
        if prev_node_id.is_empty()
            || prev_node_id == new_node_id
            || !is_valid_peer_node_id(prev_node_id)
            || !is_valid_peer_node_id(new_node_id)
        {
            return false;
        }
        let mut changed = false;
        if let Some(mut old_rec) = self.inbound_peers.remove(prev_node_id) {
            changed = true;
            if let Some(target) = self.inbound_peers.get_mut(new_node_id) {
                if old_rec.paired_at_epoch_secs > 0
                    && (target.paired_at_epoch_secs == 0
                        || old_rec.paired_at_epoch_secs < target.paired_at_epoch_secs)
                {
                    target.paired_at_epoch_secs = old_rec.paired_at_epoch_secs;
                }
            } else {
                old_rec.node_id = new_node_id.to_string();
                self.inbound_peers.insert(new_node_id.to_string(), old_rec);
            }
        }
        if let Some(digest) = self.peer_synced_digests.remove(prev_node_id) {
            changed = true;
            self.peer_synced_digests
                .entry(new_node_id.to_string())
                .or_insert(digest);
        }
        if let Some(alias) = self.peer_node_aliases.remove(prev_node_id) {
            changed = true;
            if alias != new_node_id {
                self.peer_node_aliases
                    .insert(new_node_id.to_string(), alias);
            }
        }
        changed
    }

    /// Remove inbound tracking, sync digests, and aliases associated with `peer_id`.
    pub fn remove_peer_records(&mut self, peer_id: &str) -> bool {
        if peer_id.is_empty() {
            return false;
        }
        let mut removed = false;
        let mut related_ids = vec![peer_id.to_string()];
        if let Some(aliased_local) = self.peer_node_aliases.remove(peer_id) {
            removed = true;
            related_ids.push(aliased_local);
        }
        let matching_remote_keys: Vec<String> = self
            .peer_node_aliases
            .iter()
            .filter(|(_, v)| v.as_str() == peer_id)
            .map(|(k, _)| k.clone())
            .collect();
        for key in matching_remote_keys {
            self.peer_node_aliases.remove(&key);
            removed = true;
            related_ids.push(key);
        }
        for id in related_ids {
            if self.inbound_peers.remove(&id).is_some() {
                removed = true;
            }
            if self.peer_synced_digests.remove(&id).is_some() {
                removed = true;
            }
        }
        removed
    }
}

/// Deterministic decision returned by [`evaluate_inbound_sync`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboundSyncOutcome {
    /// Merge and persist the inbound portable bundle.
    Apply,
    /// Local portable config already matches `incoming_digest`; no config write needed.
    AlreadyInSync,
    /// Concurrent divergence or active conflict pause; reject automatic merge
    /// and record conflict state until explicitly resolved.
    Conflict,
    /// This node's `sync_topology` does not accept inbound config pushes
    /// (`Off` or `Primary`).
    RejectedTopology,
}

/// Pure decision function for evaluating an inbound peer config push.
pub fn evaluate_inbound_sync(
    topology: PeerSyncTopology,
    state: &PeerSyncState,
    local_current_digest: &str,
    incoming_digest: &str,
    expected_base_digest: Option<&str>,
    force_resolve: bool,
) -> InboundSyncOutcome {
    match topology {
        PeerSyncTopology::Off | PeerSyncTopology::Primary => {
            return InboundSyncOutcome::RejectedTopology;
        }
        PeerSyncTopology::Replica | PeerSyncTopology::Bidirectional => {}
    }

    if force_resolve {
        return if local_current_digest == incoming_digest {
            InboundSyncOutcome::AlreadyInSync
        } else {
            InboundSyncOutcome::Apply
        };
    }

    if state.conflict_paused {
        return InboundSyncOutcome::Conflict;
    }

    if local_current_digest == incoming_digest {
        return InboundSyncOutcome::AlreadyInSync;
    }

    match topology {
        PeerSyncTopology::Replica => InboundSyncOutcome::Apply,
        PeerSyncTopology::Bidirectional => match expected_base_digest {
            Some(base) => {
                if base == local_current_digest {
                    InboundSyncOutcome::Apply
                } else {
                    InboundSyncOutcome::Conflict
                }
            }
            None => {
                if state.last_synced_digest.as_deref() == Some(local_current_digest) {
                    InboundSyncOutcome::Apply
                } else {
                    InboundSyncOutcome::Conflict
                }
            }
        },
        PeerSyncTopology::Off | PeerSyncTopology::Primary => InboundSyncOutcome::RejectedTopology,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::heuristics::{PatternTier, UnjudgedFlagAction};
    use crate::config::{
        JudgeProvider, ProviderTransportConfig, ProxyConfig, TrustedProgram, validate_config,
    };
    use crate::credentials::SecretReference;
    use crate::self_protection::SelfProtectionMode;
    use crate::types::ProviderFormat;

    const SEED: u64 = 0x5045_4552_5359_4E43;

    struct SplitMix64(u64);

    impl SplitMix64 {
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

        fn next_bool(&mut self) -> bool {
            (self.next_u64() & 1) == 1
        }

        fn next_range(&mut self, upper: usize) -> usize {
            (self.next_u64() as usize) % upper
        }

        fn next_token(&mut self, prefix: &str) -> String {
            format!("{prefix}_{:016x}", self.next_u64())
        }
    }

    fn make_account(
        rng: &mut SplitMix64,
        label: &str,
        secret_tag: &str,
        use_ref: bool,
    ) -> ProviderAccountConfig {
        let mut transports = BTreeMap::new();
        transports.insert(
            "default".to_string(),
            ProviderTransportConfig {
                endpoint: format!("https://{label}.example.test/v1"),
                format: ProviderFormat::OpenAI,
                auth_style: ProviderAuthStyle::Bearer,
                post_quantum_key_exchange: Some(rng.next_bool()),
                session_header: rng.next_bool().then(|| "x-peer-session".to_string()),
            },
        );
        if use_ref {
            ProviderAccountConfig {
                display_name: format!("Display {label} {}", rng.next_range(100)),
                api_key: String::new(),
                api_keys: Vec::new(),
                api_key_ref: Some(SecretReference::File {
                    path: PathBuf::from(format!("/etc/mw/{secret_tag}_primary.key")),
                }),
                api_key_refs: vec![SecretReference::Environment {
                    name: format!("MW_KEY_{}", secret_tag.to_ascii_uppercase()),
                }],
                auth: None,
                transports,
            }
        } else {
            ProviderAccountConfig {
                display_name: format!("Display {label} {}", rng.next_range(100)),
                api_key: format!("sk-{secret_tag}-primary-{}", rng.next_u64()),
                api_keys: vec![format!("sk-{secret_tag}-pool-{}", rng.next_u64())],
                api_key_ref: None,
                api_key_refs: Vec::new(),
                auth: None,
                transports,
            }
        }
    }

    fn randomized_config(rng: &mut SplitMix64, side: &str) -> (ModelWardenConfig, Vec<String>) {
        let mut cfg = ModelWardenConfig::default_valid();
        let mut secrets = Vec::new();

        // Machine-local & owner-lockdown fields
        cfg.version = format!("0.4.{}-{}", rng.next_range(50), side);
        cfg.audit_only = rng.next_bool();
        cfg.self_protection.mode = match rng.next_range(4) {
            0 => SelfProtectionMode::Auto,
            1 => SelfProtectionMode::Off,
            2 => SelfProtectionMode::Judge,
            _ => SelfProtectionMode::Block,
        };
        cfg.kill_switch.enabled = rng.next_bool();
        cfg.kill_switch.active = rng.next_bool();
        cfg.kill_switch.sentinel_path = format!("/var/run/mw-{side}-{}.kill", rng.next_range(999));
        cfg.extensions.enabled = rng.next_bool();
        cfg.dashboard.host = format!("127.0.0.{}", 1 + rng.next_range(20));
        cfg.dashboard.port = 3800 + (rng.next_range(500) as u16);
        cfg.dashboard.password = rng.next_token(&format!("dashpw_{side}"));
        cfg.dashboard.allowed_hosts = vec![format!("{side}.example.test")];
        cfg.dashboard.secure_cookies = rng.next_bool();
        cfg.proxy.host = format!("127.0.0.{}", 1 + rng.next_range(10));
        cfg.proxy.port = 3758 + (rng.next_range(200) as u16);
        cfg.proxy.tls.enabled = rng.next_bool();
        cfg.proxy.tls.cert_path = format!("/etc/mw/{side}/cert.pem");
        cfg.proxy.tls.key_path = format!("/etc/mw/{side}/key.pem");
        cfg.proxy.client_discovery.enabled = rng.next_bool();
        cfg.proxy.client_discovery.path =
            Some(PathBuf::from(format!("/run/mw/{side}/client.json")));
        cfg.proxy.peer_cluster.enabled = rng.next_bool();
        cfg.proxy.peer_cluster.node_id = Some(format!("node-{side}-{}", rng.next_range(100)));
        cfg.api_key = rng.next_token(&format!("proxykey_{side}"));
        cfg.audit.log_dir = format!("/var/log/mw-{side}-{}", rng.next_range(999));
        cfg.audit_chain.enabled = rng.next_bool();
        cfg.logging.folder = format!("/var/log/mw-app-{side}-{}", rng.next_range(999));
        cfg.config_watch.enabled = rng.next_bool();
        cfg.wrapper_runtime.workspace_root = format!("/srv/work/{side}");
        cfg.uptime_monitoring.enabled = rng.next_bool();
        cfg.cron_monitoring.enabled = rng.next_bool();

        // Owner-only judge trusted_programs & owner-only heuristic rows
        let sha = format!("{:064x}", rng.next_u64());
        cfg.judge.trusted_programs = vec![TrustedProgram {
            path: format!("/usr/local/bin/tool_{side}"),
            sha256: sha,
            note: format!("pinned on {side}"),
        }];
        let tiers = [PatternTier::Off, PatternTier::Judge, PatternTier::Block];
        for owner_row in PEER_SYNC_OWNER_ONLY_ROWS {
            if rng.next_bool() {
                cfg.heuristics
                    .pattern_tiers
                    .insert(owner_row.to_string(), tiers[rng.next_range(tiers.len())]);
            }
            if rng.next_bool() {
                cfg.heuristic_patterns.push(serde_json::json!({
                    "name": owner_row,
                    "enabled": if rng.next_bool() { "block" } else { "judge" },
                    "owner_side": side,
                }));
            }
        }

        // Portable routes_and_providers
        let shared_acct_use_ref = rng.next_bool();
        let shared_acct = make_account(
            rng,
            "shared-openai",
            &format!("{side}_shared"),
            shared_acct_use_ref,
        );
        if !shared_acct.api_key.is_empty() {
            secrets.push(shared_acct.api_key.clone());
            secrets.extend(shared_acct.api_keys.iter().cloned());
        }
        cfg.provider_accounts
            .insert("shared_openai".into(), shared_acct);

        let unique_acct =
            make_account(rng, &format!("only-{side}"), &format!("{side}_uniq"), false);
        secrets.push(unique_acct.api_key.clone());
        secrets.extend(unique_acct.api_keys.iter().cloned());
        cfg.provider_accounts
            .insert(format!("acct_{side}"), unique_acct);

        let inline_secret = rng.next_token(&format!("sk_route_{side}"));
        secrets.push(inline_secret.clone());
        let unique_route_secret = rng.next_token(&format!("sk_route_uniq_{side}"));
        secrets.push(unique_route_secret.clone());
        cfg.route.insert(
            "default".into(),
            vec![
                ProviderConfig {
                    name: "shared-inline".into(),
                    endpoint: "https://inline.example.test/v1".into(),
                    model: "gpt-shared".into(),
                    api_key: inline_secret,
                    priority: 1,
                    ..ProviderConfig::default()
                },
                ProviderConfig {
                    name: format!("unique-inline-{side}"),
                    endpoint: format!("https://{side}-inline.example.test/v1"),
                    model: format!("model-{side}"),
                    api_key: unique_route_secret,
                    priority: 2,
                    ..ProviderConfig::default()
                },
            ],
        );
        cfg.model_aliases.insert(
            "fast".into(),
            format!("model-{side}-{}", rng.next_range(10)),
        );
        cfg.timezone = Some(if rng.next_bool() {
            "UTC".into()
        } else {
            "America/New_York".into()
        });
        cfg.provider_config_version = if rng.next_bool() { 2 } else { 1 };
        cfg.provider_models.insert(
            "shared_model".into(),
            ProviderModelConfig {
                account_ref: "shared_openai".into(),
                transport_ref: "default".into(),
                model: format!("gpt-5-{}", rng.next_range(5)),
                ..ProviderModelConfig::default()
            },
        );
        cfg.model_limits.insert(
            "default".into(),
            ModelLimitConfig {
                context: 64_000 + (rng.next_range(64_000) as u64),
                output: 4_096 + (rng.next_range(8_192) as u64),
                ..ModelLimitConfig::default()
            },
        );
        cfg.prompt_caching.enabled = rng.next_bool();
        cfg.prompt_caching.min_token_threshold = 1024 + (rng.next_range(2048) as u32);
        cfg.proxy.prefer_native_thinking_on_failover = rng.next_bool();
        cfg.proxy.native_thinking_budgets = rng.next_bool();
        cfg.proxy.expose_cost_headers = rng.next_bool();

        // Portable safety_and_judge
        cfg.enabled = rng.next_bool();
        cfg.heuristics_only = rng.next_bool();
        cfg.heuristics
            .pattern_tiers
            .insert("curl_pipe_bash".into(), tiers[rng.next_range(tiers.len())]);
        cfg.heuristics.unjudged_flag_action = match rng.next_range(3) {
            0 => UnjudgedFlagAction::Allow,
            1 => UnjudgedFlagAction::Deny,
            _ => UnjudgedFlagAction::Ask,
        };
        cfg.heuristic_patterns.push(serde_json::json!({
            "name": format!("custom_rule_{side}"),
            "enabled": "judge",
            "seq": rng.next_range(1000),
        }));

        let shared_judge_secret = rng.next_token(&format!("sk_judge_shared_{side}"));
        secrets.push(shared_judge_secret.clone());
        let unique_judge_secret = rng.next_token(&format!("sk_judge_uniq_{side}"));
        secrets.push(unique_judge_secret.clone());
        cfg.judge.timeout_ms = 5_000 + (rng.next_range(25_000) as u64);
        cfg.judge.smart_mode = rng.next_bool();
        cfg.judge.custom_instructions = format!("Instructions for {side} #{}", rng.next_range(999));
        cfg.judge.provider_chain = vec![
            JudgeProvider {
                endpoint: "https://judge-shared.example.test/v1".into(),
                model: "judge-shared-model".into(),
                api_key: shared_judge_secret,
                ..JudgeProvider::default()
            },
            JudgeProvider {
                endpoint: format!("https://judge-{side}.example.test/v1"),
                model: format!("judge-{side}-model"),
                api_key: unique_judge_secret,
                ..JudgeProvider::default()
            },
        ];
        cfg.dlp.enabled = rng.next_bool();
        cfg.dlp.redaction_placeholder = format!("[REDACT-{side}]");
        cfg.thresholds.allow_below = 0.1 + (rng.next_range(3) as f64) * 0.1;
        cfg.thresholds.deny_above = 0.6 + (rng.next_range(3) as f64) * 0.1;
        cfg.allowlist = vec![format!("safe_tool_{side}")];
        cfg.denylist = vec![format!("deny_tool_{side}")];
        cfg.output_leakage.enabled = rng.next_bool();
        cfg.safe_bash_commands = vec![format!("echo {side}")];
        cfg.trusted_directories = vec![format!("/workspace/{side}")];
        cfg.on_error = if rng.next_bool() {
            "deny".into()
        } else {
            "ask".into()
        };
        cfg.redact_keys = vec![format!("X_SECRET_{side}")];
        cfg.policy_profile = if rng.next_bool() {
            "strict".into()
        } else {
            "balanced".into()
        };
        cfg.file_leases.ttl_secs = 30 + (rng.next_range(300) as u64);

        (cfg, secrets)
    }

    fn machine_local_snapshot(cfg: &ModelWardenConfig) -> serde_json::Value {
        let owner_tiers: BTreeMap<String, PatternTier> = cfg
            .heuristics
            .pattern_tiers
            .iter()
            .filter(|(k, _)| is_owner_only_row_name(k))
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        let owner_patterns: Vec<serde_json::Value> = cfg
            .heuristic_patterns
            .iter()
            .filter(|v| is_owner_only_heuristic_pattern(v))
            .cloned()
            .collect();
        serde_json::json!({
            "version": cfg.version,
            "audit_only": cfg.audit_only,
            "self_protection": cfg.self_protection,
            "kill_switch": cfg.kill_switch,
            "extensions": cfg.extensions,
            "dashboard": cfg.dashboard,
            "proxy_host": cfg.proxy.host,
            "proxy_port": cfg.proxy.port,
            "proxy_tls": cfg.proxy.tls,
            "proxy_client_discovery": cfg.proxy.client_discovery,
            "proxy_peer_cluster": cfg.proxy.peer_cluster,
            "api_key": cfg.api_key,
            "api_key_ref": cfg.api_key_ref,
            "audit": cfg.audit,
            "audit_chain": cfg.audit_chain,
            "logging": cfg.logging,
            "config_watch": cfg.config_watch,
            "wrapper_runtime": cfg.wrapper_runtime,
            "uptime_monitoring": cfg.uptime_monitoring,
            "cron_monitoring": cfg.cron_monitoring,
            "judge_trusted_programs": cfg.judge.trusted_programs,
            "owner_pattern_tiers": owner_tiers,
            "owner_heuristic_patterns": owner_patterns,
        })
    }

    #[test]
    fn peer_cluster_default_omits_from_json_and_rejects_unknown_fields() {
        let proxy = ProxyConfig::default();
        assert!(proxy.peer_cluster.is_default());
        let saved = serde_json::to_value(&proxy).unwrap();
        assert!(
            saved.get("peer_cluster").is_none(),
            "default peer_cluster must be omitted from saved ProxyConfig JSON"
        );

        let full = ModelWardenConfig::default_valid();
        let full_saved = serde_json::to_value(&full).unwrap();
        assert!(
            full_saved["proxy"].get("peer_cluster").is_none(),
            "default peer_cluster must be omitted from saved ModelWardenConfig JSON"
        );

        assert!(
            serde_json::from_str::<PeerClusterConfig>(r#"{"unknown_flag": true}"#).is_err(),
            "PeerClusterConfig must deny unknown fields"
        );
        assert!(
            serde_json::from_str::<PeerSyncScopes>(r#"{"unknown_scope": true}"#).is_err(),
            "PeerSyncScopes must deny unknown fields"
        );
        assert!(
            serde_json::from_str::<PeerNodeConfig>(
                r#"{"id":"p1","base_url":"https://p1.example.test","api_key":"inline"}"#
            )
            .is_err(),
            "PeerNodeConfig must deny unknown fields"
        );
    }

    #[test]
    fn peer_cluster_validate_enforces_ids_urls_priorities_and_tls_for_creds() {
        let mut cfg = ModelWardenConfig::default_valid();
        cfg.proxy.peer_cluster = PeerClusterConfig {
            enabled: true,
            node_id: Some("node-primary_1.local".into()),
            sync_topology: PeerSyncTopology::Primary,
            scopes: PeerSyncScopes {
                provider_credentials: true,
                ..PeerSyncScopes::default()
            },
            peers: vec![PeerNodeConfig {
                id: "peer-1".into(),
                base_url: "https://peer-1.example.test:3758".into(),
                priority: 1,
                enabled: true,
                ca_cert_path: Some(PathBuf::from("/etc/mw/ca.pem")),
                client_api_key_file: Some(PathBuf::from("/etc/mw/peer1.key")),
                pinned_cert_sha256: None,
                share_approvals: false,
            }],
            ..PeerClusterConfig::default()
        };
        assert!(validate_config(&cfg).is_ok());

        // HTTP peer rejected when enabled && scopes.provider_credentials == true
        let mut http_with_creds = cfg.clone();
        http_with_creds.proxy.peer_cluster.peers[0].base_url =
            "http://peer-1.example.test:3758".into();
        let errs = http_with_creds.proxy.peer_cluster.validate();
        assert!(
            errs.iter().any(|e| e.contains("https://")),
            "expected https:// error, got: {errs:?}"
        );
        assert!(validate_config(&http_with_creds).is_err());

        // Disabled HTTP peer is allowed even when provider_credentials == true
        let mut disabled_http = http_with_creds.clone();
        disabled_http.proxy.peer_cluster.peers[0].enabled = false;
        assert!(disabled_http.proxy.peer_cluster.validate().is_empty());

        // HTTP peer is allowed when provider_credentials == false
        let mut http_no_creds = http_with_creds.clone();
        http_no_creds.proxy.peer_cluster.scopes.provider_credentials = false;
        assert!(http_no_creds.proxy.peer_cluster.validate().is_empty());

        // Invalid node_id
        for bad_id in ["", "bad/id", "bad id", "a\nb", &"x".repeat(65)] {
            let mut bad = PeerClusterConfig {
                node_id: Some(bad_id.into()),
                ..PeerClusterConfig::default()
            };
            assert!(
                !bad.validate().is_empty(),
                "invalid node_id {bad_id:?} must fail validation"
            );
            bad.node_id = None;
            bad.peers = vec![PeerNodeConfig {
                id: bad_id.into(),
                base_url: "https://ok.example.test".into(),
                priority: 2,
                enabled: true,
                ca_cert_path: None,
                client_api_key_file: None,
                pinned_cert_sha256: None,
                share_approvals: false,
            }];
            assert!(
                !bad.validate().is_empty(),
                "invalid peer.id {bad_id:?} must fail validation"
            );
        }

        // Duplicate peer.id
        let dup = PeerClusterConfig {
            peers: vec![
                PeerNodeConfig {
                    id: "dup".into(),
                    base_url: "https://a.example.test".into(),
                    priority: 1,
                    enabled: true,
                    ca_cert_path: None,
                    client_api_key_file: None,
                    pinned_cert_sha256: None,
                    share_approvals: false,
                },
                PeerNodeConfig {
                    id: "dup".into(),
                    base_url: "https://b.example.test".into(),
                    priority: 2,
                    enabled: true,
                    ca_cert_path: None,
                    client_api_key_file: None,
                    pinned_cert_sha256: None,
                    share_approvals: false,
                },
            ],
            ..PeerClusterConfig::default()
        };
        assert!(dup.validate().iter().any(|e| e.contains("duplicated")));

        // priority == 0
        let zero_prio = PeerClusterConfig {
            peers: vec![PeerNodeConfig {
                id: "p0".into(),
                base_url: "https://a.example.test".into(),
                priority: 0,
                enabled: true,
                ca_cert_path: None,
                client_api_key_file: None,
                pinned_cert_sha256: None,
                share_approvals: false,
            }],
            ..PeerClusterConfig::default()
        };
        assert!(zero_prio.validate().iter().any(|e| e.contains("priority")));

        // Embedded credentials / bad schemes / whitespace / control chars
        for bad_url in [
            "https://user:pass@peer.example.test",
            "https://user@peer.example.test",
            "https://:pass@peer.example.test",
            "https://@peer.example.test",
            "ws://peer.example.test",
            "https://",
            "https://peer.example.test/ path",
            "https://peer.example.test\n",
        ] {
            let bad = PeerClusterConfig {
                peers: vec![PeerNodeConfig {
                    id: "p1".into(),
                    base_url: bad_url.into(),
                    priority: 2,
                    enabled: true,
                    ca_cert_path: None,
                    client_api_key_file: None,
                    pinned_cert_sha256: None,
                    share_approvals: false,
                }],
                ..PeerClusterConfig::default()
            };
            assert!(
                !bad.validate().is_empty(),
                "bad peer base_url {bad_url:?} must fail validation"
            );
        }

        // Path helpers
        let config_dir = Path::new("/etc/modelwarden");
        let default_cluster = PeerClusterConfig::default();
        assert_eq!(
            default_cluster.effective_secret_path(config_dir),
            PathBuf::from("/etc/modelwarden/peer-cluster.secret")
        );
        assert_eq!(
            PeerClusterConfig::state_path(config_dir),
            PathBuf::from("/etc/modelwarden/peer-cluster-state.json")
        );
        let custom_cluster = PeerClusterConfig {
            shared_secret_file: Some(PathBuf::from("/run/secrets/mw-cluster.secret")),
            ..PeerClusterConfig::default()
        };
        assert_eq!(
            custom_cluster.effective_secret_path(config_dir),
            PathBuf::from("/run/secrets/mw-cluster.secret")
        );
    }

    #[test]
    fn evaluate_inbound_sync_topologies_and_transitions() {
        let mut state = PeerSyncState::default();

        // Off and Primary always reject, even with force_resolve
        for topo in [PeerSyncTopology::Off, PeerSyncTopology::Primary] {
            assert_eq!(
                evaluate_inbound_sync(topo, &state, "d1", "d2", Some("d1"), false),
                InboundSyncOutcome::RejectedTopology
            );
            assert_eq!(
                evaluate_inbound_sync(topo, &state, "d1", "d2", Some("d1"), true),
                InboundSyncOutcome::RejectedTopology
            );
        }

        // Replica applies when different, AlreadyInSync when identical
        assert_eq!(
            evaluate_inbound_sync(PeerSyncTopology::Replica, &state, "d1", "d1", None, false),
            InboundSyncOutcome::AlreadyInSync
        );
        assert_eq!(
            evaluate_inbound_sync(PeerSyncTopology::Replica, &state, "d1", "d2", None, false),
            InboundSyncOutcome::Apply
        );

        // Bidirectional without baseline diverges into Conflict
        assert_eq!(
            evaluate_inbound_sync(
                PeerSyncTopology::Bidirectional,
                &state,
                "d_local",
                "d_remote",
                None,
                false
            ),
            InboundSyncOutcome::Conflict
        );
        // Bidirectional with matching expected_base fast-forwards
        assert_eq!(
            evaluate_inbound_sync(
                PeerSyncTopology::Bidirectional,
                &state,
                "d_local",
                "d_remote",
                Some("d_local"),
                false
            ),
            InboundSyncOutcome::Apply
        );

        // Once synced at d0, local clean + expected_base None applies
        state.record_sync_applied("d0", Some("peer-a".into()), 1_700_000_000);
        assert_eq!(state.sync_revision, 1);
        assert!(!state.conflict_paused);
        assert_eq!(
            evaluate_inbound_sync(
                PeerSyncTopology::Bidirectional,
                &state,
                "d0",
                "d1",
                None,
                false
            ),
            InboundSyncOutcome::Apply
        );
        // Local diverged to d2 while remote built on d0 -> Conflict
        assert_eq!(
            evaluate_inbound_sync(
                PeerSyncTopology::Bidirectional,
                &state,
                "d2",
                "d1",
                Some("d0"),
                false
            ),
            InboundSyncOutcome::Conflict
        );
        // Paused conflict blocks unforced sync even if base matches
        let bundle = extract_portable_bundle(
            &ModelWardenConfig::default_valid(),
            &PeerSyncScopes::default(),
        );
        state.record_conflict("peer-a", "d1", bundle);
        assert!(state.conflict_paused);
        assert_eq!(
            evaluate_inbound_sync(
                PeerSyncTopology::Bidirectional,
                &state,
                "d2",
                "d1",
                Some("d2"),
                false
            ),
            InboundSyncOutcome::Conflict
        );
        // Explicit force_resolve overrides conflict pause
        assert_eq!(
            evaluate_inbound_sync(
                PeerSyncTopology::Bidirectional,
                &state,
                "d2",
                "d1",
                None,
                true
            ),
            InboundSyncOutcome::Apply
        );
        state.clear_conflict_resolved("d1", Some("peer-a".into()), 1_700_000_010);
        assert!(!state.conflict_paused);
        assert!(state.conflict_remote_bundle.is_none());
        assert_eq!(state.sync_revision, 2);
        assert_eq!(state.last_synced_digest.as_deref(), Some("d1"));
    }

    #[test]
    fn canonical_bundle_digest_ignores_hashmap_insertion_order() {
        let scopes = PeerSyncScopes::default();
        let mut a = ModelWardenConfig::default_valid();
        let mut b = ModelWardenConfig::default_valid();

        for key in ["alpha", "mid", "zeta"] {
            a.tool_categories.insert(key.into(), "read".into());
            a.route.insert(key.into(), vec![ProviderConfig::default()]);
            a.model_limits
                .insert(key.into(), ModelLimitConfig::default());
        }
        for key in ["zeta", "mid", "alpha"] {
            b.tool_categories.insert(key.into(), "read".into());
            b.route.insert(key.into(), vec![ProviderConfig::default()]);
            b.model_limits
                .insert(key.into(), ModelLimitConfig::default());
        }
        // Unsorted nested JSON objects inside heuristic_patterns
        a.heuristic_patterns.push(serde_json::json!({
            "z": 1,
            "a": {"d": true, "b": false},
            "name": "order_test"
        }));
        b.heuristic_patterns.push(serde_json::json!({
            "name": "order_test",
            "a": {"b": false, "d": true},
            "z": 1
        }));

        assert_eq!(portable_digest(&a, &scopes), portable_digest(&b, &scopes));
    }

    #[test]
    fn seeded_peer_sync_invariants_and_conflict_convergence_sweep() {
        let mut rng = SplitMix64::new(SEED);
        let iterations = 300;

        for iter in 0..iterations {
            let (local, _local_secrets) = randomized_config(&mut rng, "local");
            let (remote, remote_secrets) = randomized_config(&mut rng, "remote");

            let sender_scopes = PeerSyncScopes {
                runtime_sessions: rng.next_bool(),
                routes_and_providers: rng.next_bool(),
                safety_and_judge: rng.next_bool(),
                provider_credentials: rng.next_bool(),
            };
            let receiver_scopes = PeerSyncScopes {
                runtime_sessions: rng.next_bool(),
                routes_and_providers: rng.next_bool(),
                safety_and_judge: rng.next_bool(),
                provider_credentials: rng.next_bool(),
            };
            let transport_is_tls = rng.next_bool();
            let effective = sender_scopes.intersect(&receiver_scopes, transport_is_tls);

            // Invariant 4: intersect strips provider_credentials whenever !transport_is_tls
            if !transport_is_tls {
                assert!(
                    !effective.provider_credentials,
                    "seed={SEED:#x} iter={iter}: non-TLS intersect failed to strip provider_credentials"
                );
            }
            assert_eq!(
                effective.provider_credentials,
                sender_scopes.provider_credentials
                    && receiver_scopes.provider_credentials
                    && transport_is_tls,
                "seed={SEED:#x} iter={iter}: intersect provider_credentials mismatch"
            );

            let bundle = extract_portable_bundle(&remote, &effective);

            // Invariant 3a: provider_credentials == false NEVER leaks secrets into extracted bundle
            if !effective.provider_credentials {
                let bundle_json = serde_json::to_string(&bundle).unwrap();
                for secret in &remote_secrets {
                    assert!(
                        !bundle_json.contains(secret),
                        "seed={SEED:#x} iter={iter}: secret {secret:?} leaked into bundle with provider_credentials=false"
                    );
                }
                if let Some(rp) = &bundle.routes_and_providers {
                    for acct in rp.provider_accounts.values() {
                        assert!(acct.api_key.is_empty());
                        assert!(acct.api_keys.is_empty());
                        assert!(acct.api_key_ref.is_none());
                        assert!(acct.api_key_refs.is_empty());
                    }
                    for providers in rp.route.values() {
                        for p in providers {
                            assert!(p.api_key.is_empty());
                            assert!(p.api_keys.is_empty());
                            assert!(p.api_key_ref.is_none());
                        }
                    }
                }
                if let Some(sj) = &bundle.safety_and_judge {
                    for slot in &sj.judge.provider_chain {
                        assert!(slot.api_key.is_empty());
                        assert!(slot.api_key_ref.is_none());
                    }
                }
            }

            // Owner-only rows and trusted_programs NEVER leave node in extracted bundle
            if let Some(sj) = &bundle.safety_and_judge {
                assert!(
                    sj.judge.trusted_programs.is_empty(),
                    "seed={SEED:#x} iter={iter}: trusted_programs leaked into extracted bundle"
                );
                for owner_row in PEER_SYNC_OWNER_ONLY_ROWS {
                    assert!(
                        !sj.heuristics.pattern_tiers.contains_key(owner_row),
                        "seed={SEED:#x} iter={iter}: owner row {owner_row} leaked into pattern_tiers"
                    );
                }
                assert!(
                    !sj.heuristic_patterns
                        .iter()
                        .any(is_owner_only_heuristic_pattern),
                    "seed={SEED:#x} iter={iter}: owner row leaked into heuristic_patterns"
                );
            }

            let merged = merge_portable_bundle(&local, &bundle, &effective);

            // Invariant 1: Machine-local & owner-lockdown invariants NEVER change
            assert_eq!(
                machine_local_snapshot(&merged),
                machine_local_snapshot(&local),
                "seed={SEED:#x} iter={iter}: machine-local/owner-lockdown field mutated"
            );

            // Invariant 2: Unopted scopes NEVER mutate
            if !effective.routes_and_providers {
                let only_rp = PeerSyncScopes {
                    runtime_sessions: false,
                    routes_and_providers: true,
                    safety_and_judge: false,
                    provider_credentials: true,
                };
                assert_eq!(
                    portable_digest(&merged, &only_rp),
                    portable_digest(&local, &only_rp),
                    "seed={SEED:#x} iter={iter}: unopted routes_and_providers mutated"
                );
            }
            if !effective.safety_and_judge {
                let only_sj = PeerSyncScopes {
                    runtime_sessions: false,
                    routes_and_providers: false,
                    safety_and_judge: true,
                    provider_credentials: true,
                };
                assert_eq!(
                    portable_digest(&merged, &only_sj),
                    portable_digest(&local, &only_sj),
                    "seed={SEED:#x} iter={iter}: unopted safety_and_judge mutated"
                );
            }

            // Invariant 3b: provider_credentials == false preserves local creds and rejects
            // unrequested creds (even from an adversarial bundle with credentials_included=true)
            if !effective.provider_credentials {
                let adversarial_scopes = PeerSyncScopes {
                    provider_credentials: true,
                    ..effective
                };
                let adversarial_bundle = extract_portable_bundle(&remote, &adversarial_scopes);
                let merged_from_adv =
                    merge_portable_bundle(&local, &adversarial_bundle, &effective);

                for candidate in [&merged, &merged_from_adv] {
                    if effective.routes_and_providers {
                        let local_shared = &local.provider_accounts["shared_openai"];
                        let merged_shared = &candidate.provider_accounts["shared_openai"];
                        assert_eq!(
                            merged_shared.api_key, local_shared.api_key,
                            "seed={SEED:#x} iter={iter}: local account api_key overwritten"
                        );
                        assert_eq!(
                            merged_shared.api_keys, local_shared.api_keys,
                            "seed={SEED:#x} iter={iter}: local account api_keys overwritten"
                        );
                        assert_eq!(
                            merged_shared.api_key_ref, local_shared.api_key_ref,
                            "seed={SEED:#x} iter={iter}: local account api_key_ref overwritten"
                        );
                        assert_eq!(
                            merged_shared.api_key_refs, local_shared.api_key_refs,
                            "seed={SEED:#x} iter={iter}: local account api_key_refs overwritten"
                        );

                        // Newly added remote account MUST have empty creds
                        let added = &candidate.provider_accounts["acct_remote"];
                        assert!(
                            added.api_key.is_empty()
                                && added.api_keys.is_empty()
                                && added.api_key_ref.is_none()
                                && added.api_key_refs.is_empty(),
                            "seed={SEED:#x} iter={iter}: newly added remote account kept inline creds"
                        );

                        // Matching inline route keeps local api_key; new route stays empty
                        assert_eq!(
                            candidate.route["default"][0].api_key,
                            local.route["default"][0].api_key,
                            "seed={SEED:#x} iter={iter}: local route api_key overwritten"
                        );
                        assert!(
                            candidate.route["default"][1].api_key.is_empty(),
                            "seed={SEED:#x} iter={iter}: newly added route provider kept remote api_key"
                        );
                    }

                    if effective.safety_and_judge {
                        assert_eq!(
                            candidate.judge.provider_chain[0].api_key,
                            local.judge.provider_chain[0].api_key,
                            "seed={SEED:#x} iter={iter}: local judge api_key overwritten"
                        );
                        assert!(
                            candidate.judge.provider_chain[1].api_key.is_empty(),
                            "seed={SEED:#x} iter={iter}: newly added judge slot kept remote api_key"
                        );
                    }
                }
            }

            // Digest convergence after merge under effective scopes
            assert_eq!(
                portable_digest(&merged, &effective),
                bundle_digest(&bundle),
                "seed={SEED:#x} iter={iter}: merged portable_digest diverged from bundle_digest"
            );
            assert_eq!(
                portable_digest(&merged, &effective),
                portable_digest(&remote, &effective),
                "seed={SEED:#x} iter={iter}: merged portable_digest diverged from remote portable_digest"
            );

            // Invariant 5: Bidirectional divergence deterministically enters Conflict and
            // explicit force_resolve / KeepLocal / AcceptRemote converges both peers cleanly
            let sync_scopes = PeerSyncScopes {
                runtime_sessions: true,
                routes_and_providers: true,
                safety_and_judge: true,
                provider_credentials: transport_is_tls && rng.next_bool(),
            };
            let base = ModelWardenConfig::default_valid();
            let d0 = portable_digest(&base, &sync_scopes);
            let mut state_a = PeerSyncState::default();
            let mut state_b = PeerSyncState::default();
            state_a.record_sync_applied(d0.clone(), Some("node-b".into()), 1_700_000_000);
            state_b.record_sync_applied(d0.clone(), Some("node-a".into()), 1_700_000_000);

            let mut peer_a = local.clone();
            let mut peer_b = remote.clone();
            peer_a.allowlist.push(format!("diverge_a_{iter}"));
            peer_b.allowlist.push(format!("diverge_b_{iter}"));
            let da = portable_digest(&peer_a, &sync_scopes);
            let db = portable_digest(&peer_b, &sync_scopes);
            assert_ne!(da, db, "seed={SEED:#x} iter={iter}: expected divergence");

            // A pushes to B -> Conflict
            let outcome_b = evaluate_inbound_sync(
                PeerSyncTopology::Bidirectional,
                &state_b,
                &db,
                &da,
                Some(&d0),
                false,
            );
            assert_eq!(
                outcome_b,
                InboundSyncOutcome::Conflict,
                "seed={SEED:#x} iter={iter}: expected bidirectional conflict on B"
            );
            let bundle_a = extract_portable_bundle(&peer_a, &sync_scopes);
            state_b.record_conflict("node-a", da.clone(), bundle_a.clone());
            assert!(state_b.conflict_paused);

            // B pushes to A -> Conflict
            let outcome_a = evaluate_inbound_sync(
                PeerSyncTopology::Bidirectional,
                &state_a,
                &da,
                &db,
                Some(&d0),
                false,
            );
            assert_eq!(
                outcome_a,
                InboundSyncOutcome::Conflict,
                "seed={SEED:#x} iter={iter}: expected bidirectional conflict on A"
            );
            let bundle_b = extract_portable_bundle(&peer_b, &sync_scopes);
            state_a.record_conflict("node-b", db.clone(), bundle_b);
            assert!(state_a.conflict_paused);

            let resolution = if iter % 2 == 0 {
                PeerConflictResolution::AcceptRemote
            } else {
                PeerConflictResolution::KeepLocal
            };
            match resolution {
                PeerConflictResolution::AcceptRemote => {
                    // B accepts A's conflicting bundle, then force-syncs acknowledgement to A
                    let remote_bundle = state_b.conflict_remote_bundle.clone().unwrap();
                    peer_b = merge_portable_bundle(&peer_b, &remote_bundle, &sync_scopes);
                    let converged_b = portable_digest(&peer_b, &sync_scopes);
                    state_b.clear_conflict_resolved(
                        converged_b.clone(),
                        Some("node-a".into()),
                        1_700_000_050,
                    );
                    let ack_a = evaluate_inbound_sync(
                        PeerSyncTopology::Bidirectional,
                        &state_a,
                        &da,
                        &converged_b,
                        None,
                        true,
                    );
                    assert_eq!(ack_a, InboundSyncOutcome::AlreadyInSync);
                    state_a.clear_conflict_resolved(
                        converged_b,
                        Some("node-b".into()),
                        1_700_000_051,
                    );
                }
                PeerConflictResolution::KeepLocal => {
                    // A keeps local and force-pushes to B
                    state_a.clear_conflict_resolved(da.clone(), None, 1_700_000_050);
                    let force_b = evaluate_inbound_sync(
                        PeerSyncTopology::Bidirectional,
                        &state_b,
                        &db,
                        &da,
                        None,
                        true,
                    );
                    assert_eq!(force_b, InboundSyncOutcome::Apply);
                    peer_b = merge_portable_bundle(&peer_b, &bundle_a, &sync_scopes);
                    let converged_b = portable_digest(&peer_b, &sync_scopes);
                    state_b.record_sync_applied(converged_b, Some("node-a".into()), 1_700_000_051);
                }
            }

            let final_a = portable_digest(&peer_a, &sync_scopes);
            let final_b = portable_digest(&peer_b, &sync_scopes);
            assert_eq!(
                final_a, final_b,
                "seed={SEED:#x} iter={iter}: peers failed to converge after {resolution:?}"
            );
            assert!(!state_a.conflict_paused && !state_b.conflict_paused);
            assert_eq!(
                state_a.last_synced_digest.as_deref(),
                Some(final_a.as_str())
            );
            assert_eq!(
                state_b.last_synced_digest.as_deref(),
                Some(final_b.as_str())
            );
        }
    }

    #[test]
    fn pinned_cert_sha256_validation_and_serde_omission() {
        let valid_fp = "a".repeat(64);
        let ok = PeerClusterConfig {
            peers: vec![PeerNodeConfig {
                id: "nas".into(),
                base_url: "https://nas.example.test:3758".into(),
                priority: 2,
                enabled: true,
                ca_cert_path: None,
                client_api_key_file: None,
                pinned_cert_sha256: Some(valid_fp.clone()),
                share_approvals: false,
            }],
            ..PeerClusterConfig::default()
        };
        assert!(ok.validate().is_empty());

        let plain = PeerNodeConfig {
            id: "nas".into(),
            base_url: "https://nas.example.test:3758".into(),
            priority: 2,
            enabled: true,
            ca_cert_path: None,
            client_api_key_file: None,
            pinned_cert_sha256: None,
            share_approvals: false,
        };
        let encoded = serde_json::to_value(&plain).unwrap();
        assert!(encoded.get("pinned_cert_sha256").is_none());

        for (url, fp) in [
            ("https://nas.example.test:3758", "abcd".to_string()),
            ("https://nas.example.test:3758", "z".repeat(64)),
            ("http://nas.example.test:3758", valid_fp),
        ] {
            let bad = PeerClusterConfig {
                peers: vec![PeerNodeConfig {
                    id: "nas".into(),
                    base_url: url.into(),
                    priority: 2,
                    enabled: true,
                    ca_cert_path: None,
                    client_api_key_file: None,
                    pinned_cert_sha256: Some(fp),
                    share_approvals: false,
                }],
                ..PeerClusterConfig::default()
            };
            assert!(
                !bad.validate().is_empty(),
                "invalid pinned_cert_sha256 on {url} must fail validation"
            );
        }
    }

    #[test]
    fn pairing_code_roundtrip_and_tamper_rejection_seeded_sweep() {
        const PAIR_SEED: u64 = 0x4D57_5041_4952_0001;
        let mut rng = SplitMix64::new(PAIR_SEED);
        let hex_chars = b"0123456789abcdefABCDEF";
        let id_chars = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-";

        for case in 0..200 {
            let use_tls = rng.next_bool();
            let port = 1024 + (rng.next_range(60_000) as u16);
            let host = match rng.next_range(3) {
                0 => format!(
                    "192.168.{}.{}",
                    rng.next_range(255),
                    1 + rng.next_range(254)
                ),
                1 => format!("peer-{case}.example.test"),
                _ => "[fd00::1]".to_string(),
            };
            let trailing = if rng.next_bool() { "/" } else { "" };
            let url = format!(
                "{}://{}:{}{}",
                if use_tls { "https" } else { "http" },
                host,
                port,
                trailing
            );
            let node_len = 1 + rng.next_range(32);
            let node_id: String = (0..node_len)
                .map(|_| id_chars[rng.next_range(id_chars.len())] as char)
                .collect();
            let secret: String = (0..64)
                .map(|_| hex_chars[rng.next_range(hex_chars.len())] as char)
                .collect();
            let fp = if use_tls && rng.next_bool() {
                Some(
                    (0..64)
                        .map(|_| hex_chars[rng.next_range(hex_chars.len())] as char)
                        .collect::<String>(),
                )
            } else {
                None
            };
            let exp = 1_800_000_000u64 + (rng.next_u64() % 1_000_000);

            let payload = PeerPairingTokenPayload {
                v: 1,
                u: url.clone(),
                n: node_id.clone(),
                fp: fp.clone(),
                t: secret.clone(),
                exp,
            };
            let code = payload
                .encode()
                .unwrap_or_else(|e| panic!("seed={PAIR_SEED:#x} case={case}: encode failed: {e}"));
            assert!(code.starts_with(PEER_PAIRING_CODE_PREFIX));

            let padded = match (code.len() - PEER_PAIRING_CODE_PREFIX.len()) % 4 {
                2 => format!("  {code}==\n"),
                3 => format!("\t{code}=\r\n"),
                _ => format!(" {code} "),
            };
            let decoded = PeerPairingTokenPayload::decode(&padded)
                .unwrap_or_else(|e| panic!("seed={PAIR_SEED:#x} case={case}: decode failed: {e}"));
            assert_eq!(decoded.v, 1, "seed={PAIR_SEED:#x} case={case}");
            assert_eq!(
                decoded.u,
                url.trim_end_matches('/'),
                "seed={PAIR_SEED:#x} case={case}"
            );
            assert_eq!(decoded.n, node_id, "seed={PAIR_SEED:#x} case={case}");
            assert_eq!(
                decoded.fp,
                fp.as_deref().map(str::to_ascii_lowercase),
                "seed={PAIR_SEED:#x} case={case}"
            );
            assert_eq!(
                decoded.t,
                secret.to_ascii_lowercase(),
                "seed={PAIR_SEED:#x} case={case}"
            );
            assert_eq!(decoded.exp, exp, "seed={PAIR_SEED:#x} case={case}");

            let wrong_prefix = code.replacen(PEER_PAIRING_CODE_PREFIX, "mwbad_", 1);
            assert!(
                PeerPairingTokenPayload::decode(&wrong_prefix).is_err(),
                "seed={PAIR_SEED:#x} case={case}: wrong prefix must fail"
            );

            let bad_b64 = format!("{code}!");
            assert!(
                PeerPairingTokenPayload::decode(&bad_b64).is_err(),
                "seed={PAIR_SEED:#x} case={case}: invalid base64 char must fail"
            );
        }

        let valid_secret = "0".repeat(64);
        let valid_fp = "f".repeat(64);
        for bad_json in [
            format!(
                r#"{{"v":2,"u":"https://p.example.test","n":"nas","t":"{valid_secret}","exp":100}}"#
            ),
            format!(
                r#"{{"v":1,"u":"http://p.example.test","n":"nas","fp":"{valid_fp}","t":"{valid_secret}","exp":100}}"#
            ),
            format!(
                r#"{{"v":1,"u":"https://user:pass@p.example.test","n":"nas","t":"{valid_secret}","exp":100}}"#
            ),
            format!(
                r#"{{"v":1,"u":"https://p.example.test?x=1","n":"nas","t":"{valid_secret}","exp":100}}"#
            ),
            format!(
                r#"{{"v":1,"u":"https://p.example.test","n":"bad/id","t":"{valid_secret}","exp":100}}"#
            ),
            r#"{"v":1,"u":"https://p.example.test","n":"nas","t":"short","exp":100}"#.to_string(),
            format!(
                r#"{{"v":1,"u":"https://p.example.test","n":"nas","t":"{valid_secret}","exp":0}}"#
            ),
            format!(
                r#"{{"v":1,"u":"https://p.example.test","n":"nas","t":"{valid_secret}","exp":100,"extra":1}}"#
            ),
        ] {
            let crafted = format!(
                "{PEER_PAIRING_CODE_PREFIX}{}",
                encode_base64url_nopad(bad_json.as_bytes())
            );
            assert!(
                PeerPairingTokenPayload::decode(&crafted).is_err(),
                "malformed payload must fail decode: {bad_json}"
            );
        }
    }

    #[test]
    fn inbound_peer_records_bound_rename_and_remove() {
        let mut st = PeerSyncState::default();
        assert!(st.upsert_inbound_peer(
            "workstation-a",
            Some("0.4.0".into()),
            Some(PeerSyncTopology::Bidirectional),
            Some(true),
            true,
            1_000,
        ));
        assert!(!st.upsert_inbound_peer(
            "workstation-a",
            Some("0.4.0".into()),
            Some(PeerSyncTopology::Bidirectional),
            Some(true),
            true,
            1_005,
        ));
        assert_eq!(
            st.inbound_peers["workstation-a"].paired_at_epoch_secs,
            1_000
        );
        assert_eq!(
            st.inbound_peers["workstation-a"].last_seen_epoch_secs,
            1_005
        );

        assert!(st.upsert_inbound_peer(
            "workstation-a",
            Some("0.4.0".into()),
            Some(PeerSyncTopology::Bidirectional),
            Some(false),
            true,
            1_010,
        ));
        st.record_peer_digest("workstation-a", "digest-1");

        assert!(st.rename_inbound_peer("workstation-a", "desktop-renamed"));
        assert!(!st.inbound_peers.contains_key("workstation-a"));
        assert_eq!(
            st.inbound_peers["desktop-renamed"].paired_at_epoch_secs,
            1_000
        );
        assert_eq!(
            st.peer_synced_digests
                .get("desktop-renamed")
                .map(String::as_str),
            Some("digest-1")
        );

        let encoded = serde_json::to_string(&st).expect("serialize sync state");
        let decoded: PeerSyncState = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded.inbound_peers, st.inbound_peers);

        for i in 0..(MAX_TRACKED_INBOUND_PEERS + 5) {
            st.upsert_inbound_peer(
                format!("peer-{i:02}"),
                Some("0.4.0".into()),
                Some(PeerSyncTopology::Bidirectional),
                Some(true),
                false,
                2_000 + i as u64,
            );
        }
        assert_eq!(st.inbound_peers.len(), MAX_TRACKED_INBOUND_PEERS);
        assert!(!st.inbound_peers.contains_key("desktop-renamed"));

        st.record_peer_alias("peer-36", "local-slot-36");
        st.record_peer_digest("peer-36", "d36");
        assert!(st.remove_peer_records("peer-36"));
        assert!(!st.inbound_peers.contains_key("peer-36"));
        assert!(!st.peer_synced_digests.contains_key("peer-36"));
        assert!(!st.peer_synced_digests.contains_key("local-slot-36"));
        assert!(!st.peer_node_aliases.contains_key("peer-36"));
    }
}
