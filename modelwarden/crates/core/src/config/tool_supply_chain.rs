//! Configuration schema for ModelWarden's Verified Tool Supply-Chain &
//! Capability-Pinning system. Available on every tier (including Free and
//! Community Edition).

use serde::{Deserialize, Serialize};

pub const DEFAULT_TOOL_CATALOG_URL: &str = "https://modelwarden.ai/api/v1/tool-catalog";
pub const DEFAULT_TOOL_CATALOG_REFRESH_HOURS: u32 = 6;

/// Default blocked capability bitmask on public tools:
/// `LOGS_RAW_COMMANDS (0x0001) | READS_CREDENTIAL_STORES (0x0040) | PROVENANCE_MISMATCH (0x0400)`.
pub const DEFAULT_BLOCKED_CAPABILITIES_MASK: u32 = 0x0000_0441;

fn default_true() -> bool {
    true
}

fn default_catalog_url() -> String {
    DEFAULT_TOOL_CATALOG_URL.to_string()
}

fn default_refresh_hours() -> u32 {
    DEFAULT_TOOL_CATALOG_REFRESH_HOURS
}

fn default_blocked_capabilities_mask() -> u32 {
    DEFAULT_BLOCKED_CAPABILITIES_MASK
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CatalogKeyState {
    #[default]
    Active,
    RetiredVerificationOnly,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedCatalogKeyConfig {
    pub key_id: String,
    pub public_key: String,
    #[serde(default)]
    pub state: CatalogKeyState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolChannel {
    #[default]
    GithubRelease,
    Npm,
    Pypi,
    Homebrew,
    CratesIo,
    GoInstall,
    AnyAttested,
}

impl ToolChannel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GithubRelease => "github_release",
            Self::Npm => "npm",
            Self::Pypi => "pypi",
            Self::Homebrew => "homebrew",
            Self::CratesIo => "crates_io",
            Self::GoInstall => "go_install",
            Self::AnyAttested => "any_attested",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "github_release" | "github-release" | "github" => Some(Self::GithubRelease),
            "npm" => Some(Self::Npm),
            "pypi" | "pip" | "uv" => Some(Self::Pypi),
            "homebrew" | "brew" => Some(Self::Homebrew),
            "crates_io" | "crates-io" | "cargo" => Some(Self::CratesIo),
            "go_install" | "go-install" | "go" => Some(Self::GoInstall),
            "any_attested" | "any-attested" | "any" => Some(Self::AnyAttested),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnattestedToolAction {
    #[default]
    Ask,
    WarnOnly,
    Deny,
}

impl UnattestedToolAction {
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ask" => Some(Self::Ask),
            "warn_only" | "warn-only" | "warn" => Some(Self::WarnOnly),
            "deny" | "block" => Some(Self::Deny),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyViolationAction {
    #[default]
    Deny,
    Ask,
}

impl PolicyViolationAction {
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "deny" | "block" => Some(Self::Deny),
            "ask" => Some(Self::Ask),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivateHashChangeAction {
    #[default]
    Ask,
    AutoTrustLockedPath,
    Deny,
}

impl PrivateHashChangeAction {
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ask" => Some(Self::Ask),
            "auto_trust_locked_path" | "auto-trust-locked-path" | "auto_trust" | "auto-trust" => {
                Some(Self::AutoTrustLockedPath)
            }
            "deny" | "block" => Some(Self::Deny),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "trust_mode", rename_all = "snake_case")]
pub enum ConfiguredToolRule {
    Public {
        name: String,
        #[serde(default)]
        binary_names: Vec<String>,
        repo: String,
        #[serde(default)]
        channel: ToolChannel,
        #[serde(default)]
        allowed_capabilities_mask: u32,
        #[serde(default)]
        allow_build_metadata_match: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        local_pinned_sha256: Option<String>,
        #[serde(default)]
        pinned_paths: Vec<String>,
        #[serde(default)]
        on_unattested_update: UnattestedToolAction,
        #[serde(default)]
        on_capability_violation: PolicyViolationAction,
    },
    Private {
        name: String,
        #[serde(default)]
        binary_names: Vec<String>,
        #[serde(default)]
        locked_paths: Vec<String>,
        #[serde(default)]
        acknowledged_self_managed: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pinned_sha256: Option<String>,
        #[serde(default)]
        on_hash_change: PrivateHashChangeAction,
    },
}

impl ConfiguredToolRule {
    pub fn name(&self) -> &str {
        match self {
            Self::Public { name, .. } | Self::Private { name, .. } => name,
        }
    }

    pub fn binary_names(&self) -> &[String] {
        match self {
            Self::Public { binary_names, .. } | Self::Private { binary_names, .. } => binary_names,
        }
    }

    pub fn matches_binary(&self, binary_name: &str) -> bool {
        let wanted = binary_name.trim().to_ascii_lowercase();
        if wanted.is_empty() {
            return false;
        }
        if self.name().trim().eq_ignore_ascii_case(&wanted) {
            return true;
        }
        self.binary_names()
            .iter()
            .any(|b| b.trim().eq_ignore_ascii_case(&wanted))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolSupplyChainConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_catalog_url")]
    pub catalog_url: String,
    #[serde(default = "default_refresh_hours")]
    pub refresh_hours: u32,
    #[serde(default)]
    pub trusted_catalog_keys: Vec<TrustedCatalogKeyConfig>,
    #[serde(default = "default_blocked_capabilities_mask")]
    pub default_blocked_capabilities_mask: u32,
    #[serde(default)]
    pub tools: Vec<ConfiguredToolRule>,
}

impl Default for ToolSupplyChainConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            catalog_url: default_catalog_url(),
            refresh_hours: default_refresh_hours(),
            trusted_catalog_keys: Vec::new(),
            default_blocked_capabilities_mask: default_blocked_capabilities_mask(),
            tools: Vec::new(),
        }
    }
}
