use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use super::defaults::*;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThresholdConfig {
    #[serde(default = "default_deny_above")]
    pub deny_above: f64,

    #[serde(default = "default_allow_below")]
    pub allow_below: f64,
}

impl ThresholdConfig {
    /// The thresholds `ModelWardenConfig::default_valid()` carries. Reading
    /// this instead of constructing a whole config keeps a licence projection
    /// on the request path from building all 70 fields to read two numbers
    /// (`license_policy::effective_config`, twice, on the Free tier).
    pub fn shipped_default() -> ThresholdConfig {
        default_thresholds()
    }

    /// The thresholds a built-in policy profile uses in place of the saved
    /// ones, or `None` for `custom`, whose saved thresholds apply. Any other
    /// name runs as `default`. The proxy applies these
    /// (`license_policy::apply_policy_profile`) and Settings → Safety shows
    /// them, so the two can't disagree.
    pub fn for_profile(profile: &str) -> Option<ThresholdConfig> {
        match profile {
            "custom" => None,
            "strict" => Some(ThresholdConfig {
                deny_above: 0.65,
                allow_below: 0.25,
            }),
            "permissive" => Some(ThresholdConfig {
                deny_above: 0.90,
                allow_below: 0.45,
            }),
            _ => Some(default_thresholds()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoopPreventionConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_max_consecutive")]
    pub max_consecutive: u32,
    #[serde(default)]
    pub behavioral: BehavioralConfig,
    /// Maximum consecutive denied tool calls in a session before the connection drops.
    /// Default: 3. Set to 0 to disable session drop. Enforces minimum of 2 when enabled.
    #[serde(default = "default_max_denials_per_session")]
    pub max_denials_per_session: u32,
    #[serde(default = "default_true")]
    pub drop_connection_on_denial_limit: bool,
}

impl Default for LoopPreventionConfig {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            max_consecutive: default_max_consecutive(),
            behavioral: BehavioralConfig::default(),
            max_denials_per_session: default_max_denials_per_session(),
            drop_connection_on_denial_limit: default_true(),
        }
    }
}

/// Optional frequency limits across varied arguments, independent of ordered
/// tool-chain patterns and the identical-call circuit breaker.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BehavioralConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_behavioral_max_tool_calls")]
    pub max_tool_calls: u32,
    #[serde(default = "default_behavioral_max_category_calls")]
    pub max_category_calls: u32,
    #[serde(default = "default_behavioral_window_secs")]
    pub window_secs: u64,
}

impl Default for BehavioralConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_tool_calls: default_behavioral_max_tool_calls(),
            max_category_calls: default_behavioral_max_category_calls(),
            window_secs: default_behavioral_window_secs(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_retention")]
    pub retention_days: u32,
    /// Daily audit files strictly older than today and at least this many
    /// days old are gzip-compressed by the daily cleanup; `0` never
    /// compresses. Only paid history persistence writes daily files.
    #[serde(default = "default_compress_after_days")]
    pub compress_after_days: u32,
    #[serde(default = "default_log_dir")]
    pub log_dir: String,
    #[serde(default)]
    pub log_allowed: bool,
    #[serde(default = "default_true")]
    pub log_denied: bool,
    #[serde(default = "default_true")]
    pub persist_enabled: bool,
    /// When enabled alongside `audit.enabled`, fail closed (deny/error) if an
    /// audit event cannot be durably written to disk/chain instead of allowing
    /// unlogged execution. Defaults to `false` for backward compatibility.
    #[serde(default)]
    pub fail_closed: bool,
}

pub const MIN_KILL_SWITCH_POLL_INTERVAL_MS: u64 = 100;
pub const MAX_KILL_SWITCH_POLL_INTERVAL_MS: u64 = 300_000;
pub const MIN_LOOP_MAX_CONSECUTIVE: u32 = 1;
pub const MAX_LOOP_MAX_CONSECUTIVE: u32 = 64;
pub const MIN_TOOL_CHAIN_HISTORY_LEN: u32 = 1;
pub const MAX_TOOL_CHAIN_HISTORY_LEN: u32 = 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KillSwitchConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub active: bool,
    #[serde(default = "default_kill_switch_sentinel_path")]
    pub sentinel_path: String,
    #[serde(default = "default_kill_switch_poll_interval")]
    pub poll_interval_ms: u64,
}

impl Default for KillSwitchConfig {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            active: false,
            sentinel_path: default_kill_switch_sentinel_path(),
            poll_interval_ms: default_kill_switch_poll_interval(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolChainConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_tool_chain_history_len")]
    pub history_len: u32,
    #[serde(default = "default_tool_chain_gap_tolerance")]
    pub gap_tolerance: u32,
    #[serde(default = "default_true")]
    pub block_on_match: bool,
    /// What a match does when a judge is available: `judge` (default) asks
    /// the judge with the chain as evidence; `block` denies without asking.
    /// A match still blocks (subject to `block_on_match`) when no judge is
    /// configured, the call's outcome came from an allocation, or the judge
    /// returns no verdict.
    #[serde(default)]
    pub on_match: ToolChainMatchAction,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolChainMatchAction {
    #[default]
    Judge,
    Block,
}

impl ToolChainConfig {
    /// True when a chain match should be decided by the judge.
    pub fn sends_matches_to_judge(&self) -> bool {
        self.on_match == ToolChainMatchAction::Judge
    }
}

impl Default for ToolChainConfig {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            history_len: default_tool_chain_history_len(),
            gap_tolerance: default_tool_chain_gap_tolerance(),
            block_on_match: default_true(),
            on_match: ToolChainMatchAction::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandNormalizerConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for CommandNormalizerConfig {
    fn default() -> Self {
        Self {
            enabled: default_true(),
        }
    }
}

/// Per-endpoint enforcement mode. Default = Deny (SECURITY-CRITICAL).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementLevel {
    Warn,
    #[default]
    Deny,
}

/// Per-path policy override applied via longest-prefix matching (14.3)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathPolicyOverride {
    #[serde(default)]
    pub enforcement: EnforcementLevel,
    pub min_tool_tier: Option<u8>,
    pub require_judge: Option<bool>,
}

/// Per-stage exclusion lists (14.2)
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StageExclusionsConfig {
    #[serde(default)]
    pub tool_access: Vec<String>,
    #[serde(default)]
    pub heuristic: Vec<String>,
    #[serde(default)]
    pub judge: Vec<String>,
    #[serde(default)]
    pub audit: Vec<String>,
}

/// Path-based policy config (14.3)
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PathPolicyConfig {
    #[serde(
        default,
        serialize_with = "super::serialization::serialize_hashmap_sorted"
    )]
    pub overrides: HashMap<String, PathPolicyOverride>,
}

/// Test mode exemptions (14.5)
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExemptionConfig {
    #[serde(
        default,
        serialize_with = "super::serialization::serialize_hashmap_sorted"
    )]
    pub exemptions: HashMap<String, Vec<String>>,
}

/// Tool call danger tier classification (14.8)
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DangerTierConfig {
    #[serde(
        default,
        serialize_with = "super::serialization::serialize_hashmap_sorted"
    )]
    pub tool_tiers: HashMap<String, u8>,
    #[serde(
        default,
        serialize_with = "super::serialization::serialize_hashmap_sorted"
    )]
    pub endpoint_minimum_tier: HashMap<String, u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_audit_chain_checkpoint_every")]
    pub checkpoint_every: u32,
    #[serde(default)]
    pub signing_key_path: String,
}

impl Default for AuditChainConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            checkpoint_every: default_audit_chain_checkpoint_every(),
            signing_key_path: String::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ThresholdConfig;
    use crate::config::ModelWardenConfig;

    #[test]
    fn built_in_profiles_replace_the_thresholds_and_custom_keeps_them() {
        let defaults = ModelWardenConfig::default_valid().thresholds;
        for name in ["default", "balanced", "no_such_profile"] {
            assert_eq!(
                ThresholdConfig::for_profile(name),
                Some(defaults.clone()),
                "{name}"
            );
        }
        assert_eq!(
            ThresholdConfig::for_profile("strict"),
            Some(ThresholdConfig {
                deny_above: 0.65,
                allow_below: 0.25
            })
        );
        assert_eq!(
            ThresholdConfig::for_profile("permissive"),
            Some(ThresholdConfig {
                deny_above: 0.90,
                allow_below: 0.45
            })
        );
        assert_eq!(ThresholdConfig::for_profile("custom"), None);
    }
}
