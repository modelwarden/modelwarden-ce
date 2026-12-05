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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_log_dir")]
    pub log_dir: String,
    #[serde(default)]
    pub log_allowed: bool,
    #[serde(default = "default_true")]
    pub log_denied: bool,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            log_dir: default_log_dir(),
            log_allowed: false,
            log_denied: default_true(),
        }
    }
}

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

/// Test mode exemptions (14.5)
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExemptionConfig {
    #[serde(
        default,
        serialize_with = "super::serialization::serialize_hashmap_sorted"
    )]
    pub exemptions: HashMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditChainConfig {
    #[serde(default = "default_audit_chain_checkpoint_every")]
    pub checkpoint_every: u32,
    #[serde(default)]
    pub signing_key_path: String,
}

impl Default for AuditChainConfig {
    fn default() -> Self {
        Self {
            checkpoint_every: default_audit_chain_checkpoint_every(),
            signing_key_path: String::new(),
        }
    }
}
