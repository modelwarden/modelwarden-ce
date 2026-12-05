use crate::types::ProviderFormat;

use super::security::ThresholdConfig;

pub(crate) fn default_version() -> String {
    "0.1.0".into()
}
pub(crate) fn default_enabled() -> bool {
    true
}
pub(crate) fn default_true() -> bool {
    true
}
pub(crate) fn default_format() -> ProviderFormat {
    ProviderFormat::OpenAI
}
pub(crate) fn default_timeout() -> u64 {
    30000
}
pub(crate) fn default_retries() -> u32 {
    3
}
pub(crate) fn default_context_messages() -> u32 {
    3
}
pub(crate) fn default_token_budget() -> u32 {
    4000
}
pub(crate) fn default_script_lines() -> u32 {
    200
}
pub(crate) fn default_truncation() -> u32 {
    300
}

pub(crate) fn default_max_tokens() -> u32 {
    2048
}
pub(crate) fn default_deny_above() -> f64 {
    0.8
}
pub(crate) fn default_allow_below() -> f64 {
    0.4
}
pub(crate) fn default_thresholds() -> ThresholdConfig {
    ThresholdConfig {
        deny_above: default_deny_above(),
        allow_below: default_allow_below(),
    }
}
pub(crate) fn default_max_consecutive() -> u32 {
    4
}
pub(crate) fn default_max_denials_per_session() -> u32 {
    3
}
pub(crate) fn default_retention() -> u32 {
    90
}
#[cfg(target_os = "linux")]
pub(crate) fn default_log_dir() -> String {
    // Preserve the established relative Linux default byte-for-byte.
    ".modelwarden/logs".into()
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn default_log_dir() -> String {
    // A missing platform base is surfaced by the resolver and intentionally
    // does not fall back to a shared directory.
    crate::config_paths::runtime_paths()
        .ok()
        .and_then(|paths| paths.log_dir.into_os_string().into_string().ok())
        .unwrap_or_default()
}
pub(crate) fn default_log_level() -> String {
    "info".into()
}
pub(crate) fn default_cache_ttl() -> u64 {
    120
}
pub(crate) fn default_dashboard_host() -> String {
    "127.0.0.1".into()
}
pub(crate) fn default_dashboard_port() -> u16 {
    3758
}
pub(crate) fn default_proxy_host() -> String {
    "127.0.0.1".into()
}
pub(crate) fn default_proxy_port() -> u16 {
    3758
}
pub(crate) fn default_on_error() -> String {
    "deny".into()
}
pub(crate) fn default_env_var_redact_keys() -> Vec<String> {
    ["TOKEN", "SECRET", "PASSWORD", "KEY", "AUTH"]
        .into_iter()
        .map(str::to_string)
        .collect()
}
#[cfg(target_os = "linux")]
pub(crate) fn default_kill_switch_sentinel_path() -> String {
    // Preserve the established Linux sentinel default byte-for-byte.
    "/tmp/modelwarden.kill".into()
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn default_kill_switch_sentinel_path() -> String {
    // An empty default is an explicit unavailable-path marker for the
    // platform configuration/startup layer. Never substitute global /tmp
    // here; that layer must surface the resolver error before activation.
    crate::config_paths::runtime_paths()
        .ok()
        .and_then(|paths| paths.sentinel_path.into_os_string().into_string().ok())
        .unwrap_or_default()
}
pub(crate) fn default_kill_switch_poll_interval() -> u64 {
    1000
}
pub(crate) fn default_tool_chain_history_len() -> u32 {
    32
}
pub(crate) fn default_tool_chain_gap_tolerance() -> u32 {
    3
}
pub(crate) fn default_audit_chain_checkpoint_every() -> u32 {
    100
}
pub(crate) fn default_behavioral_max_tool_calls() -> u32 {
    8
}
pub(crate) fn default_behavioral_max_category_calls() -> u32 {
    6
}
pub(crate) fn default_behavioral_window_secs() -> u64 {
    30
}
