use std::sync::atomic::{AtomicBool, Ordering};

use crate::types::ProviderFormat;

use super::security::{KillSwitchConfig, ThresholdConfig};

/// Former default sentinel path shipped before v0.5.0.
/// Exact matches are migrated on load/reload to the platform owner-only
/// runtime sentinel path so upgrades from v0.4.2 do not fail closed.
pub const LEGACY_DEFAULT_KILL_SWITCH_SENTINEL_PATH: &str = "/tmp/modelwarden.kill";

static LOGGED_LEGACY_KILL_SWITCH_MIGRATION: AtomicBool = AtomicBool::new(false);

/// Migrate the exact legacy default `/tmp/modelwarden.kill` sentinel path to
/// [`default_kill_switch_sentinel_path`]. All other untrusted paths (including
/// `/tmp/<anything-else>`, traversal, symlinks, and world-writable directories)
/// are intentionally left untouched so runtime verification fails closed.
pub fn migrate_legacy_kill_switch_sentinel_path(kill_switch: &mut KillSwitchConfig) -> bool {
    if kill_switch.sentinel_path != LEGACY_DEFAULT_KILL_SWITCH_SENTINEL_PATH {
        return false;
    }
    let replacement = default_kill_switch_sentinel_path();
    if replacement.is_empty() || replacement == LEGACY_DEFAULT_KILL_SWITCH_SENTINEL_PATH {
        return false;
    }
    kill_switch.sentinel_path = replacement;
    if !LOGGED_LEGACY_KILL_SWITCH_MIGRATION.swap(true, Ordering::Relaxed) {
        tracing::warn!(
            legacy_path = LEGACY_DEFAULT_KILL_SWITCH_SENTINEL_PATH,
            migrated_path = %kill_switch.sentinel_path,
            "migrated legacy default kill_switch.sentinel_path to owner-only runtime path; update config.json to silence this warning"
        );
    }
    true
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
// Owner 2026-11-17: `judge.context_token_budget` is the total the judge is
// given; the other context knobs default to no limit of their own (0), so what
// fits the budget is shown. A user may still set a limit.
pub(crate) fn default_context_messages() -> u32 {
    0
}
pub(crate) fn default_token_budget() -> u32 {
    32_000
}
pub(crate) fn default_script_lines() -> u32 {
    0
}
pub(crate) fn default_truncation() -> u32 {
    0
}

pub(crate) fn default_max_tokens() -> u32 {
    2048
}
pub(crate) fn default_confidence_rethreshold() -> f64 {
    0.85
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
pub(crate) fn default_compress_after_days() -> u32 {
    7
}
pub(crate) fn default_log_dir() -> String {
    // A missing platform base is surfaced by the resolver/validator and
    // intentionally does not fall back to a CWD-relative or world-writable dir.
    crate::config_paths::log_dir()
        .and_then(|path| path.into_os_string().into_string().ok())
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
/// Second update F1: a flagged call whose selected Judge was asked and gave
/// no verdict fails closed by default. A config that writes `on_error` keeps
/// its value; first run and every dashboard save write the whole config, so
/// an existing install keeps the value it was created with.
pub(crate) fn default_on_error() -> String {
    "deny".into()
}
pub(crate) fn default_policy_profile() -> String {
    "default".into()
}
pub(crate) fn default_env_var_redact_keys() -> Vec<String> {
    ["TOKEN", "SECRET", "PASSWORD", "KEY", "AUTH"]
        .into_iter()
        .map(str::to_string)
        .collect()
}
#[cfg(target_os = "linux")]
pub(crate) fn default_kill_switch_sentinel_path() -> String {
    // Under systemd (where PrivateTmp=true isolates /tmp), honor an explicit
    // MODELWARDEN_KILL_SWITCH_SENTINEL override or systemd's RuntimeDirectory
    // (/run/modelwarden/modelwarden.kill) so host-side emergency triggers work.
    if let Ok(path) = std::env::var("MODELWARDEN_KILL_SWITCH_SENTINEL") {
        let trimmed = path.trim();
        if !trimmed.is_empty() && std::path::Path::new(trimmed).is_absolute() {
            return trimmed.to_string();
        }
    }
    if let Ok(runtime_dir) = std::env::var("RUNTIME_DIRECTORY")
        && let Some(first) = runtime_dir.split(':').next().map(str::trim)
        && !first.is_empty()
        && std::path::Path::new(first).is_absolute()
    {
        return std::path::Path::new(first)
            .join("modelwarden.kill")
            .to_string_lossy()
            .into_owned();
    }
    // Fall back to the owner-only platform runtime path ($RUNTIME_DIRECTORY,
    // $XDG_RUNTIME_DIR/modelwarden, or $XDG_STATE_HOME/modelwarden/run) — never
    // world-writable /tmp.
    crate::config_paths::runtime_paths()
        .ok()
        .and_then(|paths| paths.sentinel_path.into_os_string().into_string().ok())
        .unwrap_or_default()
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
