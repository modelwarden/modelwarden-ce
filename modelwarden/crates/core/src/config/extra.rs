use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use super::defaults::*;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogDrainKind {
    File,
    Http,
    Syslog,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct LogDrainConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub name: String,
    pub kind: LogDrainKind,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(
        default,
        serialize_with = "super::serialization::serialize_hashmap_sorted"
    )]
    pub headers: HashMap<String, String>,
    #[serde(
        default,
        skip_serializing_if = "crate::log_drain_credentials::LogDrainCredentialReferences::is_empty"
    )]
    pub credential_refs: crate::log_drain_credentials::LogDrainCredentialReferences,
    #[serde(default = "default_log_drain_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_log_drain_max_payload_bytes")]
    pub max_payload_bytes: usize,
    /// Send each audit row's `client_identity` (the terminal it came from:
    /// working directory, project root, client, agent and host) to this drain. Off by
    /// default, and omitted from saved config while off. Applies to audit
    /// rows recorded after the change is saved.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub include_terminal_identity: bool,
}

impl std::fmt::Debug for LogDrainConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogDrainConfig")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("enabled", &self.enabled)
            .field("include_terminal_identity", &self.include_terminal_identity)
            .field("destination_and_headers", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    #[serde(default = "default_log_dir")]
    pub folder: String,
    /// Log lines on the console (standard output), at `level`. A set `RUST_LOG` decides instead.
    /// It replaces the earlier `console` key, which nothing read while the console stayed on; that
    /// key is ignored and dropped on the next save, so every install keeps its console log.
    #[serde(default = "default_true")]
    pub console_output: bool,
    #[serde(default = "default_log_level")]
    pub level: String,
    #[serde(default = "default_retention")]
    pub retention_days: u32,
    #[serde(default)]
    pub drains: Vec<LogDrainConfig>,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            folder: default_log_dir(),
            console_output: true,
            level: default_log_level(),
            retention_days: default_retention(),
            drains: Vec::new(),
        }
    }
}

fn default_log_drain_timeout_ms() -> u64 {
    2_000
}

fn default_log_drain_max_payload_bytes() -> usize {
    262_144
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheConfig {
    #[serde(default = "default_cache_ttl")]
    pub provider_ttl_sec: u64,
    #[serde(default = "default_cache_ttl")]
    pub route_ttl_sec: u64,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            provider_ttl_sec: default_cache_ttl(),
            route_ttl_sec: default_cache_ttl(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuiltinOverride {
    pub enabled: String,
    pub allowed_dirs: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::LoggingConfig;

    #[test]
    fn console_output_is_on_by_default_and_the_old_unread_key_is_ignored() {
        assert!(LoggingConfig::default().console_output);
        let missing: LoggingConfig = serde_json::from_value(serde_json::json!({})).unwrap();
        assert!(missing.console_output);
        // Every saved config wrote `console: false` while the console stayed on; it must not
        // silence an install on upgrade.
        let old: LoggingConfig =
            serde_json::from_value(serde_json::json!({ "console": false })).unwrap();
        assert!(old.console_output);
        let off: LoggingConfig =
            serde_json::from_value(serde_json::json!({ "console_output": false })).unwrap();
        assert!(!off.console_output);
        let saved = serde_json::to_value(&off).unwrap();
        assert_eq!(saved["console_output"], serde_json::json!(false));
        assert!(saved.get("console").is_none());
    }
}
