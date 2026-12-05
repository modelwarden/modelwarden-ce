use serde::{Deserialize, Serialize};

use super::defaults::*;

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
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            folder: default_log_dir(),
            console_output: true,
            level: default_log_level(),
            retention_days: default_retention(),
        }
    }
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
