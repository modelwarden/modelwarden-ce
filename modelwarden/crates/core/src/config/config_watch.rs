//! Local config-file watcher settings.
//!
//! The watcher validates and hot-applies direct edits to the active config
//! file (canon §7.3) and raises tamper alerts when the metadata of
//! proxy-owned protected files changes outside the canonical writer.

use serde::{Deserialize, Serialize};

fn default_debounce_ms() -> u64 {
    500
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConfigWatchConfig {
    /// Master kill switch: `false` never spawns the watcher task.
    pub enabled: bool,
    /// Debounce window for config content changes, validated to 100..=5000.
    #[serde(default = "default_debounce_ms")]
    pub debounce_ms: u64,
    /// Raise an alert + audit event when the metadata (owner/group/mode) of
    /// proxy-owned protected files changes outside the canonical writer.
    pub tamper_alerts: bool,
}

impl Default for ConfigWatchConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            debounce_ms: default_debounce_ms(),
            tamper_alerts: true,
        }
    }
}

impl ConfigWatchConfig {
    /// Validation shared by startup and config reload.
    pub fn validate(&self) -> Result<(), String> {
        if !(100..=5000).contains(&self.debounce_ms) {
            return Err(format!(
                "config_watch.debounce_ms must be between 100 and 5000, got {}",
                self.debounce_ms
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_watch_defaults() {
        let c = ConfigWatchConfig::default();
        assert!(c.enabled);
        assert_eq!(c.debounce_ms, 500);
        assert!(c.tamper_alerts);
        assert!(c.validate().is_ok());
    }

    #[test]
    fn config_watch_debounce_bounds() {
        let c = ConfigWatchConfig {
            debounce_ms: 99,
            ..ConfigWatchConfig::default()
        };
        assert!(c.validate().is_err());
        let c = ConfigWatchConfig {
            debounce_ms: 5001,
            ..ConfigWatchConfig::default()
        };
        assert!(c.validate().is_err());
        let c = ConfigWatchConfig {
            debounce_ms: 100,
            ..ConfigWatchConfig::default()
        };
        assert!(c.validate().is_ok());
        let c = ConfigWatchConfig {
            debounce_ms: 5000,
            ..ConfigWatchConfig::default()
        };
        assert!(c.validate().is_ok());
    }

    #[test]
    fn config_watch_deserializes_partial_json() {
        let c: ConfigWatchConfig = serde_json::from_str("{}").unwrap();
        assert!(c.enabled);
        assert_eq!(c.debounce_ms, 500);
        let c: ConfigWatchConfig = serde_json::from_str("{\"enabled\":false}").unwrap();
        assert!(!c.enabled);
    }
}
