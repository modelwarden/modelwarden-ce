use serde::{Deserialize, Serialize};

/// Session replay capture persistence (`session_replay` config section).
///
/// Capture itself is unconditional; this section governs only whether replay
/// sessions are written to disk sidecars and for how long they are kept.
/// `persist_enabled` deliberately defaults to FALSE (unlike
/// `audit.persist_enabled`): every pre-existing config lacks this section,
/// and default-on would silently start writing sidecars into fixed test
/// fixture dirs and change disk behavior for existing installs. Enable it
/// explicitly in the config.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionReplayConfig {
    #[serde(default)]
    pub persist_enabled: bool,
    #[serde(default = "default_session_replay_retention")]
    pub retention_days: u32,
    /// Disk budget for persisted Replay sidecars in bytes. Defaults to
    /// [`DEFAULT_MAX_DISK_BYTES`] (256 MiB); zero in legacy config files falls
    /// back to [`DEFAULT_MAX_DISK_BYTES`] at runtime so disk growth stays
    /// bounded. A positive budget prunes oldest Replay files and applies after
    /// a proxy restart.
    #[serde(default = "default_max_disk_bytes")]
    pub max_disk_bytes: u64,
    /// "Largest replay record": a record whose stored form would be larger than this many bytes is stored with
    /// its metadata, tool calls and only the bodies that fit; a streamed reply may be stored assembled and marked
    /// derived (see `observability::replay_reply`). Zero means No limit. A missing field keeps the historical
    /// 256 KiB.
    #[serde(default = "default_max_record_bytes")]
    pub max_record_bytes: u64,
}

/// Default disk budget for persisted session-replay sidecars (256 MiB).
pub const DEFAULT_MAX_DISK_BYTES: u64 = 256 * 1024 * 1024;
/// The historical size of one stored replay record (256 KiB).
pub const DEFAULT_MAX_RECORD_BYTES: u64 = 256 * 1024;
/// The smallest positive "Largest replay record": below it almost every record would lose its bodies.
pub const MIN_MAX_RECORD_BYTES: u64 = 16 * 1024;

fn default_max_disk_bytes() -> u64 {
    DEFAULT_MAX_DISK_BYTES
}

fn default_max_record_bytes() -> u64 {
    DEFAULT_MAX_RECORD_BYTES
}

impl Default for SessionReplayConfig {
    fn default() -> Self {
        Self {
            persist_enabled: false,
            retention_days: default_session_replay_retention(),
            max_disk_bytes: DEFAULT_MAX_DISK_BYTES,
            max_record_bytes: DEFAULT_MAX_RECORD_BYTES,
        }
    }
}

fn default_session_replay_retention() -> u32 {
    7
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_section_defaults_to_opt_in_persistence() {
        let config: SessionReplayConfig = serde_json::from_str("{}").unwrap();
        assert!(!config.persist_enabled);
        assert_eq!(config.retention_days, 7);
        assert_eq!(config.max_disk_bytes, DEFAULT_MAX_DISK_BYTES);
        assert_eq!(config.max_record_bytes, 262_144);
    }

    #[test]
    fn largest_record_accepts_no_limit_and_rejects_tiny_or_unsafe_values() {
        let mut config = super::super::ModelWardenConfig::default_valid();
        for (bytes, valid) in [
            (0, true),
            (MIN_MAX_RECORD_BYTES, true),
            (DEFAULT_MAX_RECORD_BYTES, true),
            (9_007_199_254_740_991, true),
            (1, false),
            (MIN_MAX_RECORD_BYTES - 1, false),
            (9_007_199_254_740_992, false),
        ] {
            config.session_replay.max_record_bytes = bytes;
            assert_eq!(
                super::super::validate_config(&config).is_ok(),
                valid,
                "{bytes}"
            );
        }
        config.session_replay.max_record_bytes = 0;
        let reloaded: super::super::ModelWardenConfig =
            serde_json::from_slice(&serde_json::to_vec(&config).unwrap()).unwrap();
        assert_eq!(reloaded.session_replay.max_record_bytes, 0);
    }

    #[test]
    fn explicit_section_roundtrips() {
        let config: SessionReplayConfig =
            serde_json::from_str(r#"{"persist_enabled": true, "retention_days": 14}"#).unwrap();
        assert!(config.persist_enabled);
        assert_eq!(config.retention_days, 14);
    }

    #[test]
    fn default_impl_matches_serde_defaults() {
        let config: SessionReplayConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(config, SessionReplayConfig::default());
    }

    #[test]
    fn disk_budget_roundtrips_exactly_and_rejects_unsafe_form_integers() {
        let mut config = super::super::ModelWardenConfig::default_valid();
        config.session_replay.max_disk_bytes = 9_007_199_254_740_991;
        assert!(super::super::validate_config(&config).is_ok());
        let bytes = serde_json::to_vec(&config).unwrap();
        let reloaded: super::super::ModelWardenConfig = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            reloaded.session_replay.max_disk_bytes,
            config.session_replay.max_disk_bytes
        );
        config.session_replay.max_disk_bytes += 1;
        assert!(super::super::validate_config(&config).is_err());
    }
}
