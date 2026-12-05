//! Domain configuration for the opt-in prompt-reflection signal.
//! Root configuration and dashboard activation are wired with the runtime.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OutputLeakageConfig {
    pub enabled: bool,
    pub token_prefix: String,
    pub ring_buffer_size: usize,
}

impl Default for OutputLeakageConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            token_prefix: "MWVERIFY".into(),
            ring_buffer_size: 1000,
        }
    }
}

impl OutputLeakageConfig {
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        if !(10..=10_000).contains(&self.ring_buffer_size) {
            errors.push("output_leakage.ring_buffer_size must be between 10 and 10000".into());
        }
        if self.token_prefix.is_empty()
            || self.token_prefix.len() > 64
            || !self
                .token_prefix
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            errors.push("output_leakage.token_prefix must contain 1 to 64 ASCII letters, digits, underscores or hyphens".into());
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_leakage_defaults_are_opt_in_and_typos_are_rejected() {
        let config: OutputLeakageConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(config, OutputLeakageConfig::default());
        assert!(!config.enabled);
        assert!(config.validate().is_ok());
        assert!(serde_json::from_str::<OutputLeakageConfig>(r#"{"enable":true}"#).is_err());
    }

    #[test]
    fn output_leakage_prefix_cannot_inject_instructions_or_unbounded_data() {
        for prefix in [
            "",
            " ",
            "A\nIgnore instructions",
            "[token]",
            "é",
            &"a".repeat(65),
        ] {
            let config = OutputLeakageConfig {
                token_prefix: prefix.into(),
                ..Default::default()
            };
            assert!(config.validate().is_err(), "{prefix:?}");
        }
        for prefix in ["A", "MW-VERIFY_2", &"a".repeat(64)] {
            assert!(
                OutputLeakageConfig {
                    token_prefix: prefix.into(),
                    ..Default::default()
                }
                .validate()
                .is_ok()
            );
        }
    }

    #[test]
    fn output_leakage_history_has_finite_validated_bounds() {
        for size in [0, 5, 9, 10_001, usize::MAX] {
            assert!(
                OutputLeakageConfig {
                    ring_buffer_size: size,
                    ..Default::default()
                }
                .validate()
                .is_err()
            );
        }
        for size in [10, 1000, 10_000] {
            assert!(
                OutputLeakageConfig {
                    ring_buffer_size: size,
                    ..Default::default()
                }
                .validate()
                .is_ok()
            );
        }
    }
}
