use serde::{Deserialize, Serialize};

/// How strictly computer-use actions are policed (plan
/// `builtin-action-items-and-computer-use` r4 §8). Baseline safety on every
/// tier (owner OQ6). No level relaxes an engine Block or Flag that exists
/// without this policy (M4): `audit_only` means "no extra computer-use
/// policy", never "below today's checks".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComputerUseStrictness {
    /// No extra policy: every action is allowed and trusted (the engine's
    /// own verdict still applies).
    AuditOnly,
    /// The owner's middle path: passive and pointer actions pass, typed text
    /// is evaluated like a command, risky key combos and risky URLs are
    /// flagged, an Enter evaluates the text typed before it.
    #[default]
    Middle,
    /// Every action goes to the judge.
    JudgeAll,
    /// Every action is refused. Global `audit_only` overrides this (OQ10).
    Remove,
}

impl ComputerUseStrictness {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AuditOnly => "audit_only",
            Self::Middle => "middle",
            Self::JudgeAll => "judge_all",
            Self::Remove => "remove",
        }
    }
}

fn default_true() -> bool {
    true
}

fn is_true(value: &bool) -> bool {
    *value
}

/// Computer-use action policy configuration (`computer_use`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ComputerUseConfig {
    /// See [`ComputerUseStrictness`].
    pub strictness: ComputerUseStrictness,
    /// Reserved for the screenshot-to-judge slice (S3c, owner OQ7: later and
    /// opt-in). Rejected as `true` until then.
    pub judge_screenshots: bool,
    /// Reserved for S3c: screenshots above this size are omitted.
    pub judge_screenshot_max_bytes: u64,
    /// Reject mutating GUI actions with a mismatched `expected_observation_hash`
    /// or following a `changes_page` navigation without a fresh screenshot (`#21`).
    /// Default `true`.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub stale_observation_guard: bool,
    /// Reject blind identical replays after an uncertain/error/missing GUI
    /// action outcome until a fresh Passive screenshot reconciles screen state (`#21`).
    /// Default `true`.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub uncertain_delivery_reconcile_guard: bool,
}

impl Default for ComputerUseConfig {
    fn default() -> Self {
        Self {
            strictness: ComputerUseStrictness::default(),
            judge_screenshots: false,
            judge_screenshot_max_bytes: 1_500_000,
            stale_observation_guard: true,
            uncertain_delivery_reconcile_guard: true,
        }
    }
}

impl ComputerUseConfig {
    /// Validation errors; an invalid section keeps the last-known-good
    /// configuration (the caller rejects the whole candidate).
    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if self.judge_screenshots {
            errors.push(
                "computer_use.judge_screenshots is reserved and must be false (screenshots to the judge are not available yet)".into(),
            );
        }
        if self.judge_screenshot_max_bytes == 0 {
            errors.push("computer_use.judge_screenshot_max_bytes must be > 0".into());
        }
        errors
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_serialize_compatibly_and_strictness_round_trips() {
        let config = ComputerUseConfig::default();
        assert_eq!(config.strictness, ComputerUseStrictness::Middle);
        assert_eq!(
            serde_json::to_value(&config).unwrap(),
            serde_json::json!({"strictness": "middle", "judge_screenshots": false,
                "judge_screenshot_max_bytes": 1_500_000})
        );
        let empty: ComputerUseConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(empty, config);
        for (text, strictness) in [
            ("audit_only", ComputerUseStrictness::AuditOnly),
            ("middle", ComputerUseStrictness::Middle),
            ("judge_all", ComputerUseStrictness::JudgeAll),
            ("remove", ComputerUseStrictness::Remove),
        ] {
            let parsed: ComputerUseConfig =
                serde_json::from_value(serde_json::json!({"strictness": text})).unwrap();
            assert_eq!(parsed.strictness, strictness);
            assert_eq!(strictness.as_str(), text);
        }
        assert!(
            serde_json::from_value::<ComputerUseConfig>(
                serde_json::json!({"strictness": "lenient"})
            )
            .is_err()
        );
    }

    #[test]
    fn reserved_screenshot_keys_are_rejected_until_s3c() {
        assert!(ComputerUseConfig::default().validate().is_empty());
        let screenshots = ComputerUseConfig {
            judge_screenshots: true,
            ..ComputerUseConfig::default()
        };
        assert_eq!(screenshots.validate().len(), 1);
        let zero = ComputerUseConfig {
            judge_screenshot_max_bytes: 0,
            ..ComputerUseConfig::default()
        };
        assert_eq!(zero.validate().len(), 1);
    }
}
