//! Hook gateway runtime configuration (`hooks.*`).
//!
//! All fields default to privacy-preserving off/fail-open values so existing
//! upgrades never transmit tool outputs from host plugins until opted in
//! (directly or via an onboarding preset).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Post-tool hook output redaction enforcement mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookOutputRedactionMode {
    /// Disabled: plugins send identifiers only and never emit output rewrites.
    #[default]
    Off,
    /// Scrub detected secrets in place (Codex falls back to block when enabled).
    Redact,
    /// Block the entire tool output whenever a secret is detected.
    Block,
}

impl HookOutputRedactionMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Redact => "redact",
            Self::Block => "block",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "redact" => Some(Self::Redact),
            "block" => Some(Self::Block),
            _ => None,
        }
    }
}

/// Behavior when `PostToolUse` output redaction cannot complete (proxy
/// unreachable, timeout, HTTP error, or payload exceeds the inspection cap).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookOutputRedactionFailPolicy {
    /// Leave tool output unchanged when redaction cannot run.
    #[default]
    FailOpen,
    /// Block the tool output when redaction cannot run.
    FailClosed,
}

impl HookOutputRedactionFailPolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FailOpen => "fail_open",
            Self::FailClosed => "fail_closed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "fail_open" | "fail-open" => Some(Self::FailOpen),
            "fail_closed" | "fail-closed" => Some(Self::FailClosed),
            _ => None,
        }
    }
}

/// Persisted `hooks` configuration section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HooksConfig {
    /// Post-tool output redaction mode (`off`, `redact`, or `block`).
    #[serde(default)]
    pub output_redaction: HookOutputRedactionMode,

    /// Action when output redaction fails or hits the inspection size cap.
    #[serde(default)]
    pub output_redaction_fail_policy: HookOutputRedactionFailPolicy,

    /// On Codex 0.179.0 (where `updatedMCPToolOutput` is unsupported upstream),
    /// emit `decision: "block"` when a high-confidence secret leak is detected
    /// and `output_redaction` is enabled.
    #[serde(default)]
    pub codex_block_on_secret_leak: bool,
}

impl HooksConfig {
    /// Compact wire capability advertised on hook verdicts ONLY when
    /// `output_redaction` is enabled. Returns `None` when `Off` so plugins keep
    /// their identifiers-only contract and legacy verdict shapes stay exact.
    pub fn wire_capability(&self) -> Option<Value> {
        if self.output_redaction == HookOutputRedactionMode::Off {
            return None;
        }
        Some(json!({
            "mode": self.output_redaction.as_str(),
            "fail_policy": self.output_redaction_fail_policy.as_str(),
            "codex_block_on_secret_leak": self.codex_block_on_secret_leak,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_off_fail_open_and_unadvertised() {
        let cfg = HooksConfig::default();
        assert_eq!(cfg.output_redaction, HookOutputRedactionMode::Off);
        assert_eq!(
            cfg.output_redaction_fail_policy,
            HookOutputRedactionFailPolicy::FailOpen
        );
        assert!(!cfg.codex_block_on_secret_leak);
        assert_eq!(cfg.wire_capability(), None);

        let empty: HooksConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(empty, cfg);
    }

    #[test]
    fn serde_round_trip_and_wire_capability() {
        let cfg = HooksConfig {
            output_redaction: HookOutputRedactionMode::Redact,
            output_redaction_fail_policy: HookOutputRedactionFailPolicy::FailClosed,
            codex_block_on_secret_leak: true,
        };
        let raw = serde_json::to_string(&cfg).unwrap();
        let parsed: HooksConfig = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed, cfg);
        assert_eq!(
            cfg.wire_capability(),
            Some(json!({
                "mode": "redact",
                "fail_policy": "fail_closed",
                "codex_block_on_secret_leak": true,
            }))
        );

        let block = HooksConfig {
            output_redaction: HookOutputRedactionMode::Block,
            output_redaction_fail_policy: HookOutputRedactionFailPolicy::FailOpen,
            codex_block_on_secret_leak: false,
        };
        assert_eq!(
            block.wire_capability(),
            Some(json!({
                "mode": "block",
                "fail_policy": "fail_open",
                "codex_block_on_secret_leak": false,
            }))
        );
    }

    #[test]
    fn parsers_accept_expected_values_and_reject_unknown() {
        assert_eq!(
            HookOutputRedactionMode::parse("off"),
            Some(HookOutputRedactionMode::Off)
        );
        assert_eq!(
            HookOutputRedactionMode::parse("REDACT"),
            Some(HookOutputRedactionMode::Redact)
        );
        assert_eq!(
            HookOutputRedactionMode::parse("block"),
            Some(HookOutputRedactionMode::Block)
        );
        assert_eq!(HookOutputRedactionMode::parse("warn"), None);

        assert_eq!(
            HookOutputRedactionFailPolicy::parse("fail_open"),
            Some(HookOutputRedactionFailPolicy::FailOpen)
        );
        assert_eq!(
            HookOutputRedactionFailPolicy::parse("fail-closed"),
            Some(HookOutputRedactionFailPolicy::FailClosed)
        );
        assert_eq!(HookOutputRedactionFailPolicy::parse("ignore"), None);
    }
}
