use serde::{Deserialize, Serialize};

/// Per-category request-side DLP action.
///
/// Defaults (plan R3 "defused defaults"): `secrets` = Block (the high-signal
/// token shapes are not plausibly benign chat content), `prompt_injection` =
/// Flag (obfuscation FP family taught us injection-shaped prose is noisy),
/// `pii` = Off (regex-only PII detection generates unacceptable false
/// positives; enable per deployment).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DlpAction {
    /// Deny the request with a 400 policy error before any upstream call.
    Block,
    /// Record the match in the audit trail and forward unchanged; a visible
    /// notice is appended to the response.
    Flag,
    /// Rewrite matched spans with `redaction_placeholder` (requires the
    /// `dlp_egress` entitlement when applied to outbound bodies).
    Redact,
    /// Category disabled.
    Off,
}

impl DlpAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Flag => "flag",
            Self::Redact => "redact",
            Self::Off => "off",
        }
    }
}

/// Per-category action table for the DLP engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DlpActionsConfig {
    /// Credential-shaped token matches (secrets corpus).
    pub secrets: DlpAction,
    /// Prompt-injection seed patterns.
    pub prompt_injection: DlpAction,
    /// PII patterns (empty built-in corpus; extras only).
    pub pii: DlpAction,
}

impl Default for DlpActionsConfig {
    fn default() -> Self {
        Self {
            secrets: DlpAction::Block,
            prompt_injection: DlpAction::Flag,
            pii: DlpAction::Off,
        }
    }
}

/// Request-side DLP configuration.
///
/// `enabled: false` (the default) makes the scanner fully inert: the walker is
/// never invoked and no DLP audit fields are written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DlpConfig {
    /// Master switch. When false, zero scanning happens.
    pub enabled: bool,

    /// Per-category enforcement actions.
    pub actions: DlpActionsConfig,

    /// Operator-provided extra secret signatures (validated regexes).
    pub secret_patterns_extras: Vec<String>,

    /// Operator-provided extra PII signatures (validated regexes).
    pub pii_patterns_extras: Vec<String>,

    /// Replacement text for `Redact` action span rewrites.
    pub redaction_placeholder: String,

    /// When true, tool result payloads (function_call_output / tool_result
    /// bodies) are also scanned. Requires the `dlp_egress` entitlement.
    pub scan_tool_results: bool,

    /// Per-body scan budget in bytes. Content beyond the cap is not scanned;
    /// any matches already found within the scanned prefix still enforce their
    /// configured action (`Block`/`Redact`/`Flag`), and the audit event records
    /// that an unscanned tail remained.
    pub max_scan_bytes: usize,

    /// When true (opt-in, idea 027), outbound model responses matching a
    /// `Block`-configured DLP category are blocked and replaced with a policy
    /// refusal rather than only redacting the matched spans in place.
    pub block_outbound_responses: bool,

    /// When true (opt-in, idea 028), requests flagged (`DlpAction::Flag`) by
    /// request-side DLP are escalated to the configured Safety Judge chain via
    /// a redacted synthetic review call before forwarding upstream.
    pub escalate_flag_to_judge: bool,
}

/// Hard upper bound on operator-supplied regex rules per DLP extra list
/// (BUG-014-14: prevents unbounded compile/scan amplification).
pub const MAX_EXTRA_PATTERNS: usize = 64;
/// Compiled regex size ceiling for operator-supplied DLP extra patterns.
pub const MAX_EXTRA_REGEX_SIZE_LIMIT: usize = 256 * 1024;
/// Compiled DFA size ceiling for operator-supplied DLP extra patterns.
pub const MAX_EXTRA_REGEX_DFA_SIZE_LIMIT: usize = 256 * 1024;
/// Upper bound on per-body DLP scan budget (16 MiB).
pub const MAX_SCAN_BYTES_LIMIT: usize = 16 * 1024 * 1024;
/// Upper bound on `redaction_placeholder` length in bytes.
pub const MAX_REDACTION_PLACEHOLDER_BYTES: usize = 128;

impl Default for DlpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            actions: DlpActionsConfig::default(),
            secret_patterns_extras: Vec::new(),
            pii_patterns_extras: Vec::new(),
            redaction_placeholder: "[redacted]".to_string(),
            scan_tool_results: false,
            max_scan_bytes: 262_144,
            block_outbound_responses: false,
            escalate_flag_to_judge: false,
        }
    }
}

impl DlpConfig {
    /// Validate operator-supplied DLP extra regex patterns regardless of
    /// `self.enabled`, because hook-output redaction can build the DLP engine
    /// while request-side DLP scanning is disabled.
    pub fn validate_patterns(&self) -> Vec<String> {
        let mut errors = Vec::new();
        for (field, patterns) in [
            ("secret_patterns_extras", &self.secret_patterns_extras),
            ("pii_patterns_extras", &self.pii_patterns_extras),
        ] {
            if patterns.len() > MAX_EXTRA_PATTERNS {
                errors.push(format!(
                    "dlp.{field} has {} entries, exceeding the maximum of {MAX_EXTRA_PATTERNS}",
                    patterns.len()
                ));
            }
            for pattern in patterns.iter().take(MAX_EXTRA_PATTERNS) {
                match regex::RegexBuilder::new(pattern)
                    .size_limit(MAX_EXTRA_REGEX_SIZE_LIMIT)
                    .dfa_size_limit(MAX_EXTRA_REGEX_DFA_SIZE_LIMIT)
                    .build()
                {
                    Err(error) => {
                        errors.push(format!(
                            "dlp.{field} entry {pattern:?} failed to compile: {error}"
                        ));
                    }
                    Ok(compiled) => {
                        if compiled.is_match("") {
                            errors.push(format!(
                                "dlp.{field} entry {pattern:?} must not match the empty string"
                            ));
                        }
                    }
                }
            }
        }
        errors
    }

    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if self.redaction_placeholder.trim().is_empty() {
            errors.push("dlp.redaction_placeholder must not be empty".to_string());
        } else if self.redaction_placeholder.len() > MAX_REDACTION_PLACEHOLDER_BYTES {
            errors.push(format!(
                "dlp.redaction_placeholder must be at most {MAX_REDACTION_PLACEHOLDER_BYTES} bytes"
            ));
        }
        if self.max_scan_bytes == 0 || self.max_scan_bytes > MAX_SCAN_BYTES_LIMIT {
            errors.push(format!(
                "dlp.max_scan_bytes must be between 1 and {MAX_SCAN_BYTES_LIMIT}"
            ));
        }
        errors.extend(self.validate_patterns());
        errors
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_disabled_with_r3_action_table() {
        let config = DlpConfig::default();
        assert!(!config.enabled, "DLP must be opt-in by default");
        assert_eq!(config.actions.secrets, DlpAction::Block);
        assert_eq!(config.actions.prompt_injection, DlpAction::Flag);
        assert_eq!(config.actions.pii, DlpAction::Off);
        assert_eq!(config.max_scan_bytes, 262_144);
        assert_eq!(config.redaction_placeholder, "[redacted]");
        assert!(!config.scan_tool_results);
    }

    #[test]
    fn missing_fields_use_defaults() {
        let config: DlpConfig = serde_json::from_str(r#"{"enabled": true}"#).unwrap();
        assert!(config.enabled);
        assert_eq!(config.actions.secrets, DlpAction::Block);
        assert_eq!(config.max_scan_bytes, 262_144);
    }

    #[test]
    fn empty_json_uses_all_defaults() {
        let config: DlpConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(config, DlpConfig::default());
    }

    #[test]
    fn deserializes_snake_case_actions() {
        let config: DlpConfig = serde_json::from_str(
            r#"{"enabled": true, "actions": {"secrets": "redact", "pii": "block"}}"#,
        )
        .unwrap();
        assert_eq!(config.actions.secrets, DlpAction::Redact);
        assert_eq!(config.actions.pii, DlpAction::Block);
        assert_eq!(config.actions.prompt_injection, DlpAction::Flag);
    }

    #[test]
    fn roundtrip_preserves_values() {
        let original = DlpConfig {
            enabled: true,
            actions: DlpActionsConfig {
                secrets: DlpAction::Redact,
                prompt_injection: DlpAction::Off,
                pii: DlpAction::Flag,
            },
            secret_patterns_extras: vec![r"mycorp-[A-Z0-9]{16}".into()],
            pii_patterns_extras: vec![],
            redaction_placeholder: "[REDACTED-MW]".into(),
            scan_tool_results: true,
            max_scan_bytes: 4096,
            block_outbound_responses: true,
            escalate_flag_to_judge: true,
        };
        let serialized = serde_json::to_string(&original).unwrap();
        let deserialized: DlpConfig = serde_json::from_str(&serialized).unwrap();
        assert_eq!(deserialized, original);
    }

    #[test]
    fn validate_rejects_invalid_regex() {
        let config = DlpConfig {
            secret_patterns_extras: vec!["(unclosed".into()],
            ..DlpConfig::default()
        };
        let errors = config.validate();
        assert!(errors.iter().any(|e| e.contains("secret_patterns_extras")));
    }

    #[test]
    fn validate_rejects_empty_placeholder_and_zero_budget() {
        let config = DlpConfig {
            redaction_placeholder: "  ".into(),
            max_scan_bytes: 0,
            ..DlpConfig::default()
        };
        let errors = config.validate();
        assert_eq!(errors.len(), 2, "{errors:?}");
    }

    #[test]
    fn validate_rejects_oversized_placeholder_and_scan_budget() {
        let config = DlpConfig {
            redaction_placeholder: "x".repeat(MAX_REDACTION_PLACEHOLDER_BYTES + 1),
            max_scan_bytes: MAX_SCAN_BYTES_LIMIT + 1,
            ..DlpConfig::default()
        };
        let errors = config.validate();
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(errors.iter().any(|e| e.contains("redaction_placeholder")));
        assert!(errors.iter().any(|e| e.contains("max_scan_bytes")));
    }
}
