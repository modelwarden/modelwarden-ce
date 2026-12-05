use serde::{Deserialize, Serialize};

/// Per-category request-side DLP action.
///
/// Free defaults to blocking credential-shaped secrets and flagging
/// prompt-injection matches. The action table below configures both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DlpAction {
    /// Deny the request with a 400 policy error before any upstream call.
    Block,
    /// Record the match in the audit trail and forward unchanged; a visible
    /// notice is appended to the response.
    Flag,
    /// Category disabled.
    Off,
}

impl DlpAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Flag => "flag",
            Self::Off => "off",
        }
    }
}

/// Per-category action table for the DLP engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DlpActionsConfig {
    /// Credential-shaped token matches (secrets corpus).
    pub secrets: DlpAction,
    /// Prompt-injection seed patterns.
    pub prompt_injection: DlpAction,
}

impl Default for DlpActionsConfig {
    fn default() -> Self {
        Self {
            secrets: DlpAction::Block,
            prompt_injection: DlpAction::Flag,
        }
    }
}

/// Request-side DLP configuration.
///
/// `enabled: false` (the default) makes the scanner fully inert: the walker is
/// never invoked and no DLP audit fields are written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DlpConfig {
    /// Master switch. When false, zero scanning happens.
    pub enabled: bool,

    /// Per-category enforcement actions.
    pub actions: DlpActionsConfig,

    /// Operator-provided extra secret signatures (validated regexes).
    pub secret_patterns_extras: Vec<String>,

    /// Per-body scan budget in bytes. Content beyond the cap is not scanned;
    /// the partial verdict is downgraded to `Flag` (flag-truncated-allow) and
    /// the audit event records the truncation.
    pub max_scan_bytes: usize,
}

impl Default for DlpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            actions: DlpActionsConfig::default(),
            secret_patterns_extras: Vec::new(),
            max_scan_bytes: 262_144,
        }
    }
}

impl DlpConfig {
    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if self.max_scan_bytes == 0 {
            errors.push("dlp.max_scan_bytes must be greater than 0".to_string());
        }
        for (field, patterns) in [("secret_patterns_extras", &self.secret_patterns_extras)] {
            for pattern in patterns {
                if let Err(error) = regex::Regex::new(pattern) {
                    errors.push(format!(
                        "dlp.{field} entry {pattern:?} failed to compile: {error}"
                    ));
                }
            }
        }
        errors
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn free_request_dlp_defaults_and_unknown_options_are_explicit() {
        let config: DlpConfig = serde_json::from_str("{}").unwrap();
        assert!(!config.enabled);
        assert_eq!(config.actions.secrets, DlpAction::Block);
        assert_eq!(config.actions.prompt_injection, DlpAction::Flag);
        assert!(serde_json::from_str::<DlpConfig>(r#"{"scan_tool_results":true}"#).is_err());
        assert!(serde_json::from_str::<DlpConfig>(r#"{"actions":{"secrets":"redact"}}"#).is_err());
    }
}
