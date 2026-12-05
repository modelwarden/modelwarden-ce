use serde::{Deserialize, Serialize};

/// Optional source-aware tool authorization, available on every tier.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ToolAccessConfig {
    #[serde(default)]
    pub allow_rules: Vec<ToolAccessRule>,
    #[serde(default)]
    pub deny_rules: Vec<ToolAccessRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ToolAccessRule {
    pub tool_name_pattern: String,
    /// Empty matches any source. Otherwise uses the same `*` matcher as names.
    #[serde(default)]
    pub source_provider_pattern: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl ToolAccessConfig {
    pub fn is_empty(&self) -> bool {
        self.allow_rules.is_empty() && self.deny_rules.is_empty()
    }

    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        for (kind, rules) in [
            ("allow_rules", &self.allow_rules),
            ("deny_rules", &self.deny_rules),
        ] {
            for (index, rule) in rules.iter().enumerate() {
                if rule.tool_name_pattern.trim().is_empty() {
                    errors.push(format!(
                        "tool_access.{kind}[{index}].tool_name_pattern must not be blank"
                    ));
                }
                if !rule.source_provider_pattern.is_empty()
                    && rule.source_provider_pattern.trim().is_empty()
                {
                    errors.push(format!("tool_access.{kind}[{index}].source_provider_pattern must be empty or contain a source pattern"));
                }
            }
        }
        errors
    }
}
