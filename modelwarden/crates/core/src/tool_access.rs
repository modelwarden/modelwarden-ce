//! Source-aware authorization. Callers must supply a connection-owned source,
//! never an identity claimed by upstream content or a client tool argument.
use crate::config::{ToolAccessConfig, ToolAccessRule};
use crate::review_policy::wildcard_match_ci;

pub struct ToolAccessPolicy<'a> {
    config: &'a ToolAccessConfig,
}

impl<'a> ToolAccessPolicy<'a> {
    pub fn new(config: &'a ToolAccessConfig) -> Self {
        Self { config }
    }

    /// `None` permits the remaining safety stages; it does not bypass them.
    /// For MCP, `tool_name` is the actual bare name. Rules can also match its
    /// qualification using the configured server (e.g. `filesystem:read_*`).
    pub fn evaluate(&self, tool_name: &str, source: Option<&str>) -> Option<String> {
        if self.config.is_empty() {
            return None;
        }
        let source = source.filter(|source| !source.is_empty());
        // Without provenance even a qualified MCP name cannot be reconstructed.
        // Do not treat an untestable source restriction as a nonmatching deny.
        if source.is_none()
            && self.config.deny_rules.iter().any(|rule| {
                !any_source(&rule.source_provider_pattern) || rule.tool_name_pattern.contains(':')
            })
        {
            return Some("tool_access_denied: trusted source unavailable".into());
        }
        let qualified = source
            .and_then(|s| s.strip_prefix("mcp:"))
            .map(|server| format!("{server}:{tool_name}"));
        let name_matches = |rule: &ToolAccessRule| {
            if rule.tool_name_pattern.contains(':') && source.is_none() {
                return false;
            }
            if rule.tool_name_pattern.contains(':')
                && let Some(qualified) = &qualified
            {
                return wildcard_match_ci(&rule.tool_name_pattern, qualified);
            }
            wildcard_match_ci(&rule.tool_name_pattern, tool_name)
        };
        for rule in &self.config.deny_rules {
            if !name_matches(rule) {
                continue;
            }
            if source_matches(rule, source) {
                return Some(format!(
                    "tool_access_denied: {}",
                    rule.reason
                        .as_deref()
                        .filter(|reason| !reason.trim().is_empty())
                        .unwrap_or("matching deny rule")
                ));
            }
        }
        if !self.config.allow_rules.is_empty()
            && !self
                .config
                .allow_rules
                .iter()
                .any(|rule| name_matches(rule) && source_matches(rule, source))
        {
            return Some("tool_access_denied: no matching allow rule".into());
        }
        None
    }
}

fn any_source(pattern: &str) -> bool {
    pattern.is_empty() || pattern.bytes().all(|byte| byte == b'*')
}

fn source_matches(rule: &ToolAccessRule, source: Option<&str>) -> bool {
    any_source(&rule.source_provider_pattern)
        || source.is_some_and(|source| wildcard_match_ci(&rule.source_provider_pattern, source))
}
