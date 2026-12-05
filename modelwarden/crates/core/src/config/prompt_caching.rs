use serde::{Deserialize, Serialize};

/// Configuration for Anthropic prompt caching support.
///
/// Two tiers of support are controlled by this config:
/// - T1 (observability): cache token metrics are always extracted and displayed
///   when present in Anthropic responses, regardless of `enabled`.
/// - T2 (injection): when `enabled` is true, a request leaving for an Anthropic
///   Messages endpoint gets explicit block-level `cache_control:
///   {"type": "ephemeral"}` breakpoints (mw-proxy `prompt_caching`): the last
///   system block (or the last tool, without a system prompt) and the newest
///   message's last block. Not the top-level automatic field: the legacy Bedrock
///   integration and some Anthropic-compatible endpoints reject it. At most four
///   breakpoints, and never one ahead of a client's own.
///
/// The TTL is Anthropic's default 5 minutes, the shortest, so an added marker
/// never breaks the rule that longer TTLs come first.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PromptCachingConfig {
    /// Master switch for T2 automatic `cache_control` injection.
    /// When false, the proxy never modifies requests for caching purposes.
    /// T1 cache metric extraction is unaffected by this flag.
    pub enabled: bool,

    /// Minimum estimated token count below which injection is skipped.
    /// Anthropic requires at least 1024 tokens before the cache breakpoint
    /// for most current models. The proxy uses a byte-length heuristic
    /// (body_bytes / 4 ≈ tokens) to estimate; false positives only cost an
    /// unused cache write that Anthropic may silently ignore.
    pub min_token_threshold: u32,

    /// When true, skip injection entirely if the client's request body already
    /// contains any `cache_control` marker (top-level or block-level). This
    /// defers to the client's explicit caching strategy.
    pub defer_to_client: bool,
}

impl Default for PromptCachingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            min_token_threshold: 1024,
            defer_to_client: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_disabled_with_safe_threshold() {
        let config = PromptCachingConfig::default();
        assert!(
            !config.enabled,
            "prompt caching should be opt-in by default"
        );
        assert_eq!(config.min_token_threshold, 1024);
        assert!(config.defer_to_client);
    }

    #[test]
    fn deserializes_explicit_values() {
        let json = r#"{
            "enabled": true,
            "min_token_threshold": 2048,
            "defer_to_client": false
        }"#;
        let config: PromptCachingConfig = serde_json::from_str(json).unwrap();
        assert!(config.enabled);
        assert_eq!(config.min_token_threshold, 2048);
        assert!(!config.defer_to_client);
    }

    #[test]
    fn missing_fields_use_defaults() {
        let json = r#"{"enabled": true}"#;
        let config: PromptCachingConfig = serde_json::from_str(json).unwrap();
        assert!(config.enabled);
        assert_eq!(config.min_token_threshold, 1024);
        assert!(config.defer_to_client);
    }

    #[test]
    fn empty_json_uses_all_defaults() {
        let json = "{}";
        let config: PromptCachingConfig = serde_json::from_str(json).unwrap();
        assert!(!config.enabled);
        assert_eq!(config.min_token_threshold, 1024);
        assert!(config.defer_to_client);
    }

    #[test]
    fn roundtrip_preserves_values() {
        let original = PromptCachingConfig {
            enabled: true,
            min_token_threshold: 512,
            defer_to_client: false,
        };
        let serialized = serde_json::to_string(&original).unwrap();
        let deserialized: PromptCachingConfig = serde_json::from_str(&serialized).unwrap();
        assert_eq!(deserialized.enabled, original.enabled);
        assert_eq!(
            deserialized.min_token_threshold,
            original.min_token_threshold
        );
        assert_eq!(deserialized.defer_to_client, original.defer_to_client);
    }
}
