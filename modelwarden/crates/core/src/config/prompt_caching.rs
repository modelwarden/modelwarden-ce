use serde::{Deserialize, Serialize};

/// Anthropic prompt-cache TTL for proxy-injected `cache_control` breakpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
pub enum AnthropicCacheTtl {
    /// Anthropic's standard 5-minute cache TTL (serialized as `"5m"`; omitted on the wire as `{"type": "ephemeral"}`).
    #[default]
    #[serde(rename = "5m")]
    FiveMinutes,
    /// Anthropic's extended 1-hour cache TTL (serialized as `"1h"`; sent on the wire as `{"type": "ephemeral", "ttl": "1h"}`).
    #[serde(rename = "1h")]
    OneHour,
}

impl AnthropicCacheTtl {
    /// Stable string value used in JSON config and settings helpers.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FiveMinutes => "5m",
            Self::OneHour => "1h",
        }
    }
}

/// Configuration for Anthropic prompt caching support.
///
/// Two tiers of support are controlled by this config:
/// - T1 (observability): cache token metrics are always extracted and displayed
///   when present in Anthropic responses, regardless of `enabled`.
/// - T2 (injection): when `enabled` is true, a request leaving for an Anthropic
///   Messages endpoint gets explicit block-level `cache_control` breakpoints
///   (mw-proxy `prompt_caching`): the last system block (or the last tool,
///   without a system prompt) and the newest message's last block. Not the
///   top-level automatic field: the legacy Bedrock integration and some
///   Anthropic-compatible endpoints reject it. At most four breakpoints total,
///   and never one placed ahead of a client's own marker.
///
/// Anthropic enforces non-increasing TTL order across breakpoints (1h cannot
/// follow 5m). When `defer_to_client` is `false` and `ttl` is `"1h"`, any
/// proxy-injected trailing marker clamps to `"5m"` if an earlier client marker
/// uses `"5m"` (or omits `ttl`, defaulting to 5 minutes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

    /// Ephemeral cache TTL for proxy-injected breakpoints (`"5m"` or `"1h"`).
    /// Defaults to `"5m"`. When `"1h"` is selected and `defer_to_client` is
    /// false, trailing injected breakpoints still clamp to `"5m"` if an earlier
    /// client marker uses `"5m"` (or untagged ephemeral) so Anthropic's
    /// non-increasing TTL ordering invariant holds.
    #[serde(default)]
    pub ttl: AnthropicCacheTtl,

    /// When true (default), skip injection entirely if the client's request
    /// body already contains any `cache_control` marker (top-level or
    /// block-level). When false, existing client markers are preserved untouched
    /// and the proxy only adds the newest-message breakpoint if total markers
    /// remain within Anthropic's 4-breakpoint limit (clamping TTL to `"5m"`
    /// when preceded by a shorter-lived client marker).
    pub defer_to_client: bool,

    /// Opt-in deterministic `tools[]` ordering across Anthropic Messages,
    /// OpenAI Chat Completions, and OpenAI Responses requests. When true,
    /// `tools[]` are stably sorted by canonical tool name before breakpoint
    /// placement, migrating any trailing-tool `cache_control` breakpoint to the
    /// new last tool while preserving `<= 4` breakpoints and monotonic TTL
    /// order. Defaults to `false` so outgoing bytes stay byte-identical when
    /// disabled.
    #[serde(default)]
    pub stabilize_tool_order: bool,

    /// Track session prompt-cache prefix-break root causes in observability
    /// using strictly 32-byte SHA-256 structural digests (zero raw prompts or
    /// tool schemas retained). Defaults to `true`.
    #[serde(default = "default_true")]
    pub track_prefix_breaks: bool,
}

fn default_true() -> bool {
    true
}

impl Default for PromptCachingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            min_token_threshold: 1024,
            ttl: AnthropicCacheTtl::default(),
            defer_to_client: true,
            stabilize_tool_order: false,
            track_prefix_breaks: true,
        }
    }
}

impl PromptCachingConfig {
    /// Whether every field equals its default value.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_disabled_with_safe_threshold() {
        let config = PromptCachingConfig::default();
        assert!(config.is_default());
        assert!(
            !config.enabled,
            "prompt caching should be opt-in by default"
        );
        assert_eq!(config.min_token_threshold, 1024);
        assert!(config.defer_to_client);
        assert_eq!(config.ttl, AnthropicCacheTtl::FiveMinutes);
        assert!(!config.stabilize_tool_order);
        assert!(config.track_prefix_breaks);
    }

    #[test]
    fn deserializes_explicit_values() {
        let json = r#"{
            "enabled": true,
            "min_token_threshold": 2048,
            "ttl": "1h",
            "defer_to_client": false,
            "stabilize_tool_order": true,
            "track_prefix_breaks": false
        }"#;
        let config: PromptCachingConfig = serde_json::from_str(json).unwrap();
        assert!(!config.is_default());
        assert!(config.enabled);
        assert_eq!(config.min_token_threshold, 2048);
        assert_eq!(config.ttl, AnthropicCacheTtl::OneHour);
        assert!(!config.defer_to_client);
        assert!(config.stabilize_tool_order);
        assert!(!config.track_prefix_breaks);
    }

    #[test]
    fn missing_fields_use_defaults() {
        let json = r#"{"enabled": true}"#;
        let config: PromptCachingConfig = serde_json::from_str(json).unwrap();
        assert!(config.enabled);
        assert_eq!(config.min_token_threshold, 1024);
        assert_eq!(config.ttl, AnthropicCacheTtl::FiveMinutes);
        assert!(config.defer_to_client);
        assert!(!config.stabilize_tool_order);
        assert!(config.track_prefix_breaks);
    }

    #[test]
    fn empty_json_uses_all_defaults() {
        let json = "{}";
        let config: PromptCachingConfig = serde_json::from_str(json).unwrap();
        assert!(config.is_default());
        assert!(!config.enabled);
        assert_eq!(config.min_token_threshold, 1024);
        assert_eq!(config.ttl, AnthropicCacheTtl::FiveMinutes);
        assert!(config.defer_to_client);
        assert!(!config.stabilize_tool_order);
        assert!(config.track_prefix_breaks);
    }

    #[test]
    fn roundtrip_preserves_values() {
        let original = PromptCachingConfig {
            enabled: true,
            min_token_threshold: 512,
            ttl: AnthropicCacheTtl::OneHour,
            defer_to_client: false,
            stabilize_tool_order: true,
            track_prefix_breaks: false,
        };
        assert!(!original.is_default());
        let serialized = serde_json::to_string(&original).unwrap();
        let deserialized: PromptCachingConfig = serde_json::from_str(&serialized).unwrap();
        assert_eq!(deserialized, original);
        assert_eq!(
            serde_json::to_value(AnthropicCacheTtl::FiveMinutes).unwrap(),
            serde_json::json!("5m")
        );
        assert_eq!(
            serde_json::to_value(AnthropicCacheTtl::OneHour).unwrap(),
            serde_json::json!("1h")
        );
    }

    #[test]
    fn rejects_invalid_ttl_string() {
        let err = serde_json::from_str::<PromptCachingConfig>(r#"{"ttl": "2h"}"#).unwrap_err();
        assert!(err.to_string().contains("5m") || err.to_string().contains("variant"));
    }
}
