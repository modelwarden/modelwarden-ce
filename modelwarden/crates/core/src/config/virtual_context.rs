//! Virtual Context (`pi-vctx`) policy configuration for outbound LLM requests:
//! empty-tool-result wrapping and prompt-cache-aware batch L3 paging to
//! session-isolated `0600` observation files.

use serde::{Deserialize, Serialize};

fn default_true() -> bool {
    true
}

fn default_hot_recent_turns() -> usize {
    6
}

fn default_min_evict_chars() -> usize {
    4096
}

fn default_local_kv_high_water_tokens() -> u32 {
    120_000
}

fn default_remaining_turns_estimate() -> f64 {
    8.0
}

fn default_cache_read_weight() -> f64 {
    0.1
}

fn default_cache_write_weight() -> f64 {
    1.25
}

fn default_ttl_secs() -> u64 {
    86_400
}

fn default_max_session_bytes() -> u64 {
    64 * 1024 * 1024
}

/// Configuration policy for virtual context wrapping and batch L3 paging.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VirtualContextPolicy {
    /// Wrap silent empty tool outputs (`""`, whitespace, `[]`, `{}`) in an
    /// explicit `[EMPTY_RESULT: ...]` envelope. Default `true`.
    #[serde(default = "default_true")]
    pub empty_result_wrapping: bool,
    /// Enable cold tool-output L3 paging to private `0600` session files.
    /// Default `true`.
    #[serde(default = "default_true")]
    pub paging_enabled: bool,
    /// Number of most-recent conversation turns kept hot (never evicted).
    /// Default `6`.
    #[serde(default = "default_hot_recent_turns")]
    pub hot_recent_turns: usize,
    /// Minimum character length of a cold tool output before it is eligible
    /// for L3 paging. Default `4096`.
    #[serde(default = "default_min_evict_chars")]
    pub min_evict_chars: usize,
    /// High-water token mark that triggers batch eviction for local fixed-KV
    /// runtimes (Ollama, llama.cpp, vLLM). Default `120_000`.
    #[serde(default = "default_local_kv_high_water_tokens")]
    pub local_kv_high_water_tokens: u32,
    /// Estimated remaining turns `R` in cloud prompt-cache break-even math
    /// (`R * c * B > (w - c) * S`). Default `8.0`.
    #[serde(default = "default_remaining_turns_estimate")]
    pub remaining_turns_estimate: f64,
    /// Prompt-cache read cost weight `c` relative to uncached input (`1.0`).
    /// Default `0.1`.
    #[serde(default = "default_cache_read_weight")]
    pub cache_read_weight: f64,
    /// Prompt-cache write cost weight `w` relative to uncached input (`1.0`).
    /// Default `1.25`.
    #[serde(default = "default_cache_write_weight")]
    pub cache_write_weight: f64,
    /// Time-to-live for paged observation files on disk in seconds.
    /// Default `86_400` (24 hours).
    #[serde(default = "default_ttl_secs")]
    pub ttl_secs: u64,
    /// Per-session disk quota in bytes for paged observation files.
    /// Default `64 MiB`.
    #[serde(default = "default_max_session_bytes")]
    pub max_session_bytes: u64,
}

/// Alias matching top-level `ModelWardenConfig::virtual_context`.
pub type VirtualContextConfig = VirtualContextPolicy;

impl Default for VirtualContextPolicy {
    fn default() -> Self {
        Self {
            empty_result_wrapping: default_true(),
            paging_enabled: default_true(),
            hot_recent_turns: default_hot_recent_turns(),
            min_evict_chars: default_min_evict_chars(),
            local_kv_high_water_tokens: default_local_kv_high_water_tokens(),
            remaining_turns_estimate: default_remaining_turns_estimate(),
            cache_read_weight: default_cache_read_weight(),
            cache_write_weight: default_cache_write_weight(),
            ttl_secs: default_ttl_secs(),
            max_session_bytes: default_max_session_bytes(),
        }
    }
}

impl VirtualContextPolicy {
    /// Returns `true` when every field equals [`VirtualContextPolicy::default`].
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Validate numeric bounds for configuration admission.
    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if !self.remaining_turns_estimate.is_finite() || self.remaining_turns_estimate < 0.0 {
            errors.push(
                "virtual_context.remaining_turns_estimate must be finite and >= 0".to_string(),
            );
        }
        if !self.cache_read_weight.is_finite() || self.cache_read_weight < 0.0 {
            errors.push("virtual_context.cache_read_weight must be finite and >= 0".to_string());
        }
        if !self.cache_write_weight.is_finite() || self.cache_write_weight < 0.0 {
            errors.push("virtual_context.cache_write_weight must be finite and >= 0".to_string());
        }
        if self.ttl_secs == 0 {
            errors.push("virtual_context.ttl_secs must be >= 1".to_string());
        }
        if self.max_session_bytes == 0 {
            errors.push("virtual_context.max_session_bytes must be >= 1".to_string());
        }
        errors
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_context_defaults_and_validation() {
        let cfg = VirtualContextConfig::default();
        assert!(cfg.is_default());
        assert!(cfg.validate().is_empty());

        let parsed: VirtualContextConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(parsed, cfg);

        let bad = VirtualContextConfig {
            ttl_secs: 0,
            max_session_bytes: 0,
            remaining_turns_estimate: -1.0,
            ..Default::default()
        };
        assert_eq!(bad.validate().len(), 3);
    }
}
