use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UpstreamTimeoutConfig {
    pub connect_timeout_secs: u64,
    pub response_header_timeout_secs: u64,
    /// Extra seconds added to the response-header and first-SSE-event waits
    /// for every 100K tokens of estimated request input. A provider must read
    /// the whole prompt before sending its first byte, so a very large prompt
    /// can exceed a fixed header timeout even when the network is healthy.
    pub response_header_per_100k_tokens_secs: u64,
    /// Ceiling for the size-scaled response-header and first-SSE-event waits.
    /// Bounds how long a genuinely hung provider can hold a request.
    pub response_header_max_secs: u64,
    pub buffered_body_timeout_secs: u64,
    pub stream_idle_timeout_secs: u64,
    /// Maximum time to wait for the first real SSE event (`data:` or `event:`
    /// line; comment-only lines do not count) before declaring a 200 SSE
    /// response broken and triggering provider failover. Catches the
    /// "200 + empty/hanging SSE" failure mode that bypassed the standard
    /// `is_upstream_error_status` check.
    pub sse_first_event_timeout_secs: u64,
    /// How long a provider is deprioritized (skipped during route
    /// resolution) after a forwarding failure. In-memory only; cleared on
    /// restart. The original last-resort provider is always retained even
    /// when cooled down.
    pub provider_health_cooldown_secs: u64,
}

impl Default for UpstreamTimeoutConfig {
    fn default() -> Self {
        Self {
            connect_timeout_secs: 10,
            response_header_timeout_secs: 30,
            // A 700K-token prompt may need well over a minute before the
            // provider's first byte; 15s per 100K tokens gives it 135s with
            // the 30s base. Requests under 100K tokens keep the base value.
            response_header_per_100k_tokens_secs: 15,
            // Worst case for a 1M-context model; unchanged for small prompts.
            response_header_max_secs: 600,
            buffered_body_timeout_secs: 120,
            stream_idle_timeout_secs: 300,
            // Reasoning models can take 15-60s before the first SSE event;
            // 30s catches the ~100s hang/empty-stream loop while accommodating
            // legitimate reasoning warmup.
            sse_first_event_timeout_secs: 30,
            // Short enough to recover quickly, long enough to break the
            // ~100s client retry-storm loop observed on ChatGPT SSE failures.
            provider_health_cooldown_secs: 30,
        }
    }
}

pub const MAX_CONNECT_TIMEOUT_SECS: u64 = 300;
pub const MAX_RESPONSE_HEADER_TIMEOUT_SECS: u64 = 3_600;
pub const MAX_RESPONSE_HEADER_PER_100K_TOKENS_SECS: u64 = 600;
pub const MAX_RESPONSE_HEADER_MAX_SECS: u64 = 7_200;
pub const MAX_BUFFERED_BODY_TIMEOUT_SECS: u64 = 3_600;
pub const MAX_STREAM_IDLE_TIMEOUT_SECS: u64 = 3_600;
pub const MAX_SSE_FIRST_EVENT_TIMEOUT_SECS: u64 = 3_600;
pub const MAX_PROVIDER_HEALTH_COOLDOWN_SECS: u64 = 86_400;

impl UpstreamTimeoutConfig {
    /// Response-header wait for a request of `estimated_input_tokens`.
    ///
    /// Input under 100K tokens gets exactly the configured
    /// `response_header_timeout_secs`. Every further whole 100K tokens adds
    /// `response_header_per_100k_tokens_secs`, and the result is capped by
    /// `response_header_max_secs` so a hung provider still fails over.
    pub fn response_header_wait_secs(&self, estimated_input_tokens: u64) -> u64 {
        self.size_scaled_wait_secs(self.response_header_timeout_secs, estimated_input_tokens)
    }

    /// First-SSE-event wait for a request of `estimated_input_tokens`, using
    /// the same size scaling and ceiling as the response-header wait.
    pub fn sse_first_event_wait_secs(&self, estimated_input_tokens: u64) -> u64 {
        self.size_scaled_wait_secs(self.sse_first_event_timeout_secs, estimated_input_tokens)
    }

    fn size_scaled_wait_secs(&self, configured_secs: u64, estimated_input_tokens: u64) -> u64 {
        let extra_blocks = estimated_input_tokens / 100_000;
        let hard_cap = MAX_RESPONSE_HEADER_MAX_SECS;
        // The configured ceiling caps the size allowance; the hard ceiling
        // prevents unvalidated huge values from waiting unboundedly.
        configured_secs
            .saturating_add(
                self.response_header_per_100k_tokens_secs
                    .saturating_mul(extra_blocks),
            )
            .min(self.response_header_max_secs.max(configured_secs))
            .min(hard_cap)
    }

    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        for (name, value, max) in [
            (
                "connect_timeout_secs",
                self.connect_timeout_secs,
                MAX_CONNECT_TIMEOUT_SECS,
            ),
            (
                "response_header_timeout_secs",
                self.response_header_timeout_secs,
                MAX_RESPONSE_HEADER_TIMEOUT_SECS,
            ),
            (
                "response_header_per_100k_tokens_secs",
                self.response_header_per_100k_tokens_secs,
                MAX_RESPONSE_HEADER_PER_100K_TOKENS_SECS,
            ),
            (
                "response_header_max_secs",
                self.response_header_max_secs,
                MAX_RESPONSE_HEADER_MAX_SECS,
            ),
            (
                "buffered_body_timeout_secs",
                self.buffered_body_timeout_secs,
                MAX_BUFFERED_BODY_TIMEOUT_SECS,
            ),
            (
                "stream_idle_timeout_secs",
                self.stream_idle_timeout_secs,
                MAX_STREAM_IDLE_TIMEOUT_SECS,
            ),
            (
                "sse_first_event_timeout_secs",
                self.sse_first_event_timeout_secs,
                MAX_SSE_FIRST_EVENT_TIMEOUT_SECS,
            ),
            (
                "provider_health_cooldown_secs",
                self.provider_health_cooldown_secs,
                MAX_PROVIDER_HEALTH_COOLDOWN_SECS,
            ),
        ] {
            if value == 0 {
                errors.push(format!("upstream_timeouts.{name} must be > 0"));
            } else if value > max {
                errors.push(format!(
                    "upstream_timeouts.{name} must be between 1 and {max}"
                ));
            }
        }
        if self.response_header_max_secs > 0
            && self.response_header_timeout_secs > self.response_header_max_secs
        {
            errors.push(
                "upstream_timeouts.response_header_timeout_secs must not exceed response_header_max_secs"
                    .to_string(),
            );
        }
        if self.response_header_max_secs > 0
            && self.sse_first_event_timeout_secs > self.response_header_max_secs
        {
            errors.push(
                "upstream_timeouts.sse_first_event_timeout_secs must not exceed response_header_max_secs"
                    .to_string(),
            );
        }
        errors
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_supported_provider_latency_budget() {
        let config = UpstreamTimeoutConfig::default();
        assert_eq!(config.connect_timeout_secs, 10);
        assert_eq!(config.response_header_timeout_secs, 30);
        assert_eq!(config.response_header_per_100k_tokens_secs, 15);
        assert_eq!(config.response_header_max_secs, 600);
        assert_eq!(config.buffered_body_timeout_secs, 120);
        assert_eq!(config.stream_idle_timeout_secs, 300);
        assert_eq!(config.sse_first_event_timeout_secs, 30);
        assert_eq!(config.provider_health_cooldown_secs, 30);
        assert!(config.validate().is_empty());
    }

    #[test]
    fn size_scaled_waits_follow_input_size_and_ceiling() {
        let config = UpstreamTimeoutConfig::default();
        for (tokens, expected) in [
            (0, 30),
            (99_999, 30),
            (100_000, 45),
            (700_000, 135),
            (5_000_000, 600),
        ] {
            assert_eq!(
                config.response_header_wait_secs(tokens),
                expected,
                "response-header wait for {tokens} tokens"
            );
            assert_eq!(
                config.sse_first_event_wait_secs(tokens),
                expected,
                "first-SSE-event wait for {tokens} tokens"
            );
        }
        assert_eq!(config.response_header_wait_secs(u64::MAX), 600);
        assert_eq!(config.sse_first_event_wait_secs(u64::MAX), 600);

        let custom = UpstreamTimeoutConfig {
            response_header_timeout_secs: 10,
            response_header_per_100k_tokens_secs: 5,
            response_header_max_secs: 20,
            ..UpstreamTimeoutConfig::default()
        };
        assert_eq!(custom.response_header_wait_secs(0), 10);
        assert_eq!(custom.response_header_wait_secs(100_000), 15);
        assert_eq!(custom.response_header_wait_secs(1_000_000), 20);

        // The ceiling caps the size allowance; it never lowers a wait the
        // operator configured above it.
        let above_ceiling = UpstreamTimeoutConfig {
            response_header_timeout_secs: 900,
            sse_first_event_timeout_secs: 700,
            response_header_max_secs: 600,
            ..UpstreamTimeoutConfig::default()
        };
        assert_eq!(above_ceiling.response_header_wait_secs(0), 900);
        assert_eq!(above_ceiling.response_header_wait_secs(5_000_000), 900);
        assert_eq!(above_ceiling.sse_first_event_wait_secs(5_000_000), 700);
    }

    #[test]
    fn zero_timeout_is_rejected() {
        let config = UpstreamTimeoutConfig {
            stream_idle_timeout_secs: 0,
            ..UpstreamTimeoutConfig::default()
        };
        assert_eq!(
            config.validate(),
            vec!["upstream_timeouts.stream_idle_timeout_secs must be > 0"]
        );
    }

    #[test]
    fn zero_sse_first_event_timeout_is_rejected() {
        let config = UpstreamTimeoutConfig {
            sse_first_event_timeout_secs: 0,
            ..UpstreamTimeoutConfig::default()
        };
        assert_eq!(
            config.validate(),
            vec!["upstream_timeouts.sse_first_event_timeout_secs must be > 0"]
        );
    }

    #[test]
    fn zero_provider_health_cooldown_is_rejected() {
        let config = UpstreamTimeoutConfig {
            provider_health_cooldown_secs: 0,
            ..UpstreamTimeoutConfig::default()
        };
        assert_eq!(
            config.validate(),
            vec!["upstream_timeouts.provider_health_cooldown_secs must be > 0"]
        );
    }

    #[test]
    fn zero_size_scaling_values_are_rejected() {
        let config = UpstreamTimeoutConfig {
            response_header_per_100k_tokens_secs: 0,
            ..UpstreamTimeoutConfig::default()
        };
        assert_eq!(
            config.validate(),
            vec!["upstream_timeouts.response_header_per_100k_tokens_secs must be > 0"]
        );

        let config = UpstreamTimeoutConfig {
            response_header_max_secs: 0,
            ..UpstreamTimeoutConfig::default()
        };
        assert_eq!(
            config.validate(),
            vec!["upstream_timeouts.response_header_max_secs must be > 0"]
        );
    }

    #[test]
    fn oversized_timeouts_and_base_above_ceiling_are_rejected() {
        let oversized = UpstreamTimeoutConfig {
            connect_timeout_secs: MAX_CONNECT_TIMEOUT_SECS + 1,
            response_header_timeout_secs: MAX_RESPONSE_HEADER_TIMEOUT_SECS + 1,
            response_header_per_100k_tokens_secs: MAX_RESPONSE_HEADER_PER_100K_TOKENS_SECS + 1,
            response_header_max_secs: MAX_RESPONSE_HEADER_MAX_SECS + 1,
            buffered_body_timeout_secs: MAX_BUFFERED_BODY_TIMEOUT_SECS + 1,
            stream_idle_timeout_secs: MAX_STREAM_IDLE_TIMEOUT_SECS + 1,
            sse_first_event_timeout_secs: MAX_SSE_FIRST_EVENT_TIMEOUT_SECS + 1,
            provider_health_cooldown_secs: MAX_PROVIDER_HEALTH_COOLDOWN_SECS + 1,
        };
        assert_eq!(oversized.validate().len(), 8);
        assert_eq!(
            oversized.response_header_wait_secs(u64::MAX),
            MAX_RESPONSE_HEADER_MAX_SECS
        );

        let above_ceiling = UpstreamTimeoutConfig {
            response_header_timeout_secs: 900,
            sse_first_event_timeout_secs: 700,
            response_header_max_secs: 600,
            ..UpstreamTimeoutConfig::default()
        };
        let errors = above_ceiling.validate();
        assert_eq!(errors.len(), 2, "{errors:?}");
    }
}
