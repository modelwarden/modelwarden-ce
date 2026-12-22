use serde::{Deserialize, Serialize};

/// Bounded proxy-internal retry ("ride-through") policy for the
/// chat/messages/responses forwarding paths.
///
/// The driver wraps the existing single-pass provider failover loops with an
/// outer pass loop: when every provider of the resolved list fails with a
/// retryable upstream error and budget remains, the proxy sleeps a computed
/// backoff and re-runs the list instead of returning the terminal 503
/// immediately. See `.internal/plans/proxy-internal-retry-failover.md`
/// (this reverses the "option A rejected" decision recorded in
/// `universal-retryable-error-responses.md`).
///
/// The policy is snapshotted **per request** from the config snapshot the
/// handlers already clone (never cached in `AppState`), so the kill switch
/// (`enabled: false`) and every budget change take effect on the next
/// request without a restart. In-flight requests finish under the policy
/// they started with (window ≈ `retry_deadline_secs`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct UpstreamRetryConfig {
    /// Per-deployment kill switch. `false` restores the pre-retry fail-fast
    /// RESPONSE behavior (one 503 per request, no in-request re-probes).
    /// Cooldown bookkeeping still applies: quota-429 escalation, the improved
    /// terminal `Retry-After`, and max-preserving health writes remain active
    /// (client-visible status/envelope shapes are unchanged either way).
    pub enabled: bool,
    /// Total wall-clock budget per client request. It gates new pass starts
    /// and, from pass 2 onward, attempts within a pass; a pass-1 attempt in
    /// flight always runs to completion (pre-retry behavior), so worst-case
    /// client latency is the budget plus one attempt's timeout stack. Keep
    /// it below the client's own response-header timeout for ride-through to
    /// be observable; 120 s is within observed client tolerance.
    pub retry_deadline_secs: u64,
    /// Maximum number of passes over the provider list. The pass gate
    /// (sleep targets the earliest survivor's `eligible_at`) means a started
    /// pass always has at least one due survivor in practice.
    pub max_passes: u32,
    /// Exponential-backoff base between passes (jittered ±20%). The
    /// pre-jitter value is capped at `backoff_max_ms`; a larger honored
    /// upstream `Retry-After` dominates.
    pub backoff_base_ms: u64,
    /// Cap for the exponential component ONLY — the honored upstream
    /// `Retry-After` is clamped by `upstream_retry_after_cap_secs`, never by
    /// this value.
    pub backoff_max_ms: u64,
    /// Honor upstream `Retry-After` headers for in-request sleeps, terminal
    /// `Retry-After`, and cross-request quota cooldowns. When `false`, the
    /// upstream header is never consumed anywhere (explicit-distrust switch):
    /// non-quota large-header 429s are re-probed up to `max_passes` times
    /// with exponential backoff only, and quota-classified 429s fall to the
    /// two-strike cooldown path regardless of any header.
    pub honor_upstream_retry_after: bool,
    /// Clamp on honored upstream `Retry-After` values (sleep + terminal
    /// header). Deadness classification compares the RAW header — and only
    /// when honoring is enabled (§4.3; the raw rule is header-derived
    /// information).
    pub upstream_retry_after_cap_secs: u64,
    /// Cross-request cooldown ceiling for quota-exhausted providers
    /// (escalated via the two-strike rule or an explicit upstream
    /// `Retry-After`).
    pub quota_cooldown_cap_secs: u64,
}

impl Default for UpstreamRetryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            retry_deadline_secs: 120,
            max_passes: 4,
            backoff_base_ms: 500,
            backoff_max_ms: 8000,
            honor_upstream_retry_after: true,
            upstream_retry_after_cap_secs: 120,
            quota_cooldown_cap_secs: 600,
        }
    }
}

pub const MAX_RETRY_DEADLINE_SECS: u64 = 3_600;
pub const MAX_RETRY_PASSES_LIMIT: u32 = 64;
pub const MAX_BACKOFF_MS: u64 = 300_000;
pub const MAX_UPSTREAM_RETRY_AFTER_CAP_SECS: u64 = 86_400;
pub const MAX_QUOTA_COOLDOWN_CAP_SECS: u64 = 86_400;

impl UpstreamRetryConfig {
    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        for (name, value, max) in [
            (
                "retry_deadline_secs",
                self.retry_deadline_secs,
                MAX_RETRY_DEADLINE_SECS,
            ),
            ("backoff_base_ms", self.backoff_base_ms, MAX_BACKOFF_MS),
            ("backoff_max_ms", self.backoff_max_ms, MAX_BACKOFF_MS),
            (
                "upstream_retry_after_cap_secs",
                self.upstream_retry_after_cap_secs,
                MAX_UPSTREAM_RETRY_AFTER_CAP_SECS,
            ),
            (
                "quota_cooldown_cap_secs",
                self.quota_cooldown_cap_secs,
                MAX_QUOTA_COOLDOWN_CAP_SECS,
            ),
        ] {
            if value == 0 || value > max {
                errors.push(format!("upstream_retry.{name} must be between 1 and {max}"));
            }
        }
        if self.max_passes == 0 || self.max_passes > MAX_RETRY_PASSES_LIMIT {
            errors.push(format!(
                "upstream_retry.max_passes must be between 1 and {MAX_RETRY_PASSES_LIMIT}"
            ));
        }
        errors
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_plan_decisions() {
        let config = UpstreamRetryConfig::default();
        assert!(config.enabled);
        assert_eq!(config.retry_deadline_secs, 120);
        assert_eq!(config.max_passes, 4);
        assert_eq!(config.backoff_base_ms, 500);
        assert_eq!(config.backoff_max_ms, 8000);
        assert!(config.honor_upstream_retry_after);
        assert_eq!(config.upstream_retry_after_cap_secs, 120);
        assert_eq!(config.quota_cooldown_cap_secs, 600);
        assert!(config.validate().is_empty());
    }

    #[test]
    fn zero_values_are_rejected() {
        let config = UpstreamRetryConfig {
            retry_deadline_secs: 0,
            max_passes: 0,
            backoff_base_ms: 0,
            backoff_max_ms: 0,
            upstream_retry_after_cap_secs: 0,
            quota_cooldown_cap_secs: 0,
            ..UpstreamRetryConfig::default()
        };
        let errors = config.validate();
        assert_eq!(errors.len(), 6, "every zeroed field must be flagged");
        for error in &errors {
            assert!(error.starts_with("upstream_retry."), "{error}");
        }
    }

    #[test]
    fn serde_round_trip_and_missing_keys_default() {
        let json = serde_json::json!({
            "enabled": false,
            "retry_deadline_secs": 60,
        });
        let config: UpstreamRetryConfig = serde_json::from_value(json).unwrap();
        assert!(!config.enabled);
        assert_eq!(config.retry_deadline_secs, 60);
        assert_eq!(config.max_passes, 4, "absent keys fall back to defaults");
        assert_eq!(
            config,
            UpstreamRetryConfig {
                enabled: false,
                retry_deadline_secs: 60,
                ..UpstreamRetryConfig::default()
            }
        );
        let serialized = serde_json::to_value(UpstreamRetryConfig::default()).unwrap();
        let back: UpstreamRetryConfig = serde_json::from_value(serialized).unwrap();
        assert_eq!(back, UpstreamRetryConfig::default());
    }

    #[test]
    fn oversized_values_are_rejected() {
        let config = UpstreamRetryConfig {
            retry_deadline_secs: MAX_RETRY_DEADLINE_SECS + 1,
            max_passes: MAX_RETRY_PASSES_LIMIT + 1,
            backoff_base_ms: MAX_BACKOFF_MS + 1,
            backoff_max_ms: MAX_BACKOFF_MS + 1,
            upstream_retry_after_cap_secs: MAX_UPSTREAM_RETRY_AFTER_CAP_SECS + 1,
            quota_cooldown_cap_secs: MAX_QUOTA_COOLDOWN_CAP_SECS + 1,
            ..UpstreamRetryConfig::default()
        };
        let errors = config.validate();
        assert_eq!(errors.len(), 6, "{errors:?}");
    }
}
