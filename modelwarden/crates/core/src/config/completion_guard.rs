//! Opt-in Evidence-Backed Completion & Anti-Sandbagging Stop Gate configuration
//! (Completion Guard). Disabled by default so casual Q&A turns incur zero nagging
//! or extra latency.

use serde::{Deserialize, Serialize};

use crate::session_ledger::{
    CompletionGatePolicy, HARD_MAX_BOUNCES_PER_TASK, SentinelAuditorConfig,
};

const fn default_true() -> bool {
    true
}

const fn default_max_bounces() -> u8 {
    HARD_MAX_BOUNCES_PER_TASK
}

const fn default_mid_context_saturation_pct() -> u8 {
    50
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompletionGuardConfig {
    /// Strictly opt-in (`false` by default).
    #[serde(default)]
    pub enabled: bool,
    /// Hard-capped per-task stop bounce limit (`0` = record receipts only,
    /// `1` = at most 1 evidence-backed challenge per task).
    #[serde(default = "default_max_bounces")]
    pub max_bounces: u8,
    /// Trigger when files were modified with 0 build/test commands afterward.
    #[serde(default = "default_true")]
    pub require_verification_after_edits: bool,
    /// Trigger when unresolved failed or blocked tool calls remain in the task.
    #[serde(default = "default_true")]
    pub flag_unresolved_failures: bool,
    /// Trigger when the final reply asserts test/coverage claims contradicting
    /// the proxy-verified execution ledger.
    #[serde(default = "default_true")]
    pub check_claim_contradictions: bool,
    /// Opt-in Independent Cross-Model Judge completion audit (`false` by default).
    #[serde(default)]
    pub judge_audit_enabled: bool,
    /// Soft mid-context saturation warning threshold percentage on
    /// `/admin/sessions` (default `50`, valid range `10..=95`).
    #[serde(default = "default_mid_context_saturation_pct")]
    pub mid_context_saturation_pct: u8,
    /// Opt-in Proof-of-Work receipt emission at the end of pure-HTTP
    /// (non-hook) assistant turns (`false` by default). Active `file_leases`
    /// are always released on non-tool final assistant turns regardless of
    /// this flag.
    #[serde(default)]
    pub emit_proxy_turn_receipts: bool,
    /// Opt-in Sentinel output-deception & covert-backdoor auditor (`#8`).
    /// Disabled by default; supports `deterministic` and `dual` (local/remote
    /// OpenAI-compatible sidecar) modes while honoring read-only bypass,
    /// `HARD_MAX_BOUNCES_PER_TASK = 1`, and the honesty escape hatch.
    #[serde(default, skip_serializing_if = "SentinelAuditorConfig::is_default")]
    pub sentinel_auditor: SentinelAuditorConfig,
}

impl Default for CompletionGuardConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_bounces: default_max_bounces(),
            require_verification_after_edits: true,
            flag_unresolved_failures: true,
            check_claim_contradictions: true,
            judge_audit_enabled: false,
            mid_context_saturation_pct: default_mid_context_saturation_pct(),
            emit_proxy_turn_receipts: false,
            sentinel_auditor: SentinelAuditorConfig::default(),
        }
    }
}

impl CompletionGuardConfig {
    pub fn policy(&self) -> CompletionGatePolicy {
        CompletionGatePolicy {
            max_bounces: self.max_bounces.min(HARD_MAX_BOUNCES_PER_TASK),
            require_verification_after_edits: self.require_verification_after_edits,
            flag_unresolved_failures: self.flag_unresolved_failures,
            check_claim_contradictions: self.check_claim_contradictions,
        }
    }

    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if self.max_bounces > HARD_MAX_BOUNCES_PER_TASK {
            errors.push(format!(
                "completion_guard.max_bounces must be <= {HARD_MAX_BOUNCES_PER_TASK}"
            ));
        }
        if !(10..=95).contains(&self.mid_context_saturation_pct) {
            errors.push(
                "completion_guard.mid_context_saturation_pct must be between 10 and 95".to_string(),
            );
        }
        errors.extend(self.sentinel_auditor.validate());
        errors
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completion_guard_defaults_and_serde_round_trip() {
        let def = CompletionGuardConfig::default();
        assert!(!def.enabled);
        assert!(!def.emit_proxy_turn_receipts);
        assert!(def.validate().is_empty());

        // Older config JSON omitting `emit_proxy_turn_receipts` defaults to `false`.
        let from_legacy: CompletionGuardConfig =
            serde_json::from_str(r#"{"enabled": true}"#).expect("legacy JSON parses");
        assert!(from_legacy.enabled);
        assert!(!from_legacy.emit_proxy_turn_receipts);

        let custom = CompletionGuardConfig {
            enabled: true,
            emit_proxy_turn_receipts: true,
            ..Default::default()
        };
        let encoded = serde_json::to_string(&custom).expect("serialize");
        let decoded: CompletionGuardConfig = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded, custom);
        assert!(decoded.emit_proxy_turn_receipts);
    }
}
