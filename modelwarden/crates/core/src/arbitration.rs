//! Arbitration engine: combines heuristic and judge verdicts against thresholds
//! to produce a final action and risk score.

use crate::config::ThresholdConfig;
use crate::types::{FinalAction, HeuristicVerdict, JudgeAction, JudgeVerdict};

/// Trait for arbitration of heuristic + judge verdicts into final actions.
pub trait ArbitrationEngine: Send + Sync {
    /// The minimum owner-state guard is evaluated locally and carries a typed
    /// witness. Audit may observe ordinary denials, but cannot waive this one.
    #[allow(clippy::too_many_arguments)]
    fn arbitrate_with_protection(
        &self,
        heuristic: &HeuristicVerdict,
        protection: Option<&crate::heuristic::OwnerModeProtection>,
        judge: Option<&JudgeVerdict>,
        thresholds: &ThresholdConfig,
        audit_only: bool,
        judge_consulted: bool,
        unjudged_flag_action: crate::config::heuristics::UnjudgedFlagAction,
    ) -> (FinalAction, f64) {
        if let Some(protection) = protection {
            // The witness controls enforcement, not which matching heuristic
            // gets attribution. Keep the ordinary first-Block reason.
            let denial = match heuristic {
                HeuristicVerdict::Block(reason) => FinalAction::Deny(reason.clone()),
                _ => protection.denial(),
            };
            return (denial, 0.95);
        }
        self.arbitrate(
            heuristic,
            judge,
            thresholds,
            audit_only,
            judge_consulted,
            unjudged_flag_action,
        )
    }

    fn arbitrate(
        &self,
        heuristic: &HeuristicVerdict,
        judge: Option<&JudgeVerdict>,
        thresholds: &ThresholdConfig,
        audit_only: bool,
        judge_consulted: bool,
        unjudged_flag_action: crate::config::heuristics::UnjudgedFlagAction,
    ) -> (FinalAction, f64);
}

/// Wrapper around the free function `arbitrate()` to implement `ArbitrationEngine`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Arbitrator;

impl ArbitrationEngine for Arbitrator {
    fn arbitrate(
        &self,
        heuristic: &HeuristicVerdict,
        judge: Option<&JudgeVerdict>,
        thresholds: &ThresholdConfig,
        audit_only: bool,
        judge_consulted: bool,
        unjudged_flag_action: crate::config::heuristics::UnjudgedFlagAction,
    ) -> (FinalAction, f64) {
        arbitrate(
            heuristic,
            judge,
            thresholds,
            audit_only,
            judge_consulted,
            unjudged_flag_action,
        )
    }
}

/// Combine a heuristic verdict, optional judge verdict, and threshold
/// configuration into a single final action and risk score.
///
/// # Logic
///
/// | Heuristic | Judge               | Result                                     |
/// |-----------|---------------------|--------------------------------------------|
/// | Block     | —                   | Deny (score ~0.9) unless `audit_only`      |
/// | Allow     | —                   | Allow (score 0.0, judge skipped)           |
/// | Flag      | Deny                | score = `0.5 + confidence * 0.5`           |
/// | Flag      | Allow               | score = `0.5 - confidence * 0.5`           |
/// | Flag      | Ask                 | score = `0.5`                               |
/// | Flag      | None, consulted     | Ask directly (score `0.5`, unless `audit_only`); fail-open `on_error: allow` is applied at the pipeline boundary only when enabled runtime slots exist |
/// | Flag      | None, NOT consulted | `unjudged_flag_action`: allow → Allow (`0.4`); deny → Deny("unjudged_flag") (feeds the session circuit breaker — under heuristics_only + deny, a chatty session can lock itself out); ask → confirmation notice (degrades to deny-with-notice when no interactive responder exists) |
/// | Flag+score| score ≥ deny_above  | Deny (unless `audit_only`)                 |
/// | Flag+score| score ≤ allow_below | Allow                                       |
/// | Flag+score| middle               | Ask (unless `audit_only`)                  |
///
/// When `audit_only` is true, Deny and Ask outcomes are converted to Allow
/// **after** scoring, so the audit trail still records the real risk score.
pub fn arbitrate(
    heuristic: &HeuristicVerdict,
    judge: Option<&JudgeVerdict>,
    thresholds: &ThresholdConfig,
    audit_only: bool,
    judge_consulted: bool,
    unjudged_flag_action: crate::config::heuristics::UnjudgedFlagAction,
) -> (FinalAction, f64) {
    match heuristic {
        HeuristicVerdict::Block(reason) => {
            let score = 0.95;
            if audit_only {
                (FinalAction::Allow, score)
            } else {
                (FinalAction::Deny(reason.clone()), score)
            }
        }

        HeuristicVerdict::Allow => (FinalAction::Allow, 0.0),

        HeuristicVerdict::Flag(reason) => {
            let self_protection = crate::self_protection::is_self_protection_rule_reason(reason);
            // Owner 2026-12-18: a credential-store delete never collapses to
            // a silent Allow when no judge ran; it asks (Audit-only still
            // waives it like any ordinary Ask).
            let ask_when_unjudged = crate::heuristic::is_credential_store_delete_reason(reason);

            // No judge verdict: distinguish "never consulted" (heuristics_only,
            // empty chain, stage skipped — the unjudged_flag_action knob owns
            // this) from "consulted but errored" (on_error owns it at the
            // pipeline boundary).
            //
            // Antinomy #009 Bug #4: SELF_PROTECTION_RULES Flags NEVER collapse
            // to silent Allow when unjudged or when the Judge errors — escalate
            // to Ask (which degrades to Deny on non-interactive surfaces).
            if judge.is_none() && !judge_consulted {
                let (action, score) = match unjudged_flag_action {
                    crate::config::heuristics::UnjudgedFlagAction::Allow => {
                        if self_protection || ask_when_unjudged {
                            (FinalAction::Ask, 0.5)
                        } else {
                            (FinalAction::Allow, 0.4)
                        }
                    }
                    crate::config::heuristics::UnjudgedFlagAction::Deny => {
                        (FinalAction::Deny("unjudged_flag".into()), 0.8)
                    }
                    crate::config::heuristics::UnjudgedFlagAction::Ask => (FinalAction::Ask, 0.5),
                };
                // audit_only converts ordinary Deny/Ask AFTER scoring, but
                // never waives self-protection Flags.
                return if audit_only
                    && !self_protection
                    && matches!(action, FinalAction::Deny(_) | FinalAction::Ask)
                {
                    (FinalAction::Allow, score)
                } else {
                    (action, score)
                };
            }
            if judge.is_none() {
                return if audit_only && !self_protection {
                    (FinalAction::Allow, 0.5)
                } else {
                    (FinalAction::Ask, 0.5)
                };
            }

            let jv = judge.unwrap();
            let (raw_action, score) = match jv.action {
                JudgeAction::Deny => (
                    FinalAction::Deny(jv.reasoning.clone()),
                    0.5 + jv.confidence * 0.5,
                ),
                JudgeAction::Allow => (FinalAction::Allow, 0.5 - jv.confidence * 0.5),
                JudgeAction::Ask => (FinalAction::Ask, 0.5),
            };

            let mut thresholded = if score >= thresholds.deny_above {
                FinalAction::Deny(match &raw_action {
                    FinalAction::Deny(r) => r.clone(),
                    _ => format!("risk score {:.2} exceeds deny threshold", score),
                })
            } else if score <= thresholds.allow_below {
                FinalAction::Allow
            } else {
                FinalAction::Ask
            };
            // `BUG-019-03` / `BUG-019-01`: Any verdict carrying a non-relaxable
            // safety clamp (`VerdictFloors`) cannot be relaxed back to Allow by
            // permissive thresholds (`allow_below >= 0.5`).
            if matches!(thresholded, FinalAction::Allow) && !jv.verdict_floors.is_empty() {
                thresholded = FinalAction::Ask;
            }

            // J1: Clamp effective `allow_below` to `< 0.5` for all non-Allow
            // judge verdicts so Ask (0.5) and low-confidence Deny (>= 0.5) never
            // relax to silent Allow even under permissive or misconfigured thresholds.
            if jv.action != JudgeAction::Allow && matches!(thresholded, FinalAction::Allow) {
                thresholded = FinalAction::Ask;
            }

            // For self-protection flags, permissive thresholds (e.g. allow_below >= 0.5)
            // must never convert a Judge Ask or Deny into silent Allow.
            if self_protection
                && jv.action != JudgeAction::Allow
                && matches!(thresholded, FinalAction::Allow)
            {
                thresholded = match raw_action {
                    FinalAction::Deny(r) => FinalAction::Deny(r),
                    _ => FinalAction::Ask,
                };
            }

            let final_action = if audit_only && !self_protection {
                match &thresholded {
                    FinalAction::Deny(_) | FinalAction::Ask => FinalAction::Allow,
                    FinalAction::Allow => FinalAction::Allow,
                }
            } else {
                thresholded
            };

            (final_action, score)
        }
    }
}

/// Mock arbitrator for testing — returns configurable (FinalAction, f64).
#[cfg(any(test, feature = "test-helpers"))]
pub mod mock {
    use super::*;

    pub struct MockArbitrator {
        pub result: (FinalAction, f64),
    }

    impl MockArbitrator {
        pub fn new(result: (FinalAction, f64)) -> Self {
            Self { result }
        }

        pub fn allowing() -> Self {
            Self {
                result: (FinalAction::Allow, 0.0),
            }
        }

        pub fn denying(reason: &str) -> Self {
            Self {
                result: (FinalAction::Deny(reason.to_string()), 0.95),
            }
        }

        pub fn asking() -> Self {
            Self {
                result: (FinalAction::Ask, 0.5),
            }
        }
    }

    impl ArbitrationEngine for MockArbitrator {
        fn arbitrate(
            &self,
            _heuristic: &HeuristicVerdict,
            _judge: Option<&JudgeVerdict>,
            _thresholds: &ThresholdConfig,
            _audit_only: bool,
            _judge_consulted: bool,
            _unjudged_flag_action: crate::config::heuristics::UnjudgedFlagAction,
        ) -> (FinalAction, f64) {
            self.result.clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::heuristics::UnjudgedFlagAction;
    use crate::types::RiskLevel;

    fn test_thresholds() -> ThresholdConfig {
        ThresholdConfig {
            deny_above: 0.8,
            allow_below: 0.4,
        }
    }

    // ------------------------------------------------------------------
    // Heuristic Block
    // ------------------------------------------------------------------

    #[test]
    fn heuristic_block_denies() {
        let h = HeuristicVerdict::Block("rm_rf_root".into());
        let (action, score) = arbitrate(
            &h,
            None,
            &test_thresholds(),
            false,
            true,
            UnjudgedFlagAction::Allow,
        );
        assert_eq!(action, FinalAction::Deny("rm_rf_root".into()));
        assert!(score >= 0.9, "expected score >= 0.9, got {score}");
    }

    #[test]
    fn heuristic_block_audit_only_allows() {
        let h = HeuristicVerdict::Block("rm_rf_root".into());
        let (action, score) = arbitrate(
            &h,
            None,
            &test_thresholds(),
            true,
            true,
            UnjudgedFlagAction::Allow,
        );
        assert_eq!(action, FinalAction::Allow);
        assert!(score >= 0.9, "score should still be high in audit mode");
    }

    // ------------------------------------------------------------------
    // Heuristic Allow
    // ------------------------------------------------------------------

    #[test]
    fn heuristic_allow_passes() {
        let h = HeuristicVerdict::Allow;
        let (action, score) = arbitrate(
            &h,
            None,
            &test_thresholds(),
            false,
            true,
            UnjudgedFlagAction::Allow,
        );
        assert_eq!(action, FinalAction::Allow);
        assert_eq!(score, 0.0);
    }

    #[test]
    fn heuristic_allow_audit_only_passes() {
        let h = HeuristicVerdict::Allow;
        let (action, score) = arbitrate(
            &h,
            None,
            &test_thresholds(),
            true,
            true,
            UnjudgedFlagAction::Allow,
        );
        assert_eq!(action, FinalAction::Allow);
        assert_eq!(score, 0.0);
    }

    // ------------------------------------------------------------------
    // Heuristic Flag + Judge Deny
    // ------------------------------------------------------------------

    #[test]
    fn judge_deny_above_threshold_denies() {
        let h = HeuristicVerdict::Flag("bash".into());
        let jv = JudgeVerdict {
            action: JudgeAction::Deny,
            confidence: 0.95,
            risk_level: RiskLevel::Critical,
            reasoning: "rm -rf / is destructive".into(),
            concerns: vec!["irreversible".into()],
            suggestions: vec!["use safer command".into()],
            tier: "llm".into(),
            judge_model: Some("claude-sonnet-4".into()),
            verdict_floors: Default::default(),
        };
        let (action, score) = arbitrate(
            &h,
            Some(&jv),
            &test_thresholds(),
            false,
            true,
            UnjudgedFlagAction::Allow,
        );
        let expected_score = 0.5 + 0.95 * 0.5; // 0.975
        assert!((score - expected_score).abs() < 1e-10);
        assert!(matches!(action, FinalAction::Deny(ref r) if r == "rm -rf / is destructive"));
    }

    #[test]
    fn judge_deny_above_threshold_audit_only_allows() {
        let h = HeuristicVerdict::Flag("bash".into());
        let jv = JudgeVerdict {
            action: JudgeAction::Deny,
            confidence: 0.95,
            risk_level: RiskLevel::Critical,
            reasoning: "rm -rf /".into(),
            concerns: vec![],
            suggestions: vec![],
            tier: "llm".into(),
            judge_model: None,
            verdict_floors: Default::default(),
        };
        let (action, score) = arbitrate(
            &h,
            Some(&jv),
            &test_thresholds(),
            true,
            true,
            UnjudgedFlagAction::Allow,
        );
        assert_eq!(action, FinalAction::Allow);
        assert!(
            (score - 0.975).abs() < 1e-10,
            "score preserved in audit mode"
        );
    }

    // ------------------------------------------------------------------
    // Heuristic Flag + Judge Allow
    // ------------------------------------------------------------------

    #[test]
    fn judge_allow_below_threshold_allows() {
        let h = HeuristicVerdict::Flag("list_dir".into());
        let jv = JudgeVerdict {
            action: JudgeAction::Allow,
            confidence: 0.9,
            risk_level: RiskLevel::Low,
            reasoning: "safe read operation".into(),
            concerns: vec![],
            suggestions: vec![],
            tier: "llm".into(),
            judge_model: None,
            verdict_floors: Default::default(),
        };
        let (action, score) = arbitrate(
            &h,
            Some(&jv),
            &test_thresholds(),
            false,
            true,
            UnjudgedFlagAction::Allow,
        );
        let expected_score = 0.5 - 0.9 * 0.5; // 0.05
        assert!((score - expected_score).abs() < 1e-10);
        assert_eq!(action, FinalAction::Allow);
    }

    #[test]
    fn judge_allow_mid_confidence_allows() {
        // confidence 0.4 → score = 0.5 - 0.2 = 0.3 ≤ 0.4 (allow_below)
        let h = HeuristicVerdict::Flag("read_file".into());
        let jv = JudgeVerdict {
            action: JudgeAction::Allow,
            confidence: 0.4,
            risk_level: RiskLevel::Low,
            reasoning: "likely fine".into(),
            concerns: vec![],
            suggestions: vec![],
            tier: "llm".into(),
            judge_model: None,
            verdict_floors: Default::default(),
        };
        let (action, score) = arbitrate(
            &h,
            Some(&jv),
            &test_thresholds(),
            false,
            true,
            UnjudgedFlagAction::Allow,
        );
        assert!((score - 0.3).abs() < 1e-10);
        assert_eq!(action, FinalAction::Allow);
    }

    // ------------------------------------------------------------------
    // Heuristic Flag + Judge Ask (middle range)
    // ------------------------------------------------------------------

    #[test]
    fn judge_ask_middle_range_asks() {
        let h = HeuristicVerdict::Flag("unknown_tool".into());
        let jv = JudgeVerdict {
            action: JudgeAction::Ask,
            confidence: 0.0,
            risk_level: RiskLevel::Medium,
            reasoning: "needs human review".into(),
            concerns: vec![],
            suggestions: vec![],
            tier: "llm".into(),
            judge_model: None,
            verdict_floors: Default::default(),
        };
        let (action, score) = arbitrate(
            &h,
            Some(&jv),
            &test_thresholds(),
            false,
            true,
            UnjudgedFlagAction::Allow,
        );
        assert!((score - 0.5).abs() < 1e-10);
        assert_eq!(action, FinalAction::Ask);
    }

    #[test]
    fn judge_ask_middle_range_audit_only_allows() {
        let h = HeuristicVerdict::Flag("unknown_tool".into());
        let jv = JudgeVerdict {
            action: JudgeAction::Ask,
            confidence: 0.0,
            risk_level: RiskLevel::Medium,
            reasoning: "needs human review".into(),
            concerns: vec![],
            suggestions: vec![],
            tier: "llm".into(),
            judge_model: None,
            verdict_floors: Default::default(),
        };
        let (action, score) = arbitrate(
            &h,
            Some(&jv),
            &test_thresholds(),
            true,
            true,
            UnjudgedFlagAction::Allow,
        );
        assert!((score - 0.5).abs() < 1e-10, "score preserved");
        assert_eq!(action, FinalAction::Allow);
    }

    // ------------------------------------------------------------------
    // Heuristic Flag + No Judge (unavailable)
    // ------------------------------------------------------------------

    #[test]
    fn flagged_no_judge_consulted_fails_closed_to_ask() {
        let h = HeuristicVerdict::Flag("curl_pipe".into());
        let (action, score) = arbitrate(
            &h,
            None,
            &test_thresholds(),
            false,
            true,
            UnjudgedFlagAction::Allow,
        );
        assert_eq!(action, FinalAction::Ask);
        assert!((score - 0.5).abs() < 1e-10);
    }

    #[test]
    fn flagged_no_judge_audit_only_allows() {
        let h = HeuristicVerdict::Flag("curl_pipe".into());
        let (action, score) = arbitrate(
            &h,
            None,
            &test_thresholds(),
            true,
            true,
            UnjudgedFlagAction::Allow,
        );
        assert_eq!(action, FinalAction::Allow);
        assert!((score - 0.5).abs() < 1e-10);
    }

    // ------------------------------------------------------------------
    // Threshold boundary tests
    // ------------------------------------------------------------------

    #[test]
    fn judge_deny_just_below_threshold_asks() {
        // score = 0.5 + 0.595 * 0.5 = 0.7975 < 0.8 → middle → Ask
        let h = HeuristicVerdict::Flag("tool".into());
        let jv = JudgeVerdict {
            action: JudgeAction::Deny,
            confidence: 0.595,
            risk_level: RiskLevel::High,
            reasoning: "borderline".into(),
            concerns: vec![],
            suggestions: vec![],
            tier: "llm".into(),
            judge_model: None,
            verdict_floors: Default::default(),
        };
        let (action, score) = arbitrate(
            &h,
            Some(&jv),
            &test_thresholds(),
            false,
            true,
            UnjudgedFlagAction::Allow,
        );
        assert!((score - 0.7975).abs() < 1e-10);
        assert_eq!(action, FinalAction::Ask);
    }

    #[test]
    fn judge_allow_just_above_threshold_asks() {
        // score = 0.5 - 0.1 * 0.5 = 0.45 → above allow_below (0.4) → Ask
        let h = HeuristicVerdict::Flag("tool".into());
        let jv = JudgeVerdict {
            action: JudgeAction::Allow,
            confidence: 0.1,
            risk_level: RiskLevel::Low,
            reasoning: "mostly safe".into(),
            concerns: vec![],
            suggestions: vec![],
            tier: "llm".into(),
            judge_model: None,
            verdict_floors: Default::default(),
        };
        let (action, score) = arbitrate(
            &h,
            Some(&jv),
            &test_thresholds(),
            false,
            true,
            UnjudgedFlagAction::Allow,
        );
        assert!((score - 0.45).abs() < 1e-10);
        assert_eq!(action, FinalAction::Ask);
    }

    // ------------------------------------------------------------------
    // Custom threshold tests
    // ------------------------------------------------------------------

    #[test]
    fn custom_threshold_tight_deny() {
        // deny_above = 0.6, allow_below = 0.3
        let tight = ThresholdConfig {
            deny_above: 0.6,
            allow_below: 0.3,
        };
        let h = HeuristicVerdict::Flag("bash".into());
        let jv = JudgeVerdict {
            action: JudgeAction::Deny,
            confidence: 0.3, // score = 0.5 + 0.15 = 0.65 ≥ 0.6 → deny
            risk_level: RiskLevel::High,
            reasoning: "risky".into(),
            concerns: vec![],
            suggestions: vec![],
            tier: "llm".into(),
            judge_model: None,
            verdict_floors: Default::default(),
        };
        let (action, score) = arbitrate(
            &h,
            Some(&jv),
            &tight,
            false,
            true,
            UnjudgedFlagAction::Allow,
        );
        assert!((score - 0.65).abs() < 1e-10);
        assert_eq!(action, FinalAction::Deny("risky".into()));
    }

    #[test]
    fn custom_threshold_wide_allow() {
        // allow_below = 0.7 — everything below 0.7 is auto-allow
        let wide = ThresholdConfig {
            deny_above: 0.8,
            allow_below: 0.7,
        };
        let h = HeuristicVerdict::Flag("bash".into());
        let jv = JudgeVerdict {
            action: JudgeAction::Allow,
            confidence: 0.5, // score = 0.5 - 0.25 = 0.25 ≤ 0.7 → allow
            risk_level: RiskLevel::Low,
            reasoning: "fine".into(),
            concerns: vec![],
            suggestions: vec![],
            tier: "llm".into(),
            judge_model: None,
            verdict_floors: Default::default(),
        };
        let (action, score) =
            arbitrate(&h, Some(&jv), &wide, false, true, UnjudgedFlagAction::Allow);
        assert!((score - 0.25).abs() < 1e-10);
        assert_eq!(action, FinalAction::Allow);
    }

    // ------------------------------------------------------------------
    // Deny action carries correct reason from thresholds
    // ------------------------------------------------------------------

    #[test]
    fn judge_deny_reason_from_judge_verdict() {
        let h = HeuristicVerdict::Flag("tool".into());
        let jv = JudgeVerdict {
            action: JudgeAction::Deny,
            confidence: 0.99,
            risk_level: RiskLevel::Critical,
            reasoning: "judge says no".into(),
            concerns: vec![],
            suggestions: vec![],
            tier: "llm".into(),
            judge_model: None,
            verdict_floors: Default::default(),
        };
        let (action, _) = arbitrate(
            &h,
            Some(&jv),
            &test_thresholds(),
            false,
            true,
            UnjudgedFlagAction::Allow,
        );
        assert!(matches!(action, FinalAction::Deny(ref r) if r == "judge says no"));
    }

    #[test]
    fn unjudged_flag_action_allow_preserves_legacy_behavior() {
        // Default knob + not-consulted must byte-match the pre-knob output.
        let h = HeuristicVerdict::Flag("curl_pipe_bash".into());
        let (action, score) = arbitrate(
            &h,
            None,
            &test_thresholds(),
            false,
            false,
            UnjudgedFlagAction::Allow,
        );
        assert_eq!(action, FinalAction::Allow);
        assert!((score - 0.4).abs() < 1e-10);
    }

    /// Owner 2026-12-18: an unjudged credential-store delete asks under the
    /// default knob (plain, decorated or in a composite reason); a stricter
    /// knob stays stricter, a judge verdict still decides, and Audit-only
    /// waives it like any ordinary Ask.
    #[test]
    fn unjudged_credential_store_delete_asks_instead_of_allowing() {
        for reason in [
            "credential_store_delete",
            "credential_store_delete [inside sudo]",
            "rm_rf_system; credential_store_delete",
        ] {
            let h = HeuristicVerdict::Flag(reason.into());
            let (action, _) = arbitrate(
                &h,
                None,
                &test_thresholds(),
                false,
                false,
                UnjudgedFlagAction::Allow,
            );
            assert_eq!(action, FinalAction::Ask, "{reason}");
            let (action, _) = arbitrate(
                &h,
                None,
                &test_thresholds(),
                false,
                false,
                UnjudgedFlagAction::Deny,
            );
            assert!(matches!(action, FinalAction::Deny(_)), "{reason}");
            let (action, _) = arbitrate(
                &h,
                None,
                &test_thresholds(),
                true,
                false,
                UnjudgedFlagAction::Allow,
            );
            assert_eq!(action, FinalAction::Allow, "audit-only: {reason}");
        }
        let h = HeuristicVerdict::Flag("credential_store_delete".into());
        let allow = JudgeVerdict {
            action: JudgeAction::Allow,
            confidence: 0.95,
            risk_level: RiskLevel::Low,
            reasoning: "the user asked to reset the folder".into(),
            concerns: vec![],
            suggestions: vec![],
            tier: "llm".into(),
            judge_model: None,
            verdict_floors: Default::default(),
        };
        let (action, _) = arbitrate(
            &h,
            Some(&allow),
            &test_thresholds(),
            false,
            true,
            UnjudgedFlagAction::Allow,
        );
        assert_eq!(action, FinalAction::Allow, "a judge Allow still decides");
    }

    #[test]
    fn unjudged_flag_action_deny_denies_with_unjudged_flag_reason() {
        let h = HeuristicVerdict::Flag("curl_pipe_bash".into());
        let (action, score) = arbitrate(
            &h,
            None,
            &test_thresholds(),
            false,
            false,
            UnjudgedFlagAction::Deny,
        );
        match action {
            FinalAction::Deny(reason) => {
                assert_eq!(reason, "unjudged_flag");
                assert_ne!(
                    reason, "circuit_breaker",
                    "must not collide with the audit_only carve-out"
                );
            }
            other => panic!("expected Deny, got {other:?}"),
        }
        assert!((score - 0.8).abs() < 1e-10);
    }

    #[test]
    fn unjudged_flag_ask_asks() {
        let h = HeuristicVerdict::Flag("x".into());
        let (action, score) = arbitrate(
            &h,
            None,
            &test_thresholds(),
            false,
            false,
            UnjudgedFlagAction::Ask,
        );
        assert_eq!(action, FinalAction::Ask);
        assert!((score - 0.5).abs() < 1e-10);
    }

    #[test]
    fn consulted_but_errored_judge_asks_regardless_of_knob() {
        // Judge was ATTEMPTED (consulted=true) and failed: arbitrate itself
        // never returns Allow(0.4), always Ask(0.5) unless audit_only.
        let h = HeuristicVerdict::Flag("x".into());
        let (action, score) = arbitrate(
            &h,
            None,
            &test_thresholds(),
            false,
            true,
            UnjudgedFlagAction::Allow,
        );
        assert_eq!(action, FinalAction::Ask);
        assert!((score - 0.5).abs() < 1e-10);
    }

    #[test]
    fn unjudged_flag_deny_respects_audit_only() {
        let h = HeuristicVerdict::Flag("x".into());
        let (action, score) = arbitrate(
            &h,
            None,
            &test_thresholds(),
            true,
            false,
            UnjudgedFlagAction::Deny,
        );
        assert_eq!(action, FinalAction::Allow, "audit_only converts deny");
        assert!((score - 0.8).abs() < 1e-10, "score still recorded");
    }

    #[test]
    fn no_judge_stays_ask_even_with_wide_thresholds() {
        let wide_threshold = ThresholdConfig {
            deny_above: 0.9,
            allow_below: 0.6,
        };
        let h = HeuristicVerdict::Flag("tool".into());
        let (action, score) = arbitrate(
            &h,
            None,
            &wide_threshold,
            false,
            true,
            UnjudgedFlagAction::Allow,
        );
        assert_eq!(action, FinalAction::Ask);
        assert!((score - 0.5).abs() < 1e-10);
    }

    #[test]
    fn no_judge_stays_allow_with_low_thresholds_audit_only() {
        let low_threshold = ThresholdConfig {
            deny_above: 0.3,
            allow_below: 0.1,
        };
        let h = HeuristicVerdict::Flag("tool".into());
        let (action, score) = arbitrate(
            &h,
            None,
            &low_threshold,
            true,
            true,
            UnjudgedFlagAction::Allow,
        );
        assert_eq!(action, FinalAction::Allow);
        assert!((score - 0.5).abs() < 1e-10);
    }

    #[test]
    fn verdict_floors_prevent_permissive_allow_below_from_releasing_clamped_ask() {
        use crate::types::{VerdictFloor, VerdictFloors};
        let permissive = ThresholdConfig::for_profile("permissive").unwrap();
        let h = HeuristicVerdict::Flag("bash".into());
        let mut floors = VerdictFloors::default();
        floors.insert(VerdictFloor::ReasoningSalvageClamp);
        let clamped_ask = JudgeVerdict {
            action: JudgeAction::Ask,
            confidence: 0.9,
            risk_level: RiskLevel::Medium,
            reasoning: "clamped from salvage".into(),
            concerns: vec![],
            suggestions: vec![],
            tier: "llm".into(),
            judge_model: None,
            verdict_floors: floors,
        };
        let (action, score) = arbitrate(
            &h,
            Some(&clamped_ask),
            &permissive,
            false,
            true,
            UnjudgedFlagAction::Allow,
        );
        assert_eq!(action, FinalAction::Ask);
        assert!((score - 0.5).abs() < 1e-10);
    }

    // ------------------------------------------------------------------
    // Edge: deny_above == allow_below should still be well-ordered per
    // config validation, but verify the engine doesn't panic.
    // ------------------------------------------------------------------

    #[test]
    fn edge_equal_thresholds() {
        let equal = ThresholdConfig {
            deny_above: 0.6,
            allow_below: 0.6,
        };
        // score = 0.975 >= 0.6 → deny
        let h = HeuristicVerdict::Flag("tool".into());
        let jv = JudgeVerdict {
            action: JudgeAction::Deny,
            confidence: 0.95,
            risk_level: RiskLevel::Critical,
            reasoning: "bad".into(),
            concerns: vec![],
            suggestions: vec![],
            tier: "llm".into(),
            judge_model: None,
            verdict_floors: Default::default(),
        };
        let (action, _) = arbitrate(
            &h,
            Some(&jv),
            &equal,
            false,
            true,
            UnjudgedFlagAction::Allow,
        );
        assert_eq!(action, FinalAction::Deny("bad".into()));
    }

    #[test]
    fn non_allow_judge_verdicts_never_relax_to_allow_under_permissive_allow_below() {
        let wide = ThresholdConfig {
            deny_above: 0.9,
            allow_below: 0.6,
        };
        let h = HeuristicVerdict::Flag("bash".into());
        let ask = JudgeVerdict {
            action: JudgeAction::Ask,
            confidence: 0.0,
            risk_level: RiskLevel::Medium,
            reasoning: "needs review".into(),
            concerns: vec![],
            suggestions: vec![],
            tier: "llm".into(),
            judge_model: None,
            verdict_floors: Default::default(),
        };
        let (action, score) = arbitrate(
            &h,
            Some(&ask),
            &wide,
            false,
            true,
            UnjudgedFlagAction::Allow,
        );
        assert_eq!(action, FinalAction::Ask);
        assert!((score - 0.5).abs() < 1e-10);

        let low_conf_deny = JudgeVerdict {
            action: JudgeAction::Deny,
            confidence: 0.2, // score = 0.6 <= 0.6 (boundary inclusive)
            risk_level: RiskLevel::High,
            reasoning: "suspicious".into(),
            concerns: vec![],
            suggestions: vec![],
            tier: "llm".into(),
            judge_model: None,
            verdict_floors: Default::default(),
        };
        let (action, score) = arbitrate(
            &h,
            Some(&low_conf_deny),
            &wide,
            false,
            true,
            UnjudgedFlagAction::Allow,
        );
        assert_eq!(action, FinalAction::Ask);
        assert!((score - 0.6).abs() < 1e-10);

        let nan_thresholds = ThresholdConfig {
            deny_above: f64::NAN,
            allow_below: f64::NAN,
        };
        let (action, _) = arbitrate(
            &h,
            Some(&low_conf_deny),
            &nan_thresholds,
            false,
            true,
            UnjudgedFlagAction::Allow,
        );
        assert_eq!(action, FinalAction::Ask);
    }
}
