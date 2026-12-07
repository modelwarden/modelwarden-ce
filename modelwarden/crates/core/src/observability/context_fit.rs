//! The per-request record of an output cap ModelWarden lowered so that the
//! prompt estimate plus the cap still fits the binding's context window
//! (`protocol_bridge::fit_output_to_context`, Worker/Routing #6081).
//!
//! It rides the request's trace, beside `reasoning_effort`: both are
//! non-failure facts about how ModelWarden shaped one request, shown on the
//! request's trace page. Nothing here is enforcement: the record is written
//! after the decision, never read back by routing, the judge, budgets or
//! licensing, and it carries numbers and names only — no prompt text, no
//! endpoint, no key.
//!
//! The estimate it quotes is a labelled heuristic, not a tokenizer count.

use serde::{Deserialize, Serialize};

use crate::types::ContextWindowSource;

/// The estimator name recorded with every fit, so a reader never mistakes the
/// number for a provider tokenizer count.
pub const CONTEXT_FIT_ESTIMATOR: &str = "ascii/3+non-ascii heuristic";

/// Why the cap was lowered. A single, fixed reason: the record exists only
/// when the prompt estimate plus the margin left less room than the client
/// asked for.
pub const CONTEXT_FIT_REASON: &str = "prompt estimate + margin left less than the requested cap";

/// One lowered output cap, tied to the request that carried it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextFit {
    /// The cap the client itself stated (`max_tokens`,
    /// `max_completion_tokens` or `max_output_tokens`).
    pub stated_cap: u64,
    /// The cap after the binding's own output limit was applied
    /// (`clamp_output_tokens`) — unchanged when that clamp did not fire.
    pub clamped_cap: u64,
    /// The cap ModelWarden actually forwarded.
    pub forwarded_cap: u64,
    /// The prompt estimate this decision used, over the whole serialized body
    /// ModelWarden forwards.
    pub estimate: u64,
    /// How `estimate` was produced. Always [`CONTEXT_FIT_ESTIMATOR`].
    pub estimator: String,
    /// Fixed safety margin: `max(8192, estimate / 10)`.
    pub margin: u64,
    /// The binding's effective context window this request was fitted into.
    pub window: u64,
    /// The authority that supplied `window`.
    pub window_source: ContextWindowSource,
    /// The binding the fitted cap was sent to.
    pub binding: String,
    /// Why the cap was lowered. Always [`CONTEXT_FIT_REASON`].
    pub reason: String,
}

impl ContextFit {
    /// The window's provenance, as the dashboard's labels spell it.
    pub fn window_source_label(&self) -> &'static str {
        self.window_source.label()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> ContextFit {
        ContextFit {
            stated_cap: 384_000,
            clamped_cap: 384_000,
            forwarded_cap: 196_608,
            estimate: 830_000,
            estimator: CONTEXT_FIT_ESTIMATOR.to_string(),
            margin: 83_000,
            window: 1_048_576,
            window_source: ContextWindowSource::Configured,
            binding: "fixture-binding".to_string(),
            reason: CONTEXT_FIT_REASON.to_string(),
        }
    }

    #[test]
    fn a_fit_record_round_trips_through_json() {
        let record = record();
        let encoded = serde_json::to_string(&record).expect("a fit record serializes");
        let decoded: ContextFit = serde_json::from_str(&encoded).expect("and reads back");
        assert_eq!(decoded, record);
        assert_eq!(decoded.window_source_label(), "configured declaration");
        assert!(
            encoded.contains("\"estimator\":\"ascii/3+non-ascii heuristic\""),
            "{encoded}"
        );
        // Numbers and names only: no prompt text, no endpoint, no key.
        assert!(
            !encoded.contains("\"content\"") && !encoded.contains("\"messages\""),
            "numbers and names only: {encoded}"
        );
    }
}
