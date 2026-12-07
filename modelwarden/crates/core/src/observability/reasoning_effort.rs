//! How the served binding resolved the client's reasoning effort.
//!
//! The proxy resolves a requested effort against the served binding's thinking
//! profile with the operator's rounding policy (`crate::thinking::resolve`:
//! nearest on the canonical rank, ties upward; every source including the
//! models.dev catalog follows the same rule). Traces and Session Replay entries
//! carry the outcome so an adjusted effort is visible without debug logging.

/// Canonical client effort names recorded in traces. Any other client value is
/// stored as [`OTHER_EFFORT`] so traces never carry arbitrary request text.
const CANONICAL_EFFORTS: [&str; 8] = [
    "none", "minimal", "off", "low", "medium", "high", "xhigh", "max",
];

/// Stored when the client sent an effort outside [`CANONICAL_EFFORTS`].
pub const OTHER_EFFORT: &str = "other";

/// Longest wire value kept verbatim; longer configured wire values are cut.
const MAX_WIRE_CHARS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReasoningEffortResolution {
    /// The client's effort (a canonical name or [`OTHER_EFFORT`]).
    pub requested: String,
    /// The canonical level the binding applied; `None` when the binding has no
    /// thinking profile and the value passed through unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied: Option<String>,
    /// The value sent upstream; `None` with `field_removed` when the binding
    /// removes the effort field (`off_wire: absent`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire: Option<String>,
    /// The applied level differs from the requested one.
    #[serde(default)]
    pub adjusted: bool,
    /// The binding removed the effort field for this level.
    #[serde(default)]
    pub field_removed: bool,
    /// Set when the levels came from the models.dev catalog (I042.4): that
    /// import's `fetched_at`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_import: Option<String>,
}

impl ReasoningEffortResolution {
    /// Normalize a raw client effort into the recorded vocabulary.
    pub fn recorded_effort(raw: &str) -> String {
        let trimmed = raw.trim().to_ascii_lowercase();
        if CANONICAL_EFFORTS.contains(&trimmed.as_str()) {
            trimmed
        } else {
            OTHER_EFFORT.to_owned()
        }
    }

    /// One line for the Trace and Replay detail pages, e.g.
    /// `medium -> high (sent as mw-high)` or `none -> off (field removed)`.
    pub fn summary(&self) -> String {
        let Some(applied) = &self.applied else {
            return format!("{} (passed through)", self.requested);
        };
        let outcome = if self.field_removed {
            format!("{applied} (field removed)")
        } else {
            match &self.wire {
                Some(wire) if wire != applied => format!("{applied} (sent as {wire})"),
                _ => applied.clone(),
            }
        };
        let summary = format!("{} \u{2192} {outcome}", self.requested);
        match self.catalog_import.as_deref() {
            Some(import) => format!(
                "{summary} (from the models.dev catalog imported {})",
                import.get(..10).unwrap_or(import)
            ),
            None => summary,
        }
    }

    /// Bound a configured wire value before it is stored.
    pub fn recorded_wire(wire: &str) -> String {
        wire.chars().take(MAX_WIRE_CHARS).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recorded_effort_keeps_only_canonical_names() {
        assert_eq!(ReasoningEffortResolution::recorded_effort(" High "), "high");
        assert_eq!(ReasoningEffortResolution::recorded_effort("none"), "none");
        assert_eq!(
            ReasoningEffortResolution::recorded_effort("please think hard"),
            OTHER_EFFORT
        );
    }

    fn resolution(
        applied: Option<&str>,
        wire: Option<&str>,
        removed: bool,
    ) -> ReasoningEffortResolution {
        ReasoningEffortResolution {
            requested: "medium".into(),
            applied: applied.map(Into::into),
            wire: wire.map(Into::into),
            adjusted: applied.is_some_and(|level| level != "medium"),
            field_removed: removed,
            catalog_import: None,
        }
    }

    #[test]
    fn summary_names_a_catalog_mapping_and_its_import_date() {
        let mut mapped = resolution(Some("low"), Some("low"), false);
        mapped.catalog_import = Some("2026-10-19T03:46:00+00:00".into());
        assert_eq!(
            mapped.summary(),
            "medium \u{2192} low (from the models.dev catalog imported 2026-10-19)"
        );
        let json = serde_json::to_value(&mapped).unwrap();
        assert_eq!(json["catalog_import"], "2026-10-19T03:46:00+00:00");
        let plain = serde_json::to_value(resolution(None, Some("medium"), false)).unwrap();
        assert!(plain.get("catalog_import").is_none());
    }

    #[test]
    fn summary_names_requested_applied_and_wire() {
        assert_eq!(
            resolution(Some("high"), Some("mw-high"), false).summary(),
            "medium \u{2192} high (sent as mw-high)"
        );
        assert_eq!(
            resolution(Some("medium"), Some("medium"), false).summary(),
            "medium \u{2192} medium"
        );
        assert_eq!(
            resolution(Some("off"), None, true).summary(),
            "medium \u{2192} off (field removed)"
        );
        assert_eq!(
            resolution(None, Some("medium"), false).summary(),
            "medium (passed through)"
        );
    }

    #[test]
    fn old_records_without_the_field_and_new_records_round_trip() {
        let resolution = ReasoningEffortResolution {
            requested: "medium".into(),
            applied: Some("high".into()),
            wire: Some("mw-high".into()),
            adjusted: true,
            field_removed: false,
            catalog_import: None,
        };
        let json = serde_json::to_value(&resolution).unwrap();
        assert_eq!(
            serde_json::from_value::<ReasoningEffortResolution>(json).unwrap(),
            resolution
        );
        let removed: ReasoningEffortResolution = serde_json::from_value(
            serde_json::json!({"requested":"off","applied":"off","field_removed":true}),
        )
        .unwrap();
        assert_eq!(removed.wire, None);
        assert!(removed.field_removed && !removed.adjusted);
    }
}
