use serde::{Deserialize, Serialize};

/// Sidecar lifecycle settings. The initial store/API stage is verdict-neutral;
/// learning thresholds have no runtime effect until smart-mode wiring lands.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct AllocationsConfig {
    pub enabled: bool,
    pub min_confidence: u8,
    pub ttl_days: u32,
    pub max_entries: usize,
    pub learn_from_judge: bool,
}

impl Default for AllocationsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            min_confidence: 85,
            ttl_days: 30,
            max_entries: 10_000,
            learn_from_judge: true,
        }
    }
}

impl AllocationsConfig {
    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if self.min_confidence > 100 {
            errors.push("allocations.min_confidence must be at most 100".into());
        }
        if !(1..=36_500).contains(&self.ttl_days) {
            errors.push("allocations.ttl_days must be between 1 and 36500".into());
        }
        if !(1..=crate::allocations::MAX_ALLOCATION_ENTRIES).contains(&self.max_entries) {
            errors.push("allocations.max_entries must be between 1 and 10000".into());
        }
        errors
    }
}
