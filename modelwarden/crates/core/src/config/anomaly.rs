use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnomalyDetectionConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_z_score_threshold")]
    pub z_score_threshold: f64,
    #[serde(default = "default_window_minutes")]
    pub window_minutes: u64,
    #[serde(default = "default_rate_change_factor")]
    pub rate_change_factor: f64,
}

fn default_z_score_threshold() -> f64 {
    3.0
}

fn default_window_minutes() -> u64 {
    60
}

fn default_rate_change_factor() -> f64 {
    3.0
}

impl Default for AnomalyDetectionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            z_score_threshold: 3.0,
            window_minutes: 60,
            rate_change_factor: 3.0,
        }
    }
}
