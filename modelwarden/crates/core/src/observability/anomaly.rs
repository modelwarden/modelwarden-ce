use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::observability::alerting::AlertMetricType;
use crate::observability::store::ObservabilityMetricSnapshot;

// ── Welford's Online Statistics ─────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WelfordRunningStats {
    count: u64,
    mean: f64,
    m2: f64,
}

impl WelfordRunningStats {
    pub fn new() -> Self {
        Self {
            count: 0,
            mean: 0.0,
            m2: 0.0,
        }
    }

    pub fn update(&mut self, value: f64) {
        // R54-A1: Keep Welford state strictly finite and non-negative.
        if !value.is_finite() {
            return;
        }
        let next_count = self.count.saturating_add(1);
        let delta = value - self.mean;
        let next_mean = self.mean + delta / next_count as f64;
        let delta2 = value - next_mean;
        let next_m2 = self.m2 + delta * delta2;
        if next_mean.is_finite() && next_m2.is_finite() && next_m2 >= 0.0 {
            self.count = next_count;
            self.mean = next_mean;
            self.m2 = next_m2;
        }
    }

    pub fn is_valid(&self) -> bool {
        self.mean.is_finite() && self.m2.is_finite() && self.m2 >= 0.0
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    pub fn mean(&self) -> f64 {
        if self.count == 0 || !self.mean.is_finite() {
            0.0
        } else {
            self.mean
        }
    }

    pub fn variance(&self) -> f64 {
        if self.count < 2 || !self.m2.is_finite() || self.m2 < 0.0 {
            0.0
        } else {
            let v = self.m2 / self.count as f64;
            if v.is_finite() && v >= 0.0 { v } else { 0.0 }
        }
    }

    pub fn stddev(&self) -> f64 {
        self.variance().sqrt()
    }
}

impl Default for WelfordRunningStats {
    fn default() -> Self {
        Self::new()
    }
}

// ── MetricBaseline ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricBaseline {
    pub running: WelfordRunningStats,
    pub hourly: [WelfordRunningStats; 24],
    pub last_updated: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineCheckpointEntry {
    pub metric_type: AlertMetricType,
    pub key: String,
    pub baseline: MetricBaseline,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BaselineCheckpoint {
    pub entries: Vec<BaselineCheckpointEntry>,
}

impl MetricBaseline {
    pub fn new(now_unix: i64) -> Self {
        Self {
            running: WelfordRunningStats::new(),
            hourly: [(); 24].map(|_| WelfordRunningStats::new()),
            last_updated: now_unix,
        }
    }
}

// ── BaselineStore ───────────────────────────────────────────────────────────

pub struct BaselineStore {
    baselines: HashMap<(AlertMetricType, String), MetricBaseline>,
    max_keys: usize,
    ttl_seconds: i64,
}

impl BaselineStore {
    pub fn new(max_keys: usize, ttl_seconds: i64) -> Self {
        Self {
            baselines: HashMap::new(),
            max_keys,
            ttl_seconds,
        }
    }

    pub fn ingest(
        &mut self,
        metric_type: AlertMetricType,
        key: String,
        value: f64,
        timestamp: i64,
    ) {
        if value.is_nan() || value.is_infinite() {
            return;
        }

        if self.baselines.len() >= self.max_keys
            && !self.baselines.contains_key(&(metric_type, key.clone()))
        {
            return;
        }

        let baseline = self
            .baselines
            .entry((metric_type, key))
            .or_insert_with(|| MetricBaseline::new(timestamp));

        baseline.running.update(value);
        let hour_bucket = Self::hour_from_timestamp(timestamp);
        if hour_bucket < 24 {
            baseline.hourly[hour_bucket].update(value);
        }
        baseline.last_updated = baseline.last_updated.max(timestamp);
    }

    pub fn get_baseline(
        &self,
        metric_type: AlertMetricType,
        key: &str,
        timestamp: i64,
    ) -> Option<BaselineSnapshot> {
        let baseline = self.baselines.get(&(metric_type, key.to_string()))?;
        let hour_bucket = Self::hour_from_timestamp(timestamp);
        let hourly = if hour_bucket < 24 {
            &baseline.hourly[hour_bucket]
        } else {
            &baseline.running
        };

        Some(BaselineSnapshot {
            rolling_count: baseline.running.count(),
            rolling_mean: baseline.running.mean(),
            rolling_stddev: baseline.running.stddev(),
            hourly_count: hourly.count(),
            hourly_mean: hourly.mean(),
            hourly_stddev: hourly.stddev(),
        })
    }

    pub fn prune_stale(&mut self, now_unix: i64) {
        self.baselines.retain(|_, baseline| {
            now_unix.saturating_sub(baseline.last_updated) < self.ttl_seconds
        });
    }

    pub fn is_warm(&self, metric_type: AlertMetricType, key: &str, window_minutes: u64) -> bool {
        let Some(baseline) = self.baselines.get(&(metric_type, key.to_string())) else {
            return false;
        };
        baseline.running.count() >= 2 * window_minutes
    }

    pub fn export_checkpoint(&self) -> BaselineCheckpoint {
        BaselineCheckpoint {
            entries: self
                .baselines
                .iter()
                .map(|((metric_type, key), baseline)| BaselineCheckpointEntry {
                    metric_type: *metric_type,
                    key: key.clone(),
                    baseline: baseline.clone(),
                })
                .collect(),
        }
    }

    pub fn restore_checkpoint(&mut self, checkpoint: BaselineCheckpoint, now_unix: i64) {
        self.baselines.clear();
        for entry in checkpoint.entries {
            if self.baselines.len() >= self.max_keys {
                break;
            }
            // R54-A1: Reject checkpoints with non-finite or negative Welford state.
            let stats_valid = entry.baseline.running.is_valid()
                && entry
                    .baseline
                    .hourly
                    .iter()
                    .all(WelfordRunningStats::is_valid);
            if stats_valid
                && entry.baseline.last_updated <= now_unix.saturating_add(300)
                && now_unix.saturating_sub(entry.baseline.last_updated) < self.ttl_seconds
            {
                self.baselines
                    .insert((entry.metric_type, entry.key), entry.baseline);
            }
        }
    }

    fn hour_from_timestamp(timestamp: i64) -> usize {
        let seconds_in_day = timestamp % 86400;
        let hour = if seconds_in_day < 0 {
            (seconds_in_day + 86400) / 3600
        } else {
            seconds_in_day / 3600
        };
        hour as usize
    }
}

#[derive(Debug, Clone)]
pub struct BaselineSnapshot {
    pub rolling_count: u64,
    pub rolling_mean: f64,
    pub rolling_stddev: f64,
    pub hourly_count: u64,
    pub hourly_mean: f64,
    pub hourly_stddev: f64,
}

// ── AnomalyConfig ───────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
pub struct AnomalyConfig {
    pub z_score_threshold: f64,
    pub window_minutes: u64,
    pub rate_change_factor: f64,
}

// ── AnomalyResult ───────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct AnomalyResult {
    pub metric_type: AlertMetricType,
    pub current_value: f64,
    pub rolling_mean: f64,
    pub rolling_stddev: f64,
    pub z_score: f64,
    pub hourly_mean: f64,
    pub hourly_stddev: f64,
    pub seasonal_z_score: f64,
    pub rate_of_change: Option<f64>,
    pub reasons: Vec<String>,
    pub triggered_at: i64,
}

// ── AnomalyDetector ─────────────────────────────────────────────────────────

pub struct AnomalyDetector {
    baseline_store: BaselineStore,
    config: AnomalyConfig,
    previous_snapshot: Option<ObservabilityMetricSnapshot>,
}

fn sanitize_anomaly_config(mut config: AnomalyConfig) -> AnomalyConfig {
    // R54-A2: Validate/sanitize thresholds so NaN/Inf/non-positive config cannot break detection.
    if !config.z_score_threshold.is_finite() || config.z_score_threshold <= 0.0 {
        config.z_score_threshold = 3.0;
    }
    if !config.rate_change_factor.is_finite() || config.rate_change_factor <= 0.0 {
        config.rate_change_factor = 10.0;
    }
    if config.window_minutes == 0 {
        config.window_minutes = 5;
    }
    config
}

impl AnomalyDetector {
    pub fn new(config: AnomalyConfig) -> Self {
        Self {
            baseline_store: BaselineStore::new(1000, 86400),
            config: sanitize_anomaly_config(config),
            previous_snapshot: None,
        }
    }

    pub fn baseline_store(&self) -> &BaselineStore {
        &self.baseline_store
    }

    pub fn baseline_store_mut(&mut self) -> &mut BaselineStore {
        &mut self.baseline_store
    }

    pub fn config(&self) -> &AnomalyConfig {
        &self.config
    }

    pub fn update_config(&mut self, config: AnomalyConfig) {
        self.config = sanitize_anomaly_config(config);
    }

    pub fn export_checkpoint(&self) -> BaselineCheckpoint {
        self.baseline_store.export_checkpoint()
    }

    pub fn restore_checkpoint(&mut self, checkpoint: BaselineCheckpoint, now_unix: i64) {
        self.baseline_store.restore_checkpoint(checkpoint, now_unix);
    }

    pub fn evaluate(
        &mut self,
        snapshot: &ObservabilityMetricSnapshot,
        now_unix: i64,
    ) -> Vec<AnomalyResult> {
        // Quiet windows carry no calls, latency, or rate denominator; do not
        // ingest zeros into rate or latency baselines.
        if snapshot.total_calls == 0 {
            self.previous_snapshot = Some(snapshot.clone());
            self.baseline_store.prune_stale(now_unix);
            return Vec::new();
        }

        let mut results = Vec::new();

        let block_rate = snapshot.block_rate;
        let error_rate = snapshot.error_rate;
        let latency = snapshot.avg_latency_ms;

        let metrics: [(AlertMetricType, f64); 3] = [
            (AlertMetricType::AnomalyBlockRate, block_rate),
            (AlertMetricType::AnomalyErrorRate, error_rate),
            (AlertMetricType::AnomalyLatency, latency),
        ];

        let mut warm_scores: Vec<(f64, String)> = Vec::new();

        for (metric_type, value) in metrics {
            if value.is_nan() || value.is_infinite() {
                tracing::warn!(
                    "Skipping anomaly evaluation for {:?}: value is {}",
                    metric_type,
                    value
                );
                continue;
            }

            let key = "global".to_string();
            // Snapshot pre-ingest baseline BEFORE updating statistics so an
            // incoming spike cannot dilute its own Z-score.
            let pre_baseline = self
                .baseline_store
                .get_baseline(metric_type, &key, now_unix);
            let z_warm = self
                .baseline_store
                .is_warm(metric_type, &key, self.config.window_minutes);
            let roc_ready = pre_baseline
                .as_ref()
                .is_some_and(|b| b.rolling_count >= self.config.window_minutes.max(1));

            let rate_of_change = self.previous_snapshot.as_ref().map(|prev| {
                if prev.total_calls == 0 {
                    return 0.0;
                }
                let (current, previous) = match metric_type {
                    AlertMetricType::AnomalyBlockRate => (block_rate, prev.block_rate),
                    AlertMetricType::AnomalyErrorRate => (error_rate, prev.error_rate),
                    AlertMetricType::AnomalyLatency => (latency, prev.avg_latency_ms),
                    _ => return 0.0,
                };
                if previous > 0.0 {
                    let raw = (current - previous) / previous;
                    if raw.is_finite() { raw } else { 0.0 }
                } else if current > 0.0 {
                    // Bounded finite jump when rising from an exact zero baseline.
                    ((current - previous) / 0.001_f64).min(1_000.0)
                } else {
                    0.0
                }
            });

            if !z_warm && !roc_ready {
                let warmup_roc_spike = rate_of_change.is_some_and(|roc| {
                    roc.is_finite() && roc.abs() > self.config.rate_change_factor
                });
                let warmup_rate_jump = matches!(
                    metric_type,
                    AlertMetricType::AnomalyBlockRate | AlertMetricType::AnomalyErrorRate
                ) && pre_baseline
                    .as_ref()
                    .is_some_and(|b| (value - b.rolling_mean).abs() >= 0.5);
                if !warmup_roc_spike && !warmup_rate_jump {
                    self.baseline_store
                        .ingest(metric_type, key, value, now_unix);
                }
                continue;
            }

            let Some(baseline) = pre_baseline else {
                self.baseline_store
                    .ingest(metric_type, key, value, now_unix);
                continue;
            };

            let compute_z = |current: f64, mean: f64, stddev: f64| -> f64 {
                if !z_warm {
                    return 0.0;
                }
                if stddev > f64::EPSILON {
                    let z = (current - mean) / stddev;
                    if z.is_finite() { z } else { 0.0 }
                } else if (current - mean).abs() > 1e-9 {
                    let floor = (mean.abs() * 0.05).max(0.01);
                    let z = (current - mean) / floor;
                    if z.is_finite() { z } else { 0.0 }
                } else {
                    0.0
                }
            };

            let z_score = compute_z(value, baseline.rolling_mean, baseline.rolling_stddev);
            let seasonal_z_score =
                if z_warm && baseline.hourly_count >= 2 * self.config.window_minutes {
                    compute_z(value, baseline.hourly_mean, baseline.hourly_stddev)
                } else {
                    0.0
                };

            let mut reasons = Vec::new();

            if z_warm && z_score.abs() > self.config.z_score_threshold {
                reasons.push(format!(
                    "Z-score {:.2} exceeds threshold {:.2}",
                    z_score, self.config.z_score_threshold
                ));
            }

            if z_warm && seasonal_z_score.abs() > self.config.z_score_threshold {
                reasons.push(format!(
                    "Seasonal Z-score {:.2} exceeds threshold {:.2}",
                    seasonal_z_score, self.config.z_score_threshold
                ));
            }

            if let Some(roc) = rate_of_change
                && roc.is_finite()
                && roc.abs() > self.config.rate_change_factor
            {
                reasons.push(format!(
                    "Rate of change {:.2} exceeds factor {:.2}",
                    roc, self.config.rate_change_factor
                ));
            }

            let composite_component = if z_warm {
                z_score.abs().max(seasonal_z_score.abs())
            } else {
                0.0
            };
            if z_warm && composite_component.is_finite() {
                warm_scores.push((
                    composite_component,
                    format!("{metric_type:?}={composite_component:.2}"),
                ));
            }

            // Only update the long-lived baseline with normal observations (never
            // anomalous ones, including during warm-up) so spikes cannot poison it.
            if reasons.is_empty() {
                self.baseline_store
                    .ingest(metric_type, key, value, now_unix);
            }

            if !reasons.is_empty() {
                results.push(AnomalyResult {
                    metric_type,
                    current_value: value,
                    rolling_mean: baseline.rolling_mean,
                    rolling_stddev: baseline.rolling_stddev,
                    z_score,
                    hourly_mean: baseline.hourly_mean,
                    hourly_stddev: baseline.hourly_stddev,
                    seasonal_z_score,
                    rate_of_change,
                    reasons,
                    triggered_at: now_unix,
                });
            }
        }

        if !warm_scores.is_empty() && !results.is_empty() {
            let sum_sq: f64 = warm_scores.iter().map(|(s, _)| s * s).sum();
            let rms = (sum_sq / warm_scores.len() as f64).sqrt();
            let max_score = warm_scores.iter().map(|(s, _)| *s).fold(0.0_f64, f64::max);
            let combined = rms.max(max_score);
            if combined.is_finite() && combined > self.config.z_score_threshold {
                let components: Vec<&str> = warm_scores.iter().map(|(_, s)| s.as_str()).collect();
                results.push(AnomalyResult {
                    metric_type: AlertMetricType::AnomalyScore,
                    current_value: combined,
                    rolling_mean: 0.0,
                    rolling_stddev: 1.0,
                    z_score: combined,
                    hourly_mean: 0.0,
                    hourly_stddev: 1.0,
                    seasonal_z_score: combined,
                    rate_of_change: None,
                    reasons: vec![format!(
                        "Composite anomaly score {:.2} exceeds threshold {:.2} ({})",
                        combined,
                        self.config.z_score_threshold,
                        components.join(", ")
                    )],
                    triggered_at: now_unix,
                });
            }
        }

        self.previous_snapshot = Some(snapshot.clone());
        self.baseline_store.prune_stale(now_unix);
        results
    }
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn now_unix() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64
    }

    fn make_snapshot(
        total_calls: u64,
        total_denied: u64,
        total_errors: u64,
    ) -> ObservabilityMetricSnapshot {
        let block_rate = if total_calls > 0 {
            total_denied as f64 / total_calls as f64
        } else {
            0.0
        };
        let error_rate = if total_calls > 0 {
            total_errors as f64 / total_calls as f64
        } else {
            0.0
        };
        ObservabilityMetricSnapshot {
            window_start: 0,
            window_end: 60,
            total_calls,
            total_allowed: total_calls.saturating_sub(total_denied),
            total_denied,
            total_ask: 0,
            total_errors,
            block_rate,
            ask_rate: 0.0,
            allow_rate: 1.0 - block_rate,
            error_rate,
            avg_latency_ms: 50.0,
            by_provider: vec![],
        }
    }

    fn latency_snapshot(total_calls: u64, avg_latency_ms: f64) -> ObservabilityMetricSnapshot {
        ObservabilityMetricSnapshot {
            avg_latency_ms,
            ..make_snapshot(total_calls, 0, 0)
        }
    }

    fn latency_anomaly(results: &[AnomalyResult]) -> bool {
        results
            .iter()
            .any(|r| matches!(r.metric_type, AlertMetricType::AnomalyLatency))
    }

    /// I061: the latency anomaly follows decision latency: a latency jump at
    /// steady volume fires it, a volume jump at steady latency does not.
    #[test]
    fn latency_anomaly_follows_decision_latency_not_call_volume() {
        let config = || AnomalyConfig {
            z_score_threshold: 3.0,
            window_minutes: 5,
            rate_change_factor: 10.0,
        };
        let now = now_unix();
        let mut detector = AnomalyDetector::new(config());
        for latency in [
            48.0, 52.0, 50.0, 49.0, 51.0, 50.0, 48.0, 52.0, 50.0, 51.0, 49.0, 50.0,
        ] {
            detector.evaluate(&latency_snapshot(100, latency), now);
        }
        assert!(latency_anomaly(
            &detector.evaluate(&latency_snapshot(100, 900.0), now)
        ));

        let mut detector = AnomalyDetector::new(config());
        for latency in [
            48.0, 52.0, 50.0, 49.0, 51.0, 50.0, 48.0, 52.0, 50.0, 51.0, 49.0, 50.0,
        ] {
            detector.evaluate(&latency_snapshot(100, latency), now);
        }
        assert!(!latency_anomaly(
            &detector.evaluate(&latency_snapshot(5000, 50.0), now)
        ));
    }

    /// A quiet window before a normal one is no latency jump from zero.
    #[test]
    fn latency_after_a_quiet_window_is_not_a_jump_from_zero() {
        let config = AnomalyConfig {
            z_score_threshold: 100.0,
            window_minutes: 5,
            rate_change_factor: 1.0,
        };
        let now = now_unix();
        let mut detector = AnomalyDetector::new(config);
        for latency in [
            48.0, 52.0, 50.0, 49.0, 51.0, 50.0, 48.0, 52.0, 50.0, 51.0, 49.0, 50.0,
        ] {
            detector.evaluate(&latency_snapshot(100, latency), now);
        }
        detector.evaluate(&latency_snapshot(0, 0.0), now);
        assert!(!latency_anomaly(
            &detector.evaluate(&latency_snapshot(100, 50.0), now)
        ));
    }

    /// Windows with no calls have no latency: they neither warm the latency
    /// baseline nor pull it toward zero.
    #[test]
    fn quiet_windows_feed_no_latency() {
        let config = AnomalyConfig {
            z_score_threshold: 3.0,
            window_minutes: 5,
            rate_change_factor: 10.0,
        };
        let now = now_unix();
        let mut detector = AnomalyDetector::new(config);
        for _ in 0..20 {
            assert!(!latency_anomaly(
                &detector.evaluate(&latency_snapshot(0, 0.0), now)
            ));
        }
        assert!(
            !latency_anomaly(&detector.evaluate(&latency_snapshot(100, 900.0), now)),
            "no latency baseline yet: cold, not an anomaly"
        );
    }

    // ── Welford tests ────────────────────────────────────────────────────

    #[test]
    fn test_welford_convergence() {
        let mut stats = WelfordRunningStats::new();
        let values = [1.0, 2.0, 3.0, 4.0, 5.0];
        for v in &values {
            stats.update(*v);
        }
        assert!((stats.mean() - 3.0).abs() < 0.001);
        assert!((stats.variance() - 2.0).abs() < 0.001);
        assert!((stats.stddev() - std::f64::consts::SQRT_2).abs() < 0.001);
    }

    #[test]
    fn test_welford_single_value() {
        let mut stats = WelfordRunningStats::new();
        stats.update(42.0);
        assert!((stats.mean() - 42.0).abs() < 0.001);
        assert_eq!(stats.variance(), 0.0);
        assert_eq!(stats.stddev(), 0.0);
    }

    #[test]
    fn test_welford_empty() {
        let stats = WelfordRunningStats::new();
        assert_eq!(stats.mean(), 0.0);
        assert_eq!(stats.variance(), 0.0);
        assert_eq!(stats.stddev(), 0.0);
    }

    #[test]
    fn test_welford_constant_values() {
        let mut stats = WelfordRunningStats::new();
        for _ in 0..100 {
            stats.update(7.0);
        }
        assert!((stats.mean() - 7.0).abs() < 0.001);
        assert_eq!(stats.variance(), 0.0);
        assert_eq!(stats.stddev(), 0.0);
    }

    // ── BaselineStore tests ──────────────────────────────────────────────

    #[test]
    fn test_baseline_store_ingest_and_query() {
        let mut store = BaselineStore::new(100, 86400);
        let now = now_unix();

        for i in 0..10 {
            store.ingest(
                AlertMetricType::AnomalyBlockRate,
                "test".into(),
                i as f64,
                now,
            );
        }

        let baseline = store
            .get_baseline(AlertMetricType::AnomalyBlockRate, "test", now)
            .unwrap();
        assert!((baseline.rolling_mean - 4.5).abs() < 0.001);
        assert!(baseline.rolling_count == 10);
    }

    #[test]
    fn test_baseline_store_ttl() {
        let mut store = BaselineStore::new(100, 0);
        let now = now_unix();

        store.ingest(AlertMetricType::AnomalyBlockRate, "test".into(), 1.0, now);
        assert!(
            store
                .get_baseline(AlertMetricType::AnomalyBlockRate, "test", now)
                .is_some()
        );

        store.prune_stale(now + 10);
        assert!(
            store
                .get_baseline(AlertMetricType::AnomalyBlockRate, "test", now)
                .is_none()
        );
    }

    #[test]
    fn test_baseline_store_hourly_buckets() {
        let mut store = BaselineStore::new(100, 86400);

        let morning_ts = 3600;
        let evening_ts = 72000;

        store.ingest(
            AlertMetricType::AnomalyBlockRate,
            "h".into(),
            0.1,
            morning_ts,
        );
        store.ingest(
            AlertMetricType::AnomalyBlockRate,
            "h".into(),
            0.2,
            morning_ts,
        );
        store.ingest(
            AlertMetricType::AnomalyErrorRate,
            "h".into(),
            0.3,
            evening_ts,
        );

        let morning = store
            .get_baseline(AlertMetricType::AnomalyBlockRate, "h", morning_ts)
            .unwrap();
        let evening = store
            .get_baseline(AlertMetricType::AnomalyErrorRate, "h", evening_ts)
            .unwrap();

        assert_eq!(morning.hourly_count, 2);
        assert_eq!(evening.hourly_count, 1);
    }

    #[test]
    fn test_baseline_store_nan_inf_skipped() {
        let mut store = BaselineStore::new(100, 86400);
        let now = now_unix();

        store.ingest(AlertMetricType::AnomalyBlockRate, "n".into(), f64::NAN, now);
        store.ingest(
            AlertMetricType::AnomalyBlockRate,
            "n".into(),
            f64::INFINITY,
            now,
        );
        store.ingest(AlertMetricType::AnomalyBlockRate, "n".into(), 1.0, now);

        assert!(
            store
                .get_baseline(AlertMetricType::AnomalyBlockRate, "n", now)
                .is_some()
        );
        let baseline = store
            .get_baseline(AlertMetricType::AnomalyBlockRate, "n", now)
            .unwrap();
        assert_eq!(baseline.rolling_count, 1);
    }

    #[test]
    fn test_is_warm() {
        let mut store = BaselineStore::new(100, 86400);
        let now = now_unix();

        assert!(!store.is_warm(AlertMetricType::AnomalyBlockRate, "w", 5));

        for i in 0..10 {
            store.ingest(AlertMetricType::AnomalyBlockRate, "w".into(), i as f64, now);
        }

        assert!(store.is_warm(AlertMetricType::AnomalyBlockRate, "w", 5));
        assert!(!store.is_warm(AlertMetricType::AnomalyBlockRate, "w", 10));
    }

    // ── AnomalyDetector tests ────────────────────────────────────────────

    #[test]
    fn test_anomaly_detector_z_score() {
        let config = AnomalyConfig {
            z_score_threshold: 3.0,
            window_minutes: 5,
            rate_change_factor: 10.0,
        };
        let mut detector = AnomalyDetector::new(config);
        let now = now_unix();

        for _ in 0..20 {
            let snap = make_snapshot(100, 10, 2);
            let results = detector.evaluate(&snap, now);
            assert!(results.is_empty());
        }

        let snap = make_snapshot(100, 80, 2);
        let results = detector.evaluate(&snap, now);
        assert!(
            !results.is_empty(),
            "should detect anomaly on high block rate"
        );
        let anomaly = results
            .iter()
            .find(|r| matches!(r.metric_type, AlertMetricType::AnomalyBlockRate));
        assert!(anomaly.is_some());
        assert!(anomaly.unwrap().z_score > 0.0);
    }

    #[test]
    fn test_anomaly_detector_rate_of_change() {
        let config = AnomalyConfig {
            z_score_threshold: 10.0,
            window_minutes: 1,
            rate_change_factor: 1.0,
        };
        let mut detector = AnomalyDetector::new(config);
        let now = now_unix();

        let snap1 = make_snapshot(100, 10, 2);
        let results1 = detector.evaluate(&snap1, now);
        assert!(results1.is_empty());

        let snap2 = make_snapshot(200, 80, 2);
        let results2 = detector.evaluate(&snap2, now);
        assert!(
            !results2.is_empty(),
            "should detect anomaly by rate of change"
        );
    }

    #[test]
    fn test_anomaly_detector_cold_start() {
        let config = AnomalyConfig {
            z_score_threshold: 3.0,
            window_minutes: 100,
            rate_change_factor: 10.0,
        };
        let mut detector = AnomalyDetector::new(config);
        let now = now_unix();

        let snap = make_snapshot(100, 80, 50);
        let results = detector.evaluate(&snap, now);
        assert!(results.is_empty(), "cold start should return empty");
    }

    #[test]
    fn test_anomaly_detector_zero_stddev() {
        let config = AnomalyConfig {
            z_score_threshold: 3.0,
            window_minutes: 5,
            rate_change_factor: 10.0,
        };
        let mut detector = AnomalyDetector::new(config);
        let now = now_unix();

        for _ in 0..15 {
            let snap = make_snapshot(100, 30, 5);
            let results = detector.evaluate(&snap, now);
            assert!(results.is_empty() || results.iter().all(|r| r.z_score == 0.0));
        }
    }

    #[test]
    fn test_anomaly_detector_rate_of_change_zero_to_positive() {
        let config = AnomalyConfig {
            z_score_threshold: 100.0,
            window_minutes: 1,
            rate_change_factor: 1.0,
        };
        let mut detector = AnomalyDetector::new(config);
        let now = now_unix();

        // First snapshot: block_rate=0.0, previous_snapshot=None → no rate_of_change
        let snap0 = make_snapshot(100, 0, 0);
        let results0 = detector.evaluate(&snap0, now);
        assert!(results0.is_empty(), "first call should not fire");

        // Second snapshot: block_rate jumps from 0.0 to 0.5
        let snap1 = make_snapshot(100, 50, 0);
        let results1 = detector.evaluate(&snap1, now);
        assert!(
            !results1.is_empty(),
            "zero->positive rate of change should fire"
        );
        let anomaly = results1
            .iter()
            .find(|r| matches!(r.metric_type, AlertMetricType::AnomalyBlockRate));
        assert!(anomaly.is_some(), "should detect BlockRate anomaly");
        let roc = anomaly.unwrap().rate_of_change.unwrap();
        assert!(
            roc.is_finite() && roc > 1.0,
            "rate_of_change must be finite and above threshold when previous=0 and current>0, got {roc}"
        );
    }

    #[test]
    fn test_anomaly_detector_rate_of_change_zero_to_zero() {
        let config = AnomalyConfig {
            z_score_threshold: 100.0,
            window_minutes: 1,
            rate_change_factor: 1.0,
        };
        let mut detector = AnomalyDetector::new(config);
        let now = now_unix();

        // First snapshot: block_rate=0.0
        let snap0 = make_snapshot(100, 0, 0);
        let results0 = detector.evaluate(&snap0, now);
        assert!(results0.is_empty());

        // Second snapshot: block_rate still 0.0
        let snap1 = make_snapshot(100, 0, 0);
        let results1 = detector.evaluate(&snap1, now);
        assert!(
            results1.is_empty(),
            "zero->zero rate of change should NOT fire"
        );
    }

    #[test]
    fn test_anomaly_detector_mixed_metrics() {
        let config = AnomalyConfig {
            z_score_threshold: 3.0,
            window_minutes: 5,
            rate_change_factor: 10.0,
        };
        let mut detector = AnomalyDetector::new(config);
        let now = now_unix();

        for _ in 0..15 {
            let snap = make_snapshot(200, 20, 5);
            detector.evaluate(&snap, now);
        }

        let snap = make_snapshot(200, 5, 80);
        let results = detector.evaluate(&snap, now);
        assert!(!results.is_empty());
        let has_error = results
            .iter()
            .any(|r| matches!(r.metric_type, AlertMetricType::AnomalyErrorRate));
        assert!(has_error, "should detect error rate anomaly");
    }

    #[test]
    fn warmup_rejects_alternating_block_rate_poisoning() {
        let config = AnomalyConfig {
            z_score_threshold: 3.0,
            window_minutes: 5,
            rate_change_factor: 10.0,
        };
        let mut detector = AnomalyDetector::new(config);
        let now = now_unix();

        // Alternate 0% and 100% block rates throughout warm-up.
        for i in 0..20 {
            let denied = if i % 2 == 0 { 0 } else { 100 };
            detector.evaluate(&make_snapshot(100, denied, 0), now + i);
        }

        let baseline = detector
            .baseline_store()
            .get_baseline(AlertMetricType::AnomalyBlockRate, "global", now)
            .expect("baseline warmed by clean samples");
        assert!(
            baseline.rolling_stddev < 0.05,
            "poisoning spikes must not inflate warm-up stddev: {}",
            baseline.rolling_stddev
        );

        let results = detector.evaluate(&make_snapshot(100, 100, 0), now + 21);
        assert!(
            results
                .iter()
                .any(|r| r.metric_type == AlertMetricType::AnomalyBlockRate),
            "block storm must still fire after warm-up poisoning attempt"
        );
    }
}
