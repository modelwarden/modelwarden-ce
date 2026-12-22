use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

use crate::config::uptime::UptimeMonitoringConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UptimeStatus {
    Up,
    Degraded,
    Down,
}

impl std::fmt::Display for UptimeStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UptimeStatus::Up => write!(f, "up"),
            UptimeStatus::Degraded => write!(f, "degraded"),
            UptimeStatus::Down => write!(f, "down"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UptimeCheckResult {
    pub timestamp: i64,
    pub status: UptimeStatus,
    pub status_code: Option<u16>,
    pub error: Option<String>,
    pub latency_ms: u64,
    pub endpoint_name: String,
}

impl UptimeCheckResult {
    pub fn is_healthy(&self) -> bool {
        self.status == UptimeStatus::Up
    }

    pub fn is_degraded(&self) -> bool {
        self.status == UptimeStatus::Degraded
    }

    pub fn is_down(&self) -> bool {
        self.status == UptimeStatus::Down
    }
}

pub struct UptimeStore {
    results: VecDeque<UptimeCheckResult>,
    max_results: usize,
    /// Per-endpoint uptime percentage over the configured window (0.0–1.0)
    endpoint_uptime: std::collections::HashMap<String, f64>,
    /// Window in seconds for computing uptime percentage
    percentage_window_secs: u64,
    /// Last known status per endpoint
    last_status: std::collections::HashMap<String, UptimeStatus>,
    /// Timestamp of the most recent status transition per endpoint
    last_transition: std::collections::HashMap<String, i64>,
}

impl UptimeStore {
    pub fn new() -> Self {
        Self {
            results: VecDeque::new(),
            max_results: 10_000,
            endpoint_uptime: std::collections::HashMap::new(),
            percentage_window_secs: 3600,
            last_status: std::collections::HashMap::new(),
            last_transition: std::collections::HashMap::new(),
        }
    }

    pub fn with_capacity(max_results: usize) -> Self {
        Self {
            results: VecDeque::with_capacity(max_results.min(10_000)),
            max_results: max_results.min(10_000),
            endpoint_uptime: std::collections::HashMap::new(),
            percentage_window_secs: 3600,
            last_status: std::collections::HashMap::new(),
            last_transition: std::collections::HashMap::new(),
        }
    }

    pub fn record_check(&mut self, result: UptimeCheckResult) {
        if let Some(last) = self.last_status.get(&result.endpoint_name)
            && *last != result.status
        {
            self.last_transition
                .insert(result.endpoint_name.clone(), result.timestamp);
        }
        self.last_status
            .insert(result.endpoint_name.clone(), result.status);

        self.results.push_back(result);
        self.prune();
        self.recompute_uptime();
    }

    pub fn get_history(&self) -> Vec<&UptimeCheckResult> {
        self.results.iter().collect()
    }

    pub fn get_history_for_endpoint(&self, endpoint_name: &str) -> Vec<&UptimeCheckResult> {
        self.results
            .iter()
            .filter(|r| r.endpoint_name == endpoint_name)
            .collect()
    }

    pub fn get_recent_history(&self, limit: usize) -> Vec<&UptimeCheckResult> {
        self.results.iter().rev().take(limit).rev().collect()
    }

    pub fn uptime_percentage(&self, endpoint_name: &str) -> f64 {
        self.endpoint_uptime
            .get(endpoint_name)
            .copied()
            .unwrap_or(1.0)
    }

    /// Additive optional variant distinguishing never-checked endpoints (`None`)
    /// from genuinely 100%-up endpoints (`Some(1.0)`) (R52-B3).
    pub fn uptime_percentage_opt(&self, endpoint_name: &str) -> Option<f64> {
        self.endpoint_uptime.get(endpoint_name).copied()
    }

    pub fn last_status_for(&self, endpoint_name: &str) -> Option<UptimeStatus> {
        self.last_status.get(endpoint_name).copied()
    }

    pub fn last_transition_at(&self, endpoint_name: &str) -> Option<i64> {
        self.last_transition.get(endpoint_name).copied()
    }

    pub fn endpoint_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.last_status.keys().cloned().collect();
        names.sort();
        names
    }

    pub fn len(&self) -> usize {
        self.results.len()
    }

    pub fn is_empty(&self) -> bool {
        self.results.is_empty()
    }

    pub fn retain_endpoints(&mut self, configured: &[crate::config::uptime::UptimeEndpoint]) {
        let active: std::collections::HashSet<&str> =
            configured.iter().map(|ep| ep.name.as_str()).collect();
        self.results
            .retain(|result| active.contains(result.endpoint_name.as_str()));
        self.last_status
            .retain(|name, _| active.contains(name.as_str()));
        self.last_transition
            .retain(|name, _| active.contains(name.as_str()));
        self.endpoint_uptime
            .retain(|name, _| active.contains(name.as_str()));
        self.recompute_uptime();
    }

    pub fn export_checkpoint(&self) -> UptimeCheckpoint {
        UptimeCheckpoint {
            results: self.results.iter().cloned().collect(),
            endpoint_uptime: self.endpoint_uptime.clone(),
            last_status: self.last_status.clone(),
            last_transition: self.last_transition.clone(),
        }
    }

    pub fn restore_checkpoint(&mut self, checkpoint: UptimeCheckpoint) {
        self.results = checkpoint.results.into_iter().collect();
        self.prune();
        // R52-B4: Scope restored status maps to endpoints retained in bounded history.
        let retained: std::collections::HashSet<String> = self
            .results
            .iter()
            .map(|r| r.endpoint_name.clone())
            .collect();
        self.last_status = checkpoint
            .last_status
            .into_iter()
            .filter(|(name, _)| retained.contains(name))
            .collect();
        self.last_transition = checkpoint
            .last_transition
            .into_iter()
            .filter(|(name, _)| retained.contains(name))
            .collect();
        self.endpoint_uptime = checkpoint
            .endpoint_uptime
            .into_iter()
            .filter(|(name, _)| retained.contains(name))
            .collect();
        self.recompute_uptime();
    }

    /// Scoped checkpoint restore filtering history and state maps to currently
    /// configured endpoints (R52-B4).
    pub fn restore_checkpoint_for_endpoints(
        &mut self,
        checkpoint: UptimeCheckpoint,
        configured: &[crate::config::uptime::UptimeEndpoint],
    ) {
        self.restore_checkpoint(checkpoint);
        self.retain_endpoints(configured);
    }

    fn prune(&mut self) {
        while self.results.len() > self.max_results {
            self.results.pop_front();
        }
    }

    fn recompute_uptime(&mut self) {
        let wall_now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let now = self
            .results
            .back()
            .map(|r| r.timestamp.max(wall_now))
            .unwrap_or(wall_now);

        let cutoff = now.saturating_sub(self.percentage_window_secs as i64);

        let mut per_endpoint: std::collections::HashMap<&str, (usize, usize)> =
            std::collections::HashMap::new();

        for result in &self.results {
            if result.timestamp < cutoff {
                continue;
            }
            let entry = per_endpoint.entry(&result.endpoint_name).or_insert((0, 0));
            entry.1 += 1;
            if result.is_healthy() {
                entry.0 += 1;
            }
        }

        self.endpoint_uptime.clear();
        for (name, (up, total)) in per_endpoint {
            let pct = if total == 0 {
                1.0
            } else {
                up as f64 / total as f64
            };
            self.endpoint_uptime.insert(name.to_string(), pct);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UptimeCheckpoint {
    pub results: Vec<UptimeCheckResult>,
    pub endpoint_uptime: std::collections::HashMap<String, f64>,
    pub last_status: std::collections::HashMap<String, UptimeStatus>,
    pub last_transition: std::collections::HashMap<String, i64>,
}

impl Default for UptimeStore {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UptimeEndpointState {
    pub name: String,
    pub url: String,
    pub method: String,
    pub interval_seconds: u64,
    pub last_status: String,
    pub last_status_code: Option<u16>,
    pub last_error: Option<String>,
    pub last_latency_ms: Option<u64>,
    pub last_check_at: Option<i64>,
    /// `None` until a check falls inside the rolling window: a never-checked
    /// endpoint has no uptime percentage rather than 100%.
    pub uptime_percentage: Option<f64>,
    pub last_transition_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UptimeOverview {
    pub enabled: bool,
    pub configured_endpoints: usize,
    pub monitored_endpoints: usize,
    pub healthy_endpoints: usize,
    pub degraded_endpoints: usize,
    pub down_endpoints: usize,
    /// Configured endpoints with no check yet, so that `configured_endpoints`
    /// equals healthy + degraded + down + pending.
    pub pending_endpoints: usize,
    pub endpoints: Vec<UptimeEndpointState>,
}

impl UptimeStore {
    pub fn overview(&self, config: &UptimeMonitoringConfig) -> UptimeOverview {
        let enabled = config.enabled && !config.endpoints.is_empty();
        let configured = config.endpoints.len();
        let monitored = self.endpoint_names().len();

        let mut healthy = 0usize;
        let mut degraded = 0usize;
        let mut down = 0usize;
        let mut pending = 0usize;

        let endpoints: Vec<UptimeEndpointState> = config
            .endpoints
            .iter()
            .map(|ep| {
                let last = self
                    .results
                    .iter()
                    .rev()
                    .find(|r| r.endpoint_name == ep.name);

                let status_str = match last.map(|r| r.status) {
                    Some(UptimeStatus::Up) => {
                        healthy += 1;
                        "up"
                    }
                    Some(UptimeStatus::Degraded) => {
                        degraded += 1;
                        "degraded"
                    }
                    Some(UptimeStatus::Down) => {
                        down += 1;
                        "down"
                    }
                    None => {
                        pending += 1;
                        "unknown"
                    }
                };

                UptimeEndpointState {
                    name: ep.name.clone(),
                    url: crate::config::uptime::sanitize_uptime_url_for_display(&ep.url),
                    method: ep.method.clone(),
                    interval_seconds: ep.interval_seconds,
                    last_status: status_str.to_string(),
                    last_status_code: last.and_then(|r| r.status_code),
                    last_error: last.and_then(|r| r.error.clone()),
                    last_latency_ms: last.map(|r| r.latency_ms),
                    last_check_at: last.map(|r| r.timestamp),
                    uptime_percentage: self.endpoint_uptime.get(&ep.name).copied(),
                    last_transition_at: self.last_transition_at(&ep.name),
                }
            })
            .collect();

        UptimeOverview {
            enabled,
            configured_endpoints: configured,
            monitored_endpoints: monitored,
            healthy_endpoints: healthy,
            degraded_endpoints: degraded,
            down_endpoints: down,
            pending_endpoints: pending,
            endpoints,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    fn make_result(
        status: UptimeStatus,
        endpoint: &str,
        code: Option<u16>,
        latency: u64,
        ts: i64,
    ) -> UptimeCheckResult {
        UptimeCheckResult {
            timestamp: ts,
            status,
            status_code: code,
            error: None,
            latency_ms: latency,
            endpoint_name: endpoint.to_string(),
        }
    }

    fn uptime_endpoint(name: &str) -> crate::config::uptime::UptimeEndpoint {
        crate::config::uptime::UptimeEndpoint {
            name: name.to_string(),
            url: format!("https://{name}.example.test/health"),
            method: "GET".to_string(),
            expected_status_min: 200,
            expected_status_max: 299,
            timeout_secs: 10,
            interval_seconds: 60,
        }
    }

    #[test]
    fn new_store_is_empty() {
        let store = UptimeStore::new();
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
    }

    #[test]
    fn record_and_retrieve_check() {
        let mut store = UptimeStore::new();
        let result = make_result(UptimeStatus::Up, "api-1", Some(200), 15, now());
        store.record_check(result.clone());

        assert_eq!(store.len(), 1);
        let history = store.get_history();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].endpoint_name, "api-1");
        assert_eq!(history[0].status, UptimeStatus::Up);
    }

    #[test]
    fn uptime_percentage_all_up() {
        let mut store = UptimeStore::new();
        let t = now();

        for i in 0..10 {
            store.record_check(make_result(
                UptimeStatus::Up,
                "api-1",
                Some(200),
                10,
                t - (9 - i) * 60,
            ));
        }

        assert_eq!(store.uptime_percentage("api-1"), 1.0);
    }

    #[test]
    fn uptime_percentage_partial() {
        let mut store = UptimeStore::new();
        let t = now();

        store.record_check(make_result(
            UptimeStatus::Up,
            "api-1",
            Some(200),
            10,
            t - 300,
        ));
        store.record_check(make_result(
            UptimeStatus::Up,
            "api-1",
            Some(200),
            10,
            t - 200,
        ));
        store.record_check(make_result(UptimeStatus::Down, "api-1", None, 0, t - 100));
        store.record_check(make_result(
            UptimeStatus::Up,
            "api-1",
            Some(200),
            10,
            t - 50,
        ));

        assert_eq!(store.uptime_percentage("api-1"), 0.75);
    }

    #[test]
    fn uptime_percentage_no_data_returns_1() {
        let store = UptimeStore::new();
        assert_eq!(store.uptime_percentage("unknown"), 1.0);
    }

    #[test]
    fn bounded_retention() {
        let mut store = UptimeStore::with_capacity(5);
        let t = now();

        for i in 0..10 {
            store.record_check(make_result(UptimeStatus::Up, "api-1", Some(200), 10, t + i));
        }

        assert_eq!(store.len(), 5);
    }

    #[test]
    fn degraded_classification() {
        let mut store = UptimeStore::new();
        let t = now();

        let result = UptimeCheckResult {
            timestamp: t,
            status: UptimeStatus::Degraded,
            status_code: Some(503),
            error: Some("slow response".to_string()),
            latency_ms: 5000,
            endpoint_name: "api-1".to_string(),
        };
        store.record_check(result);

        assert_eq!(store.last_status_for("api-1"), Some(UptimeStatus::Degraded));
        assert!(store.uptime_percentage("api-1") < 1.0);
    }

    #[test]
    fn transitions_tracked() {
        let mut store = UptimeStore::new();
        let t = now();

        store.record_check(make_result(UptimeStatus::Up, "api-1", Some(200), 10, t));
        assert_eq!(store.last_transition_at("api-1"), None);

        store.record_check(make_result(UptimeStatus::Down, "api-1", None, 0, t + 60));
        assert_eq!(store.last_transition_at("api-1"), Some(t + 60));

        store.record_check(make_result(
            UptimeStatus::Up,
            "api-1",
            Some(200),
            10,
            t + 120,
        ));
        assert_eq!(store.last_transition_at("api-1"), Some(t + 120));
    }

    #[test]
    fn overview_sums_endpoints() {
        let mut store = UptimeStore::new();
        let t = now();

        let config = UptimeMonitoringConfig {
            enabled: true,
            endpoints: vec![
                crate::config::uptime::UptimeEndpoint {
                    name: "api-1".to_string(),
                    url: "https://api-1.example.test/health".to_string(),
                    method: "GET".to_string(),
                    expected_status_min: 200,
                    expected_status_max: 299,
                    timeout_secs: 10,
                    interval_seconds: 60,
                },
                crate::config::uptime::UptimeEndpoint {
                    name: "api-2".to_string(),
                    url: "https://api-2.example.test/health".to_string(),
                    method: "GET".to_string(),
                    expected_status_min: 200,
                    expected_status_max: 299,
                    timeout_secs: 10,
                    interval_seconds: 60,
                },
            ],
        };

        store.record_check(make_result(UptimeStatus::Up, "api-1", Some(200), 10, t));
        store.record_check(make_result(UptimeStatus::Down, "api-2", Some(500), 100, t));

        let overview = store.overview(&config);
        assert!(overview.enabled);
        assert_eq!(overview.configured_endpoints, 2);
        assert_eq!(overview.monitored_endpoints, 2);
        assert_eq!(overview.healthy_endpoints, 1);
        assert_eq!(overview.degraded_endpoints, 0);
        assert_eq!(overview.down_endpoints, 1);
        assert_eq!(overview.pending_endpoints, 0);
        assert_eq!(
            overview.healthy_endpoints
                + overview.degraded_endpoints
                + overview.down_endpoints
                + overview.pending_endpoints,
            overview.configured_endpoints
        );
        assert_eq!(overview.endpoints.len(), 2);
    }

    #[test]
    fn overview_disabled_when_no_endpoints_configured() {
        let store = UptimeStore::new();
        let config = UptimeMonitoringConfig::default();
        let overview = store.overview(&config);
        assert!(!overview.enabled);
    }

    #[test]
    fn endpoint_names_sorted() {
        let mut store = UptimeStore::new();
        let t = now();

        store.record_check(make_result(UptimeStatus::Up, "z-api", Some(200), 10, t));
        store.record_check(make_result(UptimeStatus::Up, "a-api", Some(200), 10, t));
        store.record_check(make_result(UptimeStatus::Up, "m-api", Some(200), 10, t));

        let names = store.endpoint_names();
        assert_eq!(names, vec!["a-api", "m-api", "z-api"]);
    }

    #[test]
    fn overview_reports_pending_and_no_percentage_for_a_never_checked_endpoint() {
        let store = UptimeStore::new();
        let config = UptimeMonitoringConfig {
            enabled: true,
            endpoints: vec![uptime_endpoint("api-1")],
        };

        let overview = store.overview(&config);
        assert_eq!(overview.configured_endpoints, 1);
        assert_eq!(overview.healthy_endpoints, 0);
        assert_eq!(overview.pending_endpoints, 1);
        assert_eq!(overview.endpoints[0].uptime_percentage, None);
    }

    #[test]
    fn overview_counts_reconcile_with_configured_endpoints() {
        let mut store = UptimeStore::new();
        let t = now();
        let config = UptimeMonitoringConfig {
            enabled: true,
            endpoints: vec![uptime_endpoint("api-1"), uptime_endpoint("api-2")],
        };
        store.record_check(make_result(UptimeStatus::Up, "api-1", Some(200), 10, t));

        let overview = store.overview(&config);
        assert_eq!(
            overview.healthy_endpoints
                + overview.degraded_endpoints
                + overview.down_endpoints
                + overview.pending_endpoints,
            overview.configured_endpoints
        );
        assert!(
            overview
                .endpoints
                .iter()
                .any(|ep| ep.name == "api-1" && ep.uptime_percentage.is_some())
        );
        assert!(
            overview
                .endpoints
                .iter()
                .any(|ep| ep.name == "api-2" && ep.uptime_percentage.is_none())
        );
    }

    #[test]
    fn overview_disabled_when_enabled_flag_is_set_but_no_endpoints() {
        let store = UptimeStore::new();
        let config = UptimeMonitoringConfig {
            enabled: true,
            endpoints: Vec::new(),
        };

        assert!(!store.overview(&config).enabled);
    }

    #[test]
    fn r52_b3_b4_b5_opt_percentage_scoped_restore_and_sanitized_overview_url() {
        let mut store = UptimeStore::new();
        assert_eq!(store.uptime_percentage_opt("missing"), None);
        assert_eq!(store.uptime_percentage("missing"), 1.0);
        let t = now();
        let config = UptimeMonitoringConfig {
            enabled: true,
            endpoints: vec![crate::config::uptime::UptimeEndpoint {
                name: "ep".into(),
                url: "https://user:pw@ep.example.test/health?token=SECRET123#frag".into(),
                method: "GET".into(),
                expected_status_min: 200,
                expected_status_max: 299,
                timeout_secs: 10,
                interval_seconds: 60,
            }],
        };
        store.record_check(make_result(UptimeStatus::Up, "ep", Some(200), 10, t));
        let ov = store.overview(&config);
        assert!(!ov.endpoints[0].url.contains("pw"));
        assert!(!ov.endpoints[0].url.contains("SECRET123"));
        assert!(!ov.endpoints[0].url.contains("frag"));

        let mut cp = store.export_checkpoint();
        cp.last_status
            .insert("stale-orphan".into(), UptimeStatus::Down);
        let mut restored = UptimeStore::new();
        restored.restore_checkpoint_for_endpoints(cp, &config.endpoints);
        assert_eq!(restored.last_status_for("stale-orphan"), None);
        assert_eq!(restored.uptime_percentage_opt("ep"), Some(1.0));
    }
}
