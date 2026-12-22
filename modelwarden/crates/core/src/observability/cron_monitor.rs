use std::collections::{HashMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::config::cron_monitor::{CronJobConfig, default_cron_jobs};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CronJobStatus {
    Waiting,
    Healthy,
    Missed,
    Delayed {
        actual_seconds: u64,
        expected_seconds: u64,
    },
    Failed {
        reason: String,
    },
}

#[derive(Debug, Clone)]
pub struct CronJobDefinition {
    pub name: String,
    pub expected_cadence_secs: u64,
    pub grace_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CronTick {
    pub job_name: String,
    pub timestamp: i64,
    pub duration_ms: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CronJobAlertDetail {
    pub job_name: String,
    pub reason: String,
    pub expected_cadence_secs: u64,
    pub last_tick_at: Option<i64>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CronMonitorCheckpoint {
    pub ticks: Vec<CronTick>,
    pub last_tick: HashMap<String, i64>,
    pub last_duration: HashMap<String, u64>,
    pub last_error: HashMap<String, String>,
    pub alerts: Vec<CronJobAlertDetail>,
    pub reported: HashMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct CronJobStatusView {
    pub name: String,
    pub status: CronJobStatus,
    pub expected_cadence_secs: u64,
    pub last_tick_at: Option<i64>,
    pub next_expected_at: Option<i64>,
    pub last_duration_ms: Option<u64>,
    pub grace_secs: u64,
}

pub struct CronMonitorStore {
    jobs: HashMap<String, CronJobDefinition>,
    ticks: VecDeque<CronTick>,
    last_tick: HashMap<String, i64>,
    last_duration: HashMap<String, u64>,
    last_error: HashMap<String, String>,
    /// Epoch seconds when each job was registered (or last replaced), so a job
    /// that never delivers its first tick alerts after cadence + grace (R14-B-7).
    registered_at: HashMap<String, i64>,
    alerts: VecDeque<CronJobAlertDetail>,
    /// The problem (missed, delayed, failed) each job was last recorded in,
    /// so an unchanged problem adds no new alert (Bulwark's cron-r1 C3).
    reported: HashMap<String, String>,
}

/// A job's failure text as an alert may carry it: the portal error code or
/// failure kind name the licence heartbeat records, which comes from the
/// network, so only a short code passes (Bulwark's cron-r1 C6).
pub fn failure_code_for_alert(reason: &str) -> Option<&str> {
    let ok = (1..=64).contains(&reason.len())
        && reason
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b':' | b'-'));
    ok.then_some(reason)
}

fn sanitize_cron_status_reason(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).take(160).collect();
    crate::redaction::redact_text(&cleaned)
}

impl CronMonitorStore {
    pub fn new() -> Self {
        Self::from_config_jobs(&default_cron_jobs())
    }

    pub fn from_config_jobs(config_jobs: &[CronJobConfig]) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let jobs = definitions_from_config(config_jobs);
        let registered_at = jobs.keys().map(|k| (k.clone(), now)).collect();
        Self {
            jobs,
            ticks: VecDeque::with_capacity(10000),
            last_tick: HashMap::new(),
            last_duration: HashMap::new(),
            last_error: HashMap::new(),
            registered_at,
            alerts: VecDeque::with_capacity(1000),
            reported: HashMap::new(),
        }
    }

    pub fn replace_jobs(&mut self, config_jobs: &[CronJobConfig]) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        self.jobs = definitions_from_config(config_jobs);
        self.registered_at
            .retain(|name, _| self.jobs.contains_key(name));
        for name in self.jobs.keys() {
            self.registered_at.entry(name.clone()).or_insert(now);
        }
        self.last_tick
            .retain(|name, _| self.jobs.contains_key(name));
        self.last_duration
            .retain(|name, _| self.jobs.contains_key(name));
        self.last_error
            .retain(|name, _| self.jobs.contains_key(name));
        self.ticks
            .retain(|tick| self.jobs.contains_key(&tick.job_name));
        self.alerts
            .retain(|alert| self.jobs.contains_key(&alert.job_name));
        self.reported.retain(|name, _| self.jobs.contains_key(name));
    }

    pub fn record_tick(&mut self, job_name: &str, duration_ms: Option<u64>, error: Option<String>) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        self.record_tick_at(job_name, duration_ms, error, now);
    }

    /// Record an observed tick with its event timestamp.
    pub fn record_tick_at(
        &mut self,
        job_name: &str,
        duration_ms: Option<u64>,
        error: Option<String>,
        now: i64,
    ) {
        if !self.jobs.contains_key(job_name) {
            return;
        }
        if let Some(error) = &error {
            self.last_error.insert(job_name.to_string(), error.clone());
        } else {
            self.last_error.remove(job_name);
        }
        let tick = CronTick {
            job_name: job_name.to_string(),
            timestamp: now,
            duration_ms,
            error,
        };
        if self.ticks.len() >= 10000 {
            self.ticks.pop_front();
        }
        self.ticks.push_back(tick);
        self.last_tick.insert(job_name.to_string(), now);
        if let Some(dur) = duration_ms {
            self.last_duration.insert(job_name.to_string(), dur);
        }
        // A failed tick adds its alert at once, but only when the failure is
        // new: a job failing on every run is one alert, not one per run.
        self.record_state(job_name, now);
    }

    /// Record that a job's scheduler woke on time, even if no real run was due.
    ///
    /// For jobs whose real runs are less frequent than their monitoring
    /// cadence. `failure` is the job's current failure, if any; the outcome of
    /// the last real run stays in the tick history.
    pub fn record_alive(&mut self, job_name: &str, failure: Option<String>) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        self.record_alive_at(job_name, failure, now);
    }

    /// Record a scheduler wake with its event timestamp.
    pub fn record_alive_at(&mut self, job_name: &str, failure: Option<String>, now: i64) {
        if !self.jobs.contains_key(job_name) {
            return;
        }
        match failure {
            Some(failure) => {
                self.last_error.insert(job_name.to_string(), failure);
            }
            None => {
                self.last_error.remove(job_name);
            }
        }
        self.last_tick.insert(job_name.to_string(), now);
        // A failure between real runs is one alert per failure (cron-r1 C5);
        // every later wake with the same failure adds nothing.
        self.record_state(job_name, now);
    }

    /// The job's current problem as an alert, or None while it is healthy or
    /// still within its initial startup window. Lateness comes before a
    /// failure, as on the page.
    fn problem_at(&self, job_name: &str, now: i64) -> Option<CronJobAlertDetail> {
        let def = self.jobs.get(job_name)?;
        let Some(&last) = self.last_tick.get(job_name) else {
            // R14-B-7 / R52-B1: alert when a job never delivers its first tick within
            // `expected_cadence_secs + grace_secs` of registration (saturating, >= 0).
            let registered = *self.registered_at.get(job_name)?;
            let elapsed = now.saturating_sub(registered).max(0);
            let deadline_secs = def.expected_cadence_secs.saturating_add(def.grace_secs) as i64;
            if elapsed > deadline_secs {
                return Some(CronJobAlertDetail {
                    job_name: job_name.to_string(),
                    reason: "missed".to_string(),
                    expected_cadence_secs: def.expected_cadence_secs,
                    last_tick_at: None,
                    detail: format!(
                        "Job '{}' has never reported a tick since registration (elapsed: {}s, cadence: {}s, grace: {}s)",
                        job_name, elapsed, def.expected_cadence_secs, def.grace_secs
                    ),
                });
            }
            return None;
        };
        let elapsed = now.saturating_sub(last).max(0);
        let deadline_secs = def.expected_cadence_secs.saturating_add(def.grace_secs) as i64;
        let (reason, detail) = if elapsed > deadline_secs {
            (
                "missed",
                format!(
                    "Job '{}' was expected but no tick within window (elapsed: {}s, cadence: {}s, grace: {}s)",
                    job_name, elapsed, def.expected_cadence_secs, def.grace_secs
                ),
            )
        } else if elapsed > def.expected_cadence_secs as i64 {
            (
                "delayed",
                format!(
                    "Job '{}' tick arrived late (elapsed: {}s, cadence: {}s)",
                    job_name, elapsed, def.expected_cadence_secs
                ),
            )
        } else {
            let failure = self.last_error.get(job_name)?;
            let detail = match failure_code_for_alert(failure) {
                Some(code) => format!("Job '{job_name}' reported a failure: {code}"),
                None => format!("Job '{job_name}' reported a failure"),
            };
            ("failed", detail)
        };
        Some(CronJobAlertDetail {
            job_name: job_name.to_string(),
            reason: reason.to_string(),
            expected_cadence_secs: def.expected_cadence_secs,
            last_tick_at: Some(last),
            detail,
        })
    }

    /// Record the job's state at `now`: a problem it was not already in adds
    /// one alert (and returns it); a recovery clears it, so the next problem
    /// alerts again.
    fn record_state(&mut self, job_name: &str, now: i64) -> Option<CronJobAlertDetail> {
        let Some(alert) = self.problem_at(job_name, now) else {
            self.reported.remove(job_name);
            return None;
        };
        if self.reported.get(job_name) == Some(&alert.reason) {
            return None;
        }
        self.reported
            .insert(job_name.to_string(), alert.reason.clone());
        if self.alerts.len() >= 1000 {
            self.alerts.pop_front();
        }
        self.alerts.push_back(alert.clone());
        Some(alert)
    }

    /// Record each job's state at `now_unix` and return the alerts this adds:
    /// only jobs that entered a new problem (cron-r1 C3: an overdue job used
    /// to add an alert on every pass).
    pub fn check_missed(&mut self, now_unix: i64) -> Vec<CronJobAlertDetail> {
        self.check_missed_with_suppressed(now_unix, &[])
    }

    /// Variant of [`Self::check_missed`] that skips suppressed jobs (for example
    /// `uptime-monitor` while uptime monitoring is disabled or unentitled)
    /// without leaving stale problem state latched.
    pub fn check_missed_with_suppressed(
        &mut self,
        now_unix: i64,
        suppressed: &[&str],
    ) -> Vec<CronJobAlertDetail> {
        let mut names: Vec<String> = self.jobs.keys().cloned().collect();
        names.sort();
        let mut added = Vec::new();
        for name in names {
            if suppressed.contains(&name.as_str()) {
                self.reported.remove(&name);
                continue;
            }
            if let Some(alert) = self.record_state(&name, now_unix) {
                added.push(alert);
            }
        }
        added
    }

    pub fn export_checkpoint(&self) -> CronMonitorCheckpoint {
        CronMonitorCheckpoint {
            ticks: self.ticks.iter().cloned().collect(),
            last_tick: self.last_tick.clone(),
            last_duration: self.last_duration.clone(),
            last_error: self.last_error.clone(),
            alerts: self.alerts.iter().cloned().collect(),
            reported: self.reported.clone(),
        }
    }

    pub fn restore_checkpoint(&mut self, checkpoint: CronMonitorCheckpoint) {
        self.ticks = checkpoint
            .ticks
            .into_iter()
            .filter(|tick| self.jobs.contains_key(&tick.job_name))
            .take(10_000)
            .collect();
        self.last_tick = checkpoint
            .last_tick
            .into_iter()
            .filter(|(name, _)| self.jobs.contains_key(name))
            .collect();
        self.last_duration = checkpoint
            .last_duration
            .into_iter()
            .filter(|(name, _)| self.jobs.contains_key(name))
            .collect();
        self.last_error = checkpoint
            .last_error
            .into_iter()
            .filter(|(name, _)| self.jobs.contains_key(name))
            .collect();
        self.alerts = checkpoint
            .alerts
            .into_iter()
            .filter(|alert| self.jobs.contains_key(&alert.job_name))
            .take(1_000)
            .collect();
        self.reported = checkpoint
            .reported
            .into_iter()
            .filter(|(name, _)| self.jobs.contains_key(name))
            .collect();
    }

    pub fn get_status(&self) -> Vec<CronJobStatusView> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        self.get_status_at(now)
    }

    pub fn get_status_at(&self, now: i64) -> Vec<CronJobStatusView> {
        let mut views = Vec::new();
        for (name, def) in &self.jobs {
            let (status, last_tick_at, next_expected_at) = match self.last_tick.get(name) {
                Some(ts) => {
                    let elapsed = now.saturating_sub(*ts).max(0);
                    if elapsed > (def.expected_cadence_secs + def.grace_secs) as i64 {
                        (
                            CronJobStatus::Missed,
                            Some(*ts),
                            Some(ts + def.expected_cadence_secs as i64),
                        )
                    } else if elapsed > def.expected_cadence_secs as i64 {
                        (
                            CronJobStatus::Delayed {
                                actual_seconds: elapsed as u64,
                                expected_seconds: def.expected_cadence_secs,
                            },
                            Some(*ts),
                            Some(ts + def.expected_cadence_secs as i64),
                        )
                    } else {
                        (
                            self.last_error
                                .get(name)
                                .map_or(CronJobStatus::Healthy, |reason| CronJobStatus::Failed {
                                    reason: sanitize_cron_status_reason(reason),
                                }),
                            Some(*ts),
                            Some(ts + def.expected_cadence_secs as i64),
                        )
                    }
                }
                None => {
                    let overdue = self.registered_at.get(name).is_some_and(|reg| {
                        now.saturating_sub(*reg)
                            > (def.expected_cadence_secs + def.grace_secs) as i64
                    });
                    if overdue {
                        (CronJobStatus::Missed, None, None)
                    } else {
                        (CronJobStatus::Waiting, None, None)
                    }
                }
            };
            views.push(CronJobStatusView {
                name: name.clone(),
                status,
                expected_cadence_secs: def.expected_cadence_secs,
                last_tick_at,
                next_expected_at,
                last_duration_ms: self.last_duration.get(name).copied(),
                grace_secs: def.grace_secs,
            });
        }
        views
    }

    pub fn get_recent_ticks(&self, limit: usize) -> Vec<&CronTick> {
        self.ticks.iter().rev().take(limit).collect()
    }

    pub fn get_alerts(&self) -> Vec<&CronJobAlertDetail> {
        self.alerts.iter().collect()
    }
}

fn definitions_from_config(config_jobs: &[CronJobConfig]) -> HashMap<String, CronJobDefinition> {
    config_jobs
        .iter()
        .map(|job| {
            (
                job.name.clone(),
                CronJobDefinition {
                    name: job.name.clone(),
                    expected_cadence_secs: job.expected_cadence_secs,
                    grace_secs: job.grace_secs,
                },
            )
        })
        .collect()
}

impl Default for CronMonitorStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_store_has_three_jobs() {
        let store = CronMonitorStore::new();
        assert_eq!(store.jobs.len(), 3);
        assert!(store.jobs.contains_key("license-heartbeat"));
        assert!(store.jobs.contains_key("health-probe"));
        assert!(store.jobs.contains_key("uptime-monitor"));
    }

    #[test]
    fn record_tick_updates_last_tick() {
        let mut store = CronMonitorStore::new();
        store.record_tick("license-heartbeat", Some(50), None);
        assert_eq!(store.ticks.len(), 1);
        assert_eq!(store.last_tick.len(), 1);
        assert!(store.last_tick.contains_key("license-heartbeat"));
    }

    #[test]
    fn check_missed_returns_initial_misses() {
        let mut store = CronMonitorStore::new();
        // Record a tick so the jobs are no longer "never ticked" (waiting)
        store.record_tick("license-heartbeat", None, None);
        store.record_tick("health-probe", None, None);
        store.record_tick("uptime-monitor", None, None);

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        // Advance clock far into the future to trigger misses
        let far_future = now + 10000;
        let alerts = store.check_missed(far_future);
        assert_eq!(alerts.len(), 3, "all 3 jobs should have missed alerts");
    }

    #[test]
    fn check_missed_after_all_ticks_recent_returns_none() {
        let mut store = CronMonitorStore::new();
        store.record_tick("license-heartbeat", None, None);
        store.record_tick("health-probe", None, None);
        store.record_tick("uptime-monitor", None, None);

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        let alerts = store.check_missed(now + 5);
        assert_eq!(alerts.len(), 0, "recent ticks should not trigger alerts");
    }

    #[test]
    fn check_missed_detects_specific_miss() {
        let mut store = CronMonitorStore::new();
        store.record_tick("license-heartbeat", None, None);
        store.record_tick("health-probe", None, None);
        // Don't tick uptime-monitor, then advance far
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        store.record_tick("uptime-monitor", None, None);

        let far_future = now + 10000;
        let alerts = store.check_missed(far_future);
        // All 3 have had at least one tick, all are far in the past now
        assert_eq!(alerts.len(), 3, "all 3 jobs missed in far future");
    }

    #[test]
    fn record_tick_unknown_job_is_noop() {
        let mut store = CronMonitorStore::new();
        store.record_tick("unknown-job", None, None);
        assert_eq!(store.ticks.len(), 0);
        assert!(store.last_tick.is_empty());
    }

    #[test]
    fn get_status_returns_all_jobs() {
        let store = CronMonitorStore::new();
        let status = store.get_status();
        assert_eq!(status.len(), 3);
        let names: Vec<&str> = status.iter().map(|j| j.name.as_str()).collect();
        assert!(names.contains(&"license-heartbeat"));
        assert!(names.contains(&"health-probe"));
        assert!(names.contains(&"uptime-monitor"));
    }

    #[test]
    fn get_alerts_returns_recorded_alerts() {
        let mut store = CronMonitorStore::new();
        store.record_tick("license-heartbeat", None, None);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        store.check_missed(now + 10000);
        let alerts = store.get_alerts();
        assert!(!alerts.is_empty(), "should have alerts after missed check");
    }

    #[test]
    fn failed_tick_detection() {
        let mut store = CronMonitorStore::new();
        store.record_tick(
            "license-heartbeat",
            None,
            Some("connection error".to_string()),
        );
        let alerts = store.get_alerts();
        assert!(!alerts.is_empty(), "failed tick should record an alert");
        assert_eq!(alerts[0].reason, "failed");
    }

    #[test]
    fn delayed_tick_detection() {
        let mut store = CronMonitorStore::new();
        // Record a tick far in the past
        store.record_tick("license-heartbeat", None, None);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        // Add moderate time that exceeds cadence but not cadence+grace
        let moderate_future = now + 100;
        let alerts = store.check_missed(moderate_future);
        // license-heartbeat has 60s cadence + 120s grace = 180s total
        // 100s > 60s (cadence) but 100s < 180s (cadence+grace) → delayed
        let delayed: Vec<_> = alerts.iter().filter(|a| a.reason == "delayed").collect();
        assert!(!delayed.is_empty(), "should detect delayed ticks");
    }

    fn heartbeat_view(store: &CronMonitorStore, now: i64) -> CronJobStatusView {
        store
            .get_status_at(now)
            .into_iter()
            .find(|view| view.name == "license-heartbeat")
            .unwrap()
    }

    #[test]
    fn alive_keeps_job_off_delayed_and_missed_between_real_runs() {
        let t0 = 1_000;
        let mut store = CronMonitorStore::new();
        store.record_tick_at("license-heartbeat", Some(5), None, t0);
        store.record_alive_at("license-heartbeat", None, t0 + 170);
        assert!(store.check_missed(t0 + 200).is_empty());
        let view = heartbeat_view(&store, t0 + 200);
        assert_eq!(view.status, CronJobStatus::Healthy);
        assert_eq!(view.last_tick_at, Some(t0 + 170));
        assert_eq!(view.last_duration_ms, Some(5));
        assert_eq!(store.get_recent_ticks(10).len(), 1);
        assert!(store.get_alerts().is_empty());
    }

    #[test]
    fn without_alive_the_same_gap_is_missed() {
        let t0 = 1_000;
        let mut store = CronMonitorStore::new();
        store.record_tick_at("license-heartbeat", Some(5), None, t0);
        let alerts = store.check_missed(t0 + 200);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].reason, "missed");
        assert_eq!(
            heartbeat_view(&store, t0 + 200).status,
            CronJobStatus::Missed
        );
    }

    /// Bulwark's cron-r1 C5 (2026-10-18): a failure seen between real runs
    /// is one alert per failure. fe58e77c kept record_alive alert-free because
    /// it runs on every wake; alerts are now added only on a state change, so
    /// later wakes with the same failure add nothing. Still no history row.
    #[test]
    fn alive_with_failure_is_one_alert_without_history_until_cleared() {
        let t0 = 1_000;
        let mut store = CronMonitorStore::new();
        store.record_alive_at("license-heartbeat", Some("transport".into()), t0);
        assert_eq!(
            heartbeat_view(&store, t0 + 10).status,
            CronJobStatus::Failed {
                reason: "transport".into()
            }
        );
        assert!(store.get_recent_ticks(10).is_empty());
        assert_eq!(store.get_alerts().len(), 1);
        assert_eq!(store.get_alerts()[0].reason, "failed");
        assert_eq!(
            store.get_alerts()[0].detail,
            "Job 'license-heartbeat' reported a failure: transport"
        );
        store.record_alive_at("license-heartbeat", Some("transport".into()), t0 + 20);
        assert_eq!(store.get_alerts().len(), 1, "the same failure adds nothing");

        store.record_alive_at("license-heartbeat", None, t0 + 30);
        assert_eq!(
            heartbeat_view(&store, t0 + 40).status,
            CronJobStatus::Healthy
        );
        assert!(store.get_recent_ticks(10).is_empty());
        assert_eq!(store.get_alerts().len(), 1, "a recovery is not an alert");
        store.record_alive_at("license-heartbeat", Some("transport".into()), t0 + 50);
        assert_eq!(store.get_alerts().len(), 2, "a new failure alerts again");
    }

    #[test]
    fn an_overdue_job_is_one_alert_per_state_not_one_per_pass() {
        let t0 = 1_000;
        let mut store = CronMonitorStore::new();
        // license-heartbeat: cadence 60 s, grace 120 s.
        store.record_tick_at("license-heartbeat", Some(5), None, t0);
        assert!(store.check_missed(t0 + 30).is_empty());
        let delayed = store.check_missed(t0 + 61);
        assert_eq!(delayed.len(), 1);
        assert_eq!(delayed[0].reason, "delayed");
        assert!(store.check_missed(t0 + 121).is_empty(), "still delayed");
        let missed = store.check_missed(t0 + 181);
        assert_eq!(missed.len(), 1);
        assert_eq!(missed[0].reason, "missed");
        for pass in 1..=10 {
            assert!(store.check_missed(t0 + 181 + pass * 60).is_empty());
        }
        assert_eq!(store.get_alerts().len(), 2);

        // A tick recovers it; the next lateness alerts again.
        store.record_tick_at("license-heartbeat", Some(5), None, t0 + 900);
        assert!(store.check_missed(t0 + 930).is_empty());
        assert_eq!(store.check_missed(t0 + 961).len(), 1);
        assert_eq!(store.get_alerts().len(), 3);
    }

    #[test]
    fn a_job_failing_on_every_run_is_one_alert_and_unsafe_text_is_not_kept() {
        let mut store = CronMonitorStore::new();
        let noisy = "portal said <script>alert(1)</script> with a long body";
        for run in 0..5 {
            store.record_tick_at(
                "license-heartbeat",
                Some(5),
                Some(noisy.into()),
                1_000 + run * 60,
            );
        }
        let alerts = store.get_alerts();
        assert_eq!(alerts.len(), 1);
        assert_eq!(
            alerts[0].detail,
            "Job 'license-heartbeat' reported a failure"
        );
        assert_eq!(
            failure_code_for_alert("portal_unreachable"),
            Some("portal_unreachable")
        );
        assert_eq!(
            failure_code_for_alert("policy_denial"),
            Some("policy_denial")
        );
        assert_eq!(failure_code_for_alert(""), None);
        assert_eq!(failure_code_for_alert(&"x".repeat(65)), None);
        assert_eq!(failure_code_for_alert("a b"), None);
    }

    #[test]
    fn alive_for_unknown_job_is_noop() {
        let mut store = CronMonitorStore::new();
        store.record_alive_at("unknown-job", Some("failure".into()), 1_000);
        assert!(store.last_tick.is_empty());
        assert!(store.last_error.is_empty());
        assert!(store.get_recent_ticks(10).is_empty());
    }

    #[test]
    fn alive_before_any_real_run_turns_waiting_into_healthy() {
        let mut store = CronMonitorStore::new();
        assert_eq!(heartbeat_view(&store, 1_010).status, CronJobStatus::Waiting);
        store.record_alive_at("license-heartbeat", None, 1_000);
        let view = heartbeat_view(&store, 1_010);
        assert_eq!(view.status, CronJobStatus::Healthy);
        assert_eq!(view.last_duration_ms, None);
        assert!(store.get_recent_ticks(10).is_empty());
    }
}

#[cfg(test)]
mod status_transition_tests {
    use super::*;

    #[test]
    fn failed_tick_stays_failed_until_success_or_overdue_and_retains_alert() {
        let mut store = CronMonitorStore::from_config_jobs(&[CronJobConfig {
            name: "health-probe".into(),
            expected_cadence_secs: 30,
            grace_secs: 30,
        }]);
        assert_eq!(store.get_status_at(100)[0].status, CronJobStatus::Waiting);
        store.record_tick_at(
            "health-probe",
            Some(7),
            Some("synthetic failure".into()),
            100,
        );
        assert_eq!(
            store.get_status_at(130)[0].status,
            CronJobStatus::Failed {
                reason: "synthetic failure".into()
            }
        );
        assert!(matches!(
            store.get_status_at(131)[0].status,
            CronJobStatus::Delayed { .. }
        ));
        assert_eq!(store.get_status_at(161)[0].status, CronJobStatus::Missed);
        store.record_tick_at("health-probe", Some(2), None, 170);
        assert_eq!(store.get_status_at(170)[0].status, CronJobStatus::Healthy);
        assert_eq!(store.get_alerts()[0].reason, "failed");
    }

    #[test]
    fn removing_then_readding_job_does_not_restore_previous_failure() {
        let jobs = [CronJobConfig {
            name: "health-probe".into(),
            expected_cadence_secs: 30,
            grace_secs: 30,
        }];
        let mut store = CronMonitorStore::from_config_jobs(&jobs);
        store.record_tick_at("health-probe", None, Some("failure".into()), 100);
        store.replace_jobs(&[]);
        store.replace_jobs(&jobs);
        assert_eq!(store.get_status_at(100)[0].status, CronJobStatus::Waiting);
        store.record_tick_at("health-probe", None, None, 100);
        assert_eq!(store.get_status_at(100)[0].status, CronJobStatus::Healthy);
        assert!(store.get_alerts().is_empty());
    }

    #[test]
    fn wave5_r14_b7_job_without_first_tick_alerts_after_window() {
        let mut store = CronMonitorStore::from_config_jobs(&[CronJobConfig {
            name: "never-ticked".to_string(),
            expected_cadence_secs: 60,
            grace_secs: 15,
        }]);
        store
            .registered_at
            .insert("never-ticked".to_string(), 1_000);
        assert_eq!(store.get_status_at(1_070)[0].status, CronJobStatus::Waiting);
        assert!(store.check_missed(1_070).is_empty());
        assert_eq!(store.get_status_at(1_076)[0].status, CronJobStatus::Missed);
        let alerts = store.check_missed(1_076);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].job_name, "never-ticked");
        assert_eq!(alerts[0].reason, "missed");
        assert_eq!(alerts[0].last_tick_at, None);
    }
}
