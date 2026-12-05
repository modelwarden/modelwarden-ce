use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

const MAX_RECORDS_PER_PROVIDER: usize = 1000;
const RECORD_TTL: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealthStatus {
    Healthy,
    Degraded,
    Unhealthy,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct HealthRecord {
    pub timestamp: Instant,
    pub status: HealthStatus,
}

#[derive(Debug, Default)]
pub struct HealthHistory {
    history: HashMap<String, VecDeque<HealthRecord>>,
    max_entries: usize,
}

impl HealthHistory {
    pub fn new() -> Self {
        Self::with_max_entries(MAX_RECORDS_PER_PROVIDER)
    }

    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            history: HashMap::new(),
            max_entries,
        }
    }

    pub fn record(&mut self, provider: impl Into<String>, status: HealthStatus) {
        self.record_at(provider, status, Instant::now());
    }

    pub fn record_at(
        &mut self,
        provider: impl Into<String>,
        status: HealthStatus,
        timestamp: Instant,
    ) {
        self.history
            .entry(provider.into())
            .or_default()
            .push_back(HealthRecord { timestamp, status });
        self.prune();
    }

    fn prune(&mut self) {
        let now = Instant::now();
        for records in self.history.values_mut() {
            records.retain(|r| {
                now.checked_duration_since(r.timestamp)
                    .is_none_or(|elapsed| elapsed < RECORD_TTL)
            });
            while records.len() > self.max_entries {
                records.pop_front();
            }
        }
    }

    pub fn get_history(&self, provider: &str, count: usize) -> Vec<HealthRecord> {
        let Some(records) = self.history.get(provider) else {
            return Vec::new();
        };
        let start = records.len().saturating_sub(count);
        records.iter().skip(start).cloned().collect()
    }

    pub fn get_all(&self) -> HashMap<String, Vec<HealthRecord>> {
        self.history
            .iter()
            .map(|(k, v)| (k.clone(), v.iter().cloned().collect()))
            .collect()
    }

    pub fn all_current_statuses(&self) -> HashMap<String, HealthStatus> {
        self.history
            .iter()
            .filter_map(|(provider, records)| {
                records
                    .back()
                    .map(|record| (provider.clone(), record.status.clone()))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn test_record_count_eviction() {
        let mut h = HealthHistory::new();
        let provider = "openai";
        for _ in 0..MAX_RECORDS_PER_PROVIDER + 1 {
            h.record(provider, HealthStatus::Healthy);
        }
        let records = h.get_history(provider, usize::MAX);
        assert_eq!(records.len(), MAX_RECORDS_PER_PROVIDER);
    }

    #[test]
    fn test_record_ttl_eviction() {
        let mut h = HealthHistory::new();
        let provider = "anthropic";
        // Windows measures Instant from boot; a host up for less than a day
        // cannot represent an instant older than the TTL.
        let Some(old) = Instant::now().checked_sub(RECORD_TTL + Duration::from_secs(60)) else {
            eprintln!("skipped: the monotonic clock origin is younger than RECORD_TTL");
            return;
        };
        h.record_at(provider, HealthStatus::Degraded, old);
        h.record_at(provider, HealthStatus::Unhealthy, old);
        h.record(provider, HealthStatus::Healthy);
        let records = h.get_history(provider, usize::MAX);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].status, HealthStatus::Healthy);
    }

    #[test]
    fn test_multiple_providers_independent_eviction() {
        let mut h = HealthHistory::new();
        for _ in 0..10 {
            h.record("openai", HealthStatus::Healthy);
        }
        for _ in 0..MAX_RECORDS_PER_PROVIDER + 5 {
            h.record("anthropic", HealthStatus::Degraded);
        }
        assert_eq!(h.get_history("openai", usize::MAX).len(), 10);
        assert_eq!(
            h.get_history("anthropic", usize::MAX).len(),
            MAX_RECORDS_PER_PROVIDER
        );
    }
}
