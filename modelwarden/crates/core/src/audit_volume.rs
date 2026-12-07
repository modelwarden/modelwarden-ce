use std::collections::{HashMap, VecDeque};

use chrono::Utc;

const MAX_BUCKETS_PER_PROVIDER: usize = 1000;
const BUCKET_TTL_MINUTES: i64 = 30 * 24 * 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeBucket {
    pub timestamp_minute: i64,
    pub count: u32,
}

#[derive(Debug, Default)]
pub struct AuditVolume {
    volumes: HashMap<String, VecDeque<VolumeBucket>>,
    max_buckets: usize,
}

impl AuditVolume {
    pub fn new() -> Self {
        Self::with_max_buckets(MAX_BUCKETS_PER_PROVIDER)
    }

    pub fn with_max_buckets(max_buckets: usize) -> Self {
        Self {
            volumes: HashMap::new(),
            max_buckets,
        }
    }

    pub fn record_bucket(&mut self, provider: impl Into<String>, bucket: VolumeBucket) {
        let buckets = self.volumes.entry(provider.into()).or_default();
        buckets.push_back(bucket);
        self.prune();
    }

    pub fn increment(&mut self, provider: impl Into<String>, timestamp_minute: i64) {
        let buckets = self.volumes.entry(provider.into()).or_default();
        if let Some(bucket) = buckets
            .iter_mut()
            .find(|bucket| bucket.timestamp_minute == timestamp_minute)
        {
            bucket.count = bucket.count.saturating_add(1);
            return;
        }
        buckets.push_back(VolumeBucket {
            timestamp_minute,
            count: 1,
        });
        self.prune();
    }

    fn prune(&mut self) {
        let cutoff = Utc::now().timestamp() / 60 - BUCKET_TTL_MINUTES;
        for buckets in self.volumes.values_mut() {
            buckets.retain(|b| b.timestamp_minute > cutoff);
            while buckets.len() > self.max_buckets {
                buckets.pop_front();
            }
        }
    }

    pub fn get_volume(&self, provider: &str, minutes: usize) -> Vec<VolumeBucket> {
        let Some(buckets) = self.volumes.get(provider) else {
            return Vec::new();
        };
        let start = buckets.len().saturating_sub(minutes);
        buckets.iter().skip(start).cloned().collect()
    }

    pub fn get_all_volumes(&self) -> HashMap<String, Vec<VolumeBucket>> {
        self.volumes
            .iter()
            .map(|(k, v)| (k.clone(), v.iter().cloned().collect()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bucket_count_eviction() {
        let mut av = AuditVolume::new();
        let provider = "openai";
        let now_min = Utc::now().timestamp() / 60;
        for i in 0..MAX_BUCKETS_PER_PROVIDER + 1 {
            av.record_bucket(
                provider,
                VolumeBucket {
                    timestamp_minute: now_min + i as i64,
                    count: 1,
                },
            );
        }
        let buckets = av.get_volume(provider, usize::MAX);
        assert_eq!(buckets.len(), MAX_BUCKETS_PER_PROVIDER);
    }

    #[test]
    fn test_bucket_ttl_eviction() {
        let mut av = AuditVolume::new();
        let provider = "anthropic";
        let old_min = Utc::now().timestamp() / 60 - BUCKET_TTL_MINUTES - 1;
        av.record_bucket(
            provider,
            VolumeBucket {
                timestamp_minute: old_min,
                count: 5,
            },
        );
        av.record_bucket(
            provider,
            VolumeBucket {
                timestamp_minute: Utc::now().timestamp() / 60,
                count: 1,
            },
        );
        let buckets = av.get_volume(provider, usize::MAX);
        assert_eq!(buckets.len(), 1);
        assert_eq!(buckets[0].count, 1);
    }

    #[test]
    fn test_increment_triggers_prune() {
        let mut av = AuditVolume::new();
        let provider = "gemini";
        let now_min = Utc::now().timestamp() / 60;
        for i in 0..MAX_BUCKETS_PER_PROVIDER + 1 {
            av.increment(provider, now_min + i as i64);
        }
        let buckets = av.get_volume(provider, usize::MAX);
        assert_eq!(buckets.len(), MAX_BUCKETS_PER_PROVIDER);
    }

    #[test]
    fn test_ttl_eviction_old_bucket_removed_via_increment() {
        let mut av = AuditVolume::new();
        let provider = "ollama";
        let old_min = Utc::now().timestamp() / 60 - BUCKET_TTL_MINUTES - 10;
        av.increment(provider, old_min);
        av.increment(provider, Utc::now().timestamp() / 60);
        let buckets = av.get_volume(provider, usize::MAX);
        assert_eq!(buckets.len(), 1);
    }
}
