use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;

/// Sessions idle for longer than this are evicted on the next `check_at` call.
/// Sized at 10 minutes — well past any real bursting window but short enough
/// that an unbounded request stream (each with a unique session id) doesn't
/// leak unbounded memory.
const SESSION_IDLE_TTL_SECS: u64 = 600;
/// Eviction sweeps run lazily, at most once every this many calls. Keeps the
/// per-call overhead constant while still bounding worst-case memory.
const SESSION_SWEEP_INTERVAL_CHECKS: u64 = 1024;
/// Hard upper bound on distinct tracked session buckets (R18-A1). When the map
/// is full of active sessions, new unseen IDs share an overflow bucket so
/// rotating session IDs cannot grow memory unboundedly or mint fresh buckets
/// (R18-A2).
const MAX_RATE_LIMIT_SESSIONS: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BucketKind {
    Request,
    JudgeCall,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitConfig {
    pub requests_per_minute: u32,
    pub judge_calls_per_minute: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitDecision {
    pub allowed: bool,
    pub retry_after: Option<Duration>,
}

impl RateLimitDecision {
    pub fn allowed() -> Self {
        Self {
            allowed: true,
            retry_after: None,
        }
    }

    pub fn denied(retry_after: Duration) -> Self {
        Self {
            allowed: false,
            retry_after: Some(retry_after.max(Duration::from_secs(1))),
        }
    }
}

#[derive(Debug, Clone)]
pub struct TokenBucket {
    capacity: f64,
    refill_per_sec: f64,
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    pub fn new(rate_per_minute: u32) -> Self {
        Self::with_clock(rate_per_minute, Instant::now())
    }

    pub fn with_clock(rate_per_minute: u32, now: Instant) -> Self {
        let capacity = f64::from(rate_per_minute);
        Self {
            capacity,
            refill_per_sec: capacity / 60.0,
            tokens: capacity,
            last_refill: now,
        }
    }

    pub fn try_take(&mut self, tokens: f64) -> RateLimitDecision {
        self.try_take_at(tokens, Instant::now())
    }

    pub fn try_take_at(&mut self, tokens: f64, now: Instant) -> RateLimitDecision {
        if self.is_unlimited() {
            return RateLimitDecision::allowed();
        }

        self.refill(now);
        if self.tokens >= tokens {
            self.tokens -= tokens;
            return RateLimitDecision::allowed();
        }

        RateLimitDecision::denied(self.retry_after_for(tokens))
    }

    fn is_unlimited(&self) -> bool {
        self.capacity == 0.0
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        self.last_refill = now;
    }

    fn retry_after_for(&self, requested_tokens: f64) -> Duration {
        if self.refill_per_sec <= 0.0 {
            return Duration::from_secs(1);
        }
        let missing = (requested_tokens - self.tokens).max(0.0);
        Duration::from_secs_f64(missing / self.refill_per_sec).max(Duration::from_secs(1))
    }
}

#[derive(Debug, Clone)]
struct SessionLimits {
    config: RateLimitConfig,
    requests: TokenBucket,
    judge_calls: TokenBucket,
    last_seen: Instant,
}

impl SessionLimits {
    fn new(config: RateLimitConfig, now: Instant) -> Self {
        Self {
            config,
            requests: TokenBucket::with_clock(config.requests_per_minute, now),
            judge_calls: TokenBucket::with_clock(config.judge_calls_per_minute, now),
            last_seen: now,
        }
    }

    fn reset_if_config_changed(&mut self, config: RateLimitConfig, now: Instant) {
        if self.config == config {
            return;
        }
        *self = Self::new(config, now);
    }
}

#[derive(Debug)]
pub struct RateLimiter {
    sessions: DashMap<String, SessionLimits>,
    /// Shared fallback bucket used when `sessions` is saturated with active
    /// entries so rotating session IDs cannot grow memory unboundedly or mint
    /// fresh buckets (R18-A1, R18-A2).
    overflow: std::sync::Mutex<Option<SessionLimits>>,
    /// Counts calls to `check_at` so we can run an eviction sweep every N calls
    /// without per-call cost. Wraps with `wrapping_add`; only used modulo the
    /// sweep interval so wraparound is harmless.
    check_counter: AtomicU64,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            sessions: DashMap::new(),
            overflow: std::sync::Mutex::new(None),
            check_counter: AtomicU64::new(0),
        }
    }

    pub fn with_clock(_now: Instant) -> Self {
        Self::new()
    }

    pub fn check(
        &self,
        session_id: &str,
        bucket: BucketKind,
        config: RateLimitConfig,
    ) -> RateLimitDecision {
        self.check_at(session_id, bucket, config, Instant::now())
    }

    pub fn check_at(
        &self,
        session_id: &str,
        bucket: BucketKind,
        config: RateLimitConfig,
        now: Instant,
    ) -> RateLimitDecision {
        // Periodic sweep so the per-request session map can't grow unbounded
        // when each request carries a unique session id (the proxy's fallback
        // session id is `model:request_id`, which IS unique per request).
        let prior = self.check_counter.fetch_add(1, Ordering::Relaxed);
        if prior.is_multiple_of(SESSION_SWEEP_INTERVAL_CHECKS) {
            self.evict_idle(now);
        }

        if let Some(mut existing) = self.sessions.get_mut(session_id) {
            existing.reset_if_config_changed(config, now);
            existing.last_seen = now;
            return match bucket {
                BucketKind::Request => existing.requests.try_take_at(1.0, now),
                BucketKind::JudgeCall => existing.judge_calls.try_take_at(1.0, now),
            };
        }
        if self.sessions.len() >= MAX_RATE_LIMIT_SESSIONS {
            self.evict_idle(now);
        }
        if self.sessions.len() >= MAX_RATE_LIMIT_SESSIONS {
            let mut guard = self.overflow.lock().unwrap_or_else(|e| e.into_inner());
            let slot = guard.get_or_insert_with(|| SessionLimits::new(config, now));
            slot.reset_if_config_changed(config, now);
            slot.last_seen = now;
            return match bucket {
                BucketKind::Request => slot.requests.try_take_at(1.0, now),
                BucketKind::JudgeCall => slot.judge_calls.try_take_at(1.0, now),
            };
        }

        let mut session = self
            .sessions
            .entry(session_id.to_owned())
            .or_insert_with(|| SessionLimits::new(config, now));
        session.reset_if_config_changed(config, now);
        session.last_seen = now;

        match bucket {
            BucketKind::Request => session.requests.try_take_at(1.0, now),
            BucketKind::JudgeCall => session.judge_calls.try_take_at(1.0, now),
        }
    }

    /// Drop sessions that haven't been touched within `SESSION_IDLE_TTL_SECS`.
    /// Public so tests can drive eviction explicitly.
    pub fn evict_idle(&self, now: Instant) {
        let ttl = Duration::from_secs(SESSION_IDLE_TTL_SECS);
        self.sessions
            .retain(|_, session| now.duration_since(session.last_seen) < ttl);
        if let Ok(mut guard) = self.overflow.lock()
            && guard
                .as_ref()
                .is_some_and(|s| now.duration_since(s.last_seen) >= ttl)
        {
            *guard = None;
        }
    }

    #[doc(hidden)]
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotating_session_ids_are_capped_and_share_overflow_bucket() {
        let limiter = RateLimiter::new();
        let now = Instant::now();
        let cfg = RateLimitConfig {
            requests_per_minute: 2,
            judge_calls_per_minute: 2,
        };
        for i in 0..MAX_RATE_LIMIT_SESSIONS {
            assert!(
                limiter
                    .check_at(&format!("s-{i}"), BucketKind::Request, cfg, now)
                    .allowed
            );
        }
        assert_eq!(limiter.session_count(), MAX_RATE_LIMIT_SESSIONS);
        assert!(
            limiter
                .check_at("overflow-a", BucketKind::Request, cfg, now)
                .allowed
        );
        assert!(
            limiter
                .check_at("overflow-b", BucketKind::Request, cfg, now)
                .allowed
        );
        assert!(
            !limiter
                .check_at("overflow-c", BucketKind::Request, cfg, now)
                .allowed
        );
        assert_eq!(limiter.session_count(), MAX_RATE_LIMIT_SESSIONS);
    }
}
