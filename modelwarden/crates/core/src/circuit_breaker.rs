//! Per-session circuit breaker for tool call loop prevention.
//!
//! Tracks consecutive identical tool+args calls per session and blocks
//! once the configured limit is exceeded. Sessions are garbage-collected
//! after 5 minutes of inactivity.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
struct CallRecord {
    tool_name: String,
    args_hash: u64,
    timestamp: Instant,
}

#[derive(Debug, Default)]
struct SessionState {
    history: Vec<CallRecord>,
    last_seen: Option<Instant>,
    is_conversation_scope: bool,
}

const MAX_BREAKER_SESSIONS: usize = 4_096;
const MIN_HISTORY_CAP: usize = 64;

/// Per-session circuit breaker that hard-blocks repeated same-tool+args
/// calls even in audit-only mode. Only `enabled: false` in the proxy path
/// bypasses this primitive.
pub struct CircuitBreaker {
    max_consecutive: u32,
    sessions: HashMap<String, SessionState>,
    session_idle_secs: u64,
    trip_count: Arc<AtomicU64>,
}

impl CircuitBreaker {
    /// Creates a new circuit breaker with the default 5-minute idle timeout.
    pub fn new(max_consecutive: u32) -> Self {
        Self {
            max_consecutive,
            sessions: HashMap::new(),
            session_idle_secs: 300,
            trip_count: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Creates a circuit breaker with a custom idle timeout (seconds).
    /// Useful for tests that need deterministic GC behavior.
    pub fn with_idle_secs(max_consecutive: u32, idle_secs: u64) -> Self {
        Self {
            max_consecutive,
            sessions: HashMap::new(),
            session_idle_secs: idle_secs,
            trip_count: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Returns `true` if the call should be blocked (circuit tripped) for
    /// `session_id`. Returns `false` if allowed.
    ///
    /// The check counts how many consecutive times the same `tool_name` +
    /// `args_hash` appears at the tail of the session's history. If the
    /// count meets or exceeds `max_consecutive`, the call is blocked and
    /// NOT recorded (so the history reflects only actually-executed calls).
    pub fn check(&mut self, session_id: &str, tool_name: &str, args_hash: u64) -> bool {
        self.check_with_allowance(session_id, tool_name, args_hash, 1)
    }

    pub fn check_with_allowance(
        &mut self,
        session_id: &str,
        tool_name: &str,
        args_hash: u64,
        limit_multiplier: u32,
    ) -> bool {
        let now = Instant::now();
        self.gc_idle_sessions(now);
        self.ensure_session_capacity(session_id);

        let effective_max = self
            .max_consecutive
            .saturating_mul(limit_multiplier.clamp(1, 4));
        let history_cap = (effective_max as usize)
            .saturating_add(1)
            .max(MIN_HISTORY_CAP);
        let state = self.sessions.entry(session_id.to_string()).or_default();
        state.last_seen = Some(now);

        if !state.is_conversation_scope {
            state
                .history
                .retain(|r| now.duration_since(r.timestamp) < Duration::from_secs(30));
        }

        let consecutive: u32 = state
            .history
            .iter()
            .rev()
            .take_while(|r| r.tool_name == tool_name && r.args_hash == args_hash)
            .count() as u32;

        if consecutive >= effective_max {
            self.trip_count.fetch_add(1, Ordering::Relaxed);
            return true;
        }

        if state.history.len() >= history_cap {
            let excess = state.history.len() + 1 - history_cap;
            state.history.drain(0..excess);
        }
        state.history.push(CallRecord {
            tool_name: tool_name.into(),
            args_hash,
            timestamp: now,
        });
        false
    }

    /// Resets a single session's history (e.g., on user-initiated cancel).
    pub fn reset(&mut self, session_id: &str) {
        if let Some(state) = self.sessions.get_mut(session_id) {
            state.history.clear();
        }
    }

    /// Seed `session_id` with calls that already happened, oldest first,
    /// without checking them: a header-less conversation scope's prior
    /// assistant tool calls (Reviewer 2026-10-31, contract #4308/#4318). They
    /// count toward the next check exactly like calls this breaker saw, so
    /// only identical calls with no other call between them form a run.
    /// A request's history carries no times, so conversation-scope seeds do
    /// not age out of the 30 s window used only for header-identified sessions.
    pub fn seed(&mut self, session_id: &str, calls: &[(String, u64)]) {
        let now = Instant::now();
        self.gc_idle_sessions(now);
        self.ensure_session_capacity(session_id);
        let history_cap = (self.max_consecutive as usize)
            .saturating_add(1)
            .max(MIN_HISTORY_CAP);
        let state = self.sessions.entry(session_id.to_string()).or_default();
        state.last_seen = Some(now);
        state.is_conversation_scope = true;
        let start = calls.len().saturating_sub(history_cap);
        state.history.extend(
            calls[start..]
                .iter()
                .map(|(tool_name, args_hash)| CallRecord {
                    tool_name: tool_name.clone(),
                    args_hash: *args_hash,
                    timestamp: now,
                }),
        );
        if state.history.len() > history_cap {
            let excess = state.history.len() - history_cap;
            state.history.drain(0..excess);
        }
    }

    /// Drop a session's state entirely: a per-response conversation key when
    /// its response ends, so nothing of it outlives the response.
    pub fn remove_session(&mut self, session_id: &str) {
        self.sessions.remove(session_id);
    }

    /// The session keys this breaker holds (diagnostics and tests).
    pub fn session_ids(&self) -> impl Iterator<Item = &str> {
        self.sessions.keys().map(String::as_str)
    }

    /// The run length that trips the breaker.
    pub fn max_consecutive(&self) -> u32 {
        self.max_consecutive
    }

    pub fn trip_count(&self) -> u64 {
        self.trip_count.load(Ordering::Relaxed)
    }

    pub fn trip_counter(&self) -> Arc<AtomicU64> {
        self.trip_count.clone()
    }

    fn ensure_session_capacity(&mut self, incoming_session_id: &str) {
        if self.sessions.contains_key(incoming_session_id) {
            return;
        }
        while self.sessions.len() >= MAX_BREAKER_SESSIONS {
            let Some(oldest) = self
                .sessions
                .iter()
                .min_by_key(|(k, s)| (s.last_seen, k.as_str()))
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.sessions.remove(&oldest);
        }
    }

    fn gc_idle_sessions(&mut self, now: Instant) {
        let idle = Duration::from_secs(self.session_idle_secs);
        self.sessions
            .retain(|_, s| s.last_seen.is_none_or(|t| now.duration_since(t) < idle));
    }

    #[cfg(test)]
    fn set_last_seen(&mut self, session_id: &str, time: Instant) {
        if let Some(s) = self.sessions.get_mut(session_id) {
            s.last_seen = Some(time);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Header-less conversation scope: seeds count like seen calls, only an
    /// unbroken run of identical calls trips, and removal forgets the key.
    #[test]
    fn seeded_runs_count_and_a_removed_session_is_gone() {
        let mut cb = CircuitBreaker::new(3);
        cb.seed(
            "conv",
            &[("ls".into(), 1), ("ls".into(), 1), ("ls".into(), 1)],
        );
        assert!(cb.check("conv", "ls", 1), "3 seeded + this one");
        cb.seed(
            "broken",
            &[
                ("ls".into(), 1),
                ("ls".into(), 1),
                ("cat".into(), 2),
                ("ls".into(), 1),
            ],
        );
        assert!(
            !cb.check("broken", "ls", 1),
            "a different call breaks the run"
        );
        cb.remove_session("conv");
        cb.remove_session("broken");
        assert_eq!(cb.session_ids().count(), 0);
        assert_eq!(cb.max_consecutive(), 3);
    }

    #[test]
    fn test_allows_first_call() {
        let mut cb = CircuitBreaker::new(4);
        assert!(!cb.check("s1", "rm", 12345));
    }

    #[test]
    fn test_blocks_after_max() {
        let mut cb = CircuitBreaker::new(3);
        assert!(!cb.check("s1", "rm", 12345));
        assert!(!cb.check("s1", "rm", 12345));
        assert!(!cb.check("s1", "rm", 12345));
        assert!(cb.check("s1", "rm", 12345));
    }

    #[test]
    fn test_sessions_isolated() {
        let mut cb = CircuitBreaker::new(2);
        assert!(!cb.check("A", "rm", 1));
        assert!(!cb.check("A", "rm", 1));
        assert!(cb.check("A", "rm", 1));
        assert!(!cb.check("B", "rm", 1));
        assert!(!cb.check("B", "rm", 1));
    }

    #[test]
    fn test_resets_on_different_call() {
        let mut cb = CircuitBreaker::new(2);
        assert!(!cb.check("s", "rm", 12345));
        assert!(!cb.check("s", "ls", 99999));
        assert!(!cb.check("s", "rm", 12345));
    }

    #[test]
    fn test_manual_reset() {
        let mut cb = CircuitBreaker::new(2);
        assert!(!cb.check("s", "test", 0));
        cb.reset("s");
        assert!(!cb.check("s", "test", 0));
    }

    #[test]
    fn test_different_args_dont_count() {
        let mut cb = CircuitBreaker::new(1);
        assert!(!cb.check("s", "rm", 111));
        assert!(!cb.check("s", "rm", 222));
        assert!(!cb.check("s", "rm", 111));
        assert!(cb.check("s", "rm", 111));
    }

    #[test]
    fn test_gc_removes_idle_sessions() {
        let mut cb = CircuitBreaker::with_idle_secs(3, 300);
        assert!(!cb.check("active", "echo", 1));
        assert!(!cb.check("idle", "echo", 2));

        // Manually age the idle session so GC prunes it on the next check
        let past = Instant::now() - Duration::from_secs(301);
        cb.set_last_seen("idle", past);

        // This check triggers GC and reaps the idle session
        assert!(!cb.check("active", "echo", 1));

        // Idle session was GC'd, so it starts fresh
        assert!(!cb.check("idle", "echo", 2));
        assert!(!cb.check("idle", "echo", 2));
        assert!(!cb.check("idle", "echo", 2));
        assert!(cb.check("idle", "echo", 2));
    }

    #[test]
    fn conversation_scope_history_does_not_expire_after_30s() {
        let mut cb = CircuitBreaker::new(2);
        cb.seed("conv", &[("rm".into(), 1)]);
        // Age recorded history past 30s (but inside 300s idle window).
        let old = Instant::now() - Duration::from_secs(45);
        for rec in &mut cb.sessions.get_mut("conv").unwrap().history {
            rec.timestamp = old;
        }
        assert!(!cb.check("conv", "rm", 1));
        assert!(cb.check("conv", "rm", 1));
    }

    #[test]
    fn wave5_caps_session_count_and_per_session_history() {
        let mut cb = CircuitBreaker::with_idle_secs(3, 600);
        for i in 0..150 {
            assert!(!cb.check("burst", "read", i));
        }
        assert!(cb.sessions["burst"].history.len() <= MIN_HISTORY_CAP);
        for i in 0..(MAX_BREAKER_SESSIONS + 16) {
            assert!(!cb.check(&format!("s-{i}"), "ls", 1));
        }
        assert!(cb.sessions.len() <= MAX_BREAKER_SESSIONS);
    }

    #[test]
    fn passive_wait_poll_allowance_is_bounded_3x_while_normal_stays_at_1x() {
        let mut cb = CircuitBreaker::new(4);
        for _ in 0..4 {
            assert!(!cb.check("s-norm", "exec_command", 42));
        }
        assert!(cb.check("s-norm", "exec_command", 42));
        for _ in 0..12 {
            assert!(!cb.check_with_allowance("s-poll", "exec_command", 42, 3));
        }
        assert!(cb.check_with_allowance("s-poll", "exec_command", 42, 3));
    }
}
