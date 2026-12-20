use dashmap::DashMap;
use std::time::{Duration, Instant};

/// Status returned after recording a tool call denial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenialLimitStatus {
    /// Consecutive denials remain below the configured threshold.
    BelowLimit,
    /// Consecutive denials reached or exceeded the configured threshold.
    LimitExceeded,
}

impl DenialLimitStatus {
    pub fn is_limit_exceeded(&self) -> bool {
        matches!(self, Self::LimitExceeded)
    }
}

/// In-memory state tracked for a session or request trace.
struct SessionDenialState {
    consecutive_denials: u32,
    last_denied_turn_id: Option<String>,
    last_turn_counted_strike: bool,
    last_chain_strike_key: Option<String>,
    last_activity: Instant,
    dropped: bool,
    /// When the denial limit stopped the session (seconds since the epoch).
    stopped_at: Option<u64>,
    /// A client-declared session rather than a request trace. Only such a
    /// stop outlasts idle time: a trace never returns after its request.
    explicit: bool,
}

impl SessionDenialState {
    fn new(now: Instant, explicit: bool) -> Self {
        Self {
            consecutive_denials: 0,
            last_denied_turn_id: None,
            last_turn_counted_strike: false,
            last_chain_strike_key: None,
            last_activity: now,
            dropped: false,
            stopped_at: None,
            explicit,
        }
    }

    /// Kept by the idle sweep: active, or an explicit session's stop, which
    /// only an operator's lift ends (owner requirement 1, plan
    /// `session-stop-and-owner-review` C2).
    fn outlasts_sweep(&self, now: Instant, idle_ttl: Duration) -> bool {
        (self.dropped && self.explicit)
            || now.saturating_duration_since(self.last_activity) < idle_ttl
    }

    fn apply_denial_with_dedup(
        &mut self,
        turn_id: Option<&str>,
        dedup_key: Option<&str>,
        threshold: u32,
        now: Instant,
    ) -> DenialLimitStatus {
        self.last_activity = now;

        // Deduplicate parallel tool calls within the exact same turn once a
        // full strike has already been recorded for that turn.
        let is_same_turn = match (turn_id, self.last_denied_turn_id.as_deref()) {
            (Some(curr), Some(last)) => curr == last,
            _ => false,
        };

        if is_same_turn && self.last_turn_counted_strike {
            // Already counted a full strike for this turn.
        } else if let Some(curr_key) = dedup_key
            && self.last_chain_strike_key.as_deref() == Some(curr_key)
        {
            // Repeated denial caused by the exact same stale chain precursor(s):
            // keep `last_denied_turn_id` so parallel allowed calls cannot clear
            // the streak, but leave `last_turn_counted_strike = false` so a
            // subsequent non-chain denial in the same turn still strikes.
            self.last_denied_turn_id = turn_id.map(String::from);
            self.last_turn_counted_strike = false;
        } else {
            self.last_denied_turn_id = turn_id.map(String::from);
            self.last_turn_counted_strike = true;
            self.last_chain_strike_key = dedup_key.map(String::from);
            self.consecutive_denials = self.consecutive_denials.saturating_add(1);
        }

        if self.consecutive_denials >= threshold {
            if !self.dropped {
                self.stopped_at = Some(unix_now());
            }
            self.dropped = true;
            DenialLimitStatus::LimitExceeded
        } else if self.dropped {
            DenialLimitStatus::LimitExceeded
        } else {
            DenialLimitStatus::BelowLimit
        }
    }

    fn apply_success(&mut self, turn_id: Option<&str>, now: Instant) {
        self.last_activity = now;

        // If the active turn had a denial, do not clear the consecutive denial counter!
        if let (Some(curr), Some(last)) = (turn_id, self.last_denied_turn_id.as_deref())
            && curr == last
        {
            return;
        }

        // Clean turn: only reset if not permanently dropped
        if !self.dropped {
            self.consecutive_denials = 0;
            self.last_chain_strike_key = None;
            self.last_turn_counted_strike = false;
        }
    }
}

/// What a finished call means for its session's denial streak
/// ([`SessionDenialTracker::stopped_or_record`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionOutcome {
    /// A denied call: one strike.
    Denied,
    /// An allowed call: resets the streak (unless its turn had a strike).
    Allowed,
    /// Neither (an ask, or a strike-neutral outcome).
    Neutral,
}

/// A session the denial limit stopped: listed on the dashboard, where only a
/// signed-in operator can lift it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoppedSession {
    pub scope_key: String,
    pub consecutive_denials: u32,
    /// Seconds since the Unix epoch.
    pub stopped_at: u64,
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// Thread-safe tracker for consecutive tool call denials.
///
/// Designed to prevent agent loop abuse while protecting against DoS:
/// 1. Consecutive denials are tracked per explicit session or per request trace.
/// 2. Parallel tool calls in the same turn (sharing `turn_id`) are deduplicated (at most 1 denial strike per turn).
/// 3. In a mixed turn with both denials and successes, `record_success` is a no-op so clean parallel calls cannot clear strikes.
/// 4. Fallback sessions (`!is_explicit`) are scoped strictly to their active request trace ID and never accumulate cross-request bans.
/// 5. Idle sessions that are not stopped are dropped as calls are recorded, so the map stays bounded.
///    A stopped session never idles out: only an operator's lift ends it (owner requirement 1,
///    plan `session-stop-and-owner-review` C2; Worker/Settings-All #2850).
pub struct SessionDenialTracker {
    sessions: DashMap<String, SessionDenialState>,
    idle_ttl: Duration,
    /// How often recording sweeps idle sessions, and when it last did.
    gc_interval: Duration,
    last_gc: std::sync::Mutex<Instant>,
}

/// The longest gap between sweeps of idle sessions.
const MAX_GC_INTERVAL: Duration = Duration::from_secs(60);

impl Default for SessionDenialTracker {
    fn default() -> Self {
        Self::new(Duration::from_secs(300))
    }
}

impl SessionDenialTracker {
    pub fn new(idle_ttl: Duration) -> Self {
        Self {
            sessions: DashMap::new(),
            idle_ttl,
            gc_interval: idle_ttl.min(MAX_GC_INTERVAL),
            last_gc: std::sync::Mutex::new(Instant::now()),
        }
    }

    /// Sweeps idle sessions at most once per `gc_interval`. Called before a
    /// record takes its entry, never while a map guard is held.
    fn collect_idle(&self, now: Instant) {
        let due = match self.last_gc.try_lock() {
            Ok(mut last) if now.saturating_duration_since(*last) >= self.gc_interval => {
                *last = now;
                true
            }
            _ => false,
        };
        if due {
            self.gc_idle_sessions(now);
        }
    }

    /// Record a denied tool call for `scope_key`.
    ///
    /// - `scope_key`: explicit session ID if `is_explicit`, or request `trace_id` if fallback (`!is_explicit`).
    /// - `turn_id`: unique ID for the current assistant turn (e.g. `trace_id` or turn identifier).
    /// - `threshold`: maximum consecutive denials before dropping. If 0, dropping is disabled.
    /// - `is_explicit`: whether the session was explicitly declared by the client.
    pub fn record_denial(
        &self,
        scope_key: &str,
        turn_id: Option<&str>,
        threshold: u32,
        is_explicit: bool,
    ) -> DenialLimitStatus {
        self.record_denial_with_dedup(scope_key, turn_id, None, threshold, is_explicit)
    }

    /// Record a denied tool call with optional chain precursor deduplication key.
    /// Repeated consecutive denials matching the exact same `dedup_key` count as
    /// at most one strike until a clean allowed turn, a different precursor, or
    /// a non-chain denial (`dedup_key == None`) occurs.
    pub fn record_denial_with_dedup(
        &self,
        scope_key: &str,
        turn_id: Option<&str>,
        dedup_key: Option<&str>,
        threshold: u32,
        is_explicit: bool,
    ) -> DenialLimitStatus {
        if threshold == 0 {
            return DenialLimitStatus::BelowLimit;
        }

        let now = Instant::now();
        self.collect_idle(now);
        let mut entry = self
            .sessions
            .entry(scope_key.to_string())
            .or_insert_with(|| SessionDenialState::new(now, is_explicit));
        // Once declared by a client, a key stays explicit.
        entry.explicit |= is_explicit;
        entry.apply_denial_with_dedup(turn_id, dedup_key, threshold, now)
    }

    /// Record a successful (allowed) tool call.
    ///
    /// Turn Scoping Rule:
    /// If the current turn had any denial strike (`last_denied_turn_id == Some(turn_id)`),
    /// this call is a NO-OP. A turn that contained policy violations cannot be cleared
    /// by accompanying parallel benign tool calls.
    pub fn record_success(&self, scope_key: &str, turn_id: Option<&str>) {
        let now = Instant::now();
        self.collect_idle(now);
        if let Some(mut entry) = self.sessions.get_mut(scope_key) {
            entry.apply_success(turn_id, now);
        }
    }

    /// Whether `scope_key` is stopped and, when it is not, record `outcome`,
    /// in one step under the session's map lock. A hook call decides its
    /// final verdict with this (plan `session-stop-and-owner-review` C2;
    /// Reviewer review r1, finding 3), so an operator's lift or a parallel call
    /// crossing the threshold is ordered against it: either it happened
    /// first and this call sees it, or this call's outcome counts first.
    /// Returns `true` when the session was already stopped; then nothing is
    /// recorded (a stopped session takes no strikes and no resets). Its key is
    /// the hook's own session id, so the session is explicit.
    pub fn stopped_or_record(
        &self,
        scope_key: &str,
        turn_id: Option<&str>,
        outcome: SessionOutcome,
        threshold: u32,
    ) -> bool {
        self.stopped_or_record_with_dedup(scope_key, turn_id, outcome, None, threshold)
    }

    pub fn stopped_or_record_with_dedup(
        &self,
        scope_key: &str,
        turn_id: Option<&str>,
        outcome: SessionOutcome,
        dedup_key: Option<&str>,
        threshold: u32,
    ) -> bool {
        self.record_if_released_with_dedup(
            scope_key,
            turn_id,
            outcome,
            dedup_key,
            threshold,
            None,
            || true,
        ) == Some(true)
    }

    /// [`Self::stopped_or_record`] for an answer whose release is decided in
    /// the same step (review #21152): the wait for the session's entry comes
    /// first, then `release` is asked while the entry is held, and only on
    /// `true` is `outcome` applied. So any wait here falls before the release
    /// decision, and an answer withheld at it leaves no strike or reset.
    /// With a `cutoff` the wait is bounded by it (review #21170): the entry is
    /// tried without blocking until then, and the idle sweep is left to the
    /// decision's own step. Without one, the sweep runs and the entry lock is
    /// awaited, as for `stopped_or_record`. Returns `None` when the cutoff
    /// passed or `release` said no (nothing recorded), else `Some(stopped)`
    /// as `stopped_or_record` answers. `release` runs under the map lock: it
    /// must not touch this tracker.
    pub fn record_if_released(
        &self,
        scope_key: &str,
        turn_id: Option<&str>,
        outcome: SessionOutcome,
        threshold: u32,
        cutoff: Option<Instant>,
        release: impl FnOnce() -> bool,
    ) -> Option<bool> {
        self.record_if_released_with_dedup(
            scope_key, turn_id, outcome, None, threshold, cutoff, release,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_if_released_with_dedup(
        &self,
        scope_key: &str,
        turn_id: Option<&str>,
        outcome: SessionOutcome,
        dedup_key: Option<&str>,
        threshold: u32,
        cutoff: Option<Instant>,
        release: impl FnOnce() -> bool,
    ) -> Option<bool> {
        let entry = match cutoff {
            None => {
                self.collect_idle(Instant::now());
                self.sessions.entry(scope_key.to_string())
            }
            Some(cutoff) => loop {
                if Instant::now() >= cutoff {
                    return None;
                }
                if let Some(entry) = self.sessions.try_entry(scope_key.to_string()) {
                    break entry;
                }
                std::thread::sleep(Duration::from_micros(200));
            },
        };
        match entry {
            dashmap::mapref::entry::Entry::Occupied(mut entry) => {
                if !release() {
                    return None;
                }
                let now = Instant::now();
                let state = entry.get_mut();
                state.explicit = true;
                if state.dropped {
                    return Some(true);
                }
                match outcome {
                    SessionOutcome::Denied if threshold > 0 => {
                        state.apply_denial_with_dedup(turn_id, dedup_key, threshold, now);
                    }
                    SessionOutcome::Allowed => state.apply_success(turn_id, now),
                    _ => {}
                }
                Some(false)
            }
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                if !release() {
                    return None;
                }
                if outcome == SessionOutcome::Denied && threshold > 0 {
                    let now = Instant::now();
                    let mut state = SessionDenialState::new(now, true);
                    state.apply_denial_with_dedup(turn_id, dedup_key, threshold, now);
                    entry.insert(state);
                }
                Some(false)
            }
        }
    }

    /// Check whether a session has been dropped.
    ///
    /// CRITICAL SECURITY INVARIANT:
    /// Fallback sessions (`!is_explicit`) ALWAYS return `false`. They are never banned
    /// across requests, preventing global DoS of shared fallback pools (e.g. `model:{model}`).
    pub fn is_dropped(&self, scope_key: &str, is_explicit: bool) -> bool {
        if !is_explicit {
            return false;
        }

        // Do NOT refresh last_activity on dropped checks to avoid indefinite ban extension
        self.sessions
            .get(scope_key)
            .map(|entry| entry.dropped)
            .unwrap_or(false)
    }

    /// Return the current consecutive denials for `scope_key`.
    pub fn consecutive_denials(&self, scope_key: &str) -> u32 {
        self.sessions
            .get(scope_key)
            .map(|entry| entry.consecutive_denials)
            .unwrap_or(0)
    }

    /// Explicitly clear denial tracking for `scope_key`.
    pub fn clear(&self, scope_key: &str) {
        self.sessions.remove(scope_key);
    }

    /// Sessions the denial limit has stopped, most recent first. Only explicit
    /// sessions: a request trace is never refused across requests
    /// ([`Self::is_dropped`]), so a Lift on it would do nothing (review #2863).
    pub fn stopped_sessions(&self) -> Vec<StoppedSession> {
        let mut stopped: Vec<StoppedSession> = self
            .sessions
            .iter()
            .filter(|entry| entry.dropped && entry.explicit)
            .map(|entry| StoppedSession {
                scope_key: entry.key().clone(),
                consecutive_denials: entry.consecutive_denials,
                stopped_at: entry.stopped_at.unwrap_or(0),
            })
            .collect();
        stopped.sort_by(|a, b| {
            b.stopped_at
                .cmp(&a.stopped_at)
                .then_with(|| a.scope_key.cmp(&b.scope_key))
        });
        stopped
    }

    /// Lift the stop on `scope_key`: its denial streak starts again from zero.
    /// Returns whether the session was stopped. Callers must only offer this
    /// to an operator; an agent must never be able to reach it.
    pub fn lift(&self, scope_key: &str) -> bool {
        self.sessions
            .remove_if(scope_key, |_, state| state.dropped)
            .is_some()
    }

    /// Garbage collect sessions that have been idle longer than `idle_ttl`,
    /// except an explicit session's stop: waiting never lifts it. A stopped
    /// request trace goes, since its trace never returns (review #2861).
    pub fn gc_idle_sessions(&self, now: Instant) {
        self.sessions
            .retain(|_, state| state.outlasts_sweep(now, self.idle_ttl));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Another thread holds `key`'s entry for `hold`; returns when it took it.
    fn hold_entry(
        tracker: &std::sync::Arc<SessionDenialTracker>,
        key: &'static str,
        hold: Duration,
    ) -> std::thread::JoinHandle<Instant> {
        let held = std::sync::Arc::new(std::sync::Barrier::new(2));
        let handle = {
            let tracker = std::sync::Arc::clone(tracker);
            let held = std::sync::Arc::clone(&held);
            std::thread::spawn(move || {
                let entry = tracker.sessions.get_mut(key).unwrap();
                held.wait();
                std::thread::sleep(hold);
                // Stamped before the drop: the waiter may run the moment the
                // guard is gone (review #21199).
                let freed = Instant::now();
                drop(entry);
                freed
            })
        };
        held.wait();
        handle
    }

    #[test]
    fn a_release_is_decided_after_the_entry_wait() {
        // review #21152: the release is asked only once the entry is held, so
        // it sees the time the wait took; in time, the reset applies.
        let tracker = std::sync::Arc::new(SessionDenialTracker::default());
        tracker.record_denial("held", Some("t0"), 3, true);
        let holder = hold_entry(&tracker, "held", Duration::from_millis(150));
        let cutoff = Instant::now() + Duration::from_secs(5);
        let asked = std::cell::Cell::new(None);
        let released = tracker.record_if_released(
            "held",
            Some("t1"),
            SessionOutcome::Allowed,
            3,
            Some(cutoff),
            || {
                asked.set(Some(Instant::now()));
                true
            },
        );
        let freed = holder.join().unwrap();
        assert_eq!(released, Some(false));
        assert!(
            asked.get().is_some_and(|at| at >= freed),
            "asked after the wait"
        );
        assert_eq!(tracker.consecutive_denials("held"), 0, "the reset applied");
    }

    #[test]
    fn the_entry_wait_ends_at_the_cutoff_and_records_nothing() {
        // review #21170: contention that outlasts the cutoff is not waited
        // out: the step gives up at the cutoff, never asks, records nothing.
        let tracker = std::sync::Arc::new(SessionDenialTracker::default());
        tracker.record_denial("held", Some("t0"), 3, true);
        let holder = hold_entry(&tracker, "held", Duration::from_millis(1_500));
        let started = Instant::now();
        let asked = std::cell::Cell::new(false);
        let released = tracker.record_if_released(
            "held",
            Some("t1"),
            SessionOutcome::Allowed,
            3,
            Some(started + Duration::from_millis(100)),
            || {
                asked.set(true);
                true
            },
        );
        let waited = started.elapsed();
        holder.join().unwrap();
        assert_eq!(released, None);
        assert!(waited < Duration::from_millis(1_000), "{waited:?}");
        assert!(!asked.get());
        assert_eq!(tracker.consecutive_denials("held"), 1, "nothing recorded");
        // A release said no records nothing either, even for a new session.
        assert_eq!(
            tracker
                .record_if_released("new", Some("t2"), SessionOutcome::Denied, 3, None, || false),
            None
        );
        assert!(tracker.sessions.get("new").is_none());
    }

    #[test]
    fn a_stopped_session_is_reported_at_release_and_takes_nothing() {
        // review #21170: the caller learns of a stop that landed after its
        // decision, and the stopped session takes no reset.
        let tracker = SessionDenialTracker::default();
        for turn in ["t0", "t1", "t2"] {
            tracker.record_denial("stopped", Some(turn), 3, true);
        }
        assert_eq!(
            tracker.record_if_released(
                "stopped",
                Some("t3"),
                SessionOutcome::Allowed,
                3,
                Some(Instant::now() + Duration::from_secs(5)),
                || true,
            ),
            Some(true)
        );
        assert_eq!(tracker.consecutive_denials("stopped"), 3);
    }

    #[test]
    fn stopped_or_record_orders_a_final_verdict_against_stops_and_lifts() {
        let tracker = SessionDenialTracker::default();
        // Not stopped: outcomes count; the call that reaches the limit is
        // itself still a normal denial (false), the next one sees the stop.
        for turn in ["t1", "t2", "t3"] {
            assert!(!tracker.stopped_or_record("s", Some(turn), SessionOutcome::Denied, 3));
        }
        assert!(tracker.is_dropped("s", true));
        // Stopped: nothing is recorded, neither a strike nor a reset.
        assert!(tracker.stopped_or_record("s", Some("t4"), SessionOutcome::Allowed, 3));
        assert!(tracker.stopped_or_record("s", Some("t5"), SessionOutcome::Denied, 3));
        assert_eq!(tracker.consecutive_denials("s"), 3);
        // After an operator's lift the next outcome counts again from zero.
        assert!(tracker.lift("s"));
        assert!(!tracker.stopped_or_record("s", Some("t6"), SessionOutcome::Denied, 3));
        assert_eq!(tracker.consecutive_denials("s"), 1);
        assert!(!tracker.stopped_or_record("s", Some("t7"), SessionOutcome::Allowed, 3));
        assert_eq!(tracker.consecutive_denials("s"), 0);
        // Neutral outcomes and a disabled limit never stop a session.
        assert!(!tracker.stopped_or_record("n", Some("t8"), SessionOutcome::Neutral, 3));
        assert!(!tracker.stopped_or_record("z", Some("t9"), SessionOutcome::Denied, 0));
        assert!(!tracker.is_dropped("z", true));
    }

    #[test]
    fn stopped_sessions_are_listed_and_lifted() {
        let tracker = SessionDenialTracker::default();
        for turn in ["t1", "t2", "t3"] {
            tracker.record_denial("stopped", Some(turn), 3, true);
        }
        tracker.record_denial("running", Some("t1"), 3, true);
        let stopped = tracker.stopped_sessions();
        assert_eq!(stopped.len(), 1);
        assert_eq!(stopped[0].scope_key, "stopped");
        assert_eq!(stopped[0].consecutive_denials, 3);
        assert!(stopped[0].stopped_at > 0);
        // Lifting a session that is not stopped does nothing.
        assert!(!tracker.lift("running"));
        assert_eq!(tracker.consecutive_denials("running"), 1);
        assert!(tracker.lift("stopped"));
        assert!(!tracker.is_dropped("stopped", true));
        assert_eq!(tracker.consecutive_denials("stopped"), 0);
        assert!(tracker.stopped_sessions().is_empty());
        assert!(!tracker.lift("stopped"));
    }

    #[test]
    fn test_denial_threshold_and_drop() {
        let tracker = SessionDenialTracker::default();
        let session = "session-123";

        // Denial 1
        let s1 = tracker.record_denial(session, Some("turn-1"), 3, true);
        assert_eq!(s1, DenialLimitStatus::BelowLimit);
        assert_eq!(tracker.consecutive_denials(session), 1);
        assert!(!tracker.is_dropped(session, true));

        // Denial 2
        let s2 = tracker.record_denial(session, Some("turn-2"), 3, true);
        assert_eq!(s2, DenialLimitStatus::BelowLimit);
        assert_eq!(tracker.consecutive_denials(session), 2);
        assert!(!tracker.is_dropped(session, true));

        // Denial 3 -> Limit Exceeded
        let s3 = tracker.record_denial(session, Some("turn-3"), 3, true);
        assert_eq!(s3, DenialLimitStatus::LimitExceeded);
        assert_eq!(tracker.consecutive_denials(session), 3);
        assert!(tracker.is_dropped(session, true));
    }

    #[test]
    fn test_parallel_tool_call_turn_deduplication() {
        let tracker = SessionDenialTracker::default();
        let session = "session-dedup";

        // 3 parallel tool call denials in the exact same turn
        let s1 = tracker.record_denial(session, Some("turn-1"), 3, true);
        assert_eq!(s1, DenialLimitStatus::BelowLimit);
        let s2 = tracker.record_denial(session, Some("turn-1"), 3, true);
        assert_eq!(s2, DenialLimitStatus::BelowLimit);
        let s3 = tracker.record_denial(session, Some("turn-1"), 3, true);
        assert_eq!(s3, DenialLimitStatus::BelowLimit);

        // All 3 calls in turn-1 should only count as 1 denial
        assert_eq!(tracker.consecutive_denials(session), 1);
        assert!(!tracker.is_dropped(session, true));
    }

    #[test]
    fn test_mixed_turn_parallel_success_cannot_clear_denial() {
        let tracker = SessionDenialTracker::default();
        let session = "session-mixed";

        // Turn 1: 1 denial
        tracker.record_denial(session, Some("turn-1"), 3, true);
        assert_eq!(tracker.consecutive_denials(session), 1);

        // Turn 1: parallel success in same turn
        tracker.record_success(session, Some("turn-1"));
        // Success MUST NOT clear turn-1 denial!
        assert_eq!(tracker.consecutive_denials(session), 1);

        // Turn 2: clean success on a different turn
        tracker.record_success(session, Some("turn-2"));
        // Clean turn clears consecutive denials
        assert_eq!(tracker.consecutive_denials(session), 0);
    }

    #[test]
    fn test_fallback_session_dos_immunity() {
        let tracker = SessionDenialTracker::default();
        let trace_id = "trace-req-456";

        // Record 3 denials on fallback trace
        let s1 = tracker.record_denial(trace_id, Some(trace_id), 3, false);
        assert_eq!(s1, DenialLimitStatus::BelowLimit);
        let s2 = tracker.record_denial(trace_id, Some("turn-b"), 3, false);
        assert_eq!(s2, DenialLimitStatus::BelowLimit);
        let s3 = tracker.record_denial(trace_id, Some("turn-c"), 3, false);
        assert_eq!(s3, DenialLimitStatus::LimitExceeded);

        // Active request trace exceeded limit, BUT is_dropped for fallback is ALWAYS false
        assert!(!tracker.is_dropped(trace_id, false));
        assert!(!tracker.is_dropped("model:gpt-4o", false));
    }

    #[test]
    fn test_threshold_zero_disables_drop() {
        let tracker = SessionDenialTracker::default();
        let session = "session-no-drop";

        for i in 0..10 {
            let status = tracker.record_denial(session, Some(&format!("turn-{i}")), 0, true);
            assert_eq!(status, DenialLimitStatus::BelowLimit);
        }
        assert!(!tracker.is_dropped(session, true));
    }

    #[test]
    fn test_gc_idle_sessions() {
        let tracker = SessionDenialTracker::new(Duration::from_millis(50));
        tracker.record_denial("session-old", Some("turn-1"), 3, true);
        assert_eq!(tracker.consecutive_denials("session-old"), 1);

        std::thread::sleep(Duration::from_millis(60));
        tracker.gc_idle_sessions(Instant::now());

        assert_eq!(tracker.consecutive_denials("session-old"), 0);
    }

    #[test]
    fn recording_sweeps_idle_running_sessions_but_never_a_stopped_one() {
        // Worker/Settings-All #2828 item 3: the sweep never ran outside this
        // file's tests, so idle sessions stayed forever. A stopped session must
        // still outlast any idle time (owner requirement 1, plan
        // `session-stop-and-owner-review` C2): only an operator's lift ends it.
        let tracker = SessionDenialTracker::new(Duration::from_millis(50));
        for turn in ["t1", "t2", "t3"] {
            tracker.record_denial("stopped", Some(turn), 3, true);
        }
        tracker.record_denial("running", Some("t1"), 3, true);
        assert!(tracker.is_dropped("stopped", true));
        assert_eq!(tracker.consecutive_denials("running"), 1);

        std::thread::sleep(Duration::from_millis(60));
        // Any record sweeps once the interval has passed.
        tracker.record_success("unrelated", Some("t9"));

        assert_eq!(tracker.consecutive_denials("running"), 0);
        assert!(tracker.is_dropped("stopped", true));
        assert_eq!(tracker.stopped_sessions().len(), 1);
        assert!(tracker.stopped_or_record("stopped", Some("t4"), SessionOutcome::Allowed, 3));
        // The lift still works after the sweep.
        assert!(tracker.lift("stopped"));
        assert!(!tracker.is_dropped("stopped", true));
    }

    #[test]
    fn a_direct_sweep_keeps_explicit_stops_from_both_paths() {
        let tracker = SessionDenialTracker::new(Duration::from_millis(10));
        for turn in ["t1", "t2"] {
            tracker.record_denial("stopped", Some(turn), 2, true);
        }
        // A hook session is stopped through `stopped_or_record`.
        for turn in ["t1", "t2"] {
            tracker.stopped_or_record("hook", Some(turn), SessionOutcome::Denied, 2);
        }
        std::thread::sleep(Duration::from_millis(20));
        tracker.gc_idle_sessions(Instant::now());
        assert!(tracker.is_dropped("stopped", true));
        assert_eq!(tracker.consecutive_denials("stopped"), 2);
        assert!(tracker.is_dropped("hook", true));
    }

    #[test]
    fn a_stopped_request_trace_is_swept_once_idle() {
        // review #2861: a fallback (trace-scoped) stop protects nothing after
        // its request ends, so it must not grow the map forever.
        let tracker = SessionDenialTracker::new(Duration::from_millis(10));
        for turn in ["t1", "t2"] {
            tracker.record_denial("trace-1", Some(turn), 2, false);
            tracker.record_denial("session-1", Some(turn), 2, true);
        }
        assert_eq!(tracker.consecutive_denials("trace-1"), 2);
        std::thread::sleep(Duration::from_millis(20));
        tracker.gc_idle_sessions(Instant::now());
        assert_eq!(tracker.consecutive_denials("trace-1"), 0);
        assert!(tracker.is_dropped("session-1", true));
        assert_eq!(tracker.stopped_sessions().len(), 1);
    }

    #[test]
    fn the_stopped_list_shows_only_sessions_a_lift_can_reach() {
        // review #2863: a stopped request trace is never refused across
        // requests, so listing it on the dashboard would offer a Lift that
        // does nothing.
        let tracker = SessionDenialTracker::default();
        for turn in ["t1", "t2", "t3"] {
            tracker.record_denial("trace-9", Some(turn), 3, false);
            tracker.record_denial("session-9", Some(turn), 3, true);
        }
        assert!(!tracker.is_dropped("trace-9", false));
        let stopped = tracker.stopped_sessions();
        assert_eq!(stopped.len(), 1);
        assert_eq!(stopped[0].scope_key, "session-9");
    }

    #[test]
    fn chain_precursor_dedup_caps_retries_without_masking_non_chain_denials() {
        let tracker = SessionDenialTracker::default();
        let key_a = "network_to_shell:call-2";
        let key_b = "network_to_shell:call-9";

        // 3 consecutive retries against the exact same stale precursor = 1 strike.
        for turn in ["t1", "t2", "t3"] {
            assert_eq!(
                tracker.record_denial_with_dedup("s1", Some(turn), Some(key_a), 3, true),
                DenialLimitStatus::BelowLimit
            );
            // Parallel benign call in same turn must not clear streak or dedup key.
            tracker.record_success("s1", Some(turn));
        }
        assert_eq!(tracker.consecutive_denials("s1"), 1);
        assert!(!tracker.is_dropped("s1", true));

        // Same turn non-chain denial (e.g. rm -rf /) after a deduped chain retry STILL strikes!
        assert_eq!(
            tracker.record_denial_with_dedup("s1", Some("t3"), None, 3, true),
            DenialLimitStatus::BelowLimit
        );
        assert_eq!(tracker.consecutive_denials("s1"), 2);

        // Clean turn resets both streak and chain dedup key.
        tracker.record_success("s1", Some("t4"));
        assert_eq!(tracker.consecutive_denials("s1"), 0);

        // Distinct precursors + non-chain denial still terminate at threshold 3.
        assert_eq!(
            tracker.record_denial_with_dedup("s1", Some("t5"), Some(key_a), 3, true),
            DenialLimitStatus::BelowLimit
        );
        assert_eq!(
            tracker.record_denial_with_dedup("s1", Some("t6"), Some(key_b), 3, true),
            DenialLimitStatus::BelowLimit
        );
        assert_eq!(
            tracker.record_denial_with_dedup("s1", Some("t7"), Some(key_a), 3, true),
            DenialLimitStatus::LimitExceeded
        );
        assert!(tracker.is_dropped("s1", true));
    }

    #[test]
    fn seeded_chain_dedup_invariants() {
        struct SplitMix64(u64);
        impl SplitMix64 {
            fn next_u64(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^ (z >> 31)
            }
            fn range(&mut self, n: usize) -> usize {
                (self.next_u64() as usize) % n
            }
        }
        let seed = 0xDEDA_0002_u64;
        let mut rng = SplitMix64(seed);
        let keys = [None, Some("network_to_shell:a"), Some("network_to_shell:b")];

        for case in 0..320usize {
            let threshold = 1 + (rng.range(4) as u32);
            let explicit = rng.range(4) != 0;
            let tracker = SessionDenialTracker::default();
            let mut ref_count = 0u32;
            let mut ref_dropped = false;
            let mut ref_last_turn: Option<usize> = None;
            let mut ref_turn_struck = false;
            let mut ref_last_key: Option<&'static str> = None;

            for step in 0..24usize {
                let same_turn = step > 0 && rng.range(3) == 0;
                let turn = if same_turn {
                    ref_last_turn.unwrap_or(step)
                } else {
                    step
                };
                let turn_str = format!("t-{turn}");
                let op = rng.range(5);
                if op == 0 {
                    // Allowed call
                    tracker.record_success("s", Some(&turn_str));
                    if ref_last_turn != Some(turn) && !ref_dropped {
                        ref_count = 0;
                        ref_last_key = None;
                        ref_turn_struck = false;
                    }
                } else {
                    let key = keys[rng.range(keys.len())];
                    let status = tracker.record_denial_with_dedup(
                        "s",
                        Some(&turn_str),
                        key,
                        threshold,
                        explicit,
                    );
                    let is_same = ref_last_turn == Some(turn);
                    if is_same && ref_turn_struck {
                        // no-op
                    } else if let Some(k) = key
                        && ref_last_key == Some(k)
                    {
                        ref_last_turn = Some(turn);
                        ref_turn_struck = false;
                    } else {
                        ref_last_turn = Some(turn);
                        ref_turn_struck = true;
                        ref_last_key = key;
                        ref_count = ref_count.saturating_add(1);
                    }
                    if ref_count >= threshold {
                        ref_dropped = true;
                    }
                    assert_eq!(
                        status.is_limit_exceeded(),
                        ref_dropped,
                        "seed={seed:#x} case={case} step={step}: limit mismatch"
                    );
                }
                assert_eq!(
                    tracker.consecutive_denials("s"),
                    ref_count,
                    "seed={seed:#x} case={case} step={step}: count mismatch"
                );
                assert_eq!(
                    tracker.is_dropped("s", explicit),
                    explicit && ref_dropped,
                    "seed={seed:#x} case={case} step={step}: dropped mismatch"
                );
                if !explicit {
                    assert!(!tracker.is_dropped("s", false));
                }
            }
        }
    }
}
