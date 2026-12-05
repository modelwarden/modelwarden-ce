use dashmap::DashMap;
use dashmap::mapref::entry::{Entry, OccupiedEntry, VacantEntry};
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
#[derive(Clone)]
struct SessionDenialState {
    consecutive_denials: u32,
    last_denied_turn_id: Option<String>,
    last_activity: Instant,
    dropped: bool,
    /// When the denial limit stopped the session (seconds since the epoch).
    stopped_at: Option<u64>,
    /// A client-declared session rather than a request trace. Only such a
    /// stop outlasts idle time: a trace never returns after its request.
    explicit: bool,
    #[cfg(any(test, feature = "test-helpers"))]
    drop_probe: Option<std::sync::Arc<SessionStateDropProbe>>,
}

impl SessionDenialState {
    fn new(now: Instant, explicit: bool) -> Self {
        Self {
            consecutive_denials: 0,
            last_denied_turn_id: None,
            last_activity: now,
            dropped: false,
            stopped_at: None,
            explicit,
            #[cfg(any(test, feature = "test-helpers"))]
            drop_probe: None,
        }
    }

    /// Kept by the idle sweep: active, or an explicit session's stop, which
    /// only an operator's lift ends (owner requirement 1, plan
    /// `session-stop-and-owner-review` C2).
    fn outlasts_sweep(&self, now: Instant, idle_ttl: Duration) -> bool {
        (self.dropped && self.explicit)
            || now.saturating_duration_since(self.last_activity) < idle_ttl
    }

    fn apply_denial(
        &mut self,
        turn_id: Option<&str>,
        threshold: u32,
        now: Instant,
    ) -> DenialLimitStatus {
        self.last_activity = now;

        // Deduplicate parallel tool calls within the exact same turn
        let is_same_turn = match (turn_id, self.last_denied_turn_id.as_deref()) {
            (Some(curr), Some(last)) => curr == last,
            _ => false,
        };

        if !is_same_turn {
            self.last_denied_turn_id = turn_id.map(String::from);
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

/// A session update prepared while holding exactly one tracker shard.
///
/// Preparation may collect idle entries, allocate, compare turn identifiers,
/// and read clocks. `commit` only publishes the already prepared state and
/// returns whether the session was stopped on entry. A threshold crossed by
/// this update still returns `false`.
///
/// Keep this guard alive through the caller's short synchronous publication
/// check, then drop it after that check has released its authority lock. Do
/// not await, call another tracker operation, prepare another update, perform
/// audit/response work, or re-enter that authority while this guard is held.
///
/// Dropping without committing preserves an existing entry and removes a
/// private missing-key reservation before releasing its shard.
#[must_use = "commit the prepared session update, or drop it to abandon it"]
pub struct PreparedSessionUpdate<'a> {
    prepared: Option<PreparedSessionEntry<'a>>,
    already_stopped: bool,
    committed: bool,
    #[cfg(any(test, feature = "test-helpers"))]
    drop_observer: Option<std::sync::Arc<SessionStateDropProbe>>,
}

enum PreparedSessionEntry<'a> {
    Occupied {
        candidate: SessionDenialState,
        held: SessionEntryReservation<'a>,
    },
    Vacant(VacantEntry<'a, String, SessionDenialState>),
}

/// Owns the occupied shard independently of the candidate's destructor.
///
/// If candidate destruction unwinds, this guard still removes an abandoned
/// reservation before releasing the shard. Existing entries never set
/// `remove_on_drop`; committing a reservation clears it.
struct SessionEntryReservation<'a> {
    entry: Option<OccupiedEntry<'a, String, SessionDenialState>>,
    remove_on_drop: bool,
}

impl Drop for SessionEntryReservation<'_> {
    fn drop(&mut self) {
        if self.remove_on_drop
            && let Some(entry) = self.entry.take()
        {
            // DashMap removes through this already-held entry. It does not
            // reacquire a shard or look the key up again. The returned empty
            // reservation/key are destroyed outside the publication check.
            drop(entry.remove_entry());
        }
    }
}

impl PreparedSessionUpdate<'_> {
    /// Publish at most once, retaining displaced state until this guard drops.
    ///
    /// This method does not allocate, read clocks, compare strings, collect
    /// idle entries, destroy session state, or acquire another lock. Repeated
    /// calls return the same precomputed result without swapping again.
    pub fn commit(&mut self) -> bool {
        if !self.committed {
            if let Some(PreparedSessionEntry::Occupied { candidate, held }) = self.prepared.as_mut()
                && let Some(entry) = held.entry.as_mut()
            {
                std::mem::swap(entry.get_mut(), candidate);
                held.remove_on_drop = false;
            }
            self.committed = true;
        }
        self.already_stopped
    }
}

impl Drop for PreparedSessionUpdate<'_> {
    fn drop(&mut self) {
        if let Some(prepared) = self.prepared.take() {
            match prepared {
                PreparedSessionEntry::Occupied { candidate, held } => {
                    // On commit this is the displaced state; otherwise it is
                    // the unpublished candidate. Destroy it after admission
                    // unlocks, but before releasing the tracker shard.
                    //
                    // `held` is a separate local RAII guard, so its reservation
                    // cleanup also runs if this destruction unwinds.
                    #[cfg(any(test, feature = "test-helpers"))]
                    let candidate = {
                        let mut candidate = candidate;
                        if let Some(observer) = self.drop_observer.take() {
                            // Inject only into the state this guard owns at
                            // destruction: unpublished on rejection, displaced
                            // on commit. It never enters live state or Clone.
                            candidate.drop_probe = Some(observer);
                        }
                        candidate
                    };
                    drop(candidate);
                    drop(held);
                }
                PreparedSessionEntry::Vacant(entry) => drop(entry),
            }
        }
    }
}

#[cfg(any(test, feature = "test-helpers"))]
struct SessionStateDropProbe {
    action: Option<Box<dyn FnOnce() + Send + Sync>>,
}

#[cfg(any(test, feature = "test-helpers"))]
impl Drop for SessionStateDropProbe {
    fn drop(&mut self) {
        if let Some(action) = self.action.take() {
            action();
        }
    }
}

#[cfg(any(test, feature = "test-helpers"))]
impl PreparedSessionUpdate<'_> {
    /// Attach one observer to the state this guard will destroy.
    ///
    /// Register after preparation and before the tested publication check,
    /// outside admission. The observer remains on this guard until Drop, so
    /// commit cannot publish or clone it. It then observes the unpublished
    /// candidate on rejection or the displaced old state on successful commit.
    ///
    /// Returns false for vacant/no-state updates, repeated registration,
    /// registration after commit, or an already instrumented internal state.
    ///
    /// The callback must be bounded and non-panicking. It may coordinate only
    /// through the test's message protocol: never call/re-enter this tracker,
    /// acquire/check admission, join a worker, or assert from the callback.
    /// An independent worker performs admission and nonblocking shard checks;
    /// finish dropping guards before joining workers or asserting results.
    pub fn observe_state_drop_for_test(
        &mut self,
        observer: impl FnOnce() + Send + Sync + 'static,
    ) -> bool {
        if self.committed || self.drop_observer.is_some() {
            return false;
        }
        let eligible = match self.prepared.as_ref() {
            Some(PreparedSessionEntry::Occupied { candidate, held }) => {
                candidate.drop_probe.is_none()
                    && held
                        .entry
                        .as_ref()
                        .is_some_and(|entry| entry.get().drop_probe.is_none())
            }
            _ => false,
        };
        if !eligible {
            return false;
        }
        self.drop_observer = Some(std::sync::Arc::new(SessionStateDropProbe {
            action: Some(Box::new(observer)),
        }));
        true
    }
}

/// Thread-safe tracker for consecutive tool call denials.
///
/// Designed to prevent agent loop abuse while protecting against DoS:
/// 1. Consecutive denials are tracked per explicit session or per request trace.
/// 2. Parallel tool calls in the same turn (sharing `turn_id`) are deduplicated (at most 1 denial strike per turn).
/// 3. In a mixed turn with both denials and successes, `record_success` is a no-op so clean parallel calls cannot clear strikes.
/// 4. Fallback sessions (`!is_explicit`) are scoped strictly to their active request trace ID and never accumulate cross-request bans.
/// 5. Idle sessions that are not stopped are dropped as calls are recorded, so the map stays bounded.
///    A stopped session never idles out: only an operator lift ends it.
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
        entry.apply_denial(turn_id, threshold, now)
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

    /// Whether `scope_key` is stopped and, when it is not, record `outcome`, in
    /// one step under the session's map lock. A hook call decides its final
    /// verdict with this (plan `session-stop-and-owner-review` C2), so an
    /// operator's lift or a parallel call crossing the threshold is ordered
    /// against it: either it happened first and this call sees it, or this
    /// call's outcome counts first. Returns `true` when the session was already
    /// stopped; then nothing is recorded (a stopped session takes no strikes
    /// and no resets). Its key is the hook's own session id, so the session is
    /// explicit.
    pub fn stopped_or_record(
        &self,
        scope_key: &str,
        turn_id: Option<&str>,
        outcome: SessionOutcome,
        threshold: u32,
    ) -> bool {
        let now = Instant::now();
        self.collect_idle(now);
        match self.sessions.entry(scope_key.to_string()) {
            dashmap::mapref::entry::Entry::Occupied(mut entry) => {
                let state = entry.get_mut();
                state.explicit = true;
                if state.dropped {
                    return true;
                }
                match outcome {
                    SessionOutcome::Denied if threshold > 0 => {
                        state.apply_denial(turn_id, threshold, now);
                    }
                    SessionOutcome::Allowed => state.apply_success(turn_id, now),
                    _ => {}
                }
                false
            }
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                if outcome == SessionOutcome::Denied && threshold > 0 {
                    let mut state = SessionDenialState::new(now, true);
                    state.apply_denial(turn_id, threshold, now);
                    entry.insert(state);
                }
                false
            }
        }
    }

    /// Prepare the exact stopped-check/record transition for a hook session.
    ///
    /// Idle collection finishes before acquiring this update's one shard.
    /// The complete candidate, including turn-id allocation and stop time,
    /// is computed here rather than inside the caller's publication check.
    ///
    /// The hook session is explicit, matching [`Self::stopped_or_record`].
    /// Missing Allowed/Neutral outcomes and a disabled denial threshold retain
    /// a vacant guard and never insert an entry, even after commit.
    pub fn prepare_stopped_or_record(
        &self,
        session_id: &str,
        turn_id: Option<&str>,
        outcome: SessionOutcome,
        max_denials: u32,
    ) -> PreparedSessionUpdate<'_> {
        let now = Instant::now();
        self.collect_idle(now);
        match self.sessions.entry(session_id.to_string()) {
            Entry::Occupied(entry) => {
                let mut candidate = entry.get().clone();
                candidate.explicit = true;
                let already_stopped = candidate.dropped;
                if !already_stopped {
                    match outcome {
                        SessionOutcome::Denied if max_denials > 0 => {
                            candidate.apply_denial(turn_id, max_denials, now);
                        }
                        SessionOutcome::Allowed => candidate.apply_success(turn_id, now),
                        _ => {}
                    }
                }
                PreparedSessionUpdate {
                    prepared: Some(PreparedSessionEntry::Occupied {
                        candidate,
                        held: SessionEntryReservation {
                            entry: Some(entry),
                            remove_on_drop: false,
                        },
                    }),
                    already_stopped,
                    committed: false,
                    #[cfg(any(test, feature = "test-helpers"))]
                    drop_observer: None,
                }
            }
            Entry::Vacant(entry) if outcome == SessionOutcome::Denied && max_denials > 0 => {
                let mut candidate = SessionDenialState::new(now, true);
                candidate.apply_denial(turn_id, max_denials, now);
                // The reservation is hidden behind this same shard. Complete
                // candidate preparation precedes insertion; constructing its
                // cleanup owner afterward performs no fallible user work.
                let entry = entry.insert_entry(SessionDenialState::new(now, true));
                PreparedSessionUpdate {
                    prepared: Some(PreparedSessionEntry::Occupied {
                        candidate,
                        held: SessionEntryReservation {
                            entry: Some(entry),
                            remove_on_drop: true,
                        },
                    }),
                    already_stopped: false,
                    committed: false,
                    #[cfg(any(test, feature = "test-helpers"))]
                    drop_observer: None,
                }
            }
            Entry::Vacant(entry) => PreparedSessionUpdate {
                prepared: Some(PreparedSessionEntry::Vacant(entry)),
                already_stopped: false,
                committed: false,
                #[cfg(any(test, feature = "test-helpers"))]
                drop_observer: None,
            },
        }
    }

    /// Nonblocking test observation of the selected shard's contention.
    ///
    /// Call only on the independent observer worker, outside admission and
    /// outside the destructor callback. This reveals no state, reservation,
    /// count, lock handle or authority. Returns true when the selected shard
    /// is locked; otherwise false, whether or not the entry exists.
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn shard_is_held_for_test(&self, session_id: &str) -> bool {
        matches!(
            self.sessions.try_get(session_id),
            dashmap::try_result::TryResult::Locked
        )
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
    /// ([`Self::is_dropped`]), so a Lift on it would do nothing.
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
    /// request trace goes, since its trace never returns.
    pub fn gc_idle_sessions(&self, now: Instant) {
        self.sessions
            .retain(|_, state| state.outlasts_sweep(now, self.idle_ttl));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        // The sweep never ran outside this file's tests, so idle sessions
        // stayed forever. A stopped session must still outlast any idle time
        // (owner requirement 1, plan `session-stop-and-owner-review` C2): only
        // an operator's lift ends it.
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
        // A fallback (trace-scoped) stop protects nothing after its request
        // ends, so it must not grow the map forever.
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
        // A stopped request trace is never refused across requests, so listing
        // it on the dashboard would offer a Lift that does nothing.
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
}

#[cfg(test)]
mod prepared_update_tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::{Arc, Mutex, mpsc};

    type StateSnapshot = (u32, Option<String>, Instant, bool, Option<u64>, bool);

    // Call only after the prepared guard has been dropped.
    fn snapshot(tracker: &SessionDenialTracker, key: &str) -> Option<StateSnapshot> {
        tracker.sessions.get(key).map(|state| {
            (
                state.consecutive_denials,
                state.last_denied_turn_id.clone(),
                state.last_activity,
                state.dropped,
                state.stopped_at,
                state.explicit,
            )
        })
    }

    #[test]
    fn prepared_denials_commit_once_and_crossing_returns_false() {
        let tracker = SessionDenialTracker::default();

        let mut first =
            tracker.prepare_stopped_or_record("s", Some("t1"), SessionOutcome::Denied, 2);
        assert!(!first.commit());
        assert!(!first.commit());
        drop(first);
        assert_eq!(tracker.consecutive_denials("s"), 1);
        assert!(!tracker.is_dropped("s", true));

        let mut same_turn =
            tracker.prepare_stopped_or_record("s", Some("t1"), SessionOutcome::Denied, 2);
        assert!(!same_turn.commit());
        assert!(!same_turn.commit());
        drop(same_turn);
        assert_eq!(tracker.consecutive_denials("s"), 1);

        let mut crossing =
            tracker.prepare_stopped_or_record("s", Some("t2"), SessionOutcome::Denied, 2);
        assert!(
            !crossing.commit(),
            "the crossing call was not stopped on entry"
        );
        assert!(!crossing.commit());
        drop(crossing);
        let state = snapshot(&tracker, "s").unwrap();
        assert_eq!(state.0, 2);
        assert_eq!(state.1.as_deref(), Some("t2"));
        assert!(state.3);
        assert!(state.4.is_some());
        assert!(state.5);
    }

    #[test]
    fn prepared_allowed_preserves_mixed_turn_and_resets_clean_turn() {
        let tracker = SessionDenialTracker::default();
        tracker.record_denial("s", Some("t1"), 8, false);

        let mut same_turn =
            tracker.prepare_stopped_or_record("s", Some("t1"), SessionOutcome::Allowed, 8);
        assert!(!same_turn.commit());
        assert!(!same_turn.commit());
        drop(same_turn);
        assert_eq!(tracker.consecutive_denials("s"), 1);
        assert!(snapshot(&tracker, "s").unwrap().5);

        let mut clean_turn =
            tracker.prepare_stopped_or_record("s", Some("t2"), SessionOutcome::Allowed, 8);
        assert!(!clean_turn.commit());
        assert!(!clean_turn.commit());
        drop(clean_turn);
        assert_eq!(tracker.consecutive_denials("s"), 0);
        assert!(!tracker.is_dropped("s", true));
    }

    #[test]
    fn prepared_neutral_only_promotes_an_existing_key() {
        let tracker = SessionDenialTracker::default();
        tracker.record_denial("s", Some("t1"), 8, false);
        let mut expected = snapshot(&tracker, "s").unwrap();
        expected.5 = true;

        let mut prepared =
            tracker.prepare_stopped_or_record("s", Some("t2"), SessionOutcome::Neutral, 8);
        assert!(!prepared.commit());
        assert!(!prepared.commit());
        drop(prepared);
        assert_eq!(snapshot(&tracker, "s"), Some(expected));
    }

    #[test]
    fn prepared_threshold_zero_matches_existing_and_vacant_behavior() {
        let tracker = SessionDenialTracker::default();

        for (outcome, threshold) in [
            (SessionOutcome::Allowed, 8),
            (SessionOutcome::Neutral, 8),
            (SessionOutcome::Denied, 0),
            (SessionOutcome::Allowed, 0),
            (SessionOutcome::Neutral, 0),
        ] {
            let mut prepared =
                tracker.prepare_stopped_or_record("vacant", Some("t1"), outcome, threshold);
            assert!(matches!(
                prepared.prepared.as_ref(),
                Some(PreparedSessionEntry::Vacant(_))
            ));
            assert!(!prepared.commit());
            assert!(!prepared.commit());
            drop(prepared);
            assert!(snapshot(&tracker, "vacant").is_none());
        }

        tracker.record_denial("existing", Some("t1"), 8, false);
        let mut expected = snapshot(&tracker, "existing").unwrap();
        expected.5 = true;
        let mut disabled =
            tracker.prepare_stopped_or_record("existing", Some("t2"), SessionOutcome::Denied, 0);
        assert!(!disabled.commit());
        drop(disabled);
        assert_eq!(snapshot(&tracker, "existing"), Some(expected));

        let mut allowed =
            tracker.prepare_stopped_or_record("existing", Some("t2"), SessionOutcome::Allowed, 0);
        assert!(!allowed.commit());
        drop(allowed);
        assert_eq!(tracker.consecutive_denials("existing"), 0);
    }

    #[test]
    fn prepared_already_stopped_promotes_explicit_without_recording() {
        let tracker = SessionDenialTracker::default();
        tracker.record_denial("s", Some("t1"), 1, false);
        let mut expected = snapshot(&tracker, "s").unwrap();
        assert!(!expected.5);
        expected.5 = true;

        for outcome in [
            SessionOutcome::Denied,
            SessionOutcome::Allowed,
            SessionOutcome::Neutral,
        ] {
            let mut prepared = tracker.prepare_stopped_or_record("s", Some("later"), outcome, 0);
            assert!(prepared.commit());
            assert!(prepared.commit());
            drop(prepared);
            assert_eq!(snapshot(&tracker, "s"), Some(expected.clone()));
        }
    }

    #[test]
    fn dropping_existing_preparations_preserves_all_session_state() {
        for stopped in [false, true] {
            for outcome in [
                SessionOutcome::Denied,
                SessionOutcome::Allowed,
                SessionOutcome::Neutral,
            ] {
                for threshold in [0, 3] {
                    let tracker = SessionDenialTracker::default();
                    tracker.record_denial(
                        "s",
                        Some("original-turn"),
                        if stopped { 1 } else { 8 },
                        false,
                    );
                    let before = snapshot(&tracker, "s");
                    let prepared = tracker.prepare_stopped_or_record(
                        "s",
                        Some("new-turn"),
                        outcome,
                        threshold,
                    );
                    assert_eq!(prepared.already_stopped, stopped);
                    drop(prepared);
                    assert_eq!(snapshot(&tracker, "s"), before);
                }
            }
        }
    }

    #[test]
    fn rejected_missing_reservation_is_gone_before_reader_observes_key() {
        let tracker = Arc::new(SessionDenialTracker::default());
        let prepared =
            tracker.prepare_stopped_or_record("missing", Some("t1"), SessionOutcome::Denied, 1);
        let (locked_tx, locked_rx) = mpsc::channel();
        let (visible_tx, visible_rx) = mpsc::channel();
        let reader_tracker = Arc::clone(&tracker);
        let reader = std::thread::spawn(move || {
            let locked = matches!(
                reader_tracker.sessions.try_get("missing"),
                dashmap::try_result::TryResult::Locked
            );
            locked_tx.send(locked).unwrap();
            // A real reader cannot pass the retained shard until cleanup.
            let visible = reader_tracker.sessions.contains_key("missing");
            visible_tx.send(visible).unwrap();
        });

        assert!(locked_rx.recv_timeout(Duration::from_secs(5)).unwrap());
        drop(prepared);
        assert!(!visible_rx.recv_timeout(Duration::from_secs(5)).unwrap());
        reader.join().unwrap();
        assert!(snapshot(&tracker, "missing").is_none());
    }

    #[test]
    fn caller_unwind_cleans_missing_and_preserves_existing() {
        let tracker = SessionDenialTracker::default();
        tracker.record_denial("existing", Some("t1"), 8, false);
        let before = snapshot(&tracker, "existing");

        for (key, outcome) in [
            ("missing", SessionOutcome::Denied),
            ("existing", SessionOutcome::Denied),
            ("existing", SessionOutcome::Allowed),
        ] {
            let result = catch_unwind(AssertUnwindSafe(|| {
                let prepared = tracker.prepare_stopped_or_record(key, Some("t2"), outcome, 3);
                assert!(prepared.prepared.is_some());
                panic!("injected caller unwind after preparation");
            }));
            assert!(result.is_err());
            assert!(snapshot(&tracker, "missing").is_none());
            assert_eq!(snapshot(&tracker, "existing"), before);
        }
    }

    #[test]
    fn candidate_drop_unwind_still_removes_missing_reservation() {
        let tracker = SessionDenialTracker::default();
        let result = catch_unwind(AssertUnwindSafe(|| {
            let mut prepared =
                tracker.prepare_stopped_or_record("missing", Some("t1"), SessionOutcome::Denied, 3);
            match prepared.prepared.as_mut() {
                Some(PreparedSessionEntry::Occupied { candidate, .. }) => {
                    candidate.drop_probe = Some(Arc::new(SessionStateDropProbe {
                        action: Some(Box::new(|| {
                            panic!("injected candidate destructor unwind");
                        })),
                    }));
                }
                _ => panic!("a missing denial must own a reservation"),
            }
            // This is a normal drop that starts unwinding in the candidate.
            // The separate held-entry RAII owner must still remove the key.
            drop(prepared);
        }));
        assert!(result.is_err());
        assert!(snapshot(&tracker, "missing").is_none());
    }

    #[test]
    fn prepared_state_drops_after_boundary_before_shard_release() {
        for committed in [false, true] {
            let tracker = Arc::new(SessionDenialTracker::default());
            tracker.record_denial("s", Some("t1"), 8, false);
            let boundary = Arc::new(Mutex::new(()));
            let (observed_tx, observed_rx) = mpsc::channel();

            let mut prepared =
                tracker.prepare_stopped_or_record("s", Some("t2"), SessionOutcome::Denied, 8);
            let probe_tracker = Arc::downgrade(&tracker);
            let probe_boundary = Arc::clone(&boundary);
            let probe = Arc::new(SessionStateDropProbe {
                action: Some(Box::new(move || {
                    let tracker = probe_tracker.upgrade().unwrap();
                    let observation = std::thread::spawn(move || {
                        let boundary_is_free = probe_boundary.try_lock().is_ok();
                        let shard_is_held = matches!(
                            tracker.sessions.try_get("s"),
                            dashmap::try_result::TryResult::Locked
                        );
                        (boundary_is_free, shard_is_held)
                    })
                    .join()
                    .unwrap();
                    observed_tx.send(observation).unwrap();
                })),
            });

            // Attach only after preparation. The probe is never cloned into
            // both the candidate and live state, and carries no authority.
            match prepared.prepared.as_mut() {
                Some(PreparedSessionEntry::Occupied { candidate, held }) => {
                    if committed {
                        held.entry.as_mut().unwrap().get_mut().drop_probe = Some(probe);
                    } else {
                        candidate.drop_probe = Some(probe);
                    }
                }
                _ => panic!("the seeded session must be occupied"),
            }

            {
                let publication_boundary = boundary.lock().unwrap();
                if committed {
                    assert!(!prepared.commit());
                    assert!(!prepared.commit());
                }
                // The caller, rather than `commit`, releases this boundary.
                drop(publication_boundary);
            }
            drop(prepared);
            assert_eq!(
                observed_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
                (true, true),
                "state destruction must follow boundary unlock and precede shard unlock"
            );
            assert_eq!(
                tracker.consecutive_denials("s"),
                if committed { 2 } else { 1 }
            );
        }
    }

    #[test]
    fn preparation_collects_idle_before_retaining_a_shard() {
        let tracker = SessionDenialTracker::new(Duration::from_secs(1));
        tracker.record_denial("idle", Some("t1"), 8, false);
        let stale = Instant::now().checked_sub(Duration::from_secs(60)).unwrap();
        {
            let mut state = tracker.sessions.get_mut("idle").unwrap();
            state.last_activity = stale;
        }
        *tracker.last_gc.lock().unwrap() = stale;

        let prepared =
            tracker.prepare_stopped_or_record("new", Some("t2"), SessionOutcome::Denied, 8);
        drop(prepared);
        assert!(snapshot(&tracker, "idle").is_none());
        assert!(snapshot(&tracker, "new").is_none());
    }
}

#[cfg(test)]
mod lease_bridge_tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, mpsc};

    #[test]
    fn test_helper_observer_is_one_shot_and_never_published_into_live_state() {
        for committed in [false, true] {
            let tracker = SessionDenialTracker::default();
            tracker.record_denial("s", Some("t1"), 8, false);
            let observed = Arc::new(AtomicUsize::new(0));
            let mut prepared =
                tracker.prepare_stopped_or_record("s", Some("t2"), SessionOutcome::Denied, 8);
            let first = Arc::clone(&observed);
            assert!(prepared.observe_state_drop_for_test(move || {
                first.fetch_add(1, Ordering::SeqCst);
            }));
            let duplicate = Arc::clone(&observed);
            assert!(!prepared.observe_state_drop_for_test(move || {
                duplicate.fetch_add(100, Ordering::SeqCst);
            }));
            assert_eq!(observed.load(Ordering::SeqCst), 0);
            if committed {
                assert!(!prepared.commit());
                assert!(!prepared.commit());
                assert_eq!(observed.load(Ordering::SeqCst), 0);
            }
            drop(prepared);
            assert_eq!(observed.load(Ordering::SeqCst), 1);
            assert_eq!(
                tracker.consecutive_denials("s"),
                if committed { 2 } else { 1 }
            );

            // A later preparation clones normal tracker state. It must not
            // clone/re-arm the prior observer, and live-state removal must
            // not invoke it again.
            let later =
                tracker.prepare_stopped_or_record("s", Some("t3"), SessionOutcome::Neutral, 8);
            drop(later);
            tracker.clear("s");
            assert_eq!(observed.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn test_helper_observer_survives_unwind_and_refuses_vacant_or_late_attachment() {
        let tracker = SessionDenialTracker::default();
        tracker.record_denial("existing", Some("t1"), 8, false);
        for key in ["missing", "existing"] {
            let observed = Arc::new(AtomicUsize::new(0));
            let callback_observed = Arc::clone(&observed);
            let unwound = catch_unwind(AssertUnwindSafe(|| {
                let mut prepared =
                    tracker.prepare_stopped_or_record(key, Some("t2"), SessionOutcome::Denied, 8);
                assert!(prepared.observe_state_drop_for_test(move || {
                    callback_observed.fetch_add(1, Ordering::SeqCst);
                }));
                panic!("injected owner unwind after observer registration");
            }));
            assert!(unwound.is_err());
            assert_eq!(observed.load(Ordering::SeqCst), 1);
            assert!(!tracker.sessions.contains_key("missing"));
            assert_eq!(tracker.consecutive_denials("existing"), 1);
        }

        let observed = Arc::new(AtomicUsize::new(0));
        let vacant_observed = Arc::clone(&observed);
        let mut vacant =
            tracker.prepare_stopped_or_record("vacant", Some("t1"), SessionOutcome::Allowed, 8);
        assert!(!vacant.observe_state_drop_for_test(move || {
            vacant_observed.fetch_add(1, Ordering::SeqCst);
        }));
        drop(vacant);
        assert!(!tracker.sessions.contains_key("vacant"));

        let late_observed = Arc::clone(&observed);
        let mut committed =
            tracker.prepare_stopped_or_record("existing", Some("t2"), SessionOutcome::Neutral, 8);
        assert!(!committed.commit());
        assert!(!committed.observe_state_drop_for_test(move || {
            late_observed.fetch_add(1, Ordering::SeqCst);
        }));
        drop(committed);
        assert_eq!(observed.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn test_helper_shard_query_is_nonblocking_on_an_independent_worker() {
        let tracker = Arc::new(SessionDenialTracker::default());
        let prepared =
            tracker.prepare_stopped_or_record("missing", Some("t1"), SessionOutcome::Denied, 8);
        let worker_tracker = Arc::clone(&tracker);
        let (observed_tx, observed_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let observed = worker_tracker.shard_is_held_for_test("missing");
            observed_tx.send(observed)
        });
        let observed = observed_rx.recv_timeout(Duration::from_secs(5));
        drop(prepared);
        let joined = worker.join();
        // No assertion/join runs from a destructor callback. Cleanup precedes
        // assertions even if a regression made the observation time out.
        assert!(joined.unwrap().is_ok());
        assert!(observed.unwrap());
        assert!(!tracker.shard_is_held_for_test("missing"));
        assert!(!tracker.sessions.contains_key("missing"));
    }
}
