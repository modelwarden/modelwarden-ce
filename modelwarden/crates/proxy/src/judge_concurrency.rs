use std::collections::VecDeque;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Limits concurrent judge evaluation to one shared slot.
///
/// Waiting callers queue FIFO. A release grants the next waiting ticket
/// under the lock, then wakes its owner after releasing the lock. Grants
/// are counted before waking so later callers cannot take the same slot.
/// Permit construction and destruction happen outside the limiter lock.
#[derive(Clone)]
pub struct JudgeConcurrencyLimiter {
    inner: Arc<Mutex<JudgeConcurrencyInner>>,
}

/// Why no judge slot was granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JudgeCapacityError {
    /// Fail-fast: the slot is busy or earlier callers are queued.
    Exhausted,
    /// The wait reached its deadline without a grant.
    Timeout,
}

/// Point-in-time limiter state for diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JudgeConcurrencySnapshot {
    pub max_permits: u32,
    pub active_permits: u32,
    pub waiting_live: u32,
}

const MAX_PERMITS: u32 = 1;
const WAITING: u8 = 0;
const GRANTED: u8 = 1;
const CANCELLED: u8 = 2;

/// One queued caller. A single CAS from `WAITING` settles the ticket.
/// Dispatch grants it, or its owner cancels it.
struct WaiterSlot {
    state: AtomicU8,
    wake: tokio::sync::Notify,
}

impl WaiterSlot {
    fn new(state: u8) -> Self {
        Self {
            state: AtomicU8::new(state),
            wake: tokio::sync::Notify::new(),
        }
    }

    fn state(&self) -> u8 {
        self.state.load(Ordering::Acquire)
    }

    fn transition(&self, to: u8) -> bool {
        self.state
            .compare_exchange(WAITING, to, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

struct JudgeConcurrencyInner {
    active_permits: u32,
    live: VecDeque<Arc<WaiterSlot>>,
    refusals: RefusalLog,
}

impl JudgeConcurrencyInner {
    /// Skip entries whose owners already settled them.
    fn prune_front(&mut self) {
        while self
            .live
            .front()
            .is_some_and(|slot| slot.state() != WAITING)
        {
            self.live.pop_front();
        }
    }

    /// Grant the single free slot to the earliest unsettled ticket.
    /// Return the ticket to wake after releasing the lock.
    fn dispatch(&mut self) -> Option<Arc<WaiterSlot>> {
        if self.active_permits >= MAX_PERMITS {
            return None;
        }
        while let Some(next) = self.live.pop_front() {
            if next.transition(GRANTED) {
                self.active_permits += 1;
                return Some(next);
            }
        }
        None
    }

    fn remove(&mut self, slot: &Arc<WaiterSlot>) {
        self.live.retain(|queued| !Arc::ptr_eq(queued, slot));
    }

    fn waiting(&self) -> u32 {
        self.live
            .iter()
            .filter(|slot| slot.state() == WAITING)
            .count() as u32
    }
}

/// Capacity refusals in per-minute buckets over a rolling 24 h: slot waits
/// that timed out and fail-fast rejections. Cancellation is uncounted.
#[derive(Default)]
struct RefusalLog {
    buckets: VecDeque<(i64, u64)>,
    last: Option<chrono::DateTime<chrono::Utc>>,
}

const REFUSAL_WINDOW_MINUTES: i64 = 24 * 60;

impl RefusalLog {
    fn record(&mut self, now: chrono::DateTime<chrono::Utc>) {
        let minute = now.timestamp().div_euclid(60);
        match self.buckets.back_mut() {
            Some((bucket, count)) if *bucket == minute => *count += 1,
            _ => self.buckets.push_back((minute, 1)),
        }
        self.prune(minute);
        self.last = Some(now);
    }

    fn prune(&mut self, minute: i64) {
        while self
            .buckets
            .front()
            .is_some_and(|(bucket, _)| *bucket <= minute - REFUSAL_WINDOW_MINUTES)
        {
            self.buckets.pop_front();
        }
    }

    fn count(&self, now: chrono::DateTime<chrono::Utc>) -> u64 {
        let minute = now.timestamp().div_euclid(60);
        self.buckets
            .iter()
            .filter(|(bucket, _)| *bucket > minute - REFUSAL_WINDOW_MINUTES)
            .map(|(_, count)| count)
            .sum()
    }
}

#[cfg(debug_assertions)]
thread_local! {
    /// How many `inner` guards this thread holds (plan M4 check).
    static INNER_LOCK_DEPTH: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// The only way to lock `inner`: it lets debug builds assert that no permit
/// is built or dropped while the guard is held.
struct InnerGuard<'a> {
    guard: MutexGuard<'a, JudgeConcurrencyInner>,
}

impl std::ops::Deref for InnerGuard<'_> {
    type Target = JudgeConcurrencyInner;
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl std::ops::DerefMut for InnerGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for InnerGuard<'_> {
    fn drop(&mut self) {
        #[cfg(debug_assertions)]
        INNER_LOCK_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
    }
}

fn lock_inner(mutex: &Mutex<JudgeConcurrencyInner>) -> InnerGuard<'_> {
    let guard = mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    #[cfg(debug_assertions)]
    INNER_LOCK_DEPTH.with(|depth| depth.set(depth.get() + 1));
    InnerGuard { guard }
}

fn assert_outside_inner_lock() {
    #[cfg(debug_assertions)]
    INNER_LOCK_DEPTH.with(|depth| {
        assert_eq!(
            depth.get(),
            0,
            "a judge permit must never be built or dropped under the limiter lock"
        )
    });
}

fn wake(slot: Option<Arc<WaiterSlot>>) {
    if let Some(slot) = slot {
        // Stores a wakeup when the waiter is not parked yet.
        slot.wake.notify_one();
    }
}

/// A judge-concurrency slot held until this value is dropped.
///
/// The shared accounting stays alive as long as a permit or ticket owns it.
#[must_use = "dropping a judge permit releases its concurrency slot"]
pub struct JudgeConcurrencyPermit {
    inner: Arc<Mutex<JudgeConcurrencyInner>>,
    queued_for: Duration,
    was_queued: bool,
}

impl JudgeConcurrencyPermit {
    /// Build a permit for a slot already counted in `active_permits`.
    fn counted(
        inner: Arc<Mutex<JudgeConcurrencyInner>>,
        queued_for: Duration,
        was_queued: bool,
    ) -> Self {
        assert_outside_inner_lock();
        Self {
            inner,
            queued_for,
            was_queued,
        }
    }

    /// Time spent queued before the grant (zero when granted at once).
    pub fn queued_for(&self) -> Duration {
        self.queued_for
    }

    /// Whether this permit was granted from a queue rather than at once.
    pub fn was_queued(&self) -> bool {
        self.was_queued
    }
}

impl Drop for JudgeConcurrencyPermit {
    fn drop(&mut self) {
        assert_outside_inner_lock();
        let granted = {
            let mut inner = lock_inner(&self.inner);
            // Every permit is accounted for exactly once. The guard is private and
            // permits are not cloneable, so an underflow indicates an internal bug;
            // saturating keeps Drop panic-free if that invariant is ever violated.
            inner.active_permits = inner.active_permits.saturating_sub(1);
            inner.dispatch()
        };
        wake(granted);
    }
}

/// A place in the limiter's queue (or a slot granted at registration).
/// Dropping an unsettled ticket withdraws it; a grant that arrived first is
/// released at once, so cancellation never leaks a slot.
#[must_use = "a ticket holds a queue place or a granted slot until waited on or dropped"]
pub struct JudgeTicket {
    inner: Arc<Mutex<JudgeConcurrencyInner>>,
    slot: Arc<WaiterSlot>,
    registered_at: Instant,
    queued: bool,
    settled: bool,
}

impl JudgeTicket {
    /// Whether a slot has been granted to this ticket.
    pub fn is_granted(&self) -> bool {
        self.slot.state() == GRANTED
    }

    /// Whether the ticket had to queue at registration.
    pub fn was_queued(&self) -> bool {
        self.queued
    }

    /// Wait until a grant or the deadline settles the ticket. A competing
    /// grant wins when dispatch has already settled the ticket.
    pub async fn wait(
        mut self,
        deadline: tokio::time::Instant,
    ) -> Result<JudgeConcurrencyPermit, JudgeCapacityError> {
        loop {
            if self.is_granted() {
                return Ok(self.take_permit());
            }
            tokio::select! {
                biased;
                _ = self.slot.wake.notified() => {}
                _ = tokio::time::sleep_until(deadline) => break,
            }
        }
        if self.slot.transition(CANCELLED) {
            self.settled = true;
            let mut inner = lock_inner(&self.inner);
            inner.remove(&self.slot);
            inner.refusals.record(chrono::Utc::now());
            return Err(JudgeCapacityError::Timeout);
        }
        // While this future owns the ticket, only dispatch can win the CAS.
        debug_assert!(self.is_granted());
        Ok(self.take_permit())
    }

    fn take_permit(&mut self) -> JudgeConcurrencyPermit {
        self.settled = true;
        let queued_for = if self.queued {
            self.registered_at.elapsed()
        } else {
            Duration::ZERO
        };
        JudgeConcurrencyPermit::counted(Arc::clone(&self.inner), queued_for, self.queued)
    }
}

impl Drop for JudgeTicket {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        if self.slot.transition(CANCELLED) {
            lock_inner(&self.inner).remove(&self.slot);
            return;
        }
        if self.slot.state() == GRANTED {
            // Granted but never collected: release the slot (outside the
            // lock), which hands it to the next waiter.
            drop(self.take_permit());
        }
    }
}

impl Default for JudgeConcurrencyLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl JudgeConcurrencyLimiter {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(JudgeConcurrencyInner {
                active_permits: 0,
                live: VecDeque::new(),
                refusals: RefusalLog::default(),
            })),
        }
    }

    /// Join the FIFO queue or take the free slot when nobody is waiting.
    pub fn register(&self) -> JudgeTicket {
        let (slot, queued, woken) = {
            let mut inner = lock_inner(&self.inner);
            let woken = inner.dispatch();
            inner.prune_front();
            if inner.active_permits < MAX_PERMITS && inner.live.is_empty() {
                inner.active_permits += 1;
                (Arc::new(WaiterSlot::new(GRANTED)), false, woken)
            } else {
                let slot = Arc::new(WaiterSlot::new(WAITING));
                inner.live.push_back(Arc::clone(&slot));
                (slot, true, woken)
            }
        };
        wake(woken);
        JudgeTicket {
            inner: Arc::clone(&self.inner),
            slot,
            registered_at: Instant::now(),
            queued,
            settled: false,
        }
    }

    /// Fail-fast acquire while preserving FIFO for waiting callers.
    pub fn try_acquire_detailed(&self) -> Result<JudgeConcurrencyPermit, JudgeCapacityError> {
        {
            let mut inner = lock_inner(&self.inner);
            inner.prune_front();
            if !inner.live.is_empty() || inner.active_permits >= MAX_PERMITS {
                inner.refusals.record(chrono::Utc::now());
                return Err(JudgeCapacityError::Exhausted);
            }
            inner.active_permits += 1;
        }
        Ok(JudgeConcurrencyPermit::counted(
            Arc::clone(&self.inner),
            Duration::ZERO,
            false,
        ))
    }

    pub async fn try_acquire(&self) -> Option<JudgeConcurrencyPermit> {
        self.try_acquire_detailed().ok()
    }

    pub async fn max_permits(&self) -> u32 {
        MAX_PERMITS
    }

    pub async fn active_permits(&self) -> u32 {
        lock_inner(&self.inner).active_permits
    }

    pub fn snapshot(&self) -> JudgeConcurrencySnapshot {
        let inner = lock_inner(&self.inner);
        JudgeConcurrencySnapshot {
            max_permits: MAX_PERMITS,
            active_permits: inner.active_permits,
            waiting_live: inner.waiting(),
        }
    }

    pub fn waiting_live(&self) -> u32 {
        lock_inner(&self.inner).waiting()
    }

    /// Capacity refusals (timeouts and fail-fast rejections) during the
    /// last 24 hours.
    pub fn capacity_refusals_24h(&self) -> u64 {
        lock_inner(&self.inner).refusals.count(chrono::Utc::now())
    }

    pub fn last_capacity_refusal_at(&self) -> Option<chrono::DateTime<chrono::Utc>> {
        lock_inner(&self.inner).refusals.last
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn try_acquire_succeeds_when_permits_available() {
        let limiter = JudgeConcurrencyLimiter::new();
        let permit = limiter.try_acquire().await;
        assert!(permit.is_some(), "should acquire when permits available");
    }

    #[tokio::test]
    async fn try_acquire_fails_when_exhausted() {
        let limiter = JudgeConcurrencyLimiter::new();
        let _p1 = limiter.try_acquire().await.unwrap();
        let p2 = limiter.try_acquire().await;
        assert!(p2.is_none(), "should not acquire when all permits taken");
    }

    #[tokio::test]
    async fn constructors_have_one_slot() {
        for limiter in [
            JudgeConcurrencyLimiter::new(),
            JudgeConcurrencyLimiter::default(),
        ] {
            assert_eq!(limiter.max_permits().await, 1);
            let permit = limiter.try_acquire_detailed().unwrap();
            assert_eq!(limiter.active_permits().await, 1);
            assert_eq!(
                limiter.try_acquire_detailed().err(),
                Some(JudgeCapacityError::Exhausted)
            );
            drop(permit);
            assert_eq!(limiter.active_permits().await, 0);
        }
    }

    #[tokio::test]
    async fn active_permits_tracks_acquire_and_release() {
        let limiter = JudgeConcurrencyLimiter::new();
        assert_eq!(limiter.active_permits().await, 0);
        let permit = limiter.try_acquire().await.unwrap();
        assert_eq!(limiter.active_permits().await, 1);
        drop(permit);
        assert_eq!(limiter.active_permits().await, 0);
    }

    #[tokio::test]
    async fn permit_drop_releases_a_slot() {
        let limiter = JudgeConcurrencyLimiter::new();
        let p1 = limiter.try_acquire().await.unwrap();
        let p2 = limiter.try_acquire().await;
        assert!(p2.is_none(), "second acquire should fail");

        drop(p1);

        let p3 = limiter.try_acquire().await;
        assert!(p3.is_some(), "should re-acquire after drop");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_admission_preserves_exact_count() {
        let limiter = JudgeConcurrencyLimiter::new();
        let barrier = Arc::new(tokio::sync::Barrier::new(3));
        let start = || {
            let limiter = limiter.clone();
            let barrier = Arc::clone(&barrier);
            tokio::spawn(async move {
                barrier.wait().await;
                limiter.try_acquire_detailed()
            })
        };

        let first = start();
        let second = start();
        barrier.wait().await;

        // Keep the winning permit alive until both attempts settle.
        let first = first.await.unwrap();
        let second = second.await.unwrap();
        assert_ne!(first.is_ok(), second.is_ok());
        assert_eq!(limiter.active_permits().await, 1);
        assert_eq!(limiter.capacity_refusals_24h(), 1);
        drop((first, second));
        assert_eq!(limiter.active_permits().await, 0);
        assert!(limiter.try_acquire_detailed().is_ok());
    }

    fn far_deadline() -> tokio::time::Instant {
        tokio::time::Instant::now() + std::time::Duration::from_secs(60)
    }

    fn expired_deadline() -> tokio::time::Instant {
        tokio::time::Instant::now()
    }

    async fn granted(ticket: JudgeTicket) -> JudgeConcurrencyPermit {
        assert!(ticket.is_granted(), "the ticket must already hold a grant");
        ticket
            .wait(far_deadline())
            .await
            .expect("a granted ticket yields its permit")
    }

    #[tokio::test]
    async fn fifo_handover_within_live() {
        let limiter = JudgeConcurrencyLimiter::new();
        let running = limiter.try_acquire_detailed().unwrap();
        let first = limiter.register();
        let second = limiter.register();
        let third = limiter.register();
        assert!(first.was_queued() && second.was_queued() && third.was_queued());
        assert_eq!(limiter.waiting_live(), 3);

        drop(running);
        assert!(first.is_granted());
        assert!(!second.is_granted() && !third.is_granted());
        assert_eq!(limiter.active_permits().await, 1);
        let first = granted(first).await;
        assert!(first.was_queued());

        drop(first);
        assert!(second.is_granted() && !third.is_granted());
        let second = granted(second).await;
        drop(second);
        assert!(third.is_granted());
        drop(granted(third).await);
        assert_eq!(limiter.active_permits().await, 0);
        assert_eq!(limiter.waiting_live(), 0);
    }

    #[tokio::test]
    async fn timeout_leaves_the_queue() {
        let limiter = JudgeConcurrencyLimiter::new();
        let running = limiter.try_acquire_detailed().unwrap();
        assert_eq!(limiter.capacity_refusals_24h(), 0);
        assert!(limiter.last_capacity_refusal_at().is_none());

        let waiter = limiter.register();
        assert_eq!(
            waiter.wait(expired_deadline()).await.err(),
            Some(JudgeCapacityError::Timeout)
        );
        assert_eq!(limiter.waiting_live(), 0);
        assert_eq!(limiter.capacity_refusals_24h(), 1);
        assert!(limiter.last_capacity_refusal_at().is_some());

        // The timed-out waiter is gone: the release grants nobody.
        drop(running);
        assert_eq!(limiter.active_permits().await, 0);
        let next = limiter.register();
        assert!(next.is_granted() && !next.was_queued());
    }

    #[tokio::test]
    async fn cancelled_waiter_leaves_the_queue_and_leaks_nothing() {
        let limiter = JudgeConcurrencyLimiter::new();
        let running = limiter.try_acquire_detailed().unwrap();

        // An unpolled ticket dropped while queued.
        let dropped = limiter.register();
        let kept = limiter.register();
        drop(dropped);
        assert_eq!(limiter.waiting_live(), 1);

        // Poll the same future to a pending state before cancelling it.
        let parked = limiter.register();
        assert_eq!(limiter.waiting_live(), 2);
        let mut wait = Box::pin(parked.wait(far_deadline()));
        assert!(futures::poll!(wait.as_mut()).is_pending());
        drop(wait);
        assert_eq!(limiter.waiting_live(), 1);

        drop(running);
        assert!(kept.is_granted());
        assert_eq!(limiter.active_permits().await, 1);
        drop(granted(kept).await);
        assert_eq!(limiter.active_permits().await, 0);
        assert_eq!(
            limiter.capacity_refusals_24h(),
            0,
            "a cancellation is not a refusal"
        );
    }

    #[tokio::test]
    async fn try_acquire_detailed_reports_exhausted_while_occupied() {
        let busy = JudgeConcurrencyLimiter::new();
        let _running = busy.try_acquire_detailed().unwrap();
        assert_eq!(
            busy.try_acquire_detailed().err(),
            Some(JudgeCapacityError::Exhausted)
        );
        assert_eq!(busy.capacity_refusals_24h(), 1);
        assert!(busy.last_capacity_refusal_at().is_some());
    }

    /// D-Q13 with C1's 2026-10-11 decision: the rolling 24 h figure counts
    /// waits that timed out and fail-fast rejections, per minute bucket, and
    /// forgets them after 24 hours.
    #[tokio::test]
    async fn capacity_refusals_count_timeouts_and_rejections_over_24_hours() {
        let limiter = JudgeConcurrencyLimiter::new();
        let running = limiter.try_acquire_detailed().unwrap();
        assert_eq!(
            limiter.try_acquire_detailed().err(),
            Some(JudgeCapacityError::Exhausted)
        );
        let waiter = limiter.register();
        assert_eq!(
            waiter.wait(expired_deadline()).await.err(),
            Some(JudgeCapacityError::Timeout)
        );
        assert_eq!(limiter.capacity_refusals_24h(), 2);
        drop(running);

        let now = chrono::Utc::now();
        let mut log = RefusalLog::default();
        log.record(now - chrono::Duration::hours(25));
        log.record(now - chrono::Duration::hours(23));
        log.record(now);
        assert_eq!(
            log.count(now),
            2,
            "the 25 h old refusal is outside the window"
        );
        assert_eq!(log.last, Some(now));
    }

    #[tokio::test]
    async fn try_acquire_never_jumps_queued_waiters() {
        let limiter = JudgeConcurrencyLimiter::new();
        let running = limiter.try_acquire_detailed().unwrap();
        let waiter = limiter.register();
        drop(running);
        // The released slot already belongs to the waiter.
        assert_eq!(
            limiter.try_acquire_detailed().err(),
            Some(JudgeCapacityError::Exhausted)
        );
        assert!(limiter.try_acquire().await.is_none());
        assert!(waiter.is_granted());
        drop(granted(waiter).await);
        assert_eq!(limiter.active_permits().await, 0);
    }

    #[tokio::test]
    async fn immediate_registration_keeps_zero_queue_time() {
        let limiter = JudgeConcurrencyLimiter::new();
        let ticket = limiter.register();
        assert!(ticket.is_granted());
        assert!(!ticket.was_queued());
        let permit = ticket.wait(expired_deadline()).await.unwrap();
        assert!(!permit.was_queued());
        assert_eq!(permit.queued_for(), std::time::Duration::ZERO);
    }

    #[tokio::test]
    async fn held_permit_is_not_preempted() {
        let limiter = JudgeConcurrencyLimiter::new();
        let running = granted(limiter.register()).await;
        let waiting = limiter.register();
        assert!(!waiting.is_granted());
        assert_eq!(limiter.active_permits().await, 1);
        drop(running);
        assert!(waiting.is_granted());
        drop(granted(waiting).await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn handover_race_with_timeout_never_loses_a_slot() {
        use tokio::sync::Barrier;
        for round in 0..200 {
            let limiter = JudgeConcurrencyLimiter::new();
            let running = limiter.try_acquire_detailed().unwrap();
            let waiter = limiter.register();
            let barrier = Arc::new(Barrier::new(2));
            let release_barrier = Arc::clone(&barrier);
            let releaser = tokio::spawn(async move {
                release_barrier.wait().await;
                drop(running);
            });
            let wait_barrier = Arc::clone(&barrier);
            // Odd rounds race a timed-out wait, even rounds a dropped ticket.
            let waiting = tokio::spawn(async move {
                wait_barrier.wait().await;
                if round % 2 == 1 {
                    waiter.wait(expired_deadline()).await.map(drop).is_ok()
                } else {
                    drop(waiter);
                    false
                }
            });
            releaser.await.unwrap();
            let used = waiting.await.unwrap();
            assert_eq!(
                limiter.active_permits().await,
                0,
                "round {round}, used {used}"
            );
            assert_eq!(limiter.waiting_live(), 0, "round {round}");
            assert!(
                limiter.try_acquire_detailed().is_ok(),
                "round {round}: the slot must not be lost"
            );
        }
    }

    #[tokio::test]
    async fn granted_then_dropped_ticket_hands_over_deterministically() {
        let limiter = JudgeConcurrencyLimiter::new();
        let running = limiter.try_acquire_detailed().unwrap();
        let first = limiter.register();
        let second = limiter.register();

        drop(running);
        assert!(first.is_granted());
        assert_eq!(limiter.active_permits().await, 1);
        drop(first); // granted, never polled
        assert!(second.is_granted());
        assert_eq!(limiter.active_permits().await, 1);
        drop(granted(second).await);
        assert_eq!(limiter.active_permits().await, 0);
    }

    /// Every path that builds or drops a permit near the limiter lock runs
    /// here; debug builds assert that none of them holds the lock (M4).
    #[tokio::test]
    async fn permit_is_never_dropped_under_the_inner_lock() {
        let limiter = JudgeConcurrencyLimiter::new();
        // Granted, then the ticket is dropped unpolled.
        let running = limiter.try_acquire_detailed().unwrap();
        let unpolled = limiter.register();
        let next = limiter.register();
        drop(running);
        drop(unpolled);
        // Granted before an already expired deadline is read.
        assert!(next.is_granted());
        let permit = next.wait(expired_deadline()).await.unwrap();
        let queued = limiter.register();
        assert!(!queued.is_granted());
        drop(permit);
        assert!(queued.is_granted());
        drop(queued);
        assert_eq!(limiter.active_permits().await, 0);
        // Fail-fast acquire and drop after handover settles.
        drop(limiter.try_acquire_detailed().unwrap());
        assert_eq!(limiter.snapshot().active_permits, 0);
    }

    /// The M4 check itself: a permit built while the lock is held is caught.
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "never be built or dropped under the limiter lock")]
    fn permit_built_under_the_inner_lock_is_detected() {
        let limiter = JudgeConcurrencyLimiter::new();
        let guard = lock_inner(&limiter.inner);
        let permit = JudgeConcurrencyPermit::counted(
            Arc::clone(&limiter.inner),
            std::time::Duration::ZERO,
            false,
        );
        // Reached only without the check: never drop it under the lock.
        std::mem::forget(permit);
        drop(guard);
    }

    #[tokio::test]
    async fn parked_waiter_receives_handover_notification() {
        let limiter = JudgeConcurrencyLimiter::new();
        let running = limiter.try_acquire_detailed().unwrap();
        let mut wait = Box::pin(limiter.register().wait(far_deadline()));
        assert!(futures::poll!(wait.as_mut()).is_pending());
        drop(running);

        let granted = tokio::time::timeout(Duration::from_secs(1), wait)
            .await
            .expect("handover must wake the parked waiter")
            .unwrap();
        assert!(granted.was_queued());
        assert_eq!(limiter.active_permits().await, 1);
        assert_eq!(limiter.waiting_live(), 0);
        drop(granted);
        assert_eq!(limiter.active_permits().await, 0);
    }
}
