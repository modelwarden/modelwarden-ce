use std::collections::VecDeque;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Limits the number of concurrent judge evaluations to the licence's
/// effective `max_concurrent_ops`. Calls that need no judge never touch it.
///
/// Waiting callers queue FIFO within a priority class (plan §6.3): a Live
/// waiter is always served before a Background one, and a slot already held
/// is never preempted. Slots are handed over by count: a release grants the
/// next waiter under the lock and the waiter builds its permit after waking,
/// outside the lock. No [`JudgeConcurrencyPermit`] is ever built or dropped
/// while the limiter's `inner` mutex is held (plan M4).
#[derive(Clone)]
pub struct JudgeConcurrencyLimiter {
    inner: Arc<Mutex<JudgeConcurrencyInner>>,
    /// Test only (review #24241): the judge stages that passed the hard-guard
    /// check with this limiter, shared by its clones (one per `AppState`),
    /// so a test counts judge work instead of timing it under load.
    #[cfg(test)]
    stages_past_guard: Arc<std::sync::atomic::AtomicUsize>,
}

/// Which queue a waiting judge call joins (owner Q8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JudgePriority {
    /// Hooks, buffered responses, streams and the MCP owner.
    Live,
    /// Dashboard force-judge and Audit Replay: granted only while no Live
    /// call is waiting.
    Background,
}

/// Why no judge slot was granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JudgeCapacityError {
    /// Fail-fast: every slot is busy, or earlier callers are queued.
    Exhausted,
    /// The wait reached its deadline without a grant.
    Timeout,
    /// The licence currently allows no judge calls (capacity 0).
    Locked,
}

/// Point-in-time limiter state for diagnostics and the dashboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JudgeConcurrencySnapshot {
    pub max_permits: u32,
    pub active_permits: u32,
    pub waiting_live: u32,
    pub waiting_background: u32,
}

const WAITING: u8 = 0;
const GRANTED: u8 = 1;
const CANCELLED: u8 = 2;
const LOCKED: u8 = 3;

/// One queued caller. Only the CAS from `WAITING` decides its fate: the
/// dispatcher (to `GRANTED` or `LOCKED`) or the caller itself (to
/// `CANCELLED`), never both.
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
    max_permits: u32,
    active_permits: u32,
    live: VecDeque<Arc<WaiterSlot>>,
    background: VecDeque<Arc<WaiterSlot>>,
    refusals: RefusalLog,
}

impl JudgeConcurrencyInner {
    /// Drop settled entries (cancelled, or already decided) from the front of
    /// both queues, so an empty queue means "nobody is waiting".
    fn prune_fronts(&mut self) {
        for queue in [&mut self.live, &mut self.background] {
            while queue.front().is_some_and(|slot| slot.state() != WAITING) {
                queue.pop_front();
            }
        }
    }

    /// Grant free slots in class order: the front of `live`, and only when
    /// `live` holds no waiter, the front of `background`. Returns the slots
    /// to wake once the lock is released.
    fn dispatch(&mut self) -> Vec<Arc<WaiterSlot>> {
        let mut granted = Vec::new();
        while self.active_permits < self.max_permits {
            let Some(next) = self
                .live
                .pop_front()
                .or_else(|| self.background.pop_front())
            else {
                break;
            };
            if next.transition(GRANTED) {
                self.active_permits += 1;
                granted.push(next);
            }
        }
        granted
    }

    /// Capacity 0: every queued caller fails with `Locked` (D-Q4).
    fn lock_out_waiters(&mut self) -> Vec<Arc<WaiterSlot>> {
        self.live
            .drain(..)
            .chain(self.background.drain(..))
            .filter(|slot| slot.transition(LOCKED))
            .collect()
    }

    fn remove(&mut self, slot: &Arc<WaiterSlot>) {
        for queue in [&mut self.live, &mut self.background] {
            queue.retain(|queued| !Arc::ptr_eq(queued, slot));
        }
    }

    fn waiting(&self, priority: JudgePriority) -> u32 {
        let queue = match priority {
            JudgePriority::Live => &self.live,
            JudgePriority::Background => &self.background,
        };
        queue.iter().filter(|slot| slot.state() == WAITING).count() as u32
    }
}

/// Capacity refusals in per-minute buckets over a rolling 24 h (D-Q13): slot
/// waits that ended in `Timeout` and fail-fast `Exhausted` rejections (C1,
/// 2026-10-11: the canon counts "recent limit rejections"). `Locked` (a
/// licence allowing no judge calls) and cancellations are not refusals.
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

fn wake(slots: Vec<Arc<WaiterSlot>>) {
    for slot in slots {
        // Stores a wakeup when the waiter is not parked yet.
        slot.wake.notify_one();
    }
}

/// A judge-concurrency slot held until this value is dropped.
///
/// The permit owns a reference to the limiter's shared accounting state rather
/// than a generation-specific semaphore. This means a permit acquired before a
/// resize is still released into the same accounting state afterward.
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
    priority: JudgePriority,
    registered_at: Instant,
    queued: bool,
    settled: bool,
}

impl JudgeTicket {
    pub fn priority(&self) -> JudgePriority {
        self.priority
    }

    /// Whether a slot has been granted to this ticket.
    pub fn is_granted(&self) -> bool {
        self.slot.state() == GRANTED
    }

    /// Whether the ticket had to queue at registration.
    pub fn was_queued(&self) -> bool {
        self.queued
    }

    /// Wait for the grant until `deadline`. A grant that arrived before the
    /// deadline is always honoured, even when the deadline has passed since.
    pub async fn wait(
        mut self,
        deadline: tokio::time::Instant,
    ) -> Result<JudgeConcurrencyPermit, JudgeCapacityError> {
        loop {
            match self.slot.state() {
                GRANTED => return Ok(self.take_permit()),
                LOCKED => {
                    self.settled = true;
                    return Err(JudgeCapacityError::Locked);
                }
                CANCELLED => {
                    self.settled = true;
                    return Err(JudgeCapacityError::Timeout);
                }
                _ => {}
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
        // The dispatcher decided first.
        match self.slot.state() {
            GRANTED => Ok(self.take_permit()),
            _ => {
                self.settled = true;
                Err(JudgeCapacityError::Locked)
            }
        }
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
        Self::new(10_000)
    }
}

impl JudgeConcurrencyLimiter {
    pub fn new(max_permits: u32) -> Self {
        Self {
            inner: Arc::new(Mutex::new(JudgeConcurrencyInner {
                max_permits,
                active_permits: 0,
                live: VecDeque::new(),
                background: VecDeque::new(),
                refusals: RefusalLog::default(),
            })),
            #[cfg(test)]
            stages_past_guard: Arc::default(),
        }
    }

    /// Test only: a judge stage passed the hard-guard check.
    #[cfg(test)]
    pub(crate) fn note_stage_past_guard(&self) {
        self.stages_past_guard
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// Test only: the judge stages that passed the hard-guard check so far.
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn stages_past_guard(&self) -> usize {
        self.stages_past_guard
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Join the queue of `priority`, or take a free slot at once: a Live
    /// caller when no Live caller waits, a Background caller only when
    /// nobody waits at all. `Locked` at capacity 0.
    pub fn register(&self, priority: JudgePriority) -> Result<JudgeTicket, JudgeCapacityError> {
        let (slot, queued, woken) = {
            let mut inner = lock_inner(&self.inner);
            if inner.max_permits == 0 {
                return Err(JudgeCapacityError::Locked);
            }
            let woken = inner.dispatch();
            inner.prune_fronts();
            let free = inner.active_permits < inner.max_permits;
            let immediate = match priority {
                JudgePriority::Live => free && inner.live.is_empty(),
                JudgePriority::Background => {
                    free && inner.live.is_empty() && inner.background.is_empty()
                }
            };
            if immediate {
                inner.active_permits += 1;
                (Arc::new(WaiterSlot::new(GRANTED)), false, woken)
            } else {
                let slot = Arc::new(WaiterSlot::new(WAITING));
                match priority {
                    JudgePriority::Live => inner.live.push_back(Arc::clone(&slot)),
                    JudgePriority::Background => inner.background.push_back(Arc::clone(&slot)),
                }
                (slot, true, woken)
            }
        };
        wake(woken);
        Ok(JudgeTicket {
            inner: Arc::clone(&self.inner),
            slot,
            priority,
            registered_at: Instant::now(),
            queued,
            settled: false,
        })
    }

    /// Fail-fast availability probe without acquiring a permit: records a
    /// refusal metric when saturated, matching `try_acquire_detailed`.
    pub fn check_fail_fast_available(&self) -> Result<(), JudgeCapacityError> {
        let mut inner = lock_inner(&self.inner);
        if inner.max_permits == 0 {
            return Err(JudgeCapacityError::Locked);
        }
        inner.prune_fronts();
        if !inner.live.is_empty()
            || !inner.background.is_empty()
            || inner.active_permits >= inner.max_permits
        {
            inner.refusals.record(chrono::Utc::now());
            return Err(JudgeCapacityError::Exhausted);
        }
        Ok(())
    }

    /// Fail-fast acquire: never jumps a queued caller of either class.
    pub fn try_acquire_detailed(&self) -> Result<JudgeConcurrencyPermit, JudgeCapacityError> {
        {
            let mut inner = lock_inner(&self.inner);
            if inner.max_permits == 0 {
                return Err(JudgeCapacityError::Locked);
            }
            inner.prune_fronts();
            if !inner.live.is_empty()
                || !inner.background.is_empty()
                || inner.active_permits >= inner.max_permits
            {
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

    pub async fn set_max_permits(&self, new_max: u32) {
        self.resize(new_max);
    }

    /// Resize: a larger capacity admits queued callers in class order; at
    /// capacity 0 every queued caller fails with `Locked`. Running permits
    /// are never revoked.
    pub fn resize(&self, new_max: u32) {
        let woken = {
            let mut inner = lock_inner(&self.inner);
            inner.max_permits = new_max;
            if new_max == 0 {
                inner.lock_out_waiters()
            } else {
                inner.dispatch()
            }
        };
        wake(woken);
    }

    pub async fn max_permits(&self) -> u32 {
        lock_inner(&self.inner).max_permits
    }

    pub async fn active_permits(&self) -> u32 {
        lock_inner(&self.inner).active_permits
    }

    pub fn snapshot(&self) -> JudgeConcurrencySnapshot {
        let inner = lock_inner(&self.inner);
        JudgeConcurrencySnapshot {
            max_permits: inner.max_permits,
            active_permits: inner.active_permits,
            waiting_live: inner.waiting(JudgePriority::Live),
            waiting_background: inner.waiting(JudgePriority::Background),
        }
    }

    pub fn waiting_live(&self) -> u32 {
        lock_inner(&self.inner).waiting(JudgePriority::Live)
    }

    pub fn waiting_background(&self) -> u32 {
        lock_inner(&self.inner).waiting(JudgePriority::Background)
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
        let limiter = JudgeConcurrencyLimiter::new(2);
        let permit = limiter.try_acquire().await;
        assert!(permit.is_some(), "should acquire when permits available");
    }

    #[tokio::test]
    async fn try_acquire_fails_when_exhausted() {
        let limiter = JudgeConcurrencyLimiter::new(1);
        let _p1 = limiter.try_acquire().await.unwrap();
        let p2 = limiter.try_acquire().await;
        assert!(p2.is_none(), "should not acquire when all permits taken");
    }

    #[tokio::test]
    async fn set_max_permits_resizes() {
        let limiter = JudgeConcurrencyLimiter::new(1);
        assert_eq!(limiter.max_permits().await, 1);

        limiter.set_max_permits(5).await;
        assert_eq!(limiter.max_permits().await, 5);

        let p1 = limiter.try_acquire().await;
        let p2 = limiter.try_acquire().await;
        let p3 = limiter.try_acquire().await;
        let p4 = limiter.try_acquire().await;
        let p5 = limiter.try_acquire().await;
        let p6 = limiter.try_acquire().await;
        assert!(p1.is_some());
        assert!(p2.is_some());
        assert!(p3.is_some());
        assert!(p4.is_some());
        assert!(p5.is_some());
        assert!(p6.is_none(), "6th acquire should fail with 5 permits");
    }

    #[tokio::test]
    async fn active_permits_tracks_acquire_and_release() {
        let limiter = JudgeConcurrencyLimiter::new(2);
        assert_eq!(limiter.active_permits().await, 0);
        let permit = limiter.try_acquire().await.unwrap();
        assert_eq!(limiter.active_permits().await, 1);
        drop(permit);
        assert_eq!(limiter.active_permits().await, 0);
    }

    #[tokio::test]
    async fn permit_drop_releases_a_slot() {
        let limiter = JudgeConcurrencyLimiter::new(1);
        let p1 = limiter.try_acquire().await.unwrap();
        let p2 = limiter.try_acquire().await;
        assert!(p2.is_none(), "second acquire should fail");

        drop(p1);

        let p3 = limiter.try_acquire().await;
        assert!(p3.is_some(), "should re-acquire after drop");
    }

    #[tokio::test]
    async fn resize_down_keeps_running_permits_and_exact_count() {
        let limiter = JudgeConcurrencyLimiter::new(2);
        let p1 = limiter.try_acquire().await.unwrap();
        let p2 = limiter.try_acquire().await.unwrap();
        assert_eq!(limiter.active_permits().await, 2);

        limiter.set_max_permits(1).await;
        assert_eq!(limiter.max_permits().await, 1);
        assert_eq!(limiter.active_permits().await, 2);
        assert!(
            limiter.try_acquire().await.is_none(),
            "a reduced limit must not admit work while active work is over the limit"
        );

        drop(p1);
        assert_eq!(limiter.active_permits().await, 1);
        assert!(
            limiter.try_acquire().await.is_none(),
            "a reduced limit must not admit work while active work equals the limit"
        );

        drop(p2);
        assert_eq!(limiter.active_permits().await, 0);
        let p3 = limiter.try_acquire().await;
        assert!(
            p3.is_some(),
            "capacity should reopen after all work finishes"
        );
        assert_eq!(limiter.active_permits().await, 1);
        drop(p3);
        assert_eq!(limiter.active_permits().await, 0);
    }

    #[tokio::test]
    async fn equal_and_increased_limits_preserve_running_permits() {
        let limiter = JudgeConcurrencyLimiter::new(2);
        let p1 = limiter.try_acquire().await.unwrap();

        limiter.set_max_permits(2).await;
        assert_eq!(limiter.active_permits().await, 1);
        let p2 = limiter.try_acquire().await;
        assert!(
            p2.is_some(),
            "an equal limit should retain available capacity"
        );
        assert_eq!(limiter.active_permits().await, 2);

        limiter.set_max_permits(3).await;
        assert_eq!(limiter.active_permits().await, 2);
        let p3 = limiter.try_acquire().await;
        assert!(
            p3.is_some(),
            "an increased limit should retain currently running work"
        );
        assert_eq!(limiter.active_permits().await, 3);
        assert!(limiter.try_acquire().await.is_none());

        drop(p1);
        drop(p2);
        drop(p3);
        assert_eq!(limiter.active_permits().await, 0);
    }

    #[tokio::test]
    async fn zero_limit_denies_admission_but_releases_running_work() {
        let limiter = JudgeConcurrencyLimiter::new(1);
        let permit = limiter.try_acquire().await.unwrap();

        limiter.set_max_permits(0).await;
        assert_eq!(limiter.active_permits().await, 1);
        assert!(limiter.try_acquire().await.is_none());

        drop(permit);
        assert_eq!(limiter.active_permits().await, 0);
        assert!(limiter.try_acquire().await.is_none());

        limiter.set_max_permits(1).await;
        let reopened = limiter.try_acquire().await;
        assert!(reopened.is_some());
        drop(reopened);
        assert_eq!(limiter.active_permits().await, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_resize_admission_and_drop_preserve_exact_count() {
        use tokio::sync::{Barrier, oneshot};

        let limiter = Arc::new(JudgeConcurrencyLimiter::new(2));
        let first_permit = limiter.try_acquire().await.unwrap();
        let second_permit = limiter.try_acquire().await.unwrap();
        let barrier = Arc::new(Barrier::new(5));
        let (first_release, first_release_rx) = oneshot::channel();
        let (second_release, second_release_rx) = oneshot::channel();

        let resize_limiter = Arc::clone(&limiter);
        let resize_barrier = Arc::clone(&barrier);
        let resize = tokio::spawn(async move {
            resize_barrier.wait().await;
            resize_limiter.set_max_permits(1).await;
        });

        let first_drop_barrier = Arc::clone(&barrier);
        let first_dropper = tokio::spawn(async move {
            first_drop_barrier.wait().await;
            first_release_rx.await.unwrap();
            drop(first_permit);
        });

        let second_drop_barrier = Arc::clone(&barrier);
        let second_dropper = tokio::spawn(async move {
            second_drop_barrier.wait().await;
            second_release_rx.await.unwrap();
            drop(second_permit);
        });

        let admission_limiter = Arc::clone(&limiter);
        let admission_barrier = Arc::clone(&barrier);
        let admission = tokio::spawn(async move {
            admission_barrier.wait().await;
            admission_limiter.try_acquire().await
        });

        barrier.wait().await;
        resize.await.unwrap();
        assert_eq!(limiter.max_permits().await, 1);
        assert_eq!(limiter.active_permits().await, 2);
        assert!(
            admission.await.unwrap().is_none(),
            "an admission racing a completed resize cannot bypass running work"
        );

        first_release.send(()).unwrap();
        second_release.send(()).unwrap();
        first_dropper.await.unwrap();
        second_dropper.await.unwrap();
        assert_eq!(limiter.active_permits().await, 0);

        let reopened = limiter.try_acquire().await;
        assert!(reopened.is_some());
        drop(reopened);
        assert_eq!(limiter.active_permits().await, 0);
    }

    // ---- S1: FIFO waiting, priority classes, count handover (plan §6.3) ----

    fn far_deadline() -> tokio::time::Instant {
        tokio::time::Instant::now() + std::time::Duration::from_secs(60)
    }

    fn expired_deadline() -> tokio::time::Instant {
        tokio::time::Instant::now()
    }

    fn live(limiter: &JudgeConcurrencyLimiter) -> JudgeTicket {
        limiter.register(JudgePriority::Live).expect("capacity > 0")
    }

    fn background(limiter: &JudgeConcurrencyLimiter) -> JudgeTicket {
        limiter
            .register(JudgePriority::Background)
            .expect("capacity > 0")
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
        let limiter = JudgeConcurrencyLimiter::new(1);
        let running = limiter.try_acquire_detailed().unwrap();
        let first = live(&limiter);
        let second = live(&limiter);
        let third = live(&limiter);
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
        let limiter = JudgeConcurrencyLimiter::new(1);
        let running = limiter.try_acquire_detailed().unwrap();
        assert_eq!(limiter.capacity_refusals_24h(), 0);
        assert!(limiter.last_capacity_refusal_at().is_none());

        let waiter = live(&limiter);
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
        let next = live(&limiter);
        assert!(next.is_granted() && !next.was_queued());
    }

    #[tokio::test]
    async fn cancelled_waiter_leaves_the_queue_and_leaks_nothing() {
        let limiter = JudgeConcurrencyLimiter::new(1);
        let running = limiter.try_acquire_detailed().unwrap();

        // An unpolled ticket dropped while queued.
        let dropped = live(&limiter);
        let kept = live(&limiter);
        drop(dropped);
        assert_eq!(limiter.waiting_live(), 1);

        // A wait future dropped while parked.
        let parked = background(&limiter);
        assert_eq!(limiter.waiting_background(), 1);
        let task = tokio::spawn(parked.wait(far_deadline()));
        task.abort();
        match task.await {
            Err(error) => assert!(error.is_cancelled()),
            Ok(_) => panic!("the parked wait must not complete"),
        }
        assert_eq!(limiter.waiting_background(), 0);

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
    async fn resize_up_admits_in_class_order() {
        let limiter = JudgeConcurrencyLimiter::new(1);
        let running = limiter.try_acquire_detailed().unwrap();
        let first_live = live(&limiter);
        let first_background = background(&limiter);
        let second_live = live(&limiter);

        limiter.set_max_permits(3).await;
        assert!(first_live.is_granted() && second_live.is_granted());
        assert!(!first_background.is_granted());
        assert_eq!(limiter.active_permits().await, 3);

        limiter.set_max_permits(4).await;
        assert!(first_background.is_granted());
        assert_eq!(limiter.active_permits().await, 4);
        drop((
            running,
            granted(first_live).await,
            granted(second_live).await,
            granted(first_background).await,
        ));
        assert_eq!(limiter.active_permits().await, 0);
    }

    #[tokio::test]
    async fn resize_down_keeps_waiters_queued_until_capacity_frees() {
        let limiter = JudgeConcurrencyLimiter::new(2);
        let first = limiter.try_acquire_detailed().unwrap();
        let second = limiter.try_acquire_detailed().unwrap();
        let waiter = live(&limiter);
        limiter.set_max_permits(1).await;

        drop(first);
        assert!(
            !waiter.is_granted(),
            "active work still fills the reduced limit"
        );
        drop(second);
        assert!(waiter.is_granted());
        drop(granted(waiter).await);
        assert_eq!(limiter.active_permits().await, 0);
    }

    #[tokio::test]
    async fn resize_to_zero_fails_queued_waiters_with_locked() {
        let limiter = JudgeConcurrencyLimiter::new(1);
        let running = limiter.try_acquire_detailed().unwrap();
        let queued_live = live(&limiter);
        let queued_background = background(&limiter);

        limiter.set_max_permits(0).await;
        assert_eq!(limiter.waiting_live() + limiter.waiting_background(), 0);
        assert_eq!(
            queued_live.wait(far_deadline()).await.err(),
            Some(JudgeCapacityError::Locked)
        );
        assert_eq!(
            queued_background.wait(far_deadline()).await.err(),
            Some(JudgeCapacityError::Locked)
        );
        assert_eq!(
            limiter.active_permits().await,
            1,
            "running work is not revoked"
        );
        drop(running);
        assert_eq!(limiter.active_permits().await, 0);
        assert_eq!(limiter.capacity_refusals_24h(), 0);
    }

    #[tokio::test]
    async fn register_at_zero_capacity_is_locked() {
        let limiter = JudgeConcurrencyLimiter::new(0);
        assert_eq!(
            limiter.register(JudgePriority::Live).err(),
            Some(JudgeCapacityError::Locked)
        );
        assert_eq!(
            limiter.register(JudgePriority::Background).err(),
            Some(JudgeCapacityError::Locked)
        );

        let resized = JudgeConcurrencyLimiter::new(1);
        resized.set_max_permits(0).await;
        assert_eq!(
            resized.register(JudgePriority::Live).err(),
            Some(JudgeCapacityError::Locked)
        );
        assert_eq!(resized.waiting_live(), 0);
    }

    #[tokio::test]
    async fn try_acquire_detailed_reports_locked_at_zero() {
        let locked = JudgeConcurrencyLimiter::new(0);
        assert_eq!(
            locked.try_acquire_detailed().err(),
            Some(JudgeCapacityError::Locked)
        );
        let busy = JudgeConcurrencyLimiter::new(1);
        let _running = busy.try_acquire_detailed().unwrap();
        assert_eq!(
            busy.try_acquire_detailed().err(),
            Some(JudgeCapacityError::Exhausted)
        );
        // A locked licence is not a capacity refusal; a busy one is.
        assert_eq!(locked.capacity_refusals_24h(), 0);
        assert_eq!(busy.capacity_refusals_24h(), 1);
        assert!(busy.last_capacity_refusal_at().is_some());
    }

    /// D-Q13 with C1's 2026-10-11 decision: the rolling 24 h figure counts
    /// waits that timed out and fail-fast rejections, per minute bucket, and
    /// forgets them after 24 hours.
    #[tokio::test]
    async fn capacity_refusals_count_timeouts_and_rejections_over_24_hours() {
        let limiter = JudgeConcurrencyLimiter::new(1);
        let running = limiter.try_acquire_detailed().unwrap();
        assert_eq!(
            limiter.try_acquire_detailed().err(),
            Some(JudgeCapacityError::Exhausted)
        );
        let waiter = live(&limiter);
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
        for priority in [JudgePriority::Live, JudgePriority::Background] {
            let limiter = JudgeConcurrencyLimiter::new(1);
            let running = limiter.try_acquire_detailed().unwrap();
            let waiter = limiter.register(priority).unwrap();
            drop(running);
            // The released slot already belongs to the waiter.
            assert_eq!(
                limiter.try_acquire_detailed().err(),
                Some(JudgeCapacityError::Exhausted),
                "{priority:?}"
            );
            assert!(limiter.try_acquire().await.is_none(), "{priority:?}");
            assert!(waiter.is_granted(), "{priority:?}");
            drop(granted(waiter).await);
            assert_eq!(limiter.active_permits().await, 0);
        }
    }

    #[tokio::test]
    async fn background_is_granted_only_when_no_live_waiter_is_queued() {
        let limiter = JudgeConcurrencyLimiter::new(1);
        let running = limiter.try_acquire_detailed().unwrap();
        let replay = background(&limiter);
        let hook = live(&limiter);

        drop(running);
        assert!(hook.is_granted());
        assert!(!replay.is_granted(), "a Live waiter is queued");
        drop(granted(hook).await);
        assert!(replay.is_granted());
        drop(granted(replay).await);
    }

    #[tokio::test]
    async fn live_never_waits_behind_a_background_waiter() {
        let limiter = JudgeConcurrencyLimiter::new(1);
        let running = limiter.try_acquire_detailed().unwrap();
        let first_background = background(&limiter);
        let second_background = background(&limiter);
        let hook = live(&limiter);
        assert_eq!(limiter.waiting_background(), 2);
        assert_eq!(limiter.waiting_live(), 1);

        drop(running);
        assert!(hook.is_granted());
        assert!(!first_background.is_granted() && !second_background.is_granted());
        drop(granted(hook).await);
        assert!(first_background.is_granted());
        drop(granted(first_background).await);
        drop(granted(second_background).await);
    }

    #[tokio::test]
    async fn background_is_fifo_within_its_class() {
        let limiter = JudgeConcurrencyLimiter::new(1);
        let running = limiter.try_acquire_detailed().unwrap();
        let tickets = [
            background(&limiter),
            background(&limiter),
            background(&limiter),
        ];
        drop(running);
        let mut order = Vec::new();
        for ticket in tickets {
            assert!(ticket.is_granted());
            order.push(limiter.waiting_background());
            drop(granted(ticket).await);
        }
        assert_eq!(order, vec![2, 1, 0]);
    }

    #[tokio::test]
    async fn background_with_free_slot_and_empty_queues_is_granted_at_once() {
        let limiter = JudgeConcurrencyLimiter::new(1);
        let ticket = background(&limiter);
        assert!(ticket.is_granted());
        assert!(!ticket.was_queued());
        let permit = ticket.wait(expired_deadline()).await.unwrap();
        assert!(!permit.was_queued());
        assert_eq!(permit.queued_for(), std::time::Duration::ZERO);
    }

    #[tokio::test]
    async fn held_background_permit_is_not_preempted() {
        let limiter = JudgeConcurrencyLimiter::new(1);
        let replay = granted(background(&limiter)).await;
        let hook = live(&limiter);
        limiter.set_max_permits(1).await;
        assert!(!hook.is_granted());
        assert_eq!(limiter.active_permits().await, 1);
        drop(replay);
        assert!(hook.is_granted());
        drop(granted(hook).await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn handover_race_with_timeout_never_loses_a_slot() {
        use tokio::sync::Barrier;
        for round in 0..200 {
            let limiter = JudgeConcurrencyLimiter::new(1);
            let running = limiter.try_acquire_detailed().unwrap();
            let waiter = live(&limiter);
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
        let limiter = JudgeConcurrencyLimiter::new(1);
        let running = limiter.try_acquire_detailed().unwrap();
        let first = live(&limiter);
        let second = live(&limiter);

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
        let limiter = JudgeConcurrencyLimiter::new(1);
        // Granted, then the ticket is dropped unpolled.
        let running = limiter.try_acquire_detailed().unwrap();
        let unpolled = live(&limiter);
        let next = live(&limiter);
        drop(running);
        drop(unpolled);
        // Granted before an already expired deadline is read.
        assert!(next.is_granted());
        let permit = next.wait(expired_deadline()).await.unwrap();
        // Resize to zero with a granted, uncollected ticket and a queued one.
        let granted_ticket = background(&limiter);
        drop(permit);
        assert!(granted_ticket.is_granted());
        let queued = live(&limiter);
        limiter.set_max_permits(0).await;
        assert_eq!(
            queued.wait(far_deadline()).await.err(),
            Some(JudgeCapacityError::Locked)
        );
        drop(granted_ticket);
        assert_eq!(limiter.active_permits().await, 0);
        // Fail-fast acquire and drop after reopening.
        limiter.set_max_permits(1).await;
        drop(limiter.try_acquire_detailed().unwrap());
        assert_eq!(limiter.snapshot().active_permits, 0);
    }

    /// The M4 check itself: a permit built while the lock is held is caught.
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "never be built or dropped under the limiter lock")]
    fn permit_built_under_the_inner_lock_is_detected() {
        let limiter = JudgeConcurrencyLimiter::new(1);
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
}
