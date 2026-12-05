//! The shared configuration write lock.
//!
//! One FIFO mutex serializes configuration persistence, runtime publication
//! and request admission across the proxy and its operator APIs. [`ConfigWriteLock`]
//! keeps the tokio mutex semantics and records which call site holds it and
//! since when (`#[track_caller]`, so call sites need no names). A waiter that
//! waits longer than the threshold logs `config.write_lock.slow_wait` once,
//! naming itself, the holder and how long the holder has held the lock, and
//! keeps its place in the queue. A guard held longer than the threshold logs
//! `config.write_lock.long_hold` once when it is released. Events go to
//! `tracing` and to an optional sink; the proxy installs its component logger.
//!
//! Read-only operator handlers: a read that only needs the saved document
//! reads the atomically replaced file and takes no lock. A read that pairs
//! the saved document with the running configuration waits at most
//! [`READ_WAIT`] for an untorn view and otherwise answers
//! `503 {"error":"busy, retry","code":"config_busy"}` with `Retry-After`,
//! instead of queueing behind a long holder.

use std::{
    future::Future,
    panic::Location,
    sync::{Arc, Mutex as StdMutex, PoisonError},
    time::{Duration, Instant},
};

use axum::{
    Json,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
use tokio::sync::{Mutex, MutexGuard, OwnedMutexGuard, TryLockError};

/// Longest time a read-only handler waits for the configuration write lock.
pub const READ_WAIT: Duration = Duration::from_secs(2);
/// A wait or a hold longer than this is logged once.
pub const SLOW_THRESHOLD: Duration = Duration::from_secs(3);
/// Event name of a wait that exceeded the threshold or gave up.
pub const SLOW_WAIT_EVENT: &str = "config.write_lock.slow_wait";
/// Event name of a hold that exceeded the threshold, logged on release.
pub const LONG_HOLD_EVENT: &str = "config.write_lock.long_hold";

/// Receives `(event, data)` for slow waits and long holds.
pub type ConfigWriteLockSink = Arc<dyn Fn(&str, &Value) + Send + Sync>;

#[derive(Clone, Copy)]
struct Holder {
    site: &'static Location<'static>,
    since: Instant,
}

struct Shared {
    mutex: Arc<Mutex<()>>,
    holder: StdMutex<Option<Holder>>,
    threshold: Duration,
    sink: StdMutex<Option<ConfigWriteLockSink>>,
}

/// The shared configuration write lock with holder attribution. Clones share
/// one lock.
#[derive(Clone)]
pub struct ConfigWriteLock {
    shared: Arc<Shared>,
}

impl Default for ConfigWriteLock {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for ConfigWriteLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigWriteLock")
            .field("holder", &self.holder().map(|(site, _)| site))
            .finish_non_exhaustive()
    }
}

/// A held configuration write lock borrowed from its [`ConfigWriteLock`].
pub struct ConfigWriteGuard<'a> {
    // Declared first so the holder record is cleared before the mutex is
    // released to the next waiter.
    _release: Release,
    _guard: MutexGuard<'a, ()>,
}

/// An owned held configuration write lock, for transactions that outlive the
/// request that started them.
pub struct OwnedConfigWriteGuard {
    _release: Release,
    _guard: OwnedMutexGuard<()>,
}

/// Helpers that take `&tokio::sync::MutexGuard<'_, ()>` as proof that the
/// caller holds the writer accept this guard through deref coercion.
impl<'a> std::ops::Deref for ConfigWriteGuard<'a> {
    type Target = MutexGuard<'a, ()>;

    fn deref(&self) -> &Self::Target {
        &self._guard
    }
}

impl std::fmt::Debug for ConfigWriteGuard<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigWriteGuard")
            .field("holder", &site_label(self._release.holder.site))
            .finish()
    }
}

impl std::fmt::Debug for OwnedConfigWriteGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnedConfigWriteGuard")
            .field("holder", &site_label(self._release.holder.site))
            .finish()
    }
}

struct Release {
    shared: Arc<Shared>,
    holder: Holder,
}

impl ConfigWriteLock {
    pub fn new() -> Self {
        Self::with_threshold(SLOW_THRESHOLD)
    }

    /// A lock whose slow-wait and long-hold threshold is `threshold`.
    pub fn with_threshold(threshold: Duration) -> Self {
        Self {
            shared: Arc::new(Shared {
                mutex: Arc::new(Mutex::new(())),
                holder: StdMutex::new(None),
                threshold,
                sink: StdMutex::new(None),
            }),
        }
    }

    /// Also deliver slow-wait and long-hold events to `sink`.
    pub fn set_event_sink(&self, sink: ConfigWriteLockSink) {
        *self
            .shared
            .sink
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(sink);
    }

    /// Wait for the lock in FIFO order.
    #[track_caller]
    pub fn lock(&self) -> impl Future<Output = ConfigWriteGuard<'_>> + Send + '_ {
        let site = Location::caller();
        async move {
            let guard = match self.shared.mutex.try_lock() {
                Ok(guard) => guard,
                Err(_) => self.shared.wait(site, self.shared.mutex.lock()).await,
            };
            ConfigWriteGuard {
                _release: self.shared.hold(site),
                _guard: guard,
            }
        }
    }

    /// Wait for the lock in FIFO order and return an owned guard.
    #[track_caller]
    pub fn lock_owned(&self) -> impl Future<Output = OwnedConfigWriteGuard> + Send + use<> {
        let site = Location::caller();
        let shared = self.shared.clone();
        async move {
            let guard = match shared.mutex.clone().try_lock_owned() {
                Ok(guard) => guard,
                Err(_) => shared.wait(site, shared.mutex.clone().lock_owned()).await,
            };
            OwnedConfigWriteGuard {
                _release: shared.hold(site),
                _guard: guard,
            }
        }
    }

    /// Acquire the lock only if it is free and no waiter is queued.
    #[track_caller]
    pub fn try_lock(&self) -> Result<ConfigWriteGuard<'_>, TryLockError> {
        let site = Location::caller();
        let guard = self.shared.mutex.try_lock()?;
        Ok(ConfigWriteGuard {
            _release: self.shared.hold(site),
            _guard: guard,
        })
    }

    /// Wait at most `wait` for the lock; `None` when it stayed held. A wait
    /// that gives up is logged as a slow wait (`"gave_up": true`).
    #[track_caller]
    pub fn lock_for(
        &self,
        wait: Duration,
    ) -> impl Future<Output = Option<OwnedConfigWriteGuard>> + Send + use<> {
        let site = Location::caller();
        let shared = self.shared.clone();
        async move {
            let guard = match shared.mutex.clone().try_lock_owned() {
                Ok(guard) => guard,
                Err(_) => {
                    let started = Instant::now();
                    match tokio::time::timeout(
                        wait,
                        shared.wait(site, shared.mutex.clone().lock_owned()),
                    )
                    .await
                    {
                        Ok(guard) => guard,
                        Err(_) => {
                            shared.report_wait(site, started.elapsed(), true);
                            return None;
                        }
                    }
                }
            };
            Some(OwnedConfigWriteGuard {
                _release: shared.hold(site),
                _guard: guard,
            })
        }
    }

    /// The current holder's call site (`file:line`) and how long it has held
    /// the lock.
    pub fn holder(&self) -> Option<(String, Duration)> {
        self.shared
            .current_holder()
            .map(|holder| (site_label(holder.site), holder.since.elapsed()))
    }
}

impl Shared {
    async fn wait<G>(
        &self,
        waiter: &'static Location<'static>,
        acquire: impl Future<Output = G>,
    ) -> G {
        let started = Instant::now();
        let mut acquire = std::pin::pin!(acquire);
        match tokio::time::timeout(self.threshold, &mut acquire).await {
            Ok(guard) => guard,
            Err(_) => {
                // Logged once per wait; the same future keeps the FIFO place.
                self.report_wait(waiter, started.elapsed(), false);
                acquire.await
            }
        }
    }

    fn hold(self: &Arc<Self>, site: &'static Location<'static>) -> Release {
        let holder = Holder {
            site,
            since: Instant::now(),
        };
        *self.holder.lock().unwrap_or_else(PoisonError::into_inner) = Some(holder);
        Release {
            shared: self.clone(),
            holder,
        }
    }

    fn current_holder(&self) -> Option<Holder> {
        *self.holder.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn report_wait(&self, waiter: &'static Location<'static>, waited: Duration, gave_up: bool) {
        let holder = self.current_holder();
        let waiter = site_label(waiter);
        let holder_site = holder.map(|holder| site_label(holder.site));
        let held_for_ms = holder.map(|holder| millis(holder.since.elapsed()));
        let waited_ms = millis(waited);
        tracing::warn!(
            target: "mw::config_write_lock",
            waiter = %waiter,
            holder = holder_site.as_deref().unwrap_or("unknown"),
            held_for_ms = held_for_ms.unwrap_or(0),
            waited_ms,
            gave_up,
            "configuration write lock wait exceeded its threshold"
        );
        self.emit(
            SLOW_WAIT_EVENT,
            &json!({
                "waiter": waiter,
                "holder": holder_site,
                "held_for_ms": held_for_ms,
                "waited_ms": waited_ms,
                "gave_up": gave_up,
            }),
        );
    }

    fn emit(&self, event: &str, data: &Value) {
        let sink = self
            .sink
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(sink) = sink {
            sink(event, data);
        }
    }
}

impl Drop for Release {
    fn drop(&mut self) {
        {
            let mut slot = self
                .shared
                .holder
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if slot.is_some_and(|current| {
                std::ptr::eq(current.site, self.holder.site) && current.since == self.holder.since
            }) {
                *slot = None;
            }
        }
        let held = self.holder.since.elapsed();
        if held >= self.shared.threshold {
            let holder = site_label(self.holder.site);
            let held_for_ms = millis(held);
            tracing::warn!(
                target: "mw::config_write_lock",
                holder = %holder,
                held_for_ms,
                "configuration write lock was held longer than its threshold"
            );
            self.shared.emit(
                LONG_HOLD_EVENT,
                &json!({"holder": holder, "held_for_ms": held_for_ms}),
            );
        }
    }
}

fn site_label(site: &'static Location<'static>) -> String {
    format!("{}:{}", site.file(), site.line())
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// The answer of a read-only handler whose bounded wait expired.
pub fn busy_response() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [
            (header::RETRY_AFTER, "1"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Json(json!({"error": "busy, retry", "code": "config_busy"})),
    )
        .into_response()
}

/// Acquire the configuration write lock for a paired saved/running read,
/// waiting at most [`READ_WAIT`]. The expired wait leaves the FIFO queue
/// without affecting the writers behind it. The caller's location is recorded
/// as the waiter or holder.
#[track_caller]
pub(crate) fn read_guard(
    lock: &ConfigWriteLock,
) -> impl Future<Output = Result<OwnedConfigWriteGuard, Response>> + Send + use<> {
    let wait = lock.lock_for(READ_WAIT);
    async move { wait.await.ok_or_else(busy_response) }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Events = Arc<StdMutex<Vec<(String, Value)>>>;

    fn recording(threshold: Duration) -> (ConfigWriteLock, Events) {
        let lock = ConfigWriteLock::with_threshold(threshold);
        let events: Events = Arc::default();
        let sink = events.clone();
        lock.set_event_sink(Arc::new(move |event, data| {
            sink.lock().unwrap().push((event.to_owned(), data.clone()));
        }));
        (lock, events)
    }

    fn events_named(events: &Events, name: &str) -> Vec<Value> {
        events
            .lock()
            .unwrap()
            .iter()
            .filter(|(event, _)| event == name)
            .map(|(_, data)| data.clone())
            .collect()
    }

    fn label(line: u32) -> String {
        format!("{}:{line}", file!())
    }

    #[tokio::test]
    async fn a_slow_waiter_names_itself_and_the_holder_once_and_keeps_its_fifo_place() {
        // The threshold leaves room for a loaded runner's scheduling delay: a
        // short holder took 96 ms on native W3 x64 v78 against 50 ms.
        let (lock, events) = recording(Duration::from_millis(250));
        let (held, holder_line) = (lock.lock_owned().await, line!());
        assert_eq!(lock.holder().unwrap().0, label(holder_line));
        let order: Arc<StdMutex<Vec<&'static str>>> = Arc::default();
        let first = tokio::spawn({
            let (lock, order) = (lock.clone(), order.clone());
            async move {
                let (guard, line) = (lock.lock().await, line!());
                order.lock().unwrap().push("first");
                drop(guard);
                line
            }
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        let second = tokio::spawn({
            let (lock, order) = (lock.clone(), order.clone());
            async move {
                let (guard, line) = (lock.lock_owned().await, line!());
                order.lock().unwrap().push("second");
                drop(guard);
                line
            }
        });
        // Both waiters pass the threshold several times over.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(events_named(&events, LONG_HOLD_EVENT).is_empty());
        drop(held);
        let first_line = first.await.unwrap();
        let second_line = second.await.unwrap();
        assert_eq!(*order.lock().unwrap(), vec!["first", "second"]);

        let waits = events_named(&events, SLOW_WAIT_EVENT);
        assert_eq!(waits.len(), 2, "one slow-wait event per waiter: {waits:?}");
        for (wait, line) in waits.iter().zip([first_line, second_line]) {
            assert_eq!(wait["waiter"], label(line));
            assert_eq!(wait["holder"], label(holder_line));
            assert!(wait["held_for_ms"].as_u64().unwrap() >= 250, "{wait}");
            assert!(wait["waited_ms"].as_u64().unwrap() >= 250, "{wait}");
            assert_eq!(wait["gave_up"], false);
        }
        let holds = events_named(&events, LONG_HOLD_EVENT);
        assert_eq!(holds.len(), 1, "only the long holder is logged: {holds:?}");
        assert_eq!(holds[0]["holder"], label(holder_line));
        assert!(holds[0]["held_for_ms"].as_u64().unwrap() >= 1500);
        assert!(lock.holder().is_none());
    }

    #[tokio::test]
    async fn a_bounded_wait_gives_up_logs_once_and_leaves_the_lock_usable() {
        let (lock, events) = recording(Duration::from_secs(3));
        let (held, holder_line) = (lock.lock().await, line!());
        assert!(lock.try_lock().is_err());
        let (gave_up, waiter_line) = (lock.lock_for(Duration::from_millis(50)).await, line!());
        assert!(gave_up.is_none());
        let waits = events_named(&events, SLOW_WAIT_EVENT);
        assert_eq!(waits.len(), 1, "{waits:?}");
        assert_eq!(waits[0]["waiter"], label(waiter_line));
        assert_eq!(waits[0]["holder"], label(holder_line));
        assert_eq!(waits[0]["gave_up"], true);
        drop(held);
        assert!(events_named(&events, LONG_HOLD_EVENT).is_empty());
        let guard = lock.lock_for(Duration::from_millis(50)).await;
        assert!(guard.is_some());
        drop(guard);
        assert!(lock.try_lock().is_ok());
        assert_eq!(
            events.lock().unwrap().len(),
            1,
            "fast acquisitions log nothing"
        );
    }

    #[test]
    fn lock_futures_are_send() {
        fn send<T: Send>(_: T) {}
        let lock = ConfigWriteLock::new();
        send(lock.lock());
        send(lock.lock_owned());
        send(lock.lock_for(READ_WAIT));
    }
}
