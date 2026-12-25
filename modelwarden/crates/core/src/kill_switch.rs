use crate::config::KillSwitchConfig;
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, RwLock};

/// How many source changes the state keeps. A flapping switch cannot grow it.
const MAX_RECORDED_CHANGES: usize = 64;

/// Wall-clock time a change is recorded at (Unix seconds).
fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KillSwitchSource {
    Config,
    #[cfg(unix)]
    Signal,
    /// Authenticated same-account control on Windows. This remains distinct
    /// from console signals so audit/status output never mislabels a local
    /// control request as Unix signal handling.
    #[cfg(windows)]
    LocalControl,
    Sentinel,
    Dashboard,
}

impl KillSwitchSource {
    /// The source's fixed name, for operator-facing text and alert details.
    /// Never a path, a signal payload or a configuration value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Config => "config",
            #[cfg(unix)]
            Self::Signal => "signal",
            #[cfg(windows)]
            Self::LocalControl => "local_control",
            Self::Sentinel => "sentinel",
            Self::Dashboard => "dashboard",
        }
    }

    /// A stable order, so two runs name the same set of sources identically.
    fn rank(self) -> u8 {
        match self {
            Self::Config => 0,
            #[cfg(unix)]
            Self::Signal => 1,
            #[cfg(windows)]
            Self::LocalControl => 1,
            Self::Sentinel => 2,
            Self::Dashboard => 3,
        }
    }
}

/// One change of one kill-switch source (row 12).
///
/// A consumer turns this into an event; `active_after` and `active_sources` are
/// the switch's state *at* the change, so a batched sequence still reports each
/// step correctly and no consumer has to read the live map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillSwitchChange {
    /// The source that changed.
    pub source: KillSwitchSource,
    /// That source's own state after the change.
    pub active: bool,
    /// Whether the switch (any source) was active after the change.
    pub active_after: bool,
    /// Every source active after the change, in [`KillSwitchSource::rank`] order.
    pub active_sources: Vec<KillSwitchSource>,
    /// Wall-clock time of the change (Unix seconds).
    pub at_unix: i64,
}

/// What [`KillSwitchState::changes_since`] returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillSwitchChanges {
    /// The retained changes after the requested sequence, oldest first.
    pub changes: Vec<KillSwitchChange>,
    /// Older changes after the requested sequence that are no longer kept.
    pub missed: u64,
    /// The sequence to pass to the next call.
    pub next: u64,
}

/// The bounded change log, kept under the same lock as the sources so a change
/// and its record can never be reordered or lost.
#[derive(Debug)]
struct KillSwitchInner {
    sources: HashMap<KillSwitchSource, bool>,
    /// The newest [`MAX_RECORDED_CHANGES`] changes, oldest first, each with the
    /// sequence number it was recorded under.
    changes: VecDeque<(u64, KillSwitchChange)>,
    /// Monotonic change counter. Only a real change advances it.
    sequence: u64,
}

impl KillSwitchInner {
    fn record(&mut self, source: KillSwitchSource, active: bool, at_unix: i64) {
        self.sequence = self.sequence.saturating_add(1);
        let mut active_sources: Vec<KillSwitchSource> = self
            .sources
            .iter()
            .filter(|(_, active)| **active)
            .map(|(source, _)| *source)
            .collect();
        active_sources.sort_by_key(|source| source.rank());
        self.changes.push_back((
            self.sequence,
            KillSwitchChange {
                source,
                active,
                active_after: !active_sources.is_empty(),
                active_sources,
                at_unix,
            },
        ));
        while self.changes.len() > MAX_RECORDED_CHANGES {
            self.changes.pop_front();
        }
    }
}

#[derive(Clone)]
pub struct KillSwitchState {
    inner: Arc<RwLock<KillSwitchInner>>,
    /// Lock-free mirror of `sources.values().any(|&v| v)`, updated under the
    /// write lock with `Ordering::Release` so `is_active_blocking()` never
    /// fails open during writer contention.
    active: Arc<AtomicBool>,
    /// Startup snapshot retained for callers using the legacy polling API.
    /// Enforcement uses `watch`, never this field.
    pub sentinel_path: PathBuf,
    /// Serialize config application, polling, and request-boundary checks so
    /// an old startup path or enabled flag cannot overwrite newer state.
    watch: Arc<Mutex<KillSwitchConfig>>,
    /// Startup snapshot retained for compatibility; reloadable polling uses
    /// the interval in `watch`.
    pub poll_interval: Duration,
}

impl std::fmt::Debug for KillSwitchState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KillSwitchState")
            .field("active", &self.is_active_blocking())
            .field(
                "sentinel_path",
                &sanitize_path_for_log(self.sentinel_path.to_string_lossy().as_ref()),
            )
            .field("poll_interval", &self.poll_interval)
            .finish_non_exhaustive()
    }
}

/// Escape control characters before including a configured path in a log.
pub fn sanitize_path_for_log(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(512));
    for ch in raw.chars().take(512) {
        if ch.is_control() {
            for escaped in ch.escape_debug() {
                out.push(escaped);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Evaluate the currently configured sentinel. Proven absence is inactive;
/// verification and I/O errors fail closed. A disabled watcher ignores the
/// sentinel, while the independent `active` latch remains authoritative.
/// Unix uses structured outcomes; other platforms retain the legacy evaluator
/// until native handle-relative evidence is available.
pub fn sentinel_active(config: &KillSwitchConfig) -> bool {
    if !config.enabled {
        return false;
    }
    if config.sentinel_path.trim().is_empty() {
        #[cfg(unix)]
        {
            tracing::warn!(
                path = %sanitize_path_for_log(&config.sentinel_path),
                reason = "enabled_blank_sentinel_path",
                "failing closed on invalid kill-switch sentinel configuration"
            );
            return true;
        }
        #[cfg(not(unix))]
        {
            return false;
        }
    }

    #[cfg(unix)]
    {
        use crate::sensitive_file::SentinelEvaluation;

        match crate::sensitive_file::evaluate_sentinel_file(std::path::Path::new(
            &config.sentinel_path,
        )) {
            SentinelEvaluation::Absent => false,
            SentinelEvaluation::VerifiedActive => true,
            SentinelEvaluation::UntrustedExisting {
                scope,
                reason,
                error,
            } => {
                tracing::warn!(
                    path = %sanitize_path_for_log(&config.sentinel_path),
                    ?scope,
                    ?reason,
                    error = %error,
                    "failing closed on untrusted kill-switch sentinel path"
                );
                true
            }
            SentinelEvaluation::UnknownOrUnreadable(failure) => {
                tracing::warn!(
                    path = %sanitize_path_for_log(&config.sentinel_path),
                    operation = ?failure.operation,
                    error = %failure.error,
                    "failing closed on unreadable kill-switch sentinel path"
                );
                true
            }
            SentinelEvaluation::InvalidConfiguration(error) => {
                tracing::warn!(
                    path = %sanitize_path_for_log(&config.sentinel_path),
                    error = %error,
                    "failing closed on invalid kill-switch sentinel configuration"
                );
                true
            }
            SentinelEvaluation::UnsupportedPlatform => {
                tracing::warn!(
                    path = %sanitize_path_for_log(&config.sentinel_path),
                    "failing closed on unsupported kill-switch sentinel platform"
                );
                true
            }
        }
    }

    #[cfg(not(unix))]
    {
        match crate::sensitive_file::is_verified_sentinel_file(std::path::Path::new(
            &config.sentinel_path,
        )) {
            Ok(active) => active,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => {
                tracing::warn!(
                    path = %sanitize_path_for_log(&config.sentinel_path),
                    error = %error,
                    "failing closed on untrusted or unreadable kill-switch sentinel path"
                );
                true
            }
        }
    }
}

impl KillSwitchState {
    pub fn new(config: &KillSwitchConfig) -> Self {
        let sentinel_path = PathBuf::from(&config.sentinel_path);
        let sentinel = sentinel_active(config);
        let mut sources = HashMap::from([
            (KillSwitchSource::Config, config.active),
            (KillSwitchSource::Sentinel, sentinel),
            (KillSwitchSource::Dashboard, false),
        ]);
        #[cfg(unix)]
        sources.insert(KillSwitchSource::Signal, false);
        #[cfg(windows)]
        sources.insert(KillSwitchSource::LocalControl, false);

        let mut inner = KillSwitchInner {
            sources,
            changes: VecDeque::new(),
            sequence: 0,
        };
        // A switch that is already on at startup is reported like the first
        // transition it would otherwise take: one change per active source,
        // in the fixed source order.
        let at_unix = now_unix();
        let mut initial: Vec<KillSwitchSource> = inner
            .sources
            .iter()
            .filter(|(_, active)| **active)
            .map(|(source, _)| *source)
            .collect();
        initial.sort_by_key(|source| source.rank());
        let initial_active = !initial.is_empty();
        for source in initial {
            inner.record(source, true, at_unix);
        }

        Self {
            inner: Arc::new(RwLock::new(inner)),
            active: Arc::new(AtomicBool::new(initial_active)),
            sentinel_path,
            watch: Arc::new(Mutex::new(config.clone())),
            poll_interval: Duration::from_millis(config.poll_interval_ms),
        }
    }

    /// Lock-free fast-path used on the request hot path.
    pub async fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    /// Synchronous lock-free variant for non-async call sites (templates,
    /// `Drop` impls, streaming gates). Reads the `AtomicBool` mirror with
    /// `Ordering::Acquire` so writer contention can never fail open.
    pub fn is_active_blocking(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    pub async fn set_source(&self, source: KillSwitchSource, active: bool) {
        self.set_source_at(source, active, now_unix()).await;
    }

    /// [`Self::set_source`] at a caller-known time, so a change is recorded
    /// exactly once and a test can pin `at_unix`.
    ///
    /// Signal deactivation is allowed (the operator may send SIGUSR2 to clear):
    /// the previous one-way guard meant a SIGUSR1 misfire required a proxy
    /// restart to recover. Re-setting a source to the state it already has is
    /// not a change and records nothing.
    pub async fn set_source_at(&self, source: KillSwitchSource, active: bool, at_unix: i64) {
        let mut inner = self.inner.write().await;
        if inner.sources.insert(source, active) == Some(active) {
            return;
        }
        let any_active = inner.sources.values().any(|v| *v);
        self.active.store(any_active, Ordering::Release);
        inner.record(source, active, at_unix);
    }

    /// Publish the two configuration-owned sources together. Changing from an
    /// active Config source to an active Sentinel source must never expose an
    /// intermediate inactive state, and must not clear operator-owned latches.
    /// Each source that actually changes is recorded. Sources turning on are
    /// applied and recorded before sources turning off, so a hand-over from
    /// Config to Sentinel is never recorded as an inactive switch either.
    /// This is a low-level latch operation, not the reload API; configuration
    /// reloads must use `apply_sentinel_config` to keep the shared watch current.
    pub async fn set_config_sources(&self, active: bool, sentinel: bool) {
        let at_unix = now_unix();
        let mut inner = self.inner.write().await;
        for turning_on in [true, false] {
            for (source, next) in [
                (KillSwitchSource::Config, active),
                (KillSwitchSource::Sentinel, sentinel),
            ] {
                if next != turning_on || inner.sources.get(&source) == Some(&next) {
                    continue;
                }
                inner.sources.insert(source, next);
                let any_active = inner.sources.values().any(|v| *v);
                self.active.store(any_active, Ordering::Release);
                inner.record(source, next, at_unix);
            }
        }
    }

    /// Apply a reload through the same watch used by polling and requests.
    /// The watch lock remains held through source publication and replacement
    /// so no request can publish an older path or enabled flag afterwards.
    pub async fn apply_sentinel_config(&self, config: KillSwitchConfig) {
        let mut current = self.watch.lock().await;
        let sentinel = sentinel_active(&config);
        self.set_config_sources(config.active, sentinel).await;
        *current = config;
    }

    /// Recheck the current watch and publish only its Sentinel source. The
    /// explicit Config latch and operator-owned latches are not overwritten by
    /// a request-boundary check; reloads publish Config through
    /// `apply_sentinel_config`.
    pub async fn poll_sentinel(&self) -> (bool, Duration) {
        let current = self.watch.lock().await;
        let active = sentinel_active(&current);
        self.set_source(KillSwitchSource::Sentinel, active).await;
        let interval = Duration::from_millis(current.poll_interval_ms);
        (active, interval)
    }

    /// Fresh request-boundary check using the current shared configuration.
    /// Standalone stdio sessions use this same path when no poller is running.
    pub async fn check_sentinel(&self) -> bool {
        self.poll_sentinel().await.0
    }

    pub async fn start_sentinel_polling(self: Arc<Self>) {
        loop {
            let (_, interval) = self.poll_sentinel().await;
            tokio::time::sleep(interval).await;
        }
    }

    pub async fn source_status(&self) -> HashMap<KillSwitchSource, bool> {
        let inner = self.inner.read().await;
        inner.sources.clone()
    }

    /// The source changes recorded after sequence `since`, oldest first
    /// (row 12).
    ///
    /// A consumer that falls further behind than [`MAX_RECORDED_CHANGES`] gets
    /// the newest window plus `missed`, the number of older changes no longer
    /// kept, so it can say so instead of skipping them silently. `next` is the
    /// sequence to pass next time.
    pub async fn changes_since(&self, since: u64) -> KillSwitchChanges {
        let inner = self.inner.read().await;
        // A reader ahead of this log (a replaced or reset state) starts over:
        // it gets every retained change and the count of older ones, rather
        // than skipping new changes until the counter catches up (review #6407).
        let since = if since > inner.sequence { 0 } else { since };
        let changes: Vec<(u64, KillSwitchChange)> = inner
            .changes
            .iter()
            .filter(|(sequence, _)| *sequence > since)
            .cloned()
            .collect();
        let missed = changes.first().map_or(0, |(oldest, _)| {
            oldest.saturating_sub(since).saturating_sub(1)
        });
        KillSwitchChanges {
            changes: changes.into_iter().map(|(_, change)| change).collect(),
            missed,
            next: inner.sequence,
        }
    }

    #[cfg(unix)]
    pub async fn wait_for_sigusr1(&self) -> std::io::Result<()> {
        use tokio::signal::unix::{SignalKind, signal};

        let mut stream = signal(SignalKind::user_defined1())?;
        if stream.recv().await.is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "SIGUSR1 stream closed before activation",
            ));
        }

        self.set_source(KillSwitchSource::Signal, true).await;
        Ok(())
    }
}

impl From<KillSwitchConfig> for KillSwitchState {
    fn from(config: KillSwitchConfig) -> Self {
        Self::new(&config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn existing_sentinel_is_active_before_any_polling_task_runs() {
        let temp = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = temp.path().join("startup.kill");
        std::fs::write(&path, "synthetic sentinel").unwrap();
        let mut config = KillSwitchConfig {
            sentinel_path: path.to_string_lossy().into_owned(),
            ..KillSwitchConfig::default()
        };
        let state = KillSwitchState::new(&config);
        assert!(state.is_active().await);
        assert!(state.source_status().await[&KillSwitchSource::Sentinel]);
        config.enabled = false;
        assert!(!KillSwitchState::new(&config).is_active().await);
    }

    #[tokio::test]
    async fn test_default_inactive() {
        let state = KillSwitchState::new(&KillSwitchConfig::default());

        assert!(!state.is_active().await);
    }

    #[tokio::test]
    async fn test_dashboard_source() {
        let state = KillSwitchState::new(&KillSwitchConfig::default());

        state.set_source(KillSwitchSource::Dashboard, true).await;

        assert!(state.is_active().await);
    }

    #[tokio::test]
    async fn test_sentinel_detection() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let sentinel_path = dir.path().join("modelwarden.kill");
        let state = KillSwitchState::new(&KillSwitchConfig {
            sentinel_path: sentinel_path.to_string_lossy().into_owned(),
            ..KillSwitchConfig::default()
        });

        assert!(!state.check_sentinel().await);
        std::fs::write(&sentinel_path, "kill").unwrap();

        assert!(state.check_sentinel().await);
    }

    #[tokio::test]
    async fn test_source_status() {
        let state = KillSwitchState::new(&KillSwitchConfig::default());

        state.set_source(KillSwitchSource::Config, true).await;
        state.set_source(KillSwitchSource::Dashboard, true).await;

        let status = state.source_status().await;
        assert_eq!(status.get(&KillSwitchSource::Config), Some(&true));
        assert_eq!(status.get(&KillSwitchSource::Dashboard), Some(&true));
        assert_eq!(status.get(&KillSwitchSource::Sentinel), Some(&false));
    }

    #[tokio::test]
    async fn test_or_logic() {
        for source in [
            KillSwitchSource::Config,
            KillSwitchSource::Sentinel,
            KillSwitchSource::Dashboard,
        ] {
            let state = KillSwitchState::new(&KillSwitchConfig::default());

            state.set_source(source, true).await;

            assert!(state.is_active().await);
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn local_control_source_is_distinct_and_clearable() {
        let state = KillSwitchState::new(&KillSwitchConfig::default());
        state.set_source(KillSwitchSource::LocalControl, true).await;
        assert!(state.is_active().await);
        assert!(state.source_status().await[&KillSwitchSource::LocalControl]);

        state
            .set_source(KillSwitchSource::LocalControl, false)
            .await;
        assert!(!state.is_active().await);
    }

    #[tokio::test]
    async fn test_config_activation() {
        let state = KillSwitchState::from(KillSwitchConfig {
            active: true,
            ..KillSwitchConfig::default()
        });

        assert!(state.is_active().await);
        assert_eq!(
            state.source_status().await.get(&KillSwitchSource::Config),
            Some(&true)
        );
    }

    #[tokio::test]
    async fn config_source_replacement_preserves_operator_latches() {
        let state = KillSwitchState::new(&KillSwitchConfig::default());
        state.set_source(KillSwitchSource::Dashboard, true).await;
        #[cfg(unix)]
        state.set_source(KillSwitchSource::Signal, true).await;
        state.set_config_sources(true, false).await;
        state.set_config_sources(false, true).await;
        let status = state.source_status().await;
        assert!(!status[&KillSwitchSource::Config]);
        assert!(status[&KillSwitchSource::Sentinel]);
        assert!(status[&KillSwitchSource::Dashboard]);
        state.set_config_sources(false, false).await;
        assert!(state.is_active().await);
        assert!(state.source_status().await[&KillSwitchSource::Dashboard]);
        #[cfg(unix)]
        assert!(state.source_status().await[&KillSwitchSource::Signal]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_signal_source_can_be_cleared() {
        // Pre-T13 the (Signal, false) write was silently ignored, so a
        // SIGUSR1 misfire required a proxy restart. The new contract allows
        // SIGUSR2 (or any caller) to clear the signal source.
        let state = KillSwitchState::new(&KillSwitchConfig::default());
        state.set_source(KillSwitchSource::Signal, true).await;
        assert!(state.is_active().await);
        state.set_source(KillSwitchSource::Signal, false).await;
        assert!(!state.is_active().await);
    }

    /// Row 12: one real change is one record, at the time it was given.
    #[tokio::test]
    async fn a_source_change_is_recorded_once_with_its_time() {
        let state = KillSwitchState::new(&KillSwitchConfig::default());
        state
            .set_source_at(KillSwitchSource::Dashboard, true, 1_000)
            .await;
        let read = state.changes_since(0).await;
        assert_eq!(read.missed, 0);
        assert_eq!(read.next, 1);
        assert_eq!(
            read.changes,
            vec![KillSwitchChange {
                source: KillSwitchSource::Dashboard,
                active: true,
                active_after: true,
                active_sources: vec![KillSwitchSource::Dashboard],
                at_unix: 1_000,
            }]
        );
        let again = state.changes_since(read.next).await;
        assert!(again.changes.is_empty());
        assert_eq!((again.missed, again.next), (0, 1));
    }

    /// Row 12: sentinel polling re-sets the same state every interval; that
    /// is not a change and must not flood the log.
    #[tokio::test]
    async fn resetting_the_same_state_records_nothing() {
        let state = KillSwitchState::new(&KillSwitchConfig::default());
        state
            .set_source_at(KillSwitchSource::Sentinel, false, 1_000)
            .await;
        assert!(state.changes_since(0).await.changes.is_empty());
        state
            .set_source_at(KillSwitchSource::Sentinel, true, 1_001)
            .await;
        state
            .set_source_at(KillSwitchSource::Sentinel, true, 1_002)
            .await;
        state.set_config_sources(false, true).await;
        let read = state.changes_since(0).await;
        assert_eq!(read.changes.len(), 1, "{read:?}");
        assert_eq!(read.changes[0].at_unix, 1_001);
    }

    /// Row 12: the log keeps the newest changes in order and reports how many
    /// older ones a slow reader missed.
    #[tokio::test]
    async fn changes_are_bounded_and_ordered() {
        let state = KillSwitchState::new(&KillSwitchConfig::default());
        let total = MAX_RECORDED_CHANGES as i64 + 6;
        for step in 0..total {
            state
                .set_source_at(KillSwitchSource::Dashboard, step % 2 == 0, 2_000 + step)
                .await;
        }
        let read = state.changes_since(0).await;
        assert_eq!(read.changes.len(), MAX_RECORDED_CHANGES);
        assert_eq!(read.missed, 6);
        assert_eq!(read.next, total as u64);
        let times: Vec<i64> = read.changes.iter().map(|change| change.at_unix).collect();
        let expected: Vec<i64> = (6..total).map(|step| 2_000 + step).collect();
        assert_eq!(times, expected);
        // A reader that is only a little behind misses nothing.
        let recent = state.changes_since(total as u64 - 2).await;
        assert_eq!((recent.changes.len(), recent.missed), (2, 0));
    }

    /// Row 12 (review #6338): the config reload path records its changes.
    #[tokio::test]
    async fn a_config_reload_records_its_changes() {
        let state = KillSwitchState::new(&KillSwitchConfig::default());
        state.set_config_sources(true, false).await;
        state.set_config_sources(false, false).await;
        let read = state.changes_since(0).await;
        let seen: Vec<(KillSwitchSource, bool, bool)> = read
            .changes
            .iter()
            .map(|change| (change.source, change.active, change.active_after))
            .collect();
        assert_eq!(
            seen,
            vec![
                (KillSwitchSource::Config, true, true),
                (KillSwitchSource::Config, false, false),
            ]
        );
    }

    /// Row 12: a hand-over from Config to Sentinel is applied atomically, and
    /// its record never shows the switch inactive in between.
    #[tokio::test]
    async fn a_config_handover_never_records_an_inactive_switch() {
        let state = KillSwitchState::new(&KillSwitchConfig::default());
        state.set_config_sources(true, false).await;
        state.set_config_sources(false, true).await;
        let read = state.changes_since(0).await;
        assert_eq!(read.changes.len(), 3, "{read:?}");
        assert!(read.changes.iter().all(|change| change.active_after));
        assert_eq!(read.changes[1].source, KillSwitchSource::Sentinel);
        assert!(read.changes[1].active);
        assert_eq!(read.changes[2].source, KillSwitchSource::Config);
        assert!(!read.changes[2].active);
        assert_eq!(
            read.changes[2].active_sources,
            vec![KillSwitchSource::Sentinel]
        );
    }

    /// Row 12: a switch already on at startup is reported once per source.
    #[tokio::test]
    async fn a_switch_on_at_startup_is_recorded_once() {
        let state = KillSwitchState::new(&KillSwitchConfig {
            active: true,
            ..KillSwitchConfig::default()
        });
        let read = state.changes_since(0).await;
        assert_eq!(read.changes.len(), 1, "{read:?}");
        assert_eq!(read.changes[0].source, KillSwitchSource::Config);
        assert!(read.changes[0].active_after);
    }

    /// Row 12 (review #6407): a reader holding a sequence above this log's
    /// (a replaced or reset state) is treated as a reset, not left skipping.
    #[tokio::test]
    async fn a_reader_ahead_of_the_log_is_treated_as_a_reset() {
        let state = KillSwitchState::new(&KillSwitchConfig::default());
        for step in 0..3 {
            state
                .set_source_at(KillSwitchSource::Dashboard, step % 2 == 0, 3_000 + step)
                .await;
        }
        let read = state.changes_since(1_000).await;
        assert_eq!(read.changes.len(), 3, "{read:?}");
        assert_eq!((read.missed, read.next), (0, 3));

        let total = MAX_RECORDED_CHANGES as i64 + 6;
        let busy = KillSwitchState::new(&KillSwitchConfig::default());
        for step in 0..total {
            busy.set_source_at(KillSwitchSource::Dashboard, step % 2 == 0, 4_000 + step)
                .await;
        }
        let read = busy.changes_since(10_000).await;
        assert_eq!(read.changes.len(), MAX_RECORDED_CHANGES);
        assert_eq!((read.missed, read.next), (6, total as u64));
    }

    #[tokio::test]
    async fn is_active_blocking_remains_true_while_write_lock_is_held() {
        let state = KillSwitchState::new(&KillSwitchConfig::default());
        state.set_source(KillSwitchSource::Dashboard, true).await;
        assert!(state.is_active_blocking());

        // Hold the write lock directly to simulate writer contention.
        let _guard = state.inner.write().await;
        assert!(
            state.is_active_blocking(),
            "is_active_blocking must read the atomic mirror and never fail open on contention"
        );
    }

    #[test]
    fn sentinel_verification_error_fails_closed() {
        let config = KillSwitchConfig {
            enabled: true,
            sentinel_path: "/tmp/../invalid.kill".to_string(),
            ..KillSwitchConfig::default()
        };
        let state = KillSwitchState::new(&config);
        assert!(state.is_active_blocking());
    }
}
