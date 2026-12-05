//! Bounded filesystem-event transport for the protected config watcher.
//!
//! The watcher uses non-recursive directory watches because atomic replacement
//! changes the file inode. On macOS `notify::recommended_watcher` selects its
//! FSEvents backend; event loss is treated as uncertainty and recovered with a
//! protected-handle rescan plus bounded polling.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use notify::event::ModifyKind;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::mpsc::{self, Receiver, Sender};

const EVENT_QUEUE_CAPACITY: usize = 64;
const MAX_COALESCE_WINDOW: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct EventBatch {
    pub(crate) config_changed: bool,
    pub(crate) protected_changed: bool,
    pub(crate) rescan_required: bool,
    pub(crate) backend_error: bool,
    pub(crate) disconnected: bool,
    pub(crate) queue_overflow: bool,
}

impl EventBatch {
    pub(crate) fn merge(&mut self, other: Self) {
        self.config_changed |= other.config_changed;
        self.protected_changed |= other.protected_changed;
        self.rescan_required |= other.rescan_required;
        self.backend_error |= other.backend_error;
        self.disconnected |= other.disconnected;
        self.queue_overflow |= other.queue_overflow;
    }

    pub(crate) fn requests_scan(self) -> bool {
        self.config_changed
            || self.protected_changed
            || self.rescan_required
            || self.backend_error
            || self.disconnected
            || self.queue_overflow
    }

    pub(crate) fn is_uncertain(self) -> bool {
        self.rescan_required || self.backend_error || self.disconnected || self.queue_overflow
    }

    pub(crate) fn degradation_reason(self) -> &'static str {
        if self.queue_overflow {
            "event queue overflow"
        } else if self.disconnected {
            "event backend disconnected"
        } else if self.backend_error {
            "event backend reported an error"
        } else {
            "event requires a full rescan"
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ParentRoles {
    config: bool,
    protected: bool,
}

#[derive(Clone, Debug, Default)]
struct WatchSet {
    config_path: PathBuf,
    protected_paths: HashSet<PathBuf>,
    parent_roles: HashMap<PathBuf, ParentRoles>,
    directories: BTreeSet<PathBuf>,
}

impl WatchSet {
    fn new(config_path: &Path, protected_paths: &[PathBuf]) -> Self {
        let mut set = Self {
            config_path: config_path.to_path_buf(),
            protected_paths: protected_paths.iter().cloned().collect(),
            ..Self::default()
        };
        set.protected_paths.insert(config_path.to_path_buf());

        for path in &set.protected_paths {
            let parent = parent_directory(path);
            set.directories.insert(parent.clone());
            let roles = set.parent_roles.entry(parent).or_insert(ParentRoles {
                config: false,
                protected: false,
            });
            if path == config_path {
                roles.config = true;
            } else {
                roles.protected = true;
            }
        }
        set
    }

    fn classify(&self, event: &Event) -> EventBatch {
        if event.need_rescan() {
            return EventBatch {
                rescan_required: true,
                ..EventBatch::default()
            };
        }
        match event.kind {
            EventKind::Access(_) => return EventBatch::default(),
            EventKind::Any | EventKind::Other => {
                let mut batch = self.classify_paths(event.paths.iter(), true);
                if batch.requests_scan() {
                    batch.rescan_required = true;
                }
                return batch;
            }
            // On Linux inotify, modifying or replacing a child inside a watched
            // directory also emits metadata/data/create events targeting the
            // directory path itself. Treat those as normal directory change
            // signals rather than backend degradation; only removals or renames
            // of the watched directory require a full rescan and rearm.
            EventKind::Create(_)
            | EventKind::Modify(ModifyKind::Data(_) | ModifyKind::Metadata(_)) => {
                return self.classify_paths(event.paths.iter(), false);
            }
            EventKind::Modify(_) | EventKind::Remove(_) => {}
        }

        self.classify_paths(event.paths.iter(), true)
    }

    fn classify_paths<'a>(
        &self,
        paths: impl Iterator<Item = &'a PathBuf>,
        directory_is_uncertain: bool,
    ) -> EventBatch {
        let mut batch = EventBatch::default();
        let mut saw_path = false;
        for path in paths {
            saw_path = true;
            if path == &self.config_path {
                batch.config_changed = true;
            }
            if self.protected_paths.contains(path) && path != &self.config_path {
                batch.protected_changed = true;
            }
            if let Some(roles) = self.parent_roles.get(&parent_directory(path)) {
                batch.config_changed |= roles.config;
                batch.protected_changed |= roles.protected;
            }
            if self.directories.contains(path) {
                if directory_is_uncertain {
                    batch.rescan_required = true;
                } else if let Some(roles) = self.parent_roles.get(path) {
                    batch.config_changed |= roles.config;
                    batch.protected_changed |= roles.protected;
                }
            }
        }
        if !saw_path {
            // A pathless backend notification cannot be safely attributed.
            batch.rescan_required = true;
        }
        batch
    }
}

fn parent_directory(path: &Path) -> PathBuf {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

enum QueuedSignal {
    Event(Event),
    BackendError,
}

pub(crate) struct ConfigWatchEvents {
    watcher: Option<RecommendedWatcher>,
    receiver: Receiver<QueuedSignal>,
    overflow: Arc<AtomicBool>,
    startup_error_pending: bool,
    watch_set: WatchSet,
    desired_directories: BTreeSet<PathBuf>,
    watched_directories: BTreeSet<PathBuf>,
}

impl ConfigWatchEvents {
    pub(crate) fn new() -> Self {
        Self {
            watcher: None,
            receiver: mpsc::channel(EVENT_QUEUE_CAPACITY).1,
            overflow: Arc::new(AtomicBool::new(false)),
            startup_error_pending: false,
            watch_set: WatchSet::default(),
            desired_directories: BTreeSet::new(),
            watched_directories: BTreeSet::new(),
        }
    }

    /// Update the protected paths and their unique, non-recursive parents.
    /// Returns false if any watch could not be installed or removed.
    pub(crate) fn refresh(&mut self, config_path: &Path, protected_paths: &[PathBuf]) -> bool {
        self.watch_set = WatchSet::new(config_path, protected_paths);
        self.desired_directories = self.watch_set.directories.clone();
        self.sync_watches()
    }

    /// Recreate the backend after any uncertain delivery state. A successful
    /// result means every desired parent watch was registered on the new
    /// backend; the caller must still complete a full protected rescan before
    /// leaving degraded mode.
    pub(crate) fn rearm(&mut self) -> bool {
        self.watcher = None;
        self.watched_directories.clear();
        self.startup_error_pending = false;
        self.overflow.store(false, Ordering::Release);
        if self.create_backend().is_err() {
            self.startup_error_pending = true;
            return false;
        }
        self.sync_watches()
    }

    #[cfg(test)]
    pub(crate) fn watched_directories(&self) -> &BTreeSet<PathBuf> {
        &self.watched_directories
    }

    pub(crate) async fn wait(&mut self, timeout: Duration) -> Option<EventBatch> {
        if let Some(signal) = self.take_pending_signal() {
            return Some(signal);
        }

        tokio::select! {
            signal = self.receive_signal() => Some(signal),
            _ = tokio::time::sleep(timeout) => None,
        }
    }

    /// Collect nearby notifications into one pass. The quiet debounce resets
    /// on each notification, with a hard cap to prevent a busy directory from
    /// starving config application or tamper detection indefinitely.
    pub(crate) async fn coalesce(
        &mut self,
        mut batch: EventBatch,
        debounce: Duration,
    ) -> EventBatch {
        let now = tokio::time::Instant::now();
        let hard_deadline = now + MAX_COALESCE_WINDOW;
        let quiet_window = debounce.min(MAX_COALESCE_WINDOW);
        let mut quiet_deadline = now + quiet_window;

        loop {
            tokio::select! {
                signal = self.receive_signal() => {
                    let urgent = signal.is_uncertain();
                    batch.merge(signal);
                    if urgent || tokio::time::Instant::now() >= hard_deadline {
                        break;
                    }
                    quiet_deadline = (tokio::time::Instant::now() + quiet_window).min(hard_deadline);
                }
                _ = tokio::time::sleep_until(quiet_deadline) => break,
                _ = tokio::time::sleep_until(hard_deadline) => break,
            }
        }
        batch
    }

    fn create_backend(&mut self) -> notify::Result<()> {
        let (sender, receiver) = mpsc::channel(EVENT_QUEUE_CAPACITY);
        let overflow = Arc::clone(&self.overflow);
        let watcher = notify::recommended_watcher(move |result: notify::Result<Event>| {
            forward_notify_result(&sender, &overflow, result);
        })?;
        self.receiver = receiver;
        self.watcher = Some(watcher);
        self.overflow.store(false, Ordering::Release);
        Ok(())
    }

    fn sync_watches(&mut self) -> bool {
        if self.watcher.is_none() && self.create_backend().is_err() {
            self.startup_error_pending = true;
            return false;
        }
        let Some(watcher) = self.watcher.as_mut() else {
            return false;
        };
        let mut success = true;

        let removed = self
            .watched_directories
            .difference(&self.desired_directories)
            .cloned()
            .collect::<Vec<_>>();
        for directory in removed {
            if watcher.unwatch(&directory).is_ok() {
                self.watched_directories.remove(&directory);
            } else {
                success = false;
            }
        }

        let added = self
            .desired_directories
            .difference(&self.watched_directories)
            .cloned()
            .collect::<Vec<_>>();
        for directory in added {
            if watcher
                .watch(&directory, RecursiveMode::NonRecursive)
                .is_ok()
            {
                self.watched_directories.insert(directory);
            } else {
                success = false;
            }
        }
        success && self.watched_directories == self.desired_directories
    }

    fn take_pending_signal(&mut self) -> Option<EventBatch> {
        if self.startup_error_pending {
            self.startup_error_pending = false;
            return Some(EventBatch {
                backend_error: true,
                ..EventBatch::default()
            });
        }
        if self.overflow.swap(false, Ordering::AcqRel) {
            return Some(EventBatch {
                queue_overflow: true,
                ..EventBatch::default()
            });
        }
        match self.receiver.try_recv() {
            Ok(signal) => Some(self.classify_signal(signal)),
            Err(mpsc::error::TryRecvError::Empty) => None,
            Err(mpsc::error::TryRecvError::Disconnected) => Some(EventBatch {
                disconnected: true,
                ..EventBatch::default()
            }),
        }
    }

    async fn receive_signal(&mut self) -> EventBatch {
        if let Some(signal) = self.take_pending_signal() {
            return signal;
        }
        match self.receiver.recv().await {
            Some(signal) => {
                if self.overflow.swap(false, Ordering::AcqRel) {
                    EventBatch {
                        queue_overflow: true,
                        ..EventBatch::default()
                    }
                } else {
                    self.classify_signal(signal)
                }
            }
            None => EventBatch {
                disconnected: true,
                ..EventBatch::default()
            },
        }
    }

    fn classify_signal(&self, signal: QueuedSignal) -> EventBatch {
        match signal {
            QueuedSignal::Event(event) => self.watch_set.classify(&event),
            QueuedSignal::BackendError => EventBatch {
                backend_error: true,
                ..EventBatch::default()
            },
        }
    }
}

/// One notify callback result. Read-only access events (open, read, close)
/// never request a scan (`WatchSet::classify`), so they are dropped here
/// instead of taking a bounded-queue slot: the proxy's own reads of protected
/// files in watched directories otherwise filled the queue and forced degraded
/// delivery about every 19 s on a live install.
fn forward_notify_result(
    sender: &Sender<QueuedSignal>,
    overflow: &AtomicBool,
    result: notify::Result<Event>,
) {
    let signal = match result {
        Ok(event) if matches!(event.kind, EventKind::Access(_)) && !event.need_rescan() => return,
        Ok(event) => QueuedSignal::Event(event),
        Err(_) => QueuedSignal::BackendError,
    };
    enqueue_bounded(sender, overflow, signal);
}

fn enqueue_bounded(sender: &Sender<QueuedSignal>, overflow: &AtomicBool, signal: QueuedSignal) {
    if sender.try_send(signal).is_err() {
        overflow.store(true, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use notify::event::{CreateKind, ModifyKind, RemoveKind};

    fn event(kind: EventKind, path: &Path) -> Event {
        Event::new(kind).add_path(path.to_path_buf())
    }

    #[test]
    fn classifies_in_place_atomic_replacement_and_delete_recreate_events() {
        let root = PathBuf::from("/private/modelwarden");
        let config = root.join("config.json");
        let secret = root.join("provider.secret");
        let watch_set = WatchSet::new(&config, std::slice::from_ref(&secret));

        let in_place = watch_set.classify(&event(EventKind::Modify(ModifyKind::Any), &config));
        assert!(in_place.config_changed);

        // Temp-file names are intentionally not enumerated; a non-recursive
        // parent watch must still trigger the protected config rescan.
        let atomic_replace = watch_set.classify(&event(
            EventKind::Create(CreateKind::File),
            &root.join(".config.json.tmp"),
        ));
        assert!(atomic_replace.config_changed);

        let removed = watch_set.classify(&event(EventKind::Remove(RemoveKind::File), &config));
        let recreated = watch_set.classify(&event(EventKind::Create(CreateKind::File), &config));
        assert!(removed.config_changed);
        assert!(recreated.config_changed);
    }

    #[test]
    fn coalesces_changes_and_explicit_uncertainty_without_losing_flags() {
        let mut batch = EventBatch {
            config_changed: true,
            ..EventBatch::default()
        };
        batch.merge(EventBatch {
            protected_changed: true,
            queue_overflow: true,
            ..EventBatch::default()
        });
        batch.merge(EventBatch {
            backend_error: true,
            disconnected: true,
            rescan_required: true,
            ..EventBatch::default()
        });
        assert!(batch.config_changed);
        assert!(batch.protected_changed);
        assert!(batch.rescan_required);
        assert!(batch.backend_error);
        assert!(batch.disconnected);
        assert!(batch.queue_overflow);
        assert!(batch.requests_scan());
        assert!(batch.is_uncertain());
        assert_eq!(batch.degradation_reason(), "event queue overflow");
    }

    #[test]
    fn synthetic_rescan_backend_error_disconnect_and_overflow_are_explicit() {
        let config = PathBuf::from("/private/config/config.json");
        let watch_set = WatchSet::new(&config, &[]);
        let rescan_event = Event::new(EventKind::Modify(ModifyKind::Any))
            .add_path(config.clone())
            .set_flag(notify::event::Flag::Rescan);
        assert!(watch_set.classify(&rescan_event).rescan_required);

        let mut events = ConfigWatchEvents::new();
        let backend_error = events.classify_signal(QueuedSignal::BackendError);
        assert!(backend_error.backend_error);

        // The lazy, not-yet-armed receiver has no callback sender. Its closed
        // state models backend disconnection; overflow is injected separately
        // to exercise the callback's atomic out-of-band signal.
        events.overflow.store(true, Ordering::Release);
        assert!(events.take_pending_signal().unwrap().queue_overflow);
        assert!(events.take_pending_signal().unwrap().disconnected);
    }

    #[test]
    fn watched_parent_set_is_unique_and_refreshes_when_references_change() {
        let config = PathBuf::from("/private/config/config.json");
        let first_secret = PathBuf::from("/private/keys/first.key");
        let second_secret = PathBuf::from("/private/keys/second.key");
        let first = WatchSet::new(&config, &[first_secret]);
        assert_eq!(
            first.directories,
            BTreeSet::from([
                PathBuf::from("/private/config"),
                PathBuf::from("/private/keys")
            ])
        );

        let changed = WatchSet::new(&config, &[second_secret]);
        assert_eq!(first.directories, changed.directories);
        assert!(
            changed
                .protected_paths
                .contains(&PathBuf::from("/private/keys/second.key"))
        );
        assert!(
            !changed
                .protected_paths
                .contains(&PathBuf::from("/private/keys/first.key"))
        );

        let same_parent = WatchSet::new(
            &config,
            &[
                PathBuf::from("/private/keys/second.key"),
                PathBuf::from("/private/keys/third.key"),
            ],
        );
        assert_eq!(same_parent.directories.len(), 2);
    }

    #[test]
    fn bounded_callback_queue_sets_one_overflow_signal() {
        let (sender, mut receiver) = mpsc::channel(EVENT_QUEUE_CAPACITY);
        let overflow = AtomicBool::new(false);
        for _ in 0..EVENT_QUEUE_CAPACITY {
            enqueue_bounded(&sender, &overflow, QueuedSignal::BackendError);
        }
        assert!(!overflow.load(Ordering::Acquire));
        enqueue_bounded(&sender, &overflow, QueuedSignal::BackendError);
        enqueue_bounded(&sender, &overflow, QueuedSignal::BackendError);
        assert!(overflow.load(Ordering::Acquire));
        for _ in 0..EVENT_QUEUE_CAPACITY {
            assert!(receiver.try_recv().is_ok());
        }
        assert!(receiver.try_recv().is_err());
    }

    #[test]
    fn read_only_access_events_never_take_a_queue_slot() {
        use notify::event::{AccessKind, AccessMode, Flag};
        let (sender, mut receiver) = mpsc::channel(EVENT_QUEUE_CAPACITY);
        let overflow = AtomicBool::new(false);
        let config = PathBuf::from("/private/config/config.json");
        for kind in [
            AccessKind::Any,
            AccessKind::Read,
            AccessKind::Open(AccessMode::Any),
            AccessKind::Close(AccessMode::Read),
            AccessKind::Close(AccessMode::Write),
        ] {
            for _ in 0..EVENT_QUEUE_CAPACITY * 4 {
                forward_notify_result(
                    &sender,
                    &overflow,
                    Ok(event(EventKind::Access(kind), &config)),
                );
            }
        }
        assert!(!overflow.load(Ordering::Acquire));
        assert!(receiver.try_recv().is_err());

        let rescan = event(EventKind::Access(AccessKind::Any), &config).set_flag(Flag::Rescan);
        forward_notify_result(&sender, &overflow, Ok(rescan));
        forward_notify_result(
            &sender,
            &overflow,
            Ok(event(EventKind::Modify(ModifyKind::Any), &config)),
        );
        forward_notify_result(&sender, &overflow, Err(notify::Error::generic("backend")));
        let queued: Vec<_> = std::iter::from_fn(|| receiver.try_recv().ok()).collect();
        assert_eq!(
            queued.len(),
            3,
            "rescan-flagged access, modify and backend errors are still queued"
        );
        assert!(!overflow.load(Ordering::Acquire));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_backend_reads_do_not_overflow_but_writes_arrive() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.json");
        std::fs::write(&file, b"{}").unwrap();
        let (sender, mut receiver) = mpsc::channel(EVENT_QUEUE_CAPACITY);
        let overflow = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&overflow);
        let mut watcher = notify::recommended_watcher(move |result: notify::Result<Event>| {
            forward_notify_result(&sender, &flag, result);
        })
        .unwrap();
        watcher
            .watch(dir.path(), RecursiveMode::NonRecursive)
            .unwrap();
        for _ in 0..EVENT_QUEUE_CAPACITY * 8 {
            std::fs::read(&file).unwrap();
            std::fs::read_dir(dir.path()).unwrap().for_each(drop);
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(
            !overflow.load(Ordering::Acquire),
            "reads must not overflow the queue"
        );
        assert!(receiver.try_recv().is_err(), "reads must not be queued");

        std::fs::write(&file, b"{\"changed\":true}").unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut arrived = false;
        while std::time::Instant::now() < deadline && !arrived {
            arrived = receiver.try_recv().is_ok();
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(arrived, "a write must still reach the queue");
    }

    #[test]
    fn access_and_unwatched_paths_do_not_trigger_a_scan() {
        let config = PathBuf::from("/private/config/config.json");
        let watch_set = WatchSet::new(&config, &[]);
        let access = watch_set.classify(&event(
            EventKind::Access(notify::event::AccessKind::Any),
            &config,
        ));
        assert!(!access.requests_scan());

        let unrelated = watch_set.classify(&event(
            EventKind::Modify(ModifyKind::Any),
            Path::new("/tmp/unrelated"),
        ));
        assert!(!unrelated.requests_scan());
    }
}
