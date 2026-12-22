//! Bounded, best-effort persistence for diagnostic metadata. Request paths
//! enqueue one bounded record; a dedicated worker coalesces atomic snapshots.
//! This is separate from signed audit evidence and never edits audit files.

use std::collections::VecDeque;
#[cfg(all(unix, test))]
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use crate::sensitive_file::{
    create_private_directory_tree, read_sensitive_file_sync, write_protected_file_sync,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_RECORD_BYTES: usize = 64 * 1024;
const MAX_FILE_BYTES: usize = 4 * 1024 * 1024;
const QUEUE_CAPACITY: usize = 64;

pub type DiagnosticProjector = Arc<dyn Fn(&Value, &[String]) -> Option<Value> + Send + Sync>;

#[derive(Clone, PartialEq)]
struct JournalPolicy {
    redact_keys: Vec<String>,
    retention_days: u32,
}

impl JournalPolicy {
    fn retention_ms(&self) -> i64 {
        i64::from(self.retention_days.max(1)).saturating_mul(86_400_000)
    }
}

#[derive(Serialize, Deserialize)]
struct Record {
    timestamp_ms: i64,
    /// A keyed record replaces the retained record with the same key, so an
    /// entry rewritten many times (a folded repeat) holds one line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key: Option<String>,
    value: Value,
}

/// One encoded record line and its replacement key, read once.
struct Line {
    key: Option<String>,
    bytes: Vec<u8>,
}

impl Line {
    fn parse(bytes: Vec<u8>) -> Option<Self> {
        let record = serde_json::from_slice::<Record>(&bytes).ok()?;
        Some(Self {
            key: record.key,
            bytes,
        })
    }
}

/// Appends `line`, first dropping a retained line with the same key.
fn push_line(records: &mut VecDeque<Line>, line: Line) {
    if let Some(key) = &line.key {
        records.retain(|existing| existing.key.as_ref() != Some(key));
    }
    records.push_back(line);
}

enum Command {
    Record(Line),
    Flush(SyncSender<Result<(), String>>),
    Close(SyncSender<Result<(), String>>),
}

#[derive(Default)]
struct Health {
    dropped: AtomicU64,
    failed: AtomicBool,
    closed: AtomicBool,
}

pub struct DiagnosticJournal {
    sender: SyncSender<Command>,
    health: Arc<Health>,
    policy: Arc<RwLock<JournalPolicy>>,
}

impl DiagnosticJournal {
    pub fn open(
        path: PathBuf,
        capacity: usize,
        retention_days: u32,
    ) -> io::Result<(Self, Vec<Value>)> {
        Self::open_with_redact_keys(path, capacity, retention_days, Vec::new())
    }

    pub fn open_with_redact_keys(
        path: PathBuf,
        capacity: usize,
        retention_days: u32,
        redact_keys: Vec<String>,
    ) -> io::Result<(Self, Vec<Value>)> {
        Self::open_projected(
            path,
            capacity,
            retention_days,
            redact_keys,
            Arc::new(|value, keys| Some(crate::redaction::redact_json(value, keys))),
        )
    }

    pub fn open_projected(
        path: PathBuf,
        capacity: usize,
        retention_days: u32,
        redact_keys: Vec<String>,
        projector: DiagnosticProjector,
    ) -> io::Result<(Self, Vec<Value>)> {
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("missing diagnostic directory"))?;
        create_private_directory_tree(parent)?;
        let retention_ms = i64::from(retention_days.max(1)).saturating_mul(86_400_000);
        let capacity = capacity.clamp(1, 500);
        let mut retained = VecDeque::new();
        match read_sensitive_file_sync(&path, MAX_FILE_BYTES) {
            Ok(bytes) => {
                for line in bytes.as_slice().split(|byte| *byte == b'\n') {
                    if line.len() <= MAX_RECORD_BYTES
                        && let Some(line) = Line::parse(line.to_vec())
                    {
                        push_line(&mut retained, line);
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        prune(&mut retained, capacity, retention_ms);
        redact_records(&mut retained, &redact_keys, &projector);
        let values = retained
            .iter()
            .filter_map(|line| {
                serde_json::from_slice::<Record>(&line.bytes)
                    .ok()
                    .map(|record| record.value)
            })
            .collect();
        // Establish write access at construction; callers can truthfully fall
        // back to memory when persistence cannot be initialized.
        write_snapshot(&path, &retained)?;
        let (sender, receiver) = mpsc::sync_channel(QUEUE_CAPACITY);
        let health = Arc::new(Health::default());
        let worker_health = health.clone();
        let policy = Arc::new(RwLock::new(JournalPolicy {
            redact_keys,
            retention_days,
        }));
        let worker_policy = policy.clone();
        std::thread::Builder::new()
            .name("diagnostic-journal".into())
            .spawn(move || {
                run_worker(
                    receiver,
                    path,
                    retained,
                    capacity,
                    worker_health,
                    worker_policy,
                    projector,
                )
            })?;
        Ok((
            Self {
                sender,
                health,
                policy,
            },
            values,
        ))
    }

    /// No disk I/O or channel wait occurs on the caller's request path.
    pub fn record(&self, timestamp_ms: i64, value: &impl Serialize) {
        self.send(timestamp_ms, None, value);
    }

    /// Like [`Self::record`], replacing the retained record written with the
    /// same `key`; the new one is the most recent.
    pub fn record_keyed(&self, timestamp_ms: i64, key: &str, value: &impl Serialize) {
        self.send(timestamp_ms, Some(key), value);
    }

    fn send(&self, timestamp_ms: i64, key: Option<&str>, value: &impl Serialize) {
        let key = key.map(str::to_owned);
        let encoded = serde_json::to_value(value).ok().and_then(|value| {
            serde_json::to_vec(&Record {
                timestamp_ms,
                key: key.clone(),
                value,
            })
            .ok()
        });
        let Some(bytes) = encoded.filter(|bytes| bytes.len() <= MAX_RECORD_BYTES) else {
            self.health.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if let Err(error) = self.sender.try_send(Command::Record(Line { key, bytes })) {
            self.health.dropped.fetch_add(1, Ordering::Relaxed);
            if matches!(error, TrySendError::Disconnected(_)) {
                self.health.failed.store(true, Ordering::Relaxed);
            }
        }
    }

    /// For explicit checkpoints/tests, never for normal proxy request paths.
    pub fn flush(&self) -> io::Result<()> {
        let (sender, receiver) = mpsc::sync_channel(1);
        self.sender
            .try_send(Command::Flush(sender))
            .map_err(|_| io::Error::other("diagnostic writer busy or stopped"))?;
        receiver
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| io::Error::other("diagnostic flush timed out"))?
            .map_err(io::Error::other)
    }

    /// Explicit configuration checkpoint; call on a blocking worker. A close
    /// timeout must prevent opening another writer for the same destination.
    pub fn close(&self) -> io::Result<()> {
        if self.is_closed() {
            return Ok(());
        }
        let (reply, done) = mpsc::sync_channel(1);
        self.sender
            .try_send(Command::Close(reply))
            .map_err(|_| io::Error::other("diagnostic writer busy or stopped"))?;
        done.recv_timeout(Duration::from_secs(5))
            .map_err(|_| io::Error::other("diagnostic close timed out"))?
            .map_err(io::Error::other)
    }

    pub fn is_closed(&self) -> bool {
        self.health.closed.load(Ordering::Acquire)
    }

    pub fn dropped_records(&self) -> u64 {
        self.health.dropped.load(Ordering::Relaxed)
    }

    pub fn write_failed(&self) -> bool {
        self.health.failed.load(Ordering::Relaxed)
    }

    pub fn set_redact_keys(&self, keys: Vec<String>) {
        self.policy
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .redact_keys = keys;
    }

    pub fn set_retention_days(&self, days: u32) {
        self.policy
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .retention_days = days;
    }
}

fn redact_records(records: &mut VecDeque<Line>, keys: &[String], projector: &DiagnosticProjector) {
    records.retain_mut(|Line { bytes: line, .. }| {
        let Ok(mut record) = serde_json::from_slice::<Record>(line) else {
            return false;
        };
        let Some(value) = projector(&record.value, keys) else {
            return false;
        };
        record.value = value;
        let Ok(encoded) = serde_json::to_vec(&record) else {
            return false;
        };
        if encoded.len() > MAX_RECORD_BYTES {
            return false;
        }
        *line = encoded;
        true
    });
}

fn prune(records: &mut VecDeque<Line>, capacity: usize, retention_ms: i64) {
    let now = super::trace::current_unix_ms();
    records.retain(|line| {
        serde_json::from_slice::<Record>(&line.bytes).is_ok_and(|record| {
            record.timestamp_ms >= now.saturating_sub(retention_ms)
                && record.timestamp_ms <= now.saturating_add(300_000)
        })
    });
    let mut bytes: usize = records.iter().map(|record| record.bytes.len() + 1).sum();
    while records.len() > capacity || bytes > MAX_FILE_BYTES {
        if let Some(record) = records.pop_front() {
            bytes = bytes.saturating_sub(record.bytes.len() + 1);
        } else {
            break;
        }
    }
}

/// Capped exponential backoff between automatic write retries after persistent
/// write failures (`50ms`, `100ms`, `200ms`, ..., capped at `60s`).
fn retry_backoff(consecutive_failures: u32) -> Duration {
    if consecutive_failures == 0 {
        return Duration::from_millis(50);
    }
    let shift = consecutive_failures.saturating_sub(1).min(11);
    let millis = 50u64.saturating_mul(1u64 << shift);
    Duration::from_millis(millis.min(60_000))
}

fn run_worker(
    receiver: Receiver<Command>,
    path: PathBuf,
    mut records: VecDeque<Line>,
    capacity: usize,
    health: Arc<Health>,
    policy: Arc<RwLock<JournalPolicy>>,
    projector: DiagnosticProjector,
) {
    let mut dirty = false;
    let mut write_failures: u32 = 0;
    let mut last_write = Instant::now();
    let mut last_prune = Instant::now();
    let mut last_policy = policy
        .read()
        .unwrap_or_else(|error| error.into_inner())
        .clone();
    loop {
        let current_policy = policy
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let retention_ms = current_policy.retention_ms();
        match receiver.recv_timeout(Duration::from_millis(50)) {
            Ok(Command::Record(record)) => {
                push_line(&mut records, record);
                prune(&mut records, capacity, retention_ms);
                dirty = true;
            }
            Ok(Command::Close(reply)) => {
                let policy = policy
                    .read()
                    .unwrap_or_else(|error| error.into_inner())
                    .clone();
                prune(&mut records, capacity, policy.retention_ms());
                redact_records(&mut records, &policy.redact_keys, &projector);
                let result = write_snapshot(&path, &records);
                health.failed.store(result.is_err(), Ordering::Relaxed);
                health.closed.store(true, Ordering::Release);
                let _ = reply.send(result.map_err(|error| error.to_string()));
                break;
            }
            Ok(Command::Flush(reply)) => {
                prune(&mut records, capacity, retention_ms);
                redact_records(
                    &mut records,
                    &policy
                        .read()
                        .unwrap_or_else(|error| error.into_inner())
                        .redact_keys,
                    &projector,
                );
                let retention = policy
                    .read()
                    .unwrap_or_else(|error| error.into_inner())
                    .retention_ms();
                prune(&mut records, capacity, retention);
                let result = write_snapshot(&path, &records);
                last_write = Instant::now();
                health.failed.store(result.is_err(), Ordering::Relaxed);
                if result.is_ok() {
                    write_failures = 0;
                    dirty = false;
                } else {
                    write_failures = write_failures.saturating_add(1);
                    dirty = true;
                }
                let _ = reply.send(result.map_err(|error| error.to_string()));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if dirty {
                    prune(&mut records, capacity, retention_ms);
                    redact_records(
                        &mut records,
                        &policy
                            .read()
                            .unwrap_or_else(|error| error.into_inner())
                            .redact_keys,
                        &projector,
                    );
                    let result = write_snapshot(&path, &records);
                    health.failed.store(result.is_err(), Ordering::Relaxed);
                }
                break;
            }
        }
        let current_policy = policy
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        if current_policy != last_policy {
            last_policy = current_policy;
            write_failures = 0;
            dirty = true;
        }
        if last_prune.elapsed() >= Duration::from_secs(1) {
            let old_len = records.len();
            prune(&mut records, capacity, last_policy.retention_ms());
            dirty |= old_len != records.len();
            last_prune = Instant::now();
        }
        // Flush periodically even while events arrive continuously, backing off
        // exponentially across persistent write failures.
        if dirty && last_write.elapsed() >= retry_backoff(write_failures) {
            prune(&mut records, capacity, last_policy.retention_ms());
            redact_records(&mut records, &last_policy.redact_keys, &projector);
            let result = write_snapshot(&path, &records);
            last_write = Instant::now();
            health.failed.store(result.is_err(), Ordering::Relaxed);
            if result.is_ok() {
                write_failures = 0;
                dirty = false;
            } else {
                write_failures = write_failures.saturating_add(1);
                dirty = true;
            }
        }
    }
}

fn write_snapshot(path: &Path, records: &VecDeque<Line>) -> io::Result<()> {
    let capacity = records.iter().fold(0usize, |sum, record| {
        sum.saturating_add(record.bytes.len() + 1)
    });
    if capacity > MAX_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "diagnostic snapshot exceeds its size bound",
        ));
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(capacity));
    for record in records {
        bytes.extend_from_slice(&record.bytes);
        bytes.push(b'\n');
    }
    write_protected_file_sync(path, &bytes).map_err(|error| error.into_parts().1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sensitive_file::create_private_directory;
    use serde_json::json;

    #[test]
    fn snapshot_roundtrip_retention_capacity_and_permissions() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("diagnostics/errors.jsonl");
        let (journal, initial) = DiagnosticJournal::open(path.clone(), 2, 1).unwrap();
        assert!(initial.is_empty());
        let now = super::super::trace::current_unix_ms();
        journal.record(now - 172_800_000, &json!({"id":"expired"}));
        for id in 0..4 {
            journal.record(now, &json!({"id":id}));
        }
        journal.flush().unwrap();
        drop(journal);
        let (_, hydrated) = DiagnosticJournal::open(path.clone(), 2, 1).unwrap();
        assert_eq!(hydrated, vec![json!({"id":2}), json!({"id":3})]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn a_keyed_record_replaces_the_retained_record_with_its_key() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("diagnostics/errors.jsonl");
        let (journal, _) = DiagnosticJournal::open(path.clone(), 3, 7).unwrap();
        let now = super::super::trace::current_unix_ms();
        journal.record_keyed(now, "a", &json!({"id":"a","n":1}));
        journal.record(now, &json!({"id":"plain"}));
        journal.record_keyed(now, "b", &json!({"id":"b"}));
        // Without replacement these would evict the other two records.
        for n in 2..=50 {
            journal.record_keyed(now, "a", &json!({"id":"a","n":n}));
        }
        journal.flush().unwrap();
        drop(journal);
        let (journal, hydrated) = DiagnosticJournal::open(path.clone(), 3, 7).unwrap();
        assert_eq!(
            hydrated,
            vec![
                json!({"id":"plain"}),
                json!({"id":"b"}),
                json!({"id":"a","n":50})
            ]
        );
        // The key survives the reload: a later write still replaces.
        journal.record_keyed(now, "b", &json!({"id":"b","n":2}));
        journal.flush().unwrap();
        drop(journal);
        let (_, hydrated) = DiagnosticJournal::open(path, 3, 7).unwrap();
        assert_eq!(
            hydrated,
            vec![
                json!({"id":"plain"}),
                json!({"id":"a","n":50}),
                json!({"id":"b","n":2})
            ]
        );
    }

    #[test]
    fn malformed_lines_and_oversized_records_are_bounded() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let private_dir = dir.path().join("diagnostics");
        create_private_directory(&private_dir).unwrap();
        let path = private_dir.join("errors.jsonl");
        write_protected_file_sync(&path, b"invalid\n").unwrap();
        let (journal, hydrated) = DiagnosticJournal::open(path, 500, 7).unwrap();
        assert!(hydrated.is_empty());
        journal.record(
            super::super::trace::current_unix_ms(),
            &"x".repeat(MAX_RECORD_BYTES),
        );
        assert_eq!(journal.dropped_records(), 1);
        journal.flush().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn unsafe_snapshot_permissions_fail_closed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let private_dir = dir.path().join("diagnostics");
        create_private_directory(&private_dir).unwrap();
        let path = private_dir.join("errors.jsonl");
        let (journal, _) = DiagnosticJournal::open(path.clone(), 10, 7).unwrap();
        journal.close().unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            DiagnosticJournal::open(path, 10, 7).is_err(),
            "a snapshot with unsafe permissions must not be hydrated"
        );
    }

    #[test]
    fn r43_a1_retry_backoff_grows_exponentially_and_caps() {
        assert_eq!(retry_backoff(0), Duration::from_millis(50));
        assert_eq!(retry_backoff(1), Duration::from_millis(50));
        assert_eq!(retry_backoff(2), Duration::from_millis(100));
        assert_eq!(retry_backoff(3), Duration::from_millis(200));
        assert_eq!(retry_backoff(10), Duration::from_millis(25_600));
        assert_eq!(retry_backoff(12), Duration::from_secs(60));
        assert_eq!(retry_backoff(u32::MAX), Duration::from_secs(60));
    }
}
