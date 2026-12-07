//! Item 11 (review #25865): a report that repeats a retained entry exactly is
//! counted on that entry instead of being stored, so one recurring failure
//! cannot push every other error out of the ring or its journal.
use super::*;
use serde_json::json;

/// Deterministic SplitMix64; a failure prints the seed, the case and the
/// steps that led to it. `MW_PROP_SEED` replays a seed, `MW_PROP_CASES`
/// scales the sweep.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

fn env_number(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| {
            let value = value.trim();
            value.strip_prefix("0x").map_or_else(
                || value.parse().ok(),
                |hex| u64::from_str_radix(hex, 16).ok(),
            )
        })
        .unwrap_or(default)
}

const TEMPLATES: usize = 8;
const AUTH_FINGERPRINT: &str =
    "tracing:mw_proxy::provider_auth:crates/proxy/src/provider_auth.rs:1478";

/// Report shapes. 0 and 1 share a fingerprint and message but name another
/// credential, 2 differs from 0 only in severity, 3 and 4 only in metadata:
/// each stays its own entry.
fn template(index: usize, timestamp_ms: i64) -> ErrorReport {
    use ErrorCategory::*;
    use ErrorSeverity::*;
    let auth = |credential: &str| json!({"credential_ref": credential, "status": "401 Unauthorized", "error_code": "oauth_error"});
    let (category, severity, fingerprint, message, metadata) = match index {
        0 => (
            InternalError,
            Error,
            Some(AUTH_FINGERPRINT),
            "OpenAI OAuth refresh requires re-authentication",
            Some(auth("cred-a")),
        ),
        1 => (
            InternalError,
            Error,
            Some(AUTH_FINGERPRINT),
            "OpenAI OAuth refresh requires re-authentication",
            Some(auth("cred-b")),
        ),
        2 => (
            InternalError,
            Warning,
            Some(AUTH_FINGERPRINT),
            "OpenAI OAuth refresh requires re-authentication",
            Some(auth("cred-a")),
        ),
        3 => (UpstreamError, Error, None, "upstream stream failed", None),
        4 => (
            UpstreamError,
            Error,
            None,
            "upstream stream failed",
            Some(json!({"attempt": 2})),
        ),
        5 => (
            ConfigError,
            Warning,
            Some("config:reload"),
            "config reload failed",
            None,
        ),
        6 => (
            JudgeFailure,
            Error,
            Some("judge:timeout"),
            "judge timed out",
            Some(json!({"provider": "p"})),
        ),
        _ => (Panic, Fatal, None, "panic in worker", None),
    };
    let mut report = ErrorReport::new(category, severity, message.into(), String::new());
    report.fingerprint = fingerprint.map(str::to_owned);
    report.metadata = metadata;
    report.timestamp_ms = timestamp_ms;
    report
}

/// What the ring must hold, least recently seen first, at most `capacity`,
/// each entry with its first id and all its occurrences. A plain push counts
/// on the newest entry of its shape captured in the same scope (`None`:
/// nothing was persisted; `Some(n)`: the n-th journal opened); a distinct
/// push is always a new entry.
#[derive(Debug, Clone)]
struct Expected {
    template: usize,
    id: Uuid,
    occurrences: u64,
    first: i64,
    last: i64,
    scope: Option<u64>,
    distinct: bool,
}

const JOURNAL: &str = "diagnostics/errors.jsonl";

/// The open journal of `scope` holds every retained entry of that scope at
/// its current count, and nothing captured in another scope (no backfill).
fn check_journal(
    dir: &std::path::Path,
    model: &VecDeque<Expected>,
    created: &[(Uuid, Option<u64>)],
    scope: Option<u64>,
    context: &dyn Fn() -> String,
) {
    let text = std::fs::read_to_string(dir.join(JOURNAL)).unwrap_or_default();
    let mut disk = HashMap::new();
    for line in text.lines() {
        let record: serde_json::Value = serde_json::from_str(line).unwrap();
        let id: Uuid = record["value"]["id"].as_str().unwrap().parse().unwrap();
        disk.insert(id, record["value"]["occurrences"].as_u64().unwrap_or(1));
    }
    for (id, captured) in created {
        assert!(
            *captured == scope || !disk.contains_key(id),
            "an entry captured in scope {captured:?} reached the journal of {scope:?}\n{}",
            context()
        );
    }
    for entry in model.iter().filter(|entry| entry.scope == scope) {
        assert_eq!(
            disk.get(&entry.id),
            Some(&entry.occurrences),
            "journal record of {}\n{}",
            entry.id,
            context()
        );
    }
}

fn observe(store: &ErrorStore, capacity: usize) -> Vec<(Uuid, u64, i64, i64)> {
    let mut entries: Vec<_> = store
        .all(0, capacity + 1)
        .into_iter()
        .map(|entry| {
            (
                entry.id,
                entry.occurrence_count(),
                entry.first_seen(),
                entry.timestamp_ms,
            )
        })
        .collect();
    entries.reverse();
    entries
}

fn check(
    store: &ErrorStore,
    model: &VecDeque<Expected>,
    capacity: usize,
    context: &dyn Fn() -> String,
) {
    let expected: Vec<_> = model
        .iter()
        .map(|entry| (entry.id, entry.occurrences, entry.first, entry.last))
        .collect();
    assert_eq!(observe(store, capacity), expected, "{}", context());
    let kinds: HashMap<Uuid, (Option<u64>, bool)> = model
        .iter()
        .map(|entry| (entry.id, (entry.scope, entry.distinct)))
        .collect();
    let retained = store.all(0, capacity + 1);
    for (index, entry) in retained.iter().enumerate() {
        for other in &retained[index + 1..] {
            let (scope, distinct) = kinds[&entry.id];
            let (other_scope, other_distinct) = kinds[&other.id];
            assert!(
                scope != other_scope || distinct || other_distinct || !entry.repeats(other),
                "two plain entries of one scope repeat each other\n{}",
                context()
            );
        }
        let members: u64 = store
            .group(entry.id)
            .iter()
            .map(|member| member.occurrence_count())
            .sum();
        let info = store.group_info(entry.id).unwrap();
        assert_eq!(info.count, members, "group count\n{}", context());
    }
    let counted: u64 = store
        .grouped_list(0, capacity + 1)
        .iter()
        .map(|group| group.count)
        .sum();
    let total: u64 = model.iter().map(|entry| entry.occurrences).sum();
    assert_eq!(counted, total, "occurrences across groups\n{}", context());
}

#[test]
fn seeded_ring_folds_exact_repeats_like_an_lru_of_shapes() {
    let seed = env_number("MW_PROP_SEED", 0x4954_454D_3131_5247);
    // 150 cases take about 0.5 s on an idle machine; under build load the
    // journal syncs of the persistent cases take several times longer.
    let cases = env_number("MW_PROP_CASES", 150);
    let mut rng = SplitMix64(seed);
    for case in 0..cases {
        let capacity = 1 + rng.below(10) as usize;
        // Case kinds: persistent from the start with plain pushes only (its
        // journal must reload to the same ring); storage switched on, off and
        // to new folders between captures; memory only. The last two mix in
        // distinct pushes (an MCP delivery keyed by its id).
        let persistent_only = case.is_multiple_of(10);
        let switching = matches!(case % 10, 1..=3);
        let mut dirs = vec![crate::sensitive_file::private_test_tempdir().unwrap()];
        let observed = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let seen = observed.clone();
        let mut store = ErrorStore::with_capacity(capacity).with_observer(move |_| {
            seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        });
        let mut epoch = 0_u64;
        let mut persisting = false;
        if persistent_only {
            store
                .reconfigure_persistence(Some(dirs[0].path()), 7, vec![])
                .unwrap();
            epoch += 1;
            persisting = true;
        }
        let mut model: VecDeque<Expected> = VecDeque::new();
        let mut created: Vec<(Uuid, Option<u64>)> = Vec::new();
        let mut now = current_unix_ms() - 60_000;
        let mut pushes = 0_u64;
        let mut steps: Vec<String> = Vec::new();
        let describe = |steps: &[String]| {
            format!("seed={seed:#x} case={case} capacity={capacity} steps: {steps:?}")
        };
        for _ in 0..(10 + rng.below(60)) {
            let scope = persisting.then_some(epoch);
            if switching && rng.below(10) == 0 {
                if persisting {
                    store.flush_persistence().unwrap();
                    let dir = dirs.last().unwrap().path();
                    check_journal(dir, &model, &created, scope, &|| describe(&steps));
                }
                persisting = !persisting || rng.below(2) == 0;
                if persisting {
                    dirs.push(crate::sensitive_file::private_test_tempdir().unwrap());
                    let dir = dirs.last().unwrap().path();
                    store.reconfigure_persistence(Some(dir), 7, vec![]).unwrap();
                    steps.push("on".into());
                } else {
                    store.reconfigure_persistence(None, 7, vec![]).unwrap();
                    steps.push("off".into());
                }
                epoch += 1;
                continue;
            }
            let distinct = !persistent_only && rng.below(8) == 0;
            // Half the pushes are the flood shape, like the live ring.
            let shape = if rng.below(2) == 0 {
                0
            } else {
                rng.below(TEMPLATES as u64) as usize
            };
            now += 1 + rng.below(3) as i64;
            steps.push(format!("{}{shape}", if distinct { "d" } else { "p" }));
            let report = template(shape, now);
            let id = report.id;
            if distinct {
                store.push_distinct(report);
            } else {
                store.push(report);
            }
            pushes += 1;
            // The journal queue holds 64 records and drops beyond that (best
            // effort, as before); a checkpoint every 32 keeps the reload exact.
            if persisting && pushes.is_multiple_of(32) {
                store.flush_persistence().unwrap();
            }
            let repeat = if distinct {
                None
            } else {
                model
                    .iter()
                    .rposition(|entry| entry.template == shape && entry.scope == scope)
            };
            match repeat {
                Some(index) => {
                    let mut entry = model.remove(index).unwrap();
                    entry.occurrences += 1;
                    entry.last = now;
                    model.push_back(entry);
                }
                None => {
                    model.push_back(Expected {
                        template: shape,
                        id,
                        occurrences: 1,
                        first: now,
                        last: now,
                        scope,
                        distinct,
                    });
                    created.push((id, scope));
                    if model.len() > capacity {
                        model.pop_front();
                    }
                }
            }
            check(&store, &model, capacity, &|| describe(&steps));
            if rng.below(8) == 0 {
                // A projection copies entries as they are, apart ones included.
                let projected = store.projected(&[], true);
                assert_eq!(
                    observe(&projected, capacity),
                    observe(&store, capacity),
                    "projection\n{}",
                    describe(&steps)
                );
            }
        }
        let context = || describe(&steps);
        assert_eq!(
            observed.load(std::sync::atomic::Ordering::Relaxed),
            pushes,
            "the observer sees every capture\n{}",
            context()
        );
        if persisting {
            store.flush_persistence().unwrap();
            let dir = dirs.last().unwrap().path();
            check_journal(dir, &model, &created, Some(epoch), &context);
        }
        if persistent_only {
            drop(store);
            let mut reloaded = ErrorStore::with_capacity(capacity);
            reloaded
                .reconfigure_persistence(Some(dirs[0].path()), 7, vec![])
                .unwrap();
            check(&reloaded, &model, capacity, &context);
        }
    }
}

/// The live shape: 1,000 identical 401 lines no longer evict the ten other
/// errors, and the journal holds one line for them.
#[test]
fn a_flood_of_one_repeat_keeps_every_other_error_and_one_journal_line() {
    let dir = crate::sensitive_file::private_test_tempdir().unwrap();
    let mut store = ErrorStore::with_capacity(20);
    store
        .reconfigure_persistence(Some(dir.path()), 7, vec![])
        .unwrap();
    let start = current_unix_ms() - 60_000;
    for index in 0..10 {
        let mut report = template(3, start + index);
        report.message = format!("upstream stream failed {index}");
        store.push(report);
    }
    let first = template(0, start + 100);
    let first_id = first.id;
    store.push(first);
    for offset in 1..1_000 {
        store.push(template(0, start + 100 + offset));
        // The journal queue holds 64 records (best effort): checkpoint.
        if offset % 32 == 0 {
            store.flush_persistence().unwrap();
        }
    }
    assert_eq!(store.len(), 11);
    let entry = store.get(first_id).unwrap();
    assert_eq!(entry.occurrence_count(), 1_000);
    assert_eq!(entry.first_seen(), start + 100);
    assert_eq!(entry.timestamp_ms, start + 1_099);
    let group = store.group_info(first_id).unwrap();
    assert_eq!(
        (group.count, group.first_seen_ms, group.last_seen_ms),
        (1_000, start + 100, start + 1_099)
    );
    store.flush_persistence().unwrap();
    let disk = std::fs::read_to_string(dir.path().join("diagnostics/errors.jsonl")).unwrap();
    assert_eq!(disk.lines().count(), 11, "{disk}");
    assert_eq!(disk.matches("cred-a").count(), 1);
    drop(store);
    let mut reloaded = ErrorStore::with_capacity(20);
    reloaded
        .reconfigure_persistence(Some(dir.path()), 7, vec![])
        .unwrap();
    assert_eq!(reloaded.len(), 11);
    assert_eq!(reloaded.get(first_id).unwrap().occurrence_count(), 1_000);
    assert_eq!(reloaded.group_info(first_id).unwrap().count, 1_000);
}

/// A live repeat of an entry loaded from an earlier run is a new entry: the
/// history gate keeps showing or hiding exactly what it did before.
#[test]
fn a_live_repeat_never_folds_into_a_historical_entry() {
    let dir = crate::sensitive_file::private_test_tempdir().unwrap();
    let start = current_unix_ms() - 60_000;
    let old = template(0, start);
    let old_id = old.id;
    {
        let mut writer = ErrorStore::with_capacity(5);
        writer
            .reconfigure_persistence(Some(dir.path()), 7, vec![])
            .unwrap();
        writer.push(old);
        writer.push(template(0, start + 1));
        writer.flush_persistence().unwrap();
    }
    let mut store = ErrorStore::with_capacity(5);
    store
        .reconfigure_persistence(Some(dir.path()), 7, vec![])
        .unwrap();
    assert_eq!(store.get(old_id).unwrap().occurrence_count(), 2);
    let live = template(0, start + 2);
    let live_id = live.id;
    store.push(live);
    store.push(template(0, start + 3));
    assert_eq!(store.len(), 2);
    assert_eq!(store.get(old_id).unwrap().occurrence_count(), 2);
    assert_eq!(store.get(live_id).unwrap().occurrence_count(), 2);
    let live_only = store.projected(&[], false);
    assert!(live_only.get(old_id).is_none());
    assert_eq!(live_only.get(live_id).unwrap().occurrence_count(), 2);
    let with_history = store.projected(&[], true);
    assert_eq!(with_history.grouped_list(0, 10)[0].count, 4);
}

/// Loaded history stays apart from live captures when storage is then
/// switched off or stopped by the licence: a live repeat is captured in
/// memory, like the loaded entries, and still never folds into one, so the
/// history gate keeps showing it as live.
#[test]
fn a_live_repeat_never_folds_into_history_after_storage_stops() {
    for licence_stop in [false, true] {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let start = current_unix_ms() - 60_000;
        let old = template(0, start);
        let old_id = old.id;
        {
            let mut writer = ErrorStore::with_capacity(5);
            writer
                .reconfigure_persistence(Some(dir.path()), 7, vec![])
                .unwrap();
            writer.push(old);
            writer.flush_persistence().unwrap();
        }
        let allowed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let gate = allowed.clone();
        let mut store = ErrorStore::with_capacity(5);
        store.set_persistence_allowed(std::sync::Arc::new(move || {
            gate.load(std::sync::atomic::Ordering::Relaxed)
        }));
        store
            .reconfigure_persistence(Some(dir.path()), 7, vec![])
            .unwrap();
        assert!(store.get(old_id).is_some());
        if licence_stop {
            allowed.store(false, std::sync::atomic::Ordering::Relaxed);
        } else {
            store.reconfigure_persistence(None, 7, vec![]).unwrap();
        }
        let live = template(0, start + 1);
        let live_id = live.id;
        store.push(live);
        let context = format!("licence_stop={licence_stop}");
        assert_eq!(store.len(), 2, "{context}");
        assert_eq!(
            store.get(old_id).unwrap().occurrence_count(),
            1,
            "{context}"
        );
        let live_only = store.projected(&[], false);
        assert!(live_only.get(old_id).is_none(), "{context}");
        assert_eq!(
            live_only.get(live_id).map(ErrorReport::occurrence_count),
            Some(1),
            "{context}"
        );
    }
}

/// An old journal holds one line per occurrence (before item 11). Loading it
/// folds the repeats, so the restarted ring is not flooded either.
#[test]
fn an_old_journal_of_repeats_loads_as_one_entry() {
    let dir = crate::sensitive_file::private_test_tempdir().unwrap();
    let path = dir.path().join("diagnostics/errors.jsonl");
    let start = current_unix_ms() - 60_000;
    let other = template(5, start);
    let other_id = other.id;
    {
        let (journal, _) = DiagnosticJournal::open(path, 50, 7).unwrap();
        journal.record(other.timestamp_ms, &other);
        for offset in 1..=30 {
            let repeat = template(0, start + offset);
            journal.record(repeat.timestamp_ms, &repeat);
        }
        journal.flush().unwrap();
    }
    let mut store = ErrorStore::with_capacity(50);
    store
        .reconfigure_persistence(Some(dir.path()), 7, vec![])
        .unwrap();
    assert_eq!(store.len(), 2);
    assert!(store.get(other_id).is_some());
    let flood = store.all(0, 10)[0];
    assert_eq!(flood.occurrence_count(), 30);
    assert_eq!(flood.first_seen(), start + 1);
    assert_eq!(flood.timestamp_ms, start + 30);
    assert_eq!(
        store.historical_ids.len(),
        2,
        "folded ids leave nothing behind"
    );
}

/// Enabling storage writes nothing captured before it, folds included: a
/// repeat captured after it starts a new entry, which later repeats count on
/// (one journal line). Disabling it again: a repeat is memory only.
#[test]
fn a_repeat_never_folds_across_enabling_or_disabling_storage() {
    let dir = crate::sensitive_file::private_test_tempdir().unwrap();
    let journal = dir.path().join(JOURNAL);
    let start = current_unix_ms() - 60_000;
    let mut store = ErrorStore::with_capacity(5);
    let memory_only = template(5, start);
    let memory_id = memory_only.id;
    store.push(memory_only);
    store
        .reconfigure_persistence(Some(dir.path()), 7, vec![])
        .unwrap();
    let stored = template(5, start + 1);
    let stored_id = stored.id;
    store.push(stored);
    store.push(template(5, start + 2));
    store.flush_persistence().unwrap();
    assert_eq!(store.len(), 2);
    assert_eq!(store.get(memory_id).unwrap().occurrence_count(), 1);
    assert_eq!(store.get(stored_id).unwrap().occurrence_count(), 2);
    let disk = std::fs::read_to_string(&journal).unwrap();
    assert!(!disk.contains(&memory_id.to_string()), "{disk}");
    assert_eq!(disk.lines().count(), 1, "{disk}");
    assert!(disk.contains(&stored_id.to_string()), "{disk}");
    assert!(disk.contains("\"occurrences\":2"), "{disk}");
    store.reconfigure_persistence(None, 7, vec![]).unwrap();
    store.push(template(5, start + 3));
    assert_eq!(store.len(), 2);
    assert_eq!(store.get(memory_id).unwrap().occurrence_count(), 2);
    assert_eq!(store.get(stored_id).unwrap().occurrence_count(), 2);
    assert_eq!(std::fs::read_to_string(&journal).unwrap(), disk);
}

/// A licence change can stop and restart persistence with the same journal
/// open: a capture made while it was stopped is never written by a fold.
#[test]
fn a_repeat_never_folds_across_a_licence_change_of_persistence() {
    let dir = crate::sensitive_file::private_test_tempdir().unwrap();
    let allowed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let gate = allowed.clone();
    let mut store = ErrorStore::with_capacity(5);
    store.set_persistence_allowed(std::sync::Arc::new(move || {
        gate.load(std::sync::atomic::Ordering::Relaxed)
    }));
    store
        .reconfigure_persistence(Some(dir.path()), 7, vec![])
        .unwrap();
    let start = current_unix_ms() - 60_000;
    let unlicensed = template(6, start);
    let unlicensed_id = unlicensed.id;
    store.push(unlicensed);
    allowed.store(true, std::sync::atomic::Ordering::Relaxed);
    let licensed = template(6, start + 1);
    let licensed_id = licensed.id;
    store.push(licensed);
    store.push(template(6, start + 2));
    store.flush_persistence().unwrap();
    assert_eq!(store.len(), 2);
    assert_eq!(store.get(licensed_id).unwrap().occurrence_count(), 2);
    let disk = std::fs::read_to_string(dir.path().join(JOURNAL)).unwrap();
    assert!(!disk.contains(&unlicensed_id.to_string()), "{disk}");
    assert!(disk.contains(&licensed_id.to_string()), "{disk}");
}

/// A distinct push (an MCP delivery acknowledged by its id) is its own entry
/// that `get` finds; a later plain repeat counts on the newest of them, and a
/// projection keeps them apart.
#[test]
fn a_distinct_push_keeps_its_id_and_later_repeats_count_on_the_newest() {
    let start = current_unix_ms() - 60_000;
    let mut store = ErrorStore::with_capacity(5);
    let ids: Vec<Uuid> = (0..3)
        .map(|offset| {
            let report = template(0, start + offset);
            let id = report.id;
            store.push_distinct(report);
            id
        })
        .collect();
    assert_eq!(store.len(), 3);
    for id in &ids {
        assert_eq!(store.get(*id).unwrap().occurrence_count(), 1);
    }
    store.push(template(0, start + 3));
    assert_eq!(store.len(), 3);
    assert_eq!(store.get(ids[2]).unwrap().occurrence_count(), 2);
    assert_eq!(store.group_info(ids[0]).unwrap().count, 4);
    let projected = store.projected(&[], true);
    assert_eq!(projected.len(), 3);
    for id in &ids {
        assert!(projected.get(*id).is_some());
    }
    assert_eq!(projected.group_info(ids[0]).unwrap().count, 4);
}
