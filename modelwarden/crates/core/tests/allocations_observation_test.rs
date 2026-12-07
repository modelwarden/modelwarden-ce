use std::{path::Path, sync::Arc};

use chrono::{DateTime, TimeDelta, Utc};
use mw_core::{
    allocations::{
        AllocationCounts, AllocationDocument, AllocationDraft, AllocationDualGate, AllocationEntry,
        AllocationError, AllocationKind, AllocationMutation, AllocationObservation,
        AllocationObservationResult, AllocationProvenance, AllocationQuery, AllocationSource,
        AllocationStore, AllocationVerdict,
    },
    config::AllocationsConfig,
    review_policy::DEFAULT_REVIEW_REASON,
};

const WORKSPACE: &str = "/srv/modelwarden/workspace";

fn at() -> DateTime<Utc> {
    "2026-09-13T12:00:00Z".parse().unwrap()
}

fn enabled_config() -> AllocationsConfig {
    AllocationsConfig {
        enabled: true,
        ..AllocationsConfig::default()
    }
}

fn draft(pattern: &str, verdict: AllocationVerdict, pinned: bool) -> AllocationDraft {
    AllocationDraft {
        tool_name: "bash".into(),
        kind: AllocationKind::Exact,
        pattern: pattern.into(),
        verdict,
        confidence: 99,
        risk_tier: 1,
        pinned,
        route_scope: None,
    }
}

fn add(store: &AllocationStore, pattern: &str, verdict: AllocationVerdict, pinned: bool) -> String {
    store
        .apply(
            store.snapshot().version,
            AllocationMutation::AddManual(draft(pattern, verdict, pinned)),
            at(),
        )
        .unwrap()
        .ids[0]
        .clone()
}

fn query(command: &str, now: DateTime<Utc>) -> AllocationQuery<'_> {
    AllocationQuery {
        command,
        tool_name: "bash",
        route_scope: None,
        context_scope: None,
        workspace_root: Path::new(WORKSPACE),
        now,
        allow_live_judge: true,
    }
}

fn observation(
    store: &AllocationStore,
    command: &str,
    now: DateTime<Utc>,
) -> AllocationObservation {
    store
        .lookup_snapshot()
        .lookup_for_observation(query(command, now))
        .unwrap()
        .unwrap()
}

fn entry(store: &AllocationStore, id: &str) -> AllocationEntry {
    store
        .snapshot()
        .document
        .entries
        .into_iter()
        .find(|entry| entry.id == id)
        .unwrap()
}

fn live_judge_entry(pattern: &str, pinned: bool) -> AllocationEntry {
    let source = AllocationStore::new(enabled_config()).unwrap();
    let id = add(&source, pattern, AllocationVerdict::Allow, false);
    let mut entry = entry(&source, &id);
    entry.source = AllocationSource::Judge;
    entry.provenance = AllocationProvenance::LiveJudge;
    entry.pinned = pinned;
    entry.dual_gate = (!pinned).then(|| AllocationDualGate {
        distinct_sessions: 5,
        session_ids: (0..5).map(|index| format!("{index:064x}")).collect(),
        first_seen: at(),
    });
    entry.expires_at = None;
    entry
}

fn load_entries(entries: Vec<AllocationEntry>) -> AllocationStore {
    let store = AllocationStore::new(enabled_config()).unwrap();
    let document = AllocationDocument {
        entries,
        ..AllocationDocument::default()
    };
    let report = store
        .load(0, &serde_json::to_vec(&document).unwrap(), at())
        .unwrap();
    assert_eq!(report.loaded, document.entries.len());
    assert_eq!(report.quarantined, 0);
    store
}

#[test]
fn effective_observations_update_exact_verdict_count_and_extend_ttl() {
    for (index, verdict) in [
        AllocationVerdict::Allow,
        AllocationVerdict::Ask,
        AllocationVerdict::Deny,
    ]
    .into_iter()
    .enumerate()
    {
        let store = AllocationStore::new(enabled_config()).unwrap();
        let command = format!("echo verdict-{index}");
        let id = add(&store, &command, verdict, false);
        let before = store.lookup_snapshot();
        let observed_at = at() + TimeDelta::days(7);
        let result = store
            .observe_effective(observation(&store, &command, observed_at), None)
            .unwrap();
        assert_eq!(
            result,
            AllocationObservationResult::Applied {
                version: before.version() + 1
            }
        );

        let observed_entry = entry(&store, &id);
        let expected = match verdict {
            AllocationVerdict::Allow => AllocationCounts {
                seen: 1,
                allowed: 1,
                ..AllocationCounts::default()
            },
            AllocationVerdict::Ask => AllocationCounts {
                seen: 1,
                asked: 1,
                ..AllocationCounts::default()
            },
            AllocationVerdict::Deny => AllocationCounts {
                seen: 1,
                denied: 1,
                ..AllocationCounts::default()
            },
        };
        assert_eq!(observed_entry.counts, expected);
        assert_eq!(observed_entry.last_seen_at, observed_at);
        assert_eq!(
            observed_entry.expires_at,
            Some(observed_at + TimeDelta::days(i64::from(enabled_config().ttl_days)))
        );
        assert_eq!(
            store.lookup_snapshot().semantic_version(),
            before.semantic_version()
        );

        if verdict == AllocationVerdict::Allow {
            store
                .observe_effective(observation(&store, &command, at()), None)
                .unwrap();
            let observed_entry = entry(&store, &id);
            assert_eq!(observed_entry.last_seen_at, observed_at);
            assert_eq!(
                observed_entry.expires_at,
                Some(observed_at + TimeDelta::days(i64::from(enabled_config().ttl_days)))
            );
        }
    }
}

#[test]
fn flag_hits_exclude_default_review_and_unpinned_live_judge() {
    let manual = AllocationStore::new(enabled_config()).unwrap();
    let manual_id = add(&manual, "echo manual", AllocationVerdict::Allow, false);
    manual
        .observe_effective(
            observation(&manual, "echo manual", at()),
            Some(DEFAULT_REVIEW_REASON),
        )
        .unwrap();
    manual
        .observe_effective(
            observation(&manual, "echo manual", at()),
            Some("heuristic:network_exfil"),
        )
        .unwrap();
    assert_eq!(entry(&manual, &manual_id).flag_hits, 1);

    let live = load_entries(vec![
        live_judge_entry("echo live-unpinned", false),
        live_judge_entry("echo live-pinned", true),
    ]);
    let unpinned = observation(&live, "echo live-unpinned", at());
    let unpinned_id = unpinned.matched().id.clone();
    live.observe_effective(unpinned, Some("heuristic:network_exfil"))
        .unwrap();
    let pinned = observation(&live, "echo live-pinned", at());
    let pinned_id = pinned.matched().id.clone();
    live.observe_effective(pinned, Some("heuristic:network_exfil"))
        .unwrap();

    assert_eq!(entry(&live, &unpinned_id).flag_hits, 0);
    assert_eq!(entry(&live, &unpinned_id).counts.allowed, 1);
    assert_eq!(entry(&live, &pinned_id).flag_hits, 1);
    assert_eq!(entry(&live, &pinned_id).expires_at, None);
}

#[test]
fn lookup_inspection_and_dropped_ticket_are_inert() {
    let store = AllocationStore::new(enabled_config()).unwrap();
    add(&store, "git status", AllocationVerdict::Ask, false);
    let before = store.snapshot();
    let view = store.lookup_snapshot();

    assert!(view.lookup(query("git status", at())).unwrap().is_some());
    let ticket = view
        .lookup_for_observation(query("git status", at()))
        .unwrap()
        .unwrap();
    assert_eq!(ticket.matched().verdict, AllocationVerdict::Ask);
    drop(ticket);

    assert_eq!(store.snapshot(), before);
    assert_eq!(
        store.lookup_snapshot().semantic_version(),
        view.semantic_version()
    );
}

#[test]
fn concurrent_tickets_from_one_snapshot_are_all_applied() {
    let store = Arc::new(AllocationStore::new(enabled_config()).unwrap());
    let id = add(&store, "git status", AllocationVerdict::Ask, false);
    let view = store.lookup_snapshot();
    let tickets: Vec<_> = (0..8)
        .map(|_| {
            view.lookup_for_observation(query("git status", at()))
                .unwrap()
                .unwrap()
        })
        .collect();
    let barrier = Arc::new(std::sync::Barrier::new(tickets.len()));
    let workers: Vec<_> = tickets
        .into_iter()
        .map(|ticket| {
            let store = store.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                store.observe_effective(ticket, None).unwrap()
            })
        })
        .collect();
    for worker in workers {
        assert!(matches!(
            worker.join().unwrap(),
            AllocationObservationResult::Applied { .. }
        ));
    }

    let entry = entry(&store, &id);
    assert_eq!(entry.counts.seen, 8);
    assert_eq!(entry.counts.asked, 8);
    assert_eq!(
        store.lookup_snapshot().semantic_version(),
        view.semantic_version()
    );
}

#[test]
fn delete_readd_and_configuration_aba_retire_old_tickets() {
    let store = AllocationStore::new(enabled_config()).unwrap();
    let id = add(&store, "git status", AllocationVerdict::Ask, false);
    let deleted_ticket = observation(&store, "git status", at());
    let version = store
        .apply(
            store.snapshot().version,
            AllocationMutation::Delete { id: id.clone() },
            at(),
        )
        .unwrap()
        .version;
    let readded = store
        .apply(
            version,
            AllocationMutation::AddManual(draft("git status", AllocationVerdict::Ask, false)),
            at(),
        )
        .unwrap();
    assert_eq!(readded.ids, vec![id.clone()]);
    assert_eq!(
        store.observe_effective(deleted_ticket, None).unwrap(),
        AllocationObservationResult::Retired {
            version: readded.version
        }
    );
    assert_eq!(entry(&store, &id).counts, AllocationCounts::default());

    let config_ticket = observation(&store, "git status", at());
    let mut disabled = enabled_config();
    disabled.enabled = false;
    let disabled_version = store
        .configure(store.snapshot().version, disabled, at())
        .unwrap();
    let enabled_version = store
        .configure(disabled_version, enabled_config(), at())
        .unwrap();
    assert_eq!(
        store.observe_effective(config_ticket, None).unwrap(),
        AllocationObservationResult::Retired {
            version: enabled_version
        }
    );
    assert_eq!(entry(&store, &id).counts, AllocationCounts::default());
}

#[test]
fn unrelated_entry_mutation_does_not_retire_a_valid_ticket() {
    let store = AllocationStore::new(enabled_config()).unwrap();
    let id = add(&store, "git status", AllocationVerdict::Ask, false);
    let ticket = observation(&store, "git status", at());
    add(&store, "cargo check", AllocationVerdict::Deny, false);

    let version = store.snapshot().version + 1;
    assert_eq!(
        store.observe_effective(ticket, None).unwrap(),
        AllocationObservationResult::Applied { version }
    );
    assert_eq!(entry(&store, &id).counts.asked, 1);
}

#[test]
fn foreign_store_rejects_ticket_without_mutating_either_store() {
    let first = AllocationStore::new(enabled_config()).unwrap();
    let second = AllocationStore::new(enabled_config()).unwrap();
    add(&first, "git status", AllocationVerdict::Ask, false);
    add(&second, "git status", AllocationVerdict::Ask, false);
    let ticket = observation(&first, "git status", at());
    let first_before = first.snapshot();
    let second_before = second.snapshot();

    assert_eq!(
        second.observe_effective(ticket, None),
        Err(AllocationError::InvalidEntry)
    );
    assert_eq!(first.snapshot(), first_before);
    assert_eq!(second.snapshot(), second_before);
}

#[test]
fn counter_overflow_rejects_the_whole_observation_atomically() {
    let source = AllocationStore::new(enabled_config()).unwrap();
    let id = add(&source, "echo overflow", AllocationVerdict::Allow, false);
    let mut saturated_seen = entry(&source, &id);
    saturated_seen.counts.seen = u64::MAX;
    let store = load_entries(vec![saturated_seen]);
    let before = store.snapshot();
    assert_eq!(
        store.observe_effective(observation(&store, "echo overflow", at()), None),
        Err(AllocationError::CounterExhausted)
    );
    assert_eq!(store.snapshot(), before);

    let mut saturated_flag = entry(&source, &id);
    saturated_flag.flag_hits = u64::MAX;
    let store = load_entries(vec![saturated_flag]);
    let before = store.snapshot();
    assert_eq!(
        store.observe_effective(
            observation(&store, "echo overflow", at()),
            Some("heuristic:network_exfil"),
        ),
        Err(AllocationError::CounterExhausted)
    );
    assert_eq!(store.snapshot(), before);
}

#[test]
fn direct_hit_invalidates_an_unserialized_prepared_config_plan() {
    let store = AllocationStore::new(enabled_config()).unwrap();
    add(&store, "git status", AllocationVerdict::Ask, false);
    let before = store.snapshot();
    let prepared = store
        .prepare_configuration(before.version, enabled_config(), None, at())
        .unwrap();
    assert_eq!(
        store
            .observe_effective(observation(&store, "git status", at()), None)
            .unwrap(),
        AllocationObservationResult::Applied {
            version: before.version + 1
        }
    );
    assert_eq!(
        store.commit_configuration(prepared),
        Err(AllocationError::Conflict {
            actual: before.version + 1
        })
    );
    let after = store.snapshot();
    assert_eq!(after.version, before.version + 1);
    assert_eq!(after.document.entries[0].counts.asked, 1);
}
