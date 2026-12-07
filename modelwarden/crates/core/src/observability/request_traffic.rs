//! Bounded metadata for requests that reached an upstream response.
//!
//! This ledger is deliberately separate from audit events and tracing. A
//! plain-text response can be useful traffic evidence even when it produces no
//! tool-call audit and when tracing or token accounting is unavailable. It is
//! a dispatch/response-selection record; it does not assert stream completion
//! or a successful safety evaluation.

use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

const RETENTION_SECS: i64 = 86_400;
const MAX_RECORDS: usize = 10_000;
const MAX_METADATA_CHARS: usize = 256;

/// Metadata for one client request whose upstream response was selected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutedRequest {
    pub recorded_at: i64,
    pub route: String,
    pub model: String,
    pub provider: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

/// Read-only projection of the retained routed-request ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestTrafficSnapshot {
    pub requests: Vec<RoutedRequest>,
    pub since: i64,
    pub truncated: bool,
}

impl RoutedRequest {
    fn redacted(mut self) -> Self {
        self.route = redact_metadata(&self.route);
        self.model = redact_metadata(&self.model);
        self.provider = redact_metadata(&self.provider);
        self.session_id = self.session_id.map(|value| redact_metadata(&value));
        self
    }
}

/// What one replayed ledger insert did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplayedLedgerInsert {
    /// The record is in the ledger.
    Inserted,
    /// The record is outside the 24 h window this ledger shows.
    OutsideWindow,
    /// The ledger was full: the record was skipped and nothing was evicted.
    Full,
}

pub(crate) struct RequestTrafficLedger {
    records: VecDeque<RoutedRequest>,
    collection_started_at: Option<i64>,
    last_capacity_drop_at: Option<i64>,
}

impl RequestTrafficLedger {
    pub(crate) fn new() -> Self {
        Self {
            records: VecDeque::new(),
            collection_started_at: None,
            last_capacity_drop_at: None,
        }
    }

    pub(crate) fn record(&mut self, request: RoutedRequest) {
        let wall_time = unix_time_secs();
        // Use the capture timestamp as the pruning clock when it is in the
        // past. This keeps the projection deterministic for callers that
        // supply an explicit historical `recorded_at`, while the wall clock
        // still prevents future-dated input from pruning valid history.
        let now = request.recorded_at.min(wall_time);
        self.prune_expired(now);
        if self.collection_started_at.is_none() {
            // Prefer the capture timestamp so deterministic callers can
            // project a snapshot at their chosen `now`; clamp a future-dated
            // first record to wall time so it cannot hide later valid data.
            self.collection_started_at = Some(request.recorded_at.min(now));
        }

        if self.records.len() >= MAX_RECORDS {
            let evicted = self.records.pop_front();
            // This marker is intentionally separate from TTL pruning. An old
            // record aging out of the 24-hour window does not mean the
            // current window was truncated. Future-dated records are also
            // excluded from the current projection and must not manufacture
            // a truncation claim.
            if let Some(evicted) = evicted
                && evicted.recorded_at >= now.saturating_sub(RETENTION_SECS)
                && evicted.recorded_at <= now
            {
                self.last_capacity_drop_at = Some(
                    self.last_capacity_drop_at
                        .map_or(evicted.recorded_at, |previous| {
                            previous.max(evicted.recorded_at)
                        }),
                );
            }
        }
        self.records.push_back(request.redacted());
    }

    /// Insert one replayed record.
    ///
    /// Unlike the live path this never evicts: a full ledger skips the record
    /// and reports the window as truncated. Only a record inside the window
    /// this ledger shows is accepted; the pass applies newest first, so the
    /// record goes to the front and the deque stays oldest-first.
    pub(crate) fn record_replayed(
        &mut self,
        request: RoutedRequest,
        now: i64,
    ) -> ReplayedLedgerInsert {
        if request.recorded_at < now.saturating_sub(RETENTION_SECS) || request.recorded_at > now {
            return ReplayedLedgerInsert::OutsideWindow;
        }
        if self.records.len() >= MAX_RECORDS {
            self.last_capacity_drop_at = Some(
                self.last_capacity_drop_at
                    .map_or(request.recorded_at, |previous| {
                        previous.max(request.recorded_at)
                    }),
            );
            return ReplayedLedgerInsert::Full;
        }
        self.collection_started_at = Some(
            self.collection_started_at
                .map_or(request.recorded_at, |existing| {
                    existing.min(request.recorded_at)
                }),
        );
        self.records.push_front(request.redacted());
        ReplayedLedgerInsert::Inserted
    }

    pub(crate) fn snapshot(&self, now: i64) -> RequestTrafficSnapshot {
        let retention_start = now.saturating_sub(RETENTION_SECS);
        let since = self
            .collection_started_at
            .unwrap_or(now)
            .max(retention_start);
        let requests = self
            .records
            .iter()
            .filter(|request| request.recorded_at >= since && request.recorded_at <= now)
            .cloned()
            .collect();
        let truncated = self
            .last_capacity_drop_at
            .is_some_and(|dropped_at| dropped_at >= since && dropped_at <= now);

        RequestTrafficSnapshot {
            requests,
            since,
            truncated,
        }
    }

    fn prune_expired(&mut self, now: i64) {
        let retention_start = now.saturating_sub(RETENTION_SECS);
        self.records
            .retain(|request| request.recorded_at >= retention_start);
    }
}

fn redact_metadata(value: &str) -> String {
    // Use the same credential and sensitive-field patterns as trace metadata,
    // then apply this ledger's wider UTF-8-safe bound. `chars()` never splits
    // a code point, so the projection remains valid UTF-8.
    crate::observability::trace::redact_trace_metadata(value)
        .chars()
        .take(MAX_METADATA_CHARS)
        .collect()
}

fn unix_time_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(recorded_at: i64, session_id: Option<&str>) -> RoutedRequest {
        RoutedRequest {
            recorded_at,
            route: "route".to_string(),
            model: "model".to_string(),
            provider: "provider".to_string(),
            session_id: session_id.map(str::to_string),
        }
    }

    #[test]
    fn snapshot_applies_ttl_and_excludes_future_records() {
        let mut ledger = RequestTrafficLedger::new();
        let now = unix_time_secs();
        ledger.collection_started_at = Some(now - 10);
        ledger
            .records
            .push_back(request(now - RETENTION_SECS - 1, None));
        ledger.records.push_back(request(now - 1, None));
        ledger.records.push_back(request(now + 60, None));

        let snapshot = ledger.snapshot(now);
        assert_eq!(snapshot.requests.len(), 1);
        assert_eq!(snapshot.requests[0].recorded_at, now - 1);
        assert!(!snapshot.truncated);
    }

    #[test]
    fn capacity_eviction_is_reported_but_ttl_eviction_is_not() {
        let mut ledger = RequestTrafficLedger::new();
        let now = unix_time_secs();
        ledger.collection_started_at = Some(now - 10);
        for _ in 0..MAX_RECORDS {
            ledger.records.push_back(request(now, None));
        }
        ledger.record(request(now, None));
        let snapshot = ledger.snapshot(unix_time_secs());
        assert_eq!(snapshot.requests.len(), MAX_RECORDS);
        assert!(snapshot.truncated);

        let mut ledger = RequestTrafficLedger::new();
        ledger.collection_started_at = Some(now - 10);
        ledger
            .records
            .push_back(request(now - RETENTION_SECS - 1, None));
        ledger.prune_expired(now);
        assert!(!ledger.snapshot(now).truncated);
    }

    #[test]
    fn truncation_clears_when_evicted_activity_leaves_the_window() {
        let now = unix_time_secs();
        let mut ledger = RequestTrafficLedger::new();
        ledger.collection_started_at = Some(now - RETENTION_SECS);
        ledger
            .records
            .push_back(request(now - RETENTION_SECS + 1, None));
        for _ in 1..MAX_RECORDS {
            ledger.records.push_back(request(now, None));
        }
        ledger.record(request(now, None));
        assert!(ledger.snapshot(now).truncated);
        let later = ledger.snapshot(now + 2);
        assert!(!later.truncated);
        assert_eq!(later.requests.len(), MAX_RECORDS);
    }

    #[test]
    fn redacts_and_bounds_all_metadata_without_splitting_utf8() {
        let mut ledger = RequestTrafficLedger::new();
        let now = unix_time_secs();
        ledger.collection_started_at = Some(now - 10);
        ledger.record(RoutedRequest {
            recorded_at: now,
            route: "é".repeat(300),
            model: "api_key=super-secret".to_string(),
            provider: "Bearer super-secret".to_string(),
            session_id: Some("access_token=session-secret".to_string()),
        });

        let snapshot = ledger.snapshot(unix_time_secs());
        let request = &snapshot.requests[0];
        assert!(request.route.chars().count() <= MAX_METADATA_CHARS);
        assert!(!request.model.contains("super-secret"));
        assert!(!request.provider.contains("super-secret"));
        assert!(
            !request
                .session_id
                .as_deref()
                .unwrap_or_default()
                .contains("session-secret")
        );
    }

    #[test]
    fn preserves_explicit_session_and_none_for_derived_session() {
        let now = unix_time_secs();
        let mut store = crate::observability::store::ObservabilityStore::new();
        store.record_routed_request(request(now, Some("explicit")));
        store.record_routed_request(request(now, None));

        let sessions: Vec<_> = store
            .request_traffic_snapshot(unix_time_secs())
            .requests
            .into_iter()
            .map(|request| request.session_id)
            .collect();
        assert_eq!(sessions, vec![Some("explicit".to_string()), None]);
    }

    #[test]
    fn replayed_records_applied_newest_first_all_appear_and_since_moves_back() {
        let mut ledger = RequestTrafficLedger::new();
        let now = unix_time_secs();
        // The pass applies newest first.
        assert_eq!(
            ledger.record_replayed(request(now - 10, None), now),
            ReplayedLedgerInsert::Inserted
        );
        assert_eq!(
            ledger.record_replayed(request(now - 20, None), now),
            ReplayedLedgerInsert::Inserted
        );
        assert_eq!(
            ledger.record_replayed(request(now - 30, None), now),
            ReplayedLedgerInsert::Inserted
        );

        let snapshot = ledger.snapshot(now);
        assert_eq!(snapshot.requests.len(), 3);
        let ats: Vec<i64> = snapshot
            .requests
            .iter()
            .map(|request| request.recorded_at)
            .collect();
        assert_eq!(ats, vec![now - 30, now - 20, now - 10]);
        assert_eq!(snapshot.since, now - 30);
    }

    #[test]
    fn a_replayed_record_after_live_traffic_still_appears() {
        let mut ledger = RequestTrafficLedger::new();
        let now = unix_time_secs();
        ledger.record(request(now - 5, None));
        assert_eq!(
            ledger.record_replayed(request(now - 100, None), now),
            ReplayedLedgerInsert::Inserted
        );

        let snapshot = ledger.snapshot(now);
        assert_eq!(snapshot.requests.len(), 2);
        assert!(
            snapshot
                .requests
                .iter()
                .any(|request| request.recorded_at == now - 100)
        );
        assert_eq!(snapshot.since, now - 100);
    }

    #[test]
    fn an_old_replayed_record_never_takes_ledger_room() {
        let mut ledger = RequestTrafficLedger::new();
        let now = unix_time_secs();
        ledger.collection_started_at = Some(now - 10);
        for _ in 0..MAX_RECORDS {
            ledger.records.push_back(request(now, None));
        }

        assert_eq!(
            ledger.record_replayed(request(now - 2 * RETENTION_SECS, None), now),
            ReplayedLedgerInsert::OutsideWindow
        );
        let snapshot = ledger.snapshot(now);
        assert_eq!(snapshot.requests.len(), MAX_RECORDS);
        assert!(!snapshot.truncated);
    }

    /// The window check on its own: with room in the ledger, a record outside
    /// the window changes nothing at all.
    #[test]
    fn an_old_or_future_replayed_record_changes_nothing() {
        let mut ledger = RequestTrafficLedger::new();
        let now = unix_time_secs();
        ledger.record(request(now - 3_600, None));
        let before = ledger.snapshot(now);
        assert_eq!(before.requests.len(), 1);

        assert_eq!(
            ledger.record_replayed(request(now - 2 * RETENTION_SECS, None), now),
            ReplayedLedgerInsert::OutsideWindow
        );
        assert_eq!(
            ledger.record_replayed(request(now + 3_600, None), now),
            ReplayedLedgerInsert::OutsideWindow
        );

        let after = ledger.snapshot(now);
        assert_eq!(after.since, before.since);
        assert_eq!(after.requests, before.requests);
        assert_eq!(after.truncated, before.truncated);
        assert_eq!(ledger.records.len(), 1, "no record is even stored");
    }

    #[test]
    fn a_full_ledger_skips_a_replayed_record_and_reports_truncated() {
        let mut ledger = RequestTrafficLedger::new();
        let now = unix_time_secs();
        ledger.collection_started_at = Some(now - 10);
        for _ in 0..MAX_RECORDS {
            ledger.records.push_back(request(now, None));
        }

        assert_eq!(
            ledger.record_replayed(request(now - 10, None), now),
            ReplayedLedgerInsert::Full
        );
        let snapshot = ledger.snapshot(now);
        assert_eq!(snapshot.requests.len(), MAX_RECORDS, "nothing is evicted");
        assert!(snapshot.truncated);
    }

    #[test]
    fn a_replayed_record_is_redacted_like_a_live_one() {
        let mut ledger = RequestTrafficLedger::new();
        let now = unix_time_secs();
        assert_eq!(
            ledger.record_replayed(
                RoutedRequest {
                    recorded_at: now,
                    route: "é".repeat(300),
                    model: "api_key=super-secret".to_string(),
                    provider: "Bearer super-secret".to_string(),
                    session_id: Some("access_token=session-secret".to_string()),
                },
                now,
            ),
            ReplayedLedgerInsert::Inserted
        );

        let snapshot = ledger.snapshot(now);
        let request = &snapshot.requests[0];
        assert!(request.route.chars().count() <= MAX_METADATA_CHARS);
        assert!(!request.model.contains("super-secret"));
        assert!(!request.provider.contains("super-secret"));
        assert!(
            !request
                .session_id
                .as_deref()
                .unwrap_or_default()
                .contains("session-secret")
        );
    }
}
