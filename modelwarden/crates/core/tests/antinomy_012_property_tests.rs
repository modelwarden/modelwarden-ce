//! Deterministic seeded property & invariant tests for Antinomy #012:
//! persistence, audit SQLite/hash-chain, approval hold/queue store, session
//! modes, observability bounds, and session replay durability.
//!
//! Each test sweeps multiple deterministic seeds with a zero-dependency
//! SplitMix64 PRNG, runs in well under 2 seconds by default, and prints its
//! exact failing seed and step trace on any invariant violation.

use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{Local, Utc};
use ed25519_dalek::SigningKey;
use mw_core::approvals::{
    ApprovalObserver, CallDigest, DecideOutcome, DecisionEventSink, DecisionRegistry,
    DecisionSource, FloorTerms, HoldClass, OperatorDecision, PendingState, RegisterRequest,
    TerminalStatus, call_digest,
};
use mw_core::audit::DailyObservationBudget;
use mw_core::audit_chain::{AuditChainWriter, ChainVerifier, MAX_CHAIN_LINE_BYTES, chain_tip_path};
use mw_core::audit_index::{
    AuditIndexFilter, AuditIndexRequest, AuditIndexWorker, LOGS_DEFAULT_REDACT_KEYS,
    LogsIndexRequest, LogsIndexSnapshot, read_audit_page,
};
use mw_core::config::ExpiryAction;
use mw_core::observability::ObservabilityStore;
use mw_core::observability::session_replay::history::{
    ReplayHistoryPageRequest, ReplayQueryCancellation,
};
use mw_core::observability::session_replay::{ReplayEntry, SessionReplayStore};
use mw_core::repeat_floor::{FloorLevel, Judged, RepeatFloor};
use mw_core::sensitive_file::{
    create_private_directory_tree, open_protected_file_for_append, private_test_tempdir,
    write_sensitive_file_sync,
};
use mw_core::session_modes::{
    KEY_FILE, LEDGER_FILE, Mode, OFFLINE_HARNESSES, POLICY_FILE, SessionModes,
};
use mw_core::types::AuditEvent;
use serde_json::json;
use uuid::Uuid;

#[derive(Clone)]
struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed ^ 0x9E37_79B9_7F4A_7C15)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn gen_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }
}

struct NoopSink;

impl DecisionEventSink for NoopSink {
    fn record(&self, _event: AuditEvent) {}
}

struct RecordingObserver {
    approved: Mutex<Vec<(String, CallDigest)>>,
}

impl RecordingObserver {
    fn new() -> Self {
        Self {
            approved: Mutex::new(Vec::new()),
        }
    }

    fn take_approved(&self) -> Vec<(String, CallDigest)> {
        std::mem::take(&mut *self.approved.lock().unwrap())
    }
}

impl ApprovalObserver for RecordingObserver {
    fn operator_approved(&self, session_id: &str, call_digest: CallDigest) {
        self.approved
            .lock()
            .unwrap()
            .push((session_id.to_string(), call_digest));
    }

    fn pre_approval_consumed(&self, _session_id: &str, _call_digest: CallDigest) {}
}

#[derive(Clone, Debug)]
struct TrackedCard {
    token: String,
    session_id: String,
    tool_name: String,
    digest: CallDigest,
    class: HoldClass,
    state: PendingState,
    expires_at: i64,
    receiver_alive: bool,
    resolved: bool,
}

#[test]
fn prop_approvals_cas_expiry_and_grant_replay() {
    let start = Instant::now();
    let max_entries = 16usize;
    let max_grants = 12usize;

    for seed in 0u64..16 {
        let mut rng = SplitMix64::new(seed + 0xA012_0001);
        let dir = private_test_tempdir().expect("private tempdir");
        let clock = Arc::new(AtomicI64::new(1_760_000_000));
        let observer = Arc::new(RecordingObserver::new());

        let make_registry = |clock: Arc<AtomicI64>, observer: Arc<RecordingObserver>| {
            let clk = Arc::clone(&clock);
            let reg = DecisionRegistry::with_limits(
                Arc::new(NoopSink),
                Duration::from_secs(600),
                max_entries,
                max_grants,
            )
            .with_clock(Arc::new(move || clk.load(Ordering::Acquire)));
            reg.set_observer(observer);
            reg.enable_persistence(dir.path())
                .expect("enable approvals persistence");
            reg
        };

        let mut registry = make_registry(Arc::clone(&clock), Arc::clone(&observer));
        let mut repeat_floor = RepeatFloor::open(dir.path(), clock.load(Ordering::Acquire) as u64)
            .expect("open repeat floor");

        let mut cards: Vec<TrackedCard> = Vec::new();
        let mut receivers: HashMap<String, tokio::sync::oneshot::Receiver<_>> = HashMap::new();
        // Tracks active expected grants: (session_id, digest, class) -> (tool_name, expires_at)
        let mut live_grants: HashMap<(String, CallDigest, HoldClass), (String, i64)> =
            HashMap::new();
        let mut persisted_denies: HashSet<(String, CallDigest)> = HashSet::new();
        let mut trace: Vec<String> = Vec::new();

        for step in 0..48 {
            let now = clock.load(Ordering::Acquire);
            let op = rng.gen_range(10);
            match op {
                // 0..=2: Register Held or Queued card across Shared / ClaudeCode & edge TTLs.
                0..=2 => {
                    let session_id = format!("s-{}", rng.gen_range(4));
                    let tool = format!("tool_{}", rng.gen_range(6));
                    let args = json!({ "n": rng.gen_range(8) });
                    let digest = call_digest(&tool, &args);
                    let want_hold = rng.gen_bool();
                    let class = if rng.gen_bool() {
                        HoldClass::Shared
                    } else {
                        HoldClass::ClaudeCode
                    };
                    let ttl_secs = match rng.gen_range(5) {
                        0 => 5,
                        1 => 15,
                        2 => 60,
                        3 => 120,
                        // Exercise overflow-safe large TTL clamping (`u64::MAX` -> saturated i64).
                        _ => u64::MAX,
                    };
                    let expiry_action = if rng.gen_bool() {
                        ExpiryAction::Deny
                    } else {
                        ExpiryAction::Allow
                    };
                    let max_concurrent_holds = if want_hold { 2 } else { 0 };
                    let req = RegisterRequest {
                        session_id: session_id.clone(),
                        trace_id: None,
                        tool_name: tool.clone(),
                        call_id: format!("c-{seed}-{step}"),
                        args_redacted: args,
                        judge_reasoning: "prop-test".into(),
                        ttl_secs,
                        expiry_action,
                        want_hold,
                        max_concurrent_holds,
                        call_digest: digest,
                    };
                    let reg_res = registry.register_with_floor(
                        req,
                        class,
                        AuditEvent::default(),
                        FloorTerms {
                            floored: false,
                            keys: vec![(session_id.clone(), digest)],
                        },
                    );
                    if let Ok(registered) = reg_res {
                        trace.push(format!(
                            "step={step} register token={} state={:?} class={:?} ttl={ttl_secs} exp={}",
                            registered.token, registered.state, class, registered.expires_at
                        ));
                        // Verify TTL never wrapped negative on u64::MAX.
                        assert!(
                            registered.expires_at >= now,
                            "seed={seed} step={step} TTL wrapped negative: now={now} exp={} trace={trace:?}",
                            registered.expires_at
                        );
                        receivers.insert(registered.token.clone(), registered.receiver);
                        cards.push(TrackedCard {
                            token: registered.token,
                            session_id: session_id.clone(),
                            tool_name: tool,
                            digest,
                            class,
                            state: registered.state,
                            expires_at: registered.expires_at,
                            receiver_alive: true,
                            resolved: false,
                        });
                        // Also occasionally seed a Deny in RepeatFloor with a custom >24h window
                        // + attach_event to verify Tier-1 durability under non-wall clocks.
                        if rng.gen_range(4) == 0 {
                            let window_secs = if rng.gen_bool() { 7 * 86_400 } else { 86_400 };
                            repeat_floor.observe(
                                &session_id,
                                digest,
                                Judged::Deny,
                                true,
                                window_secs,
                                now as u64,
                            );
                            repeat_floor.attach_event(&session_id, digest, Uuid::new_v4());
                            persisted_denies.insert((session_id, digest));
                        }
                    }
                }
                // 3: Drop a Held or Queued receiver to induce ApprovedNoClient races.
                3 => {
                    if !cards.is_empty() {
                        let idx = rng.gen_range(cards.len());
                        let token = cards[idx].token.clone();
                        if receivers.remove(&token).is_some() {
                            cards[idx].receiver_alive = false;
                            trace.push(format!(
                                "step={step} drop_rx token={token} state={:?}",
                                cards[idx].state
                            ));
                        }
                    }
                }
                // 4..=5: Decide using ANY DecisionSource (Dashboard, Desktop, Url).
                4..=5 => {
                    if !cards.is_empty() {
                        let idx = rng.gen_range(cards.len());
                        let card = cards[idx].clone();
                        let source = match rng.gen_range(6) {
                            0 => DecisionSource::ProtectedSession,
                            1 => DecisionSource::Desktop,
                            2 => DecisionSource::Bearer,
                            3 => DecisionSource::LegacySession,
                            4 => DecisionSource::Extension,
                            _ => DecisionSource::CoordinatorDelegated,
                        };
                        let decision = if rng.gen_bool() {
                            OperatorDecision::Approve
                        } else {
                            OperatorDecision::Deny
                        };
                        let _ = observer.take_approved();
                        let outcome = match source {
                            DecisionSource::Desktop => {
                                registry.desktop_decide(&card.token, decision)
                            }
                            DecisionSource::Extension | DecisionSource::CoordinatorDelegated => {
                                registry.decide_as(&card.token, decision, source)
                            }
                            DecisionSource::ProtectedSession
                            | DecisionSource::Bearer
                            | DecisionSource::LegacySession => {
                                registry.operator_decide_as(&card.token, decision, source)
                            }
                        };
                        let floor_clears = observer.take_approved();
                        trace.push(format!(
                            "step={step} decide token={} src={:?} dec={:?} now={} exp={} state={:?} rx={} -> {:?}",
                            card.token,
                            source,
                            decision,
                            now,
                            card.expires_at,
                            card.state,
                            card.receiver_alive,
                            outcome
                        ));

                        // INVARIANT 1: ZERO post-expiry approvals from ANY source (including Dashboard!).
                        if now >= card.expires_at {
                            assert!(
                                !matches!(
                                    outcome,
                                    DecideOutcome::Resolved(
                                        TerminalStatus::Approved | TerminalStatus::ApprovedNoClient
                                    )
                                ),
                                "seed={seed} step={step}: post-expiry approval allowed! src={source:?} now={now} exp={} outcome={outcome:?} trace={trace:?}",
                                card.expires_at
                            );
                        }

                        // INVARIANT 2: Held + ApprovedNoClient must NEVER authorize execution or clear RepeatFloor!
                        if card.state == PendingState::Held
                            && outcome == DecideOutcome::Resolved(TerminalStatus::ApprovedNoClient)
                        {
                            assert!(
                                floor_clears.is_empty(),
                                "seed={seed} step={step}: RepeatFloor cleared on Held ApprovedNoClient! clears={floor_clears:?} trace={trace:?}"
                            );
                            assert!(
                                registry
                                    .take_claude_code_held_approval(
                                        &card.token,
                                        &card.session_id,
                                        &card.tool_name,
                                        card.digest,
                                    )
                                    .is_none(),
                                "seed={seed} step={step}: take_claude_code_held_approval authorized Held ApprovedNoClient! trace={trace:?}"
                            );
                        }

                        // Track expected grant insertion for operator-approved Queued cards.
                        if card.state == PendingState::Queued
                            && matches!(
                                outcome,
                                DecideOutcome::Resolved(
                                    TerminalStatus::Approved | TerminalStatus::ApprovedNoClient
                                )
                            )
                        {
                            // Active collision or capacity cap may decline insertion, so only track
                            // if the registry actually holds it or check expiry upper bound.
                            let key = (card.session_id.clone(), card.digest, card.class);
                            let grant_exp = mw_core::approvals::queued_grant_expires_at(
                                now,
                                card.expires_at,
                                now,
                            );
                            live_grants
                                .entry(key)
                                .or_insert((card.tool_name.clone(), grant_exp));
                        }
                        if matches!(outcome, DecideOutcome::Resolved(_)) {
                            cards[idx].resolved = true;
                        }
                    }
                }
                // 6: Advance clock and sweep tombstones/expired grants.
                6 => {
                    let delta = match rng.gen_range(4) {
                        0 => 5,
                        1 => 20,
                        2 => 90,
                        _ => 400,
                    };
                    let new_now = clock.fetch_add(delta, Ordering::AcqRel) + delta;
                    registry.sweep_tombstones();
                    trace.push(format!("step={step} advance_clock +{delta} -> {new_now}"));

                    // INVARIANT 3: Any grant whose expires_at <= new_now MUST fail to take (Shared & ClaudeCode!).
                    let expired_keys: Vec<_> = live_grants
                        .iter()
                        .filter(|&(_, (_, exp))| new_now >= *exp)
                        .map(|(k, (tool, _))| (k.clone(), tool.clone()))
                        .collect();
                    for (key, tool) in expired_keys {
                        let taken = match key.2 {
                            HoldClass::Shared => registry.take_pre_approval(&key.0, key.1),
                            HoldClass::ClaudeCode => registry
                                .take_claude_code_pre_approval(&key.0, &tool, key.1)
                                .is_some(),
                        };
                        assert!(
                            !taken,
                            "seed={seed} step={step}: expired {:?} grant was consumed at now={new_now}! trace={trace:?}",
                            key.2
                        );
                        live_grants.remove(&key);
                    }
                }
                // 7: Take a grant and verify strict single-use consumption.
                7 => {
                    if let Some((key, (tool, exp))) = live_grants
                        .iter()
                        .next()
                        .map(|(k, (t, e))| (k.clone(), (t.clone(), *e)))
                    {
                        let first = match key.2 {
                            HoldClass::Shared => registry.take_pre_approval(&key.0, key.1),
                            HoldClass::ClaudeCode => registry
                                .take_claude_code_pre_approval(&key.0, &tool, key.1)
                                .is_some(),
                        };
                        let second = match key.2 {
                            HoldClass::Shared => registry.take_pre_approval(&key.0, key.1),
                            HoldClass::ClaudeCode => registry
                                .take_claude_code_pre_approval(&key.0, &tool, key.1)
                                .is_some(),
                        };
                        trace.push(format!(
                            "step={step} take_grant class={:?} now={now} exp={exp} first={first} second={second}",
                            key.2
                        ));
                        if now >= exp {
                            assert!(
                                !first,
                                "seed={seed} step={step}: expired grant taken! trace={trace:?}"
                            );
                        }
                        assert!(
                            !second,
                            "seed={seed} step={step}: grant replayed twice! trace={trace:?}"
                        );
                        live_grants.remove(&key);
                    }
                }
                // 8: Kill-switch or drain_inert -> ZERO grants may survive!
                8 => {
                    let is_kill = rng.gen_bool();
                    if is_kill {
                        registry.sweep_kill_switch();
                    } else {
                        registry.drain_inert();
                    }
                    trace.push(format!(
                        "step={step} {}",
                        if is_kill {
                            "sweep_kill_switch"
                        } else {
                            "drain_inert"
                        }
                    ));
                    assert_eq!(
                        registry.pre_approval_count(),
                        0,
                        "seed={seed} step={step}: pre_approvals survived kill_switch/drain_inert! trace={trace:?}"
                    );
                    for (key, (tool, _)) in &live_grants {
                        let taken = match key.2 {
                            HoldClass::Shared => registry.take_pre_approval(&key.0, key.1),
                            HoldClass::ClaudeCode => registry
                                .take_claude_code_pre_approval(&key.0, tool, key.1)
                                .is_some(),
                        };
                        assert!(
                            !taken,
                            "seed={seed} step={step}: grant survived kill_switch/drain_inert! key={key:?} trace={trace:?}"
                        );
                    }
                    live_grants.clear();
                    for c in &mut cards {
                        c.resolved = true;
                    }
                }
                // 9: Simulated restart: reload Tier-1 persisted grants + RepeatFloor.
                _ => {
                    trace.push(format!("step={step} restart at now={now}"));
                    registry = make_registry(Arc::clone(&clock), Arc::clone(&observer));
                    repeat_floor = RepeatFloor::open(dir.path(), now as u64)
                        .expect("reopen repeat floor after restart");
                    // All persisted Deny entries (including custom >24h windows) must survive
                    // attach_event and restart without being purged by wall-clock drift.
                    for (scope, digest) in &persisted_denies {
                        let observed = repeat_floor.observe(
                            scope,
                            *digest,
                            Judged::Allow,
                            true,
                            7 * 86_400,
                            now as u64,
                        );
                        assert_eq!(
                            observed.mark.map(|m| m.earlier_level),
                            Some(FloorLevel::Deny),
                            "seed={seed} step={step}: persisted RepeatFloor Deny lost across restart! trace={trace:?}"
                        );
                    }
                    // Pending in-memory cards don't survive restart.
                    cards.clear();
                    receivers.clear();
                }
            }

            // INVARIANT 4: Bounded memory at EVERY step!
            assert!(
                registry.entry_count() <= max_entries,
                "seed={seed} step={step}: entry_count {} exceeded bound {max_entries} trace={trace:?}",
                registry.entry_count()
            );
            assert!(
                registry.pre_approval_count() <= max_grants,
                "seed={seed} step={step}: pre_approval_count {} exceeded bound {max_grants} trace={trace:?}",
                registry.pre_approval_count()
            );
        }
    }

    assert!(
        start.elapsed() < Duration::from_secs(10),
        "property test exceeded budget: {:?}",
        start.elapsed()
    );
}

#[test]
fn prop_audit_chain_multiprocess_crash_and_truncation() {
    let start = Instant::now();

    for seed in 0u64..3 {
        let mut rng = SplitMix64::new(seed + 0xA012_0002);
        let dir = private_test_tempdir().expect("private tempdir");
        let mut key_bytes = [0u8; 32];
        for chunk in key_bytes.chunks_exact_mut(8) {
            chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
        }
        let signing_key = SigningKey::from_bytes(&key_bytes);
        let public_key = signing_key.verifying_key().to_bytes();

        // Part A: Dual independent writers (simulating `mw-proxy` + `mw-proxy mcp`
        // sharing OS lock) + torn-EOF crash tails + oversized >1 MiB FullEvent payload.
        let full_path = dir.path().join("audit-chain-full.jsonl");
        let w1 = Arc::new(
            AuditChainWriter::new(&full_path, 4, signing_key.clone()).expect("open writer 1"),
        );
        let w2 = Arc::new(
            AuditChainWriter::new(&full_path, 4, signing_key.clone()).expect("open writer 2"),
        );

        let per_writer = 3 + rng.gen_range(3);
        let mut handles = Vec::new();
        for (wid, writer) in [(1usize, Arc::clone(&w1)), (2usize, Arc::clone(&w2))] {
            handles.push(std::thread::spawn(move || {
                for i in 0..per_writer {
                    writer
                        .append(&json!({
                            "event_id": Uuid::new_v4().to_string(),
                            "writer": wid,
                            "seq_local": i,
                            "tool_name": "shell",
                            "final_action": "allow",
                        }))
                        .expect("concurrent writer append");
                }
            }));
        }
        for h in handles {
            h.join().expect("writer thread join");
        }

        // Verify zero split-brain/fork across both writers.
        let report = ChainVerifier::verify(&full_path, &public_key);
        assert!(
            report.valid && report.records_checked == (per_writer * 2) as u64,
            "seed={seed}: dual-writer chain diverged: {report:?}"
        );

        // Append an oversized >1 MiB payload — must cap <= MAX_CHAIN_LINE_BYTES without self-locking!
        let mut expected_records = (per_writer * 2) as u64;
        if seed < 2 {
            let big_payload = "A".repeat(MAX_CHAIN_LINE_BYTES + 64 * 1024);
            w1.append(&json!({
                "event_id": Uuid::new_v4().to_string(),
                "tool_name": "big_tool",
                "tool_args_redacted": { "blob": big_payload },
                "final_action": "deny",
            }))
            .expect("oversized FullEvent payload must cap cleanly instead of self-locking");
            expected_records += 1;
            let report_big = ChainVerifier::verify(&full_path, &public_key);
            assert!(
                report_big.valid && report_big.records_checked == expected_records,
                "seed={seed}: chain failed verification after >1 MiB event: {report_big:?}"
            );
            for line in fs::read_to_string(&full_path).unwrap().lines() {
                assert!(
                    line.len() < MAX_CHAIN_LINE_BYTES,
                    "seed={seed}: chain line exceeded MAX_CHAIN_LINE_BYTES ({} >= {MAX_CHAIN_LINE_BYTES})",
                    line.len()
                );
            }
        }

        // Inject a torn EOF partial-line crash tail and confirm clean recovery + `.torn-*` quarantine.
        {
            let mut file = OpenOptions::new().append(true).open(&full_path).unwrap();
            file.write_all(b"{\"seq\":999,\"torn_partial_without_newline")
                .unwrap();
            file.sync_all().unwrap();
        }
        let recovered = AuditChainWriter::new(&full_path, 4, signing_key.clone())
            .expect("reopen after torn tail must recover");
        recovered
            .append(&json!({
                "event_id": Uuid::new_v4().to_string(),
                "tool_name": "post_torn_recovery",
                "final_action": "allow",
            }))
            .expect("append after torn-tail recovery must succeed (no permanent append_failed)");
        expected_records += 1;
        let report_after_torn = ChainVerifier::verify(&full_path, &public_key);
        assert!(
            report_after_torn.valid && report_after_torn.records_checked == expected_records,
            "seed={seed}: chain failed verification after torn-tail recovery: {report_after_torn:?}"
        );
        let has_torn_quarantine = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e.file_name().to_string_lossy().contains(".torn-"));
        assert!(
            has_torn_quarantine,
            "seed={seed}: torn EOF crash tail was not quarantined to .torn-*"
        );

        // Part B: Tamper assertions (pre-genesis unsigned JSON injection, prefix truncation, suffix truncation).
        let original_bytes = fs::read(&full_path).unwrap();
        let original_lines: Vec<&str> = std::str::from_utf8(&original_bytes)
            .unwrap()
            .lines()
            .collect();
        let tip_bytes = fs::read(chain_tip_path(&full_path)).expect("signed .tip must exist");

        // B1: Pre-genesis unsigned JSON line prepended before genesis.
        let tampered_pre = dir.path().join("tampered-pre.jsonl");
        let mut pre_content =
            String::from("{\"event_id\":\"forged\",\"tool_name\":\"injected\"}\n");
        pre_content.push_str(std::str::from_utf8(&original_bytes).unwrap());
        write_sensitive_file_sync(&tampered_pre, pre_content.as_bytes()).unwrap();
        write_sensitive_file_sync(&chain_tip_path(&tampered_pre), &tip_bytes).unwrap();
        let pre_report = ChainVerifier::verify(&tampered_pre, &public_key);
        assert!(
            !pre_report.valid,
            "seed={seed}: pre-genesis unsigned JSON was NOT rejected: {pre_report:?}"
        );

        // B2: Prefix truncation (drop first 1..=3 lines while keeping .tip).
        let drop_head = 1 + rng.gen_range(original_lines.len().saturating_sub(2).clamp(1, 3));
        let tampered_prefix = dir.path().join("tampered-prefix.jsonl");
        let prefix_body = format!("{}\n", original_lines[drop_head..].join("\n"));
        write_sensitive_file_sync(&tampered_prefix, prefix_body.as_bytes()).unwrap();
        write_sensitive_file_sync(&chain_tip_path(&tampered_prefix), &tip_bytes).unwrap();
        let prefix_report = ChainVerifier::verify(&tampered_prefix, &public_key);
        assert!(
            !prefix_report.valid,
            "seed={seed}: prefix truncation (dropped {drop_head}) was NOT rejected: {prefix_report:?}"
        );

        // B3: Suffix truncation (drop last 1..=3 lines while keeping .tip).
        let drop_tail = 1 + rng.gen_range(original_lines.len().saturating_sub(2).clamp(1, 3));
        let tampered_suffix = dir.path().join("tampered-suffix.jsonl");
        let suffix_body = format!(
            "{}\n",
            original_lines[..original_lines.len() - drop_tail].join("\n")
        );
        write_sensitive_file_sync(&tampered_suffix, suffix_body.as_bytes()).unwrap();
        write_sensitive_file_sync(&chain_tip_path(&tampered_suffix), &tip_bytes).unwrap();
        let suffix_report = ChainVerifier::verify(&tampered_suffix, &public_key);
        assert!(
            !suffix_report.valid,
            "seed={seed}: suffix truncation (dropped {drop_tail}) was NOT rejected: {suffix_report:?}"
        );

        // Part C: Bounded DigestOnly 2-segment compaction across > 2 * limit entries
        // (including large multi-event batch append_batch crossing compaction boundaries).
        let digest_path = dir.path().join("audit-chain-digest.jsonl");
        let limit = 4 + rng.gen_range(5);
        let dw =
            AuditChainWriter::new_bounded_digest_only(&digest_path, signing_key.clone(), limit)
                .expect("open bounded digest writer");
        let batch_events: Vec<_> = (0..(limit * 2 + 3))
            .map(|i| {
                json!({
                    "event_id": Uuid::new_v4().to_string(),
                    "tool_name": format!("t-{i}"),
                    "final_action": "allow",
                })
            })
            .collect();
        dw.append_batch(&batch_events).expect("digest append_batch");
        drop(dw);
        let d_report = ChainVerifier::verify(&digest_path, &public_key);
        let d_lines = fs::read_to_string(&digest_path).unwrap().lines().count();
        assert!(
            d_report.valid && d_lines <= limit * 2,
            "seed={seed}: bounded DigestOnly failed verify or exceeded 2*limit ({d_lines} > {}): {d_report:?}",
            limit * 2
        );
        // Reopen bounded DigestOnly writer after compaction and append one more entry.
        let dw_reopen = AuditChainWriter::new_bounded_digest_only(&digest_path, signing_key, limit)
            .expect("reopen bounded digest writer after batch compaction");
        dw_reopen
            .append(&json!({
                "event_id": Uuid::new_v4().to_string(),
                "tool_name": "post-compact-reopen",
                "final_action": "allow",
            }))
            .expect("append after reopen");
        assert!(ChainVerifier::verify(&digest_path, &public_key).valid);
    }

    assert!(
        start.elapsed() < Duration::from_secs(10),
        "property test exceeded budget: {:?}",
        start.elapsed()
    );
}

#[test]
fn prop_session_modes_fault_injection_and_sig_verify() {
    let start = Instant::now();

    for seed in 0u64..6 {
        let mut rng = SplitMix64::new(seed + 0xA012_0003);
        let dir = private_test_tempdir().expect("private tempdir");
        let now = 1_760_100_000u64 + (rng.next_u64() % 10_000);

        // 1. Concurrent signing_key initialization across 4 threads must produce
        // one consistent key on disk with zero corruption.
        let barrier = Arc::new(std::sync::Barrier::new(4));
        let mut threads = Vec::new();
        for _ in 0..4 {
            let p = dir.path().to_path_buf();
            let b = Arc::clone(&barrier);
            threads.push(std::thread::spawn(move || {
                b.wait();
                let sm = SessionModes::open(&p, true, now);
                assert!(sm.signed(), "signing key must initialize cleanly");
            }));
        }
        for t in threads {
            t.join().expect("key init thread join");
        }
        let key_bytes = fs::read(dir.path().join(KEY_FILE)).expect("key file must exist");
        assert_eq!(
            key_bytes.len(),
            32,
            "seed={seed}: concurrent key init produced wrong key length {}",
            key_bytes.len()
        );

        // 2. Corrupt ledger must be quarantined (never silently overwritten with empty entries).
        let corrupt_payload = match rng.gen_range(3) {
            0 => b"{not valid json".to_vec(),
            1 => b"{\"version\":99,\"entries\":[]}".to_vec(),
            _ => b"truncated-binary-\xff\xfe".to_vec(),
        };
        let ledger_path = dir.path().join(LEDGER_FILE);
        write_sensitive_file_sync(&ledger_path, &corrupt_payload).unwrap();
        let sm_after_corrupt = SessionModes::open(dir.path(), true, now);
        assert!(
            sm_after_corrupt.list(now).is_empty(),
            "seed={seed}: corrupt ledger must not admit entries"
        );
        let quarantined: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".corrupt-"))
            .collect();
        assert!(
            !quarantined.is_empty(),
            "seed={seed}: corrupt session-modes ledger was NOT quarantined!"
        );
        let preserved = fs::read(quarantined[0].path()).unwrap();
        assert_eq!(
            preserved, corrupt_payload,
            "seed={seed}: quarantined ledger payload differed from original corrupt bytes"
        );

        // 3. Forged unsigned OR bad-signature Mode::Offline rows on disk MUST be rejected
        // by SessionModes::open(..., signed=true, ...), while legitimate signed rows survive.
        let harness = OFFLINE_HARNESSES[rng.gen_range(OFFLINE_HARNESSES.len())];
        let sm = SessionModes::open(dir.path(), true, now);
        let legit_session = format!("legit-sess-{seed}");
        sm.set(harness, &legit_session, Mode::Offline, 600, "test", now)
            .expect("legit offline grant");
        let mut ledger_json: serde_json::Value =
            serde_json::from_slice(&fs::read(&ledger_path).unwrap()).unwrap();
        let forged_session = format!("forged-sess-{seed}");
        let forged_sig = if rng.gen_bool() {
            serde_json::Value::Null
        } else {
            json!("00".repeat(64))
        };
        ledger_json["entries"].as_array_mut().unwrap().push(json!({
            "harness": harness,
            "session_id": forged_session,
            "mode": "offline",
            "started_at": now,
            "expires_at": now + 600,
            "grant_id": Uuid::new_v4().to_string(),
            "origin": "forged",
            "signature": forged_sig,
        }));
        write_sensitive_file_sync(&ledger_path, &serde_json::to_vec(&ledger_json).unwrap())
            .unwrap();

        let reloaded = SessionModes::open(dir.path(), true, now);
        assert_eq!(
            reloaded.active(harness, &legit_session, now),
            Some(Mode::Offline),
            "seed={seed}: legitimate signed Offline grant was dropped on reload"
        );
        assert_eq!(
            reloaded.active(harness, &forged_session, now),
            None,
            "seed={seed}: forged/unsigned Offline grant was ADMITTED on reload!"
        );

        // 4. Fault injection on `end` / `end_all` / `set_offline_when_unreachable`:
        // replacing `LEDGER_FILE` with a non-empty directory forces atomic rename/persist failure;
        // in-memory state MUST roll back so memory == disk parity holds!
        let before_entries = reloaded.list(now);
        let before_owu = reloaded.offline_when_unreachable();
        fs::remove_file(&ledger_path).unwrap();
        fs::create_dir(&ledger_path).unwrap();
        fs::write(ledger_path.join("blocker"), b"prevent-rename").unwrap();

        let end_res = if rng.gen_bool() {
            reloaded.end(harness, &legit_session, now).map(usize::from)
        } else {
            reloaded.end_all(now)
        };
        assert!(
            end_res.is_err(),
            "seed={seed}: end/end_all unexpectedly succeeded despite unwritable ledger obstacle"
        );
        assert_eq!(
            reloaded.list(now).len(),
            before_entries.len(),
            "seed={seed}: end/end_all mutated in-memory entries despite persist failure!"
        );
        assert_eq!(
            reloaded.active(harness, &legit_session, now),
            Some(Mode::Offline),
            "seed={seed}: legit entry vanished from memory after failed persist!"
        );

        let policy_path = dir.path().join(POLICY_FILE);
        let _ = fs::remove_file(&policy_path);
        fs::create_dir(&policy_path).unwrap();
        fs::write(policy_path.join("blocker"), b"prevent-rename").unwrap();
        let owu_res = reloaded.set_offline_when_unreachable(!before_owu);
        assert!(
            owu_res.is_err(),
            "seed={seed}: set_offline_when_unreachable unexpectedly succeeded on obstacle"
        );
        assert_eq!(
            reloaded.offline_when_unreachable(),
            before_owu,
            "seed={seed}: offline_when_unreachable diverged in memory after failed persist!"
        );
    }

    assert!(
        start.elapsed() < Duration::from_secs(10),
        "property test exceeded budget: {:?}",
        start.elapsed()
    );
}

fn write_daily_audit_lines(
    dir: &Path,
    day: &str,
    count: usize,
    seed: u64,
    provider_prefix: &str,
) -> std::path::PathBuf {
    let path = dir.join(format!("audit-{day}.jsonl"));
    let mut file = open_protected_file_for_append(&path)
        .expect("open protected daily audit file")
        .into_file();
    for i in 0..count {
        let ev = AuditEvent {
            event_id: Uuid::new_v4(),
            timestamp: Utc::now().to_rfc3339(),
            session_id: format!("sess-{seed}"),
            tool_name: format!("tool-{seed}-{i}"),
            final_action: "allow".into(),
            provider: format!("{provider_prefix}-{seed}-{i}"),
            ..Default::default()
        };
        let line = serde_json::to_string(&ev).unwrap();
        writeln!(file, "{line}").unwrap();
    }
    file.sync_data().unwrap();
    path
}

fn stale_logs_values_count(dir: &Path) -> i64 {
    let conn = rusqlite::Connection::open_with_flags(
        dir.join("audit-index.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .expect("open audit-index.sqlite3 read-only");
    conn.query_row(
        "SELECT COUNT(*) FROM logs_values WHERE value LIKE 'stale-provider-%'",
        [],
        |row| row.get(0),
    )
    .expect("count stale logs_values")
}

fn sample_replay_entry(session_id: &str, timestamp_ms: i64) -> ReplayEntry {
    ReplayEntry {
        id: Uuid::new_v4(),
        session_id: session_id.to_string(),
        trace_id: None,
        timestamp_ms,
        endpoint: "/v1/chat/completions".into(),
        provider: "openai".into(),
        model: "gpt-4o".into(),
        request_body_redacted: json!({"messages": []}),
        response_body_redacted: json!({"choices": []}),
        tool_calls: Vec::new(),
        status: "allowed".into(),
        latency_ms: 12,
        wire_format: "openai".into(),
        client_capture: None,
        upstream_provider_name: "openai".into(),
        upstream_model: "gpt-4o".into(),
        route_model: "gpt-4o".into(),
        reasoning_effort: None,
    }
}

#[test]
fn prop_sqlite_wal_observability_and_replay_bounds() {
    let start = Instant::now();

    for seed in 0u64..3 {
        let mut rng = SplitMix64::new(seed + 0xA012_0004);
        let dir = private_test_tempdir().expect("private tempdir");
        let today = Utc::now().format("%Y-%m-%d").to_string();

        // 1. AuditIndex SQLite WAL bounds + concurrent long-lived reader + rebuild swaps + logs_values GC.
        let old_day = (Utc::now() - chrono::Duration::days(3))
            .format("%Y-%m-%d")
            .to_string();
        let old_path = write_daily_audit_lines(dir.path(), &old_day, 10, seed, "stale-provider");
        let daily_path = write_daily_audit_lines(dir.path(), &today, 12, seed, "active-provider");
        let worker = AuditIndexWorker::start(dir.path(), 7, true)
            .expect("start audit index worker")
            .expect("worker enabled");
        worker.flush().expect("initial flush");
        let stale_before_gc = stale_logs_values_count(dir.path());
        assert_eq!(
            stale_before_gc, 10,
            "seed={seed}: expected 10 stale-provider values before GC"
        );

        // Hold an open LogsIndexSnapshot reader across appends and stale-day removal.
        let redact: Vec<String> = LOGS_DEFAULT_REDACT_KEYS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let logs_req = LogsIndexRequest {
            log_dir: dir.path(),
            retention_days: 7,
            redact_keys: &redact,
            from: None,
            to: None,
            level: None,
            module: None,
            provider: None,
            terminal: None,
        };
        let snapshot =
            LogsIndexSnapshot::open(true, &logs_req).expect("open long-lived logs reader snapshot");
        let mut snapshot_rows = 0usize;
        snapshot
            .walk(&mut |_| snapshot_rows += 1)
            .expect("walk snapshot");
        assert!(
            snapshot_rows >= 22,
            "seed={seed}: expected >= 22 rows in snapshot, got {snapshot_rows}"
        );

        // Append more rows, drop the stale day, and flush to trigger logs_values GC.
        write_daily_audit_lines(dir.path(), &today, 8, seed + 100, "active-provider");
        fs::remove_file(&old_path).unwrap();
        worker.notify_append(daily_path, 0, 1);
        worker.flush().expect("second flush");
        drop(snapshot);
        worker.shutdown().expect("worker shutdown");

        let stale_after_gc = stale_logs_values_count(dir.path());
        assert_eq!(
            stale_after_gc, 0,
            "seed={seed}: logs_values did not GC unreferenced stale-day providers (remaining={stale_after_gc})"
        );

        AuditIndexWorker::rebuild(dir.path(), 7).expect("rebuild index");

        // Re-start the worker on the rebuilt DB so WAL/SHM sidecars are live,
        // verify WAL stays bounded, and read a page after the rebuild swap.
        let worker2 = AuditIndexWorker::start(dir.path(), 7, true)
            .expect("restart audit index worker after rebuild")
            .expect("worker2 enabled");
        worker2.flush().expect("worker2 flush");

        let wal_path = dir.path().join("audit-index.sqlite3-wal");
        if let Ok(meta) = fs::metadata(&wal_path) {
            assert!(
                meta.len() <= 16 * 1024 * 1024,
                "seed={seed}: audit-index WAL exceeded bound: {} bytes",
                meta.len()
            );
        }

        // Verify reader succeeds after rebuild swap.
        let filter = AuditIndexFilter::default();
        let skip = HashSet::new();
        let req = AuditIndexRequest {
            log_dir: dir.path(),
            retention_days: 7,
            before: None,
            floor: None,
            limit: 50,
            filter: &filter,
            redact_keys: &redact,
            skip_ids: &skip,
        };
        let mut budget = DailyObservationBudget::new(1024 * 1024, 4 * 1024 * 1024);
        let page = read_audit_page(true, &req, &mut budget, &|_| true)
            .expect("read_audit_page after rebuild");
        assert!(
            page.rows.len() >= 20,
            "seed={seed}: expected >= 20 indexed rows after rebuild, got {}",
            page.rows.len()
        );
        worker2.shutdown().expect("worker2 shutdown");

        // 2. ObservabilityStore cardinality burst + TTL eviction bounds on latency_samples.
        let max_keys = 8 + rng.gen_range(16);
        let mut obs = ObservabilityStore::new_with_config(60, 1000, max_keys, 10);
        let now_ts = Utc::now();
        // Inject expired tool keys first, then burst 3x max_keys distinct fresh tool names.
        for i in 0..max_keys {
            let ev = AuditEvent {
                timestamp: (now_ts - chrono::Duration::minutes(30)).to_rfc3339(),
                tool_name: format!("expired-tool-{seed}-{i}"),
                final_action: "allow".into(),
                latency_ms: 5 + (rng.next_u64() % 500),
                ..Default::default()
            };
            obs.ingest_audit_event_unpruned(&ev);
        }
        obs.finish_batch_ingest();
        assert_eq!(
            obs.latency_sample_key_count(),
            0,
            "seed={seed}: expired latency_samples keys were NOT evicted by TTL!"
        );

        for i in 0..(max_keys * 3) {
            let ev = AuditEvent {
                timestamp: now_ts.to_rfc3339(),
                tool_name: format!("burst-tool-{seed}-{i}"),
                final_action: "allow".into(),
                latency_ms: 1 + (rng.next_u64() % 2000),
                ..Default::default()
            };
            obs.ingest_audit_event(&ev);
            assert!(
                obs.latency_sample_key_count() <= max_keys,
                "seed={seed} step={i}: latency_sample_key_count {} exceeded max_distinct_keys {max_keys}",
                obs.latency_sample_key_count()
            );
        }

        // 3. SessionReplayStore bounded reads: inject an oversized (>16 MiB) newline-free line
        // sandwiched between valid records on only 2 seeds (keeps runtime well under 2s!).
        if seed == 0 {
            let replay_root = dir.path().join("replay-test");
            let sidecar_dir = replay_root.join("session-replay");
            create_private_directory_tree(&sidecar_dir).unwrap();
            let replay_day = Local::now().format("%Y-%m-%d").to_string();
            let sidecar_path = sidecar_dir.join(format!("session-replay-{replay_day}.jsonl"));
            let valid_before =
                sample_replay_entry(&format!("before-{seed}"), now_ts.timestamp_millis());
            let valid_after =
                sample_replay_entry(&format!("after-{seed}"), now_ts.timestamp_millis() + 100);
            {
                let mut f = open_protected_file_for_append(&sidecar_path)
                    .expect("open protected replay sidecar")
                    .into_file();
                writeln!(f, "{}", serde_json::to_string(&valid_before).unwrap()).unwrap();
                // Write a 17 MiB line without newlines (> 16 MiB MAX_REPLAY_LINE_BYTES cap).
                let chunk = vec![b'x'; 1024 * 1024];
                for _ in 0..17 {
                    f.write_all(&chunk).unwrap();
                }
                f.write_all(b"\n").unwrap();
                writeln!(f, "{{corrupt-json-line").unwrap();
                writeln!(f, "{}", serde_json::to_string(&valid_after).unwrap()).unwrap();
                f.sync_data().unwrap();
            }

            let store =
                SessionReplayStore::persistent_with_budget(&replay_root, 7, 64 * 1024 * 1024);
            assert_eq!(
                store.len(),
                2,
                "seed={seed}: expected exactly the 2 valid records around oversized/corrupt lines"
            );
            let hist = store.history_snapshot();
            let cancel = ReplayQueryCancellation::default();
            let page = hist
                .page(
                    ReplayHistoryPageRequest {
                        start: 0,
                        limit: 10,
                        oldest_first: false,
                    },
                    |_| true,
                    &cancel,
                )
                .expect("history page must skip oversized line cleanly without OOM");
            assert_eq!(
                page.sessions.len(),
                2,
                "seed={seed}: history page must return both valid entries around oversized line"
            );
            assert!(
                page.malformed >= 2,
                "seed={seed}: expected >= 2 malformed records (oversized + corrupt), got {}",
                page.malformed
            );
        }
    }

    assert!(
        start.elapsed() < Duration::from_secs(10),
        "property test exceeded budget: {:?}",
        start.elapsed()
    );
}
