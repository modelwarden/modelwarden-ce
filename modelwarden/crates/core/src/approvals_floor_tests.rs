//! Repeat floor seams in the registry (judge-repeat-floor.md r5 F2): the
//! observer hears only operator-surface approvals and consumed grants, a
//! floored card refuses a pending twin under the registry's lock, and it
//! always expires to Deny.

use super::*;
use crate::audit::InMemoryAuditStore;
use crate::config::ExpiryAction;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

#[derive(Default)]
struct Heard(StdMutex<Vec<(&'static str, String, CallDigest)>>);

impl ApprovalObserver for Heard {
    fn operator_approved(&self, session_id: &str, call_digest: CallDigest) {
        let mut heard = self.0.lock().unwrap();
        heard.push(("approved", session_id.to_string(), call_digest));
    }

    fn pre_approval_consumed(&self, session_id: &str, call_digest: CallDigest) {
        let mut heard = self.0.lock().unwrap();
        heard.push(("consumed", session_id.to_string(), call_digest));
    }
}

impl Heard {
    fn kinds(&self) -> Vec<&'static str> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|(kind, ..)| *kind)
            .collect()
    }
}

fn registry() -> (DecisionRegistry, Arc<Heard>) {
    let store = Arc::new(InMemoryAuditStore::new(1000));
    let registry = DecisionRegistry::new(
        Arc::new(InMemorySink { store }),
        Duration::from_secs(7 * 24 * 3600),
    );
    let heard = Arc::new(Heard::default());
    registry.set_observer(heard.clone());
    (registry, heard)
}

fn request(want_hold: bool, expiry_action: ExpiryAction) -> RegisterRequest {
    RegisterRequest {
        session_id: "sess-1".into(),
        trace_id: None,
        tool_name: "bash".into(),
        call_id: "openai:0:bash".into(),
        args_redacted: serde_json::json!({"command": "ls"}),
        judge_reasoning: "risky command".into(),
        ttl_secs: 60,
        expiry_action,
        want_hold,
        max_concurrent_holds: 2,
        call_digest: [42; 32],
    }
}

fn held(registry: &DecisionRegistry) -> RegisteredApproval {
    registry.register(request(true, ExpiryAction::Deny))
}

/// A floored card's terms, ending the card's own key.
fn floored() -> FloorTerms {
    FloorTerms {
        floored: true,
        keys: Vec::new(),
    }
}

/// One way to decide a token.
type Decide = Box<dyn Fn(&DecisionRegistry, &str) -> DecideOutcome>;

#[tokio::test]
async fn only_an_operator_surface_approval_is_heard() {
    let protected = DecisionSource::ProtectedSession;
    let bearer = DecisionSource::Bearer;
    let legacy = DecisionSource::LegacySession;
    let approve = OperatorDecision::Approve;
    let cases: Vec<(&str, Decide, bool)> = vec![
        (
            "protected session",
            Box::new(move |r, t| r.decide_as(t, approve, protected)),
            true,
        ),
        (
            "desktop card",
            Box::new(move |r, t| r.desktop_decide(t, approve)),
            true,
        ),
        (
            "protected, operator path",
            Box::new(move |r, t| r.operator_decide_as(t, approve, protected)),
            true,
        ),
        (
            "bearer",
            Box::new(move |r, t| r.decide_as(t, approve, bearer)),
            false,
        ),
        (
            "legacy login",
            Box::new(move |r, t| r.decide_as(t, approve, legacy)),
            false,
        ),
        (
            "legacy login, operator path",
            Box::new(move |r, t| r.operator_decide_as(t, approve, legacy)),
            false,
        ),
        (
            "unattributed decide",
            Box::new(move |r, t| r.decide(t, approve)),
            false,
        ),
        (
            "unattributed operator path",
            Box::new(move |r, t| r.operator_decide(t, approve)),
            false,
        ),
        (
            "protected deny",
            Box::new(move |r, t| r.decide_as(t, OperatorDecision::Deny, protected)),
            false,
        ),
    ];
    for (name, decide, expected) in cases {
        let (registry, heard) = registry();
        let registered = held(&registry);
        assert!(
            matches!(
                decide(&registry, &registered.token),
                DecideOutcome::Resolved(_)
            ),
            "{name}"
        );
        let kinds = heard.kinds();
        assert_eq!(kinds == ["approved"], expected, "{name}: {kinds:?}");
        if expected {
            let (_, session, digest) = heard.0.lock().unwrap()[0].clone();
            assert_eq!((session.as_str(), digest), ("sess-1", [42; 32]), "{name}");
        }
    }
}

#[tokio::test]
async fn an_expiry_a_withdrawal_or_a_sweep_is_never_heard() {
    let (registry, heard) = registry();
    let allow_on_expiry = registry.register(request(true, ExpiryAction::Allow));
    registry.resolve_expiry(&allow_on_expiry.token);
    let withdrawn = held(&registry);
    registry.withdraw(&withdrawn.token);
    held(&registry);
    registry.sweep_kill_switch();
    assert!(heard.kinds().is_empty(), "{:?}", heard.kinds());
}

#[tokio::test]
async fn a_consumed_queue_grant_is_heard_once() {
    let (registry, heard) = registry();
    let queued = registry.register(request(false, ExpiryAction::Deny));
    assert_eq!(queued.state, PendingState::Queued);
    let protected = DecisionSource::ProtectedSession;
    registry.operator_decide_as(&queued.token, OperatorDecision::Approve, protected);
    assert!(registry.take_pre_approval("sess-1", [42; 32]));
    assert!(!registry.take_pre_approval("sess-1", [42; 32]));
    assert_eq!(heard.kinds(), ["approved", "consumed"]);
}

/// review #16467 MAJOR: a bearer's or a legacy login's Queue approval lets the
/// retry pass once, as today, but its consumption ends no floor entry.
#[tokio::test]
async fn a_bearer_queue_grant_passes_the_retry_once_and_ends_nothing() {
    let bearer = |r: &DecisionRegistry, t: &str| r.operator_decide(t, OperatorDecision::Approve);
    let legacy = |r: &DecisionRegistry, t: &str| {
        r.operator_decide_as(t, OperatorDecision::Approve, DecisionSource::LegacySession)
    };
    let desktop = |r: &DecisionRegistry, t: &str| r.desktop_decide(t, OperatorDecision::Approve);
    let cases: [(&str, Decide, &[&str]); 3] = [
        ("bearer", Box::new(bearer), &[]),
        ("legacy login", Box::new(legacy), &[]),
        ("desktop card", Box::new(desktop), &["approved", "consumed"]),
    ];
    for (name, decide, expected) in cases {
        let (registry, heard) = registry();
        let queued = registry.register(request(false, ExpiryAction::Deny));
        assert_eq!(queued.state, PendingState::Queued, "{name}");
        assert_eq!(
            decide(&registry, &queued.token),
            DecideOutcome::Resolved(TerminalStatus::Approved),
            "{name}"
        );
        assert!(registry.take_pre_approval("sess-1", [42; 32]), "{name}");
        assert!(!registry.take_pre_approval("sess-1", [42; 32]), "{name}");
        assert_eq!(heard.kinds(), expected, "{name}");
    }

    // The Claude Code grant behaves the same way.
    let (registry, heard) = registry();
    let queued = registry.register_with_class(
        request(false, ExpiryAction::Deny),
        HoldClass::ClaudeCode,
        AuditEvent::default(),
    );
    registry.operator_decide(&queued.token, OperatorDecision::Approve);
    let grant = registry.take_claude_code_pre_approval("sess-1", "bash", [42; 32]);
    assert!(grant.is_some());
    assert!(heard.kinds().is_empty(), "{:?}", heard.kinds());
}

#[tokio::test]
async fn a_floored_card_refuses_a_pending_twin_under_the_lock() {
    let (registry, _) = registry();
    let floor = |r: &DecisionRegistry| {
        r.register_with_floor(
            request(true, ExpiryAction::Deny),
            HoldClass::Shared,
            AuditEvent::default(),
            floored(),
        )
    };
    let first = held(&registry);
    let twin = floor(&registry).expect_err("a card for this exact call is pending");
    let pending = registry.pending_list();
    assert_eq!(pending.len(), 1, "no new card");
    assert_eq!(twin.pending_event_id, pending[0].pending_event_id);
    let mut other_call = request(true, ExpiryAction::Deny);
    other_call.call_digest = [7; 32];
    assert!(
        registry
            .register_with_floor(
                other_call,
                HoldClass::Shared,
                AuditEvent::default(),
                floored()
            )
            .is_ok()
    );
    registry.decide_as(
        &first.token,
        OperatorDecision::Deny,
        DecisionSource::ProtectedSession,
    );
    assert!(
        floor(&registry).is_ok(),
        "once the twin is decided, a new card"
    );
}

#[tokio::test]
async fn parallel_floored_twins_register_one_card() {
    let (registry, _) = registry();
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let registry = registry.clone();
            std::thread::spawn(move || {
                registry
                    .register_with_floor(
                        request(true, ExpiryAction::Deny),
                        HoldClass::Shared,
                        AuditEvent::default(),
                        floored(),
                    )
                    .is_ok()
            })
        })
        .collect();
    // Plain threads have no runtime, so no TTL task runs: the card stays live.
    let registered = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .filter(|ok| *ok)
        .count();
    assert_eq!(registered, 1);
    assert_eq!(registry.pending_list().len(), 1);
}

#[tokio::test]
async fn a_floored_card_expires_to_deny_whatever_expiry_action_says() {
    let (registry, _) = registry();
    let floored = registry
        .register_with_floor(
            request(true, ExpiryAction::Allow),
            HoldClass::Shared,
            AuditEvent::default(),
            floored(),
        )
        .unwrap();
    registry.resolve_expiry(&floored.token);
    assert!(matches!(
        floored.receiver.await,
        Ok(ApprovalResolution::Denied { .. })
    ));

    let mut plain_request = request(true, ExpiryAction::Allow);
    plain_request.call_digest = [8; 32];
    let plain = registry.register(plain_request);
    registry.resolve_expiry(&plain.token);
    assert_eq!(
        plain.receiver.await,
        Ok(ApprovalResolution::Approved),
        "the distinction: a plain card still follows expiry_action"
    );
}

/// r7: the registry clears the floor keys the evaluation carried, not its own
/// `(session_id, call_digest)` (a Claude Code `Bash` digest drops the
/// `description`; a built-in item's card covers several views).
#[tokio::test]
async fn an_approval_ends_the_floor_keys_the_evaluation_carried() {
    let views = vec![
        ("sess-1".to_string(), [5; 32]),
        ("sess-1".to_string(), [6; 32]),
    ];
    let terms = FloorTerms {
        floored: false,
        keys: views.clone(),
    };
    let heard_keys = |heard: &Heard, kind: &str| -> Vec<(String, CallDigest)> {
        heard
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|(seen, ..)| *seen == kind)
            .map(|(_, scope, digest)| (scope.clone(), *digest))
            .collect()
    };

    // Hold: a protected approval ends both views' entries, not [42; 32].
    {
        let (registry, heard) = registry();
        let held = registry
            .register_with_floor(
                request(true, ExpiryAction::Deny),
                HoldClass::Shared,
                AuditEvent::default(),
                terms.clone(),
            )
            .unwrap();
        registry.decide_as(
            &held.token,
            OperatorDecision::Approve,
            DecisionSource::ProtectedSession,
        );
        assert_eq!(heard_keys(&heard, "approved"), views);
    }

    // Queue: the approval ends the card's keys; the consumption ends the
    // keys the consuming retry's evaluation recorded, not the card's.
    {
        let (registry, heard) = registry();
        let queued = registry
            .register_with_floor(
                request(false, ExpiryAction::Deny),
                HoldClass::Shared,
                AuditEvent::default(),
                terms.clone(),
            )
            .unwrap();
        registry.desktop_decide(&queued.token, OperatorDecision::Approve);
        let retry = vec![("sess-1".to_string(), [9; 32])];
        assert!(registry.take_pre_approval_ending("sess-1", [42; 32], &retry));
        assert_eq!(heard_keys(&heard, "approved"), views);
        assert_eq!(heard_keys(&heard, "consumed"), retry);
    }

    // A bearer's approval of the same card ends none of them.
    {
        let (registry, heard) = registry();
        let queued = registry
            .register_with_floor(
                request(false, ExpiryAction::Deny),
                HoldClass::Shared,
                AuditEvent::default(),
                terms,
            )
            .unwrap();
        registry.operator_decide(&queued.token, OperatorDecision::Approve);
        let retry = [("sess-1".to_string(), [9; 32])];
        assert!(registry.take_pre_approval_ending("sess-1", [42; 32], &retry));
        assert!(heard.kinds().is_empty(), "{:?}", heard.kinds());
    }
}

/// r7, end to end with the store as the observer: a Claude Code `Bash` retry
/// whose `description` was reworded consumes the approved card's grant (the
/// registry's digest drops the description) and ends its own floor entry, so
/// a third call identical to the retry is judged afresh.
#[tokio::test]
async fn a_reworded_retry_ends_its_own_floor_entry_when_it_consumes_the_grant() {
    use crate::repeat_floor::{Judged, RepeatFloor};
    let store = Arc::new(InMemoryAuditStore::new(1000));
    let registry = DecisionRegistry::new(
        Arc::new(InMemorySink { store }),
        Duration::from_secs(7 * 24 * 3600),
    );
    let floor = Arc::new(RepeatFloor::default());
    registry.set_observer(floor.clone());
    let (scope, window, now) = ("sess-1", 24 * 3600, 1_000_000);
    // The floor's digests differ by the description; the registry's doesn't.
    let (first, retry, registry_digest) = ([1; 32], [2; 32], [42; 32]);

    assert!(
        floor
            .observe(scope, first, Judged::Ask, true, window, now)
            .recorded
    );
    let queued = registry
        .register_with_floor(
            RegisterRequest {
                call_digest: registry_digest,
                ..request(false, ExpiryAction::Deny)
            },
            HoldClass::ClaudeCode,
            AuditEvent::default(),
            FloorTerms {
                floored: false,
                keys: vec![(scope.to_string(), first)],
            },
        )
        .unwrap();
    // A queued card resolves only on the dashboard's operator path; the
    // token-URL `decide_as` leaves it queued (`QueuedReadOnly`).
    assert!(matches!(
        registry.operator_decide_as(
            &queued.token,
            OperatorDecision::Approve,
            DecisionSource::ProtectedSession,
        ),
        DecideOutcome::Resolved(_)
    ));

    let at_retry = floor.observe(scope, retry, Judged::Ask, true, window, now + 1);
    assert!(at_retry.mark.is_none() && at_retry.recorded);
    assert!(
        registry
            .take_claude_code_pre_approval_ending(
                scope,
                "bash",
                registry_digest,
                &[(scope.to_string(), retry)],
            )
            .is_some()
    );

    let third = floor.observe(scope, retry, Judged::Allow, true, window, now + 2);
    assert!(
        third.mark.is_none(),
        "the retry's entry ended when it consumed the grant"
    );
    let first_again = floor.observe(scope, first, Judged::Allow, true, window, now + 3);
    assert!(
        first_again.mark.is_none(),
        "the approval ended the first entry"
    );
}
