use super::*;
use ed25519_dalek::{Signer, SigningKey};
use proof::DeliveryClaims;
use std::sync::Barrier;

#[derive(Default)]
struct Audit(Mutex<Vec<AuditEvent>>);
impl DecisionEventSink for Audit {
    fn record(&self, event: AuditEvent) {
        self.0.lock().unwrap().push(event);
    }
}

struct Fixture {
    _files: tempfile::TempDir,
    scope: Scope,
    registry: DelegationRegistry,
    audit: Arc<Audit>,
    key: SigningKey,
    claims: DeliveryClaims,
}

impl Fixture {
    fn new(uses: u16) -> Self {
        let files = crate::sensitive_file::private_test_tempdir().unwrap();
        std::fs::write(files.path().join("report.txt"), "ok").unwrap();
        let scope = Scope {
            working_directory: files
                .path()
                .canonicalize()
                .unwrap()
                .to_str()
                .unwrap()
                .into(),
            tool: "Read".into(),
            arguments: json!({"file_path":"report.txt"}),
        };
        let audit = Arc::new(Audit::default());
        let registry = DelegationRegistry::new(audit.clone());
        let key = SigningKey::from_bytes(&[7; 32]);
        let issuer = registry
            .enroll(
                NewIssuer {
                    max_grant_seconds: 86400,
                    max_receipt_seconds: 900,
                    delegate: "coordinator".into(),
                    public_key: key.verifying_key().to_bytes(),
                },
                100,
            )
            .unwrap();
        let grant = registry
            .grant(
                NewGrant {
                    issuer_id: issuer,
                    client: "client".into(),
                    recipient_session: "session-a".into(),
                    scope: scope.clone(),
                    expires_at: 200,
                    uses,
                },
                101,
            )
            .unwrap();
        let claims = DeliveryClaims {
            grant_id: grant,
            issuer_id: issuer,
            delegate: "coordinator".into(),
            client: "client".into(),
            recipient_session: "session-a".into(),
            delivery_id: Uuid::new_v4(),
            message_sha256: Sha256::digest(b"Review the report").into(),
            action_sha256: call_digest(&scope.tool, &scope.arguments),
            issued_at: 102,
            expires_at: 195,
        };
        Self {
            _files: files,
            scope,
            registry,
            audit,
            key,
            claims,
        }
    }
    fn signed(&self, c: DeliveryClaims) -> SignedDelivery {
        let signature = self.key.sign(&c.signing_bytes()).to_bytes().to_vec();
        SignedDelivery {
            claims: c,
            signature,
        }
    }
    fn target(&self) -> DeliveryTarget<'_> {
        DeliveryTarget {
            audit_session: "session-a",
            call_id: "fixture-call",
            client: "client",
            recipient_session: "session-a",
            working_directory: &self.scope.working_directory,
            tool: &self.scope.tool,
            arguments: &self.scope.arguments,
        }
    }
}

#[test]
fn wrong_audience_text_and_operation_leave_the_only_use_available() {
    let f = Fixture::new(1);
    let receipt = f.signed(f.claims.clone());
    assert!(
        f.registry
            .consume(&receipt, "copied claim", f.target(), 103)
            .is_none()
    );
    let mut other = f.target();
    other.recipient_session = "session-b";
    assert!(
        f.registry
            .consume(&receipt, "Review the report", other, 103)
            .is_none()
    );
    let mut changed = f.target();
    let different = json!({"file_path":"other.txt"});
    changed.arguments = &different;
    assert!(
        f.registry
            .consume(&receipt, "Review the report", changed, 103)
            .is_none()
    );
    let fact = f
        .registry
        .consume(&receipt, "Review the report", f.target(), 103)
        .unwrap();
    {
        let rows = f.audit.0.lock().unwrap();
        let receipt = rows.last().unwrap();
        assert_eq!(receipt.call_id.as_deref(), Some("fixture-call"));
        assert_eq!(
            receipt.tool_args_redacted["grant_id"],
            f.claims.grant_id.to_string()
        );
        assert_eq!(
            receipt.tool_args_redacted["id"],
            f.claims.delivery_id.to_string()
        );
    }
    assert!(f.registry.still_active(&fact, 194));
    assert!(!f.registry.still_active(&fact, 195));
    assert!(!f.registry.still_active(&fact, 104));
    let actions = f
        .audit
        .0
        .lock()
        .unwrap()
        .iter()
        .map(|e| e.final_action.clone())
        .collect::<Vec<_>>();
    assert_eq!(
        actions,
        [
            "delegation_issuer_enrolled",
            "delegation_created",
            "delegation_evidence_consumed"
        ]
    );
}

#[test]
fn missing_issuer_rejects_the_grant_before_any_external_path_admission() {
    let f = Fixture::new(1);
    let request = NewGrant {
        issuer_id: Uuid::new_v4(),
        client: "test".into(),
        recipient_session: "test".into(),
        scope: f.scope.clone(),
        expires_at: 180,
        uses: 1,
    };
    assert_eq!(
        f.registry.grant_if_permitted(request, 110, |_, _| panic!(
            "unregistered issuers must not reach path checks"
        )),
        Err(DelegationError::NotFound)
    );
}

#[test]
fn operator_lifetime_bounds_apply_to_both_grants_and_receipts() {
    let f = Fixture::new(1);
    let other = SigningKey::from_bytes(&[12; 32]);
    let issuer_id = f
        .registry
        .enroll(
            NewIssuer {
                delegate: "short-scope".into(),
                public_key: other.verifying_key().to_bytes(),
                max_grant_seconds: 120,
                max_receipt_seconds: 10,
            },
            110,
        )
        .unwrap();
    let mut grant = NewGrant {
        issuer_id,
        client: "client".into(),
        recipient_session: "session-a".into(),
        scope: f.scope.clone(),
        expires_at: 231,
        uses: 1,
    };
    assert_eq!(
        f.registry.grant(grant.clone(), 110),
        Err(DelegationError::Invalid)
    );
    grant.expires_at = 230;
    let grant_id = f.registry.grant(grant, 110).unwrap();
    let mut claims = f.claims.clone();
    claims.issuer_id = issuer_id;
    claims.grant_id = grant_id;
    claims.delegate = "short-scope".into();
    claims.issued_at = 111;
    claims.expires_at = 122;
    let sign = |c: DeliveryClaims| SignedDelivery {
        signature: other.sign(&c.signing_bytes()).to_bytes().to_vec(),
        claims: c,
    };
    assert!(
        f.registry
            .consume(&sign(claims.clone()), "Review the report", f.target(), 112)
            .is_none()
    );
    claims.expires_at = 121;
    assert!(
        f.registry
            .consume(&sign(claims), "Review the report", f.target(), 112)
            .is_some()
    );
}

#[test]
fn a_contended_release_cannot_wait_past_the_receipt_or_hook_deadline() {
    use ReleaseAuthority::{Current, Deadline, Ended, Unavailable};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    let f = Fixture::new(1);
    let fact = f
        .registry
        .consume(
            &f.signed(f.claims.clone()),
            "Review the report",
            f.target(),
            103,
        )
        .unwrap();
    let (locked_tx, locked_rx) = mpsc::sync_channel(0);
    let (unlock_tx, unlock_rx) = mpsc::channel();
    std::thread::scope(|threads| {
        let registry = &f.registry;
        threads.spawn(move || {
            let _guard = registry.state.lock().unwrap();
            locked_tx.send(()).unwrap();
            // A regression that waits here must fail the test and not hang the suite.
            let _ = unlock_rx.recv_timeout(Duration::from_secs(2));
        });
        locked_rx.recv().unwrap();
        let future = Instant::now() + Duration::from_millis(20);
        assert_eq!(
            f.registry.release_status_with(&fact, None, || 194),
            Unavailable
        );
        assert_eq!(
            f.registry.release_status_with(&fact, None, || 195),
            Unavailable
        );
        std::thread::sleep(future.saturating_duration_since(Instant::now()));
        assert_eq!(
            f.registry.release_status_with(&fact, Some(future), || 194),
            Deadline
        );
        unlock_tx.send(()).unwrap();
    });
    assert_eq!(f.registry.release_status_with(&fact, None, || 194), Current);
    let cutoff = Instant::now() + Duration::from_millis(10);
    assert_eq!(
        f.registry.release_status_with(&fact, Some(cutoff), || {
            assert!(
                f.registry.state.try_lock().is_err(),
                "sample expiry after registry admission"
            );
            std::thread::sleep(cutoff.saturating_duration_since(Instant::now()));
            194
        }),
        Deadline,
        "the deadline is checked after the expiry sample"
    );
    assert_eq!(f.registry.release_status_with(&fact, None, || 195), Ended);
}

#[test]
fn a_superseded_delivery_cannot_be_reactivated_by_omitting_the_owner_turn() {
    let f = Fixture::new(1);
    let first = f.signed(f.claims.clone());
    f.registry
        .supersede(&first, "Review the report", f.target(), 103);
    assert!(
        f.registry
            .consume(&first, "Review the report", f.target(), 104)
            .is_none()
    );
    assert_eq!(
        f.registry.snapshot(104).unwrap()["grants"][0]["remaining_uses"],
        1
    );
    let mut fresh = f.claims.clone();
    fresh.delivery_id = Uuid::new_v4();
    fresh.issued_at = 105;
    assert!(
        f.registry
            .consume(&f.signed(fresh), "Review the report", f.target(), 106)
            .is_some()
    );
}

#[test]
fn each_delivery_and_each_allowed_use_is_consumed_once_even_in_parallel() {
    let f = Fixture::new(2);
    let gate = Barrier::new(2);
    let receipt = f.signed(f.claims.clone());
    let winners = std::thread::scope(|s| {
        let accept = || {
            gate.wait();
            f.registry
                .consume(&receipt, "Review the report", f.target(), 103)
                .is_some()
        };
        let first = s.spawn(accept);
        let second = s.spawn(accept);
        usize::from(first.join().unwrap()) + usize::from(second.join().unwrap())
    });
    assert_eq!(winners, 1);
    for expected in [true, false] {
        let mut next = f.claims.clone();
        next.delivery_id = Uuid::new_v4();
        assert_eq!(
            f.registry
                .consume(&f.signed(next), "Review the report", f.target(), 104)
                .is_some(),
            expected
        );
    }
}

#[test]
fn revocation_rotation_authority_reset_and_expiry_do_not_restore_authority() {
    for action in [
        "revoke grant",
        "rotate issuer",
        "revoke issuer",
        "reset authority",
    ] {
        let f = Fixture::new(2);
        let receipt = f.signed(f.claims.clone());
        let fact = f
            .registry
            .consume(&receipt, "Review the report", f.target(), 103)
            .unwrap();
        match action {
            "revoke grant" => f.registry.revoke_grant(f.claims.grant_id, 104).unwrap(),
            "rotate issuer" => f
                .registry
                .rotate(
                    f.claims.issuer_id,
                    NewIssuer {
                        max_grant_seconds: 86400,
                        max_receipt_seconds: 900,
                        delegate: "coordinator".into(),
                        public_key: SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes(),
                    },
                    104,
                )
                .unwrap(),
            "revoke issuer" => f.registry.revoke_issuer(f.claims.issuer_id, 104).unwrap(),
            _ => f.registry.invalidate_authority(),
        }
        assert!(!f.registry.still_active(&fact, 104));
        let mut next = f.claims.clone();
        next.delivery_id = Uuid::new_v4();
        assert!(
            f.registry
                .consume(&f.signed(next), "Review the report", f.target(), 104)
                .is_none()
        );
    }
    let f = Fixture::new(1);
    assert!(
        f.registry
            .consume(
                &f.signed(f.claims.clone()),
                "Review the report",
                f.target(),
                195
            )
            .is_none()
    );
}
