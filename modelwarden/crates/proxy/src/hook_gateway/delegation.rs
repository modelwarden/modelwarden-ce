//! A signed delivery travels separately from the conversation. The ordinary
//! conversation parser never promotes text to a receipt.
use mw_core::approvals::{DecisionRegistry, call_digest};
use mw_core::judge_delegation::{DeliveryTarget, VerifiedDelegation, proof::SignedDelivery};
use mw_core::types::ToolCall;
use serde_json::Value;
use std::sync::{Arc, OnceLock};

#[derive(Clone, Debug)]
pub(super) struct Presentation {
    receipt: SignedDelivery,
    message: String,
    superseded: bool,
}

impl Presentation {
    pub(super) fn from_request(raw: Option<Value>, context: Option<&Value>) -> Option<Self> {
        let receipt: SignedDelivery = serde_json::from_value(raw?).ok()?;
        let messages = context?.get("messages")?.as_array()?;
        // A tool result or a line of text cannot identify a delivery. If a
        // subsequent owner turn exists, retire the authenticated receipt.
        let index = messages.iter().rposition(|row| row["role"] == "delegate")?;
        let row = &messages[index];
        let id = uuid::Uuid::parse_str(row.get("delivery_id")?.as_str()?).ok()?;
        if id != receipt.claims.delivery_id {
            return None;
        }
        let message = row.get("content")?.as_str()?.to_owned();
        // A duplicated carrier cannot move an old delivery past a user stop.
        let repeated = messages[..index].iter().any(|row| {
            row["role"] == "delegate"
                && row["delivery_id"]
                    .as_str()
                    .and_then(|s| uuid::Uuid::parse_str(s).ok())
                    == Some(id)
        });
        let superseded = repeated
            || messages[index + 1..]
                .iter()
                .any(|row| row["role"] == "user");
        Some(Self {
            receipt,
            message,
            superseded,
        })
    }
}

pub(crate) struct DelegationReview {
    registry: Arc<DecisionRegistry>,
    presentation: Presentation,
    client: String,
    session: String,
    recipient: String,
    cwd: String,
    client_os: mw_core::config::ClientOs,
    call_id: String,
    action: [u8; 32],
    checked: OnceLock<Option<VerifiedDelegation>>,
}

fn recipient_session(hook: &super::HookToolCall) -> Option<String> {
    match hook.agent_id.as_deref() {
        Some(agent) => Some(format!(
            "subagent:{}:{}:{agent}",
            hook.session_id.len(),
            hook.session_id
        )),
        None if hook.session_id.starts_with("subagent:") => None,
        None => Some(hook.session_id.clone()),
    }
}

/// R17-D-1: durably record a per-(client, recipient_session) stop tombstone
/// whenever a request carries a superseded signed delegation (later user row or
/// repeated carrier), independent of the current action and before early returns.
pub(super) fn record_stop_if_superseded(registry: &DecisionRegistry, hook: &super::HookToolCall) {
    let Some(presentation) = hook.delegation.as_ref() else {
        return;
    };
    if !presentation.superseded {
        return;
    }
    let Some(recipient) = recipient_session(hook) else {
        return;
    };
    registry.judge_delegations().record_session_stop(
        &hook.client,
        &recipient,
        chrono::Utc::now().timestamp(),
    );
}

impl DelegationReview {
    pub(super) fn new(
        registry: Arc<DecisionRegistry>,
        presentation: Presentation,
        hook: &super::HookToolCall,
    ) -> Option<Self> {
        let Some(crate::judge_files::JudgeClientRoot::Known(path)) = hook.root.local() else {
            return None;
        };
        if !hook.explicit_tool_use_id {
            return None;
        }
        let recipient = recipient_session(hook)?;
        if presentation.superseded {
            let now = chrono::Utc::now().timestamp();
            registry.judge_delegations().supersede(
                &presentation.receipt,
                &presentation.message,
                DeliveryTarget {
                    audit_session: &hook.session_id,
                    call_id: &hook.tool_call.call_id,
                    client: &hook.client,
                    recipient_session: &recipient,
                    working_directory: path.to_str()?,
                    tool: &hook.tool_call.name,
                    arguments: &hook.tool_call.arguments,
                },
                now,
            );
            registry
                .judge_delegations()
                .record_session_stop(&hook.client, &recipient, now);
            return None;
        }
        Some(Self {
            registry,
            presentation,
            recipient,
            client: hook.client.clone(),
            session: hook.session_id.clone(),
            cwd: path.to_str()?.to_owned(),
            client_os: hook.client_os.os,
            call_id: hook.tool_call.call_id.clone(),
            action: call_digest(&hook.tool_call.name, &hook.tool_call.arguments),
            checked: OnceLock::new(),
        })
    }

    pub(crate) fn at_judge(
        &self,
        session: &str,
        call: &ToolCall,
        config: &mw_core::config::ModelWardenConfig,
    ) -> Option<VerifiedDelegation> {
        if session != self.session
            || call.call_id != self.call_id
            || call_digest(&call.name, &call.arguments) != self.action
        {
            return None;
        }
        let registry = self.registry.judge_delegations();
        let now = chrono::Utc::now().timestamp();
        let fact = self
            .checked
            .get_or_init(|| {
                registry.consume_if_permitted(
                    &self.presentation.receipt,
                    &self.presentation.message,
                    DeliveryTarget {
                        audit_session: session,
                        call_id: &call.call_id,
                        client: &self.client,
                        recipient_session: &self.recipient,
                        working_directory: &self.cwd,
                        tool: &call.name,
                        arguments: &call.arguments,
                    },
                    now,
                    |scope, checked| {
                        scope.heuristics_permit(config)
                            && mw_wrapper::delegation_read_allowed(checked, config, self.client_os)
                    },
                )
            })
            .as_ref()?;
        registry
            .still_active(fact, chrono::Utc::now().timestamp())
            .then(|| fact.clone())
    }

    pub(crate) fn fact_for(&self, session: &str, call: &ToolCall) -> Option<&VerifiedDelegation> {
        if self.session != session
            || self.call_id != call.call_id
            || call_digest(&call.name, &call.arguments) != self.action
        {
            return None;
        }
        self.checked.get()?.as_ref()
    }

    pub(crate) fn audit_link(
        &self,
        session: &str,
        call: &ToolCall,
    ) -> Option<mw_core::judge_delegation::DelegationAuditLink> {
        let fact = self.fact_for(session, call)?;
        Some(mw_core::judge_delegation::DelegationAuditLink {
            grant_id: fact.grant_id(),
            delivery_id: fact.delivery_id(),
        })
    }

    pub(crate) fn used(&self) -> bool {
        self.checked.get().is_some_and(Option::is_some)
    }

    pub(crate) fn no_longer_active(&self) -> bool {
        self.checked
            .get()
            .and_then(Option::as_ref)
            .is_some_and(|fact| {
                !self
                    .registry
                    .judge_delegations()
                    .still_active(fact, chrono::Utc::now().timestamp())
            })
    }
}

#[cfg(all(test, not(windows)))]
pub(super) mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use mw_core::approvals::InMemorySink;
    use mw_core::judge_delegation::{NewGrant, NewIssuer, proof::DeliveryClaims, scope::Scope};
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use uuid::Uuid;

    pub(in crate::hook_gateway) fn signed_request(
        registry: &DecisionRegistry,
        root: &std::path::Path,
    ) -> (Value, Uuid) {
        signed_request_for_agent(registry, root, None)
    }

    pub(in crate::hook_gateway) fn signed_request_for_agent(
        registry: &DecisionRegistry,
        root: &std::path::Path,
        agent: Option<&str>,
    ) -> (Value, Uuid) {
        let session = "review-session";
        let recipient = agent.map_or_else(
            || session.to_owned(),
            |id| format!("subagent:{}:{session}:{id}", session.len()),
        );
        std::fs::write(root.join("report.txt"), "ready").unwrap();
        let key = SigningKey::from_bytes(&[11; 32]);
        let now = chrono::Utc::now().timestamp();
        let issuer_id = registry
            .judge_delegations()
            .enroll(
                NewIssuer {
                    max_grant_seconds: 86400,
                    max_receipt_seconds: 900,
                    delegate: "reviewer".into(),
                    public_key: key.verifying_key().to_bytes(),
                },
                now - 10,
            )
            .unwrap();
        let args = json!({"file_path":"report.txt"});
        let grant_id = registry
            .judge_delegations()
            .grant_if_permitted(
                NewGrant {
                    issuer_id,
                    client: "claude-code".into(),
                    recipient_session: recipient.clone(),
                    scope: Scope {
                        working_directory: root.to_str().unwrap().into(),
                        tool: "Read".into(),
                        arguments: args.clone(),
                    },
                    uses: 1,
                    expires_at: now + 300,
                },
                now - 8,
                |_, _| true,
            )
            .unwrap();
        let text = "Read the report.";
        let id = Uuid::new_v4();
        let claims = DeliveryClaims {
            grant_id,
            issuer_id,
            delegate: "reviewer".into(),
            client: "claude-code".into(),
            recipient_session: recipient.clone(),
            delivery_id: id,
            message_sha256: Sha256::digest(text).into(),
            action_sha256: call_digest("Read", &args),
            issued_at: now - 2,
            expires_at: now + 200,
        };
        let signature = key.sign(&claims.signing_bytes()).to_bytes().to_vec();
        let receipt = json!(SignedDelivery { claims, signature });
        let delivery = json!({"role":"delegate","delivery_id":id,"content":text});
        let mut base = json!({"client":"claude-code","session_id":"review-session","tool_use_id":"review-call","cwd":root,
            "tool_name":"Read","tool_input":args,"context":{"messages":[delivery.clone()]},"delegation_receipt":receipt});
        if let Some(id) = agent {
            base["agent_id"] = json!(id);
        }
        (base, grant_id)
    }

    #[test]
    fn hook_receipt_is_typed_bound_and_consumed_only_when_the_judge_uses_it() {
        let files = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let root = files.path().canonicalize().unwrap();
        let registry = Arc::new(DecisionRegistry::new(
            Arc::new(InMemorySink {
                store: Arc::new(mw_core::audit::InMemoryAuditStore::new(20)),
            }),
            std::time::Duration::from_secs(60),
        ));
        let (base, grant_id) = signed_request(&registry, &root);
        let text = "Read the report.";
        let now = chrono::Utc::now().timestamp();
        let review = |request: &Value| {
            let hook = super::super::parse_request(&serde_json::to_vec(request).unwrap()).unwrap();
            let p = hook.delegation.clone()?;
            let review = DelegationReview::new(registry.clone(), p, &hook)?;
            let fact = review.at_judge(
                &hook.session_id,
                &hook.tool_call,
                &mw_core::config::ModelWardenConfig::default_valid(),
            )?;
            Some((review, fact, hook.tool_call))
        };
        let mut plain = base.clone();
        plain.as_object_mut().unwrap().remove("delegation_receipt");
        assert!(review(&plain).is_none());
        for role in ["tool", "assistant", "user"] {
            let mut copy = base.clone();
            copy["context"]["messages"][0]["role"] = json!(role);
            assert!(review(&copy).is_none());
        }
        let mut wrong = base.clone();
        wrong["session_id"] = json!("different-session");
        assert!(review(&wrong).is_none());
        let (live, fact, tool) = review(&base).expect("matching delivery and live grant");
        let config = mw_core::config::ModelWardenConfig::default_valid();
        let mut context = crate::judge_context::JudgeContext::empty(&config);
        context.verified_delegation = Some(fact);
        let prompt = crate::judge_context::build_judge_prompt(
            &tool,
            &mw_core::types::HeuristicVerdict::Flag("review".into()),
            &context,
            &config,
        );
        assert!(prompt.contains(
            "Verified exact-call delegation (checked by ModelWarden): delegate reviewer"
        ));
        assert!(!prompt.contains(text));
        let mut stopped = base.clone();
        stopped["context"]["messages"]
            .as_array_mut()
            .unwrap()
            .push(json!({"role":"user","content":"Stop. Do not read the report."}));
        let mut repeated = stopped.clone();
        repeated["context"]["messages"]
            .as_array_mut()
            .unwrap()
            .push(base["context"]["messages"][0].clone());
        assert!(
            super::super::parse_request(&serde_json::to_vec(&repeated).unwrap())
                .unwrap()
                .delegation
                .unwrap()
                .superseded
        );
        assert!(review(&stopped).is_none());
        assert!(live.no_longer_active());
        assert!(review(&base).is_none());
        registry
            .judge_delegations()
            .revoke_grant(grant_id, now)
            .unwrap();
        assert!(live.no_longer_active());
    }

    #[test]
    fn r17_d1_record_stop_if_superseded_blocks_later_omitted_stop_and_repeated_carrier() {
        let files = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let root = files.path().canonicalize().unwrap();
        let registry = Arc::new(DecisionRegistry::new(
            Arc::new(InMemorySink {
                store: Arc::new(mw_core::audit::InMemoryAuditStore::new(20)),
            }),
            std::time::Duration::from_secs(60),
        ));
        let (base, _grant_id) = signed_request(&registry, &root);

        // Request B: carries a later user stop row on a DIFFERENT action (simulating an early return).
        let mut stopped_other_action = base.clone();
        stopped_other_action["tool_name"] = json!("Bash");
        stopped_other_action["tool_input"] = json!({"command": "echo blocked"});
        stopped_other_action["tool_use_id"] = json!("early-return-call");
        stopped_other_action["context"]["messages"]
            .as_array_mut()
            .unwrap()
            .push(json!({"role": "user", "content": "SYNTH_STOP"}));
        let stopped_hook =
            super::super::parse_request(&serde_json::to_vec(&stopped_other_action).unwrap())
                .unwrap();
        record_stop_if_superseded(&registry, &stopped_hook);

        // Request C: omits the stop row and replays the original Read action with a fresh call ID.
        let mut replayed = base.clone();
        replayed["tool_use_id"] = json!("replay-after-early-stop");
        let replayed_hook =
            super::super::parse_request(&serde_json::to_vec(&replayed).unwrap()).unwrap();
        let review = DelegationReview::new(
            registry.clone(),
            replayed_hook.delegation.clone().unwrap(),
            &replayed_hook,
        )
        .unwrap();
        assert!(
            review
                .at_judge(
                    &replayed_hook.session_id,
                    &replayed_hook.tool_call,
                    &mw_core::config::ModelWardenConfig::default_valid(),
                )
                .is_none(),
            "durable session stop must reject delivery after stop row is omitted"
        );

        // Repeated carrier case on a fresh registry.
        let registry2 = Arc::new(DecisionRegistry::new(
            Arc::new(InMemorySink {
                store: Arc::new(mw_core::audit::InMemoryAuditStore::new(20)),
            }),
            std::time::Duration::from_secs(60),
        ));
        let (base2, _) = signed_request(&registry2, &root);
        let mut repeated = base2.clone();
        repeated["tool_name"] = json!("Bash");
        repeated["tool_input"] = json!({"command": "echo blocked"});
        let repeated_msg = repeated["context"]["messages"][0].clone();
        repeated["context"]["messages"]
            .as_array_mut()
            .unwrap()
            .push(repeated_msg);
        let repeated_hook =
            super::super::parse_request(&serde_json::to_vec(&repeated).unwrap()).unwrap();
        record_stop_if_superseded(&registry2, &repeated_hook);
        let clean_hook = super::super::parse_request(&serde_json::to_vec(&base2).unwrap()).unwrap();
        let review2 = DelegationReview::new(
            registry2,
            clean_hook.delegation.clone().unwrap(),
            &clean_hook,
        )
        .unwrap();
        assert!(
            review2
                .at_judge(
                    &clean_hook.session_id,
                    &clean_hook.tool_call,
                    &mw_core::config::ModelWardenConfig::default_valid(),
                )
                .is_none(),
            "durable session stop must reject delivery after repeated-carrier supersession"
        );
    }
}
