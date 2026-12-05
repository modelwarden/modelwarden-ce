use super::*;

use mw_core::{
    allocations::{AllocationDraft, AllocationKind, AllocationMutation, AllocationVerdict},
    audit::InMemoryAuditStore,
};
use serde_json::json;
use std::{path::PathBuf, sync::Arc};
use tokio::sync::RwLock;

use crate::mcp_gateway::McpSession;

const COMMAND: &str = "echo owned-mcp-request";

struct Fixture {
    state: AppState,
    session: McpSession,
    local_audits: Arc<InMemoryAuditStore>,
    router: Option<axum::Router>,
    receipt: PathBuf,
    release: PathBuf,
    _directory: tempfile::TempDir,
}

impl Fixture {
    async fn new(
        allocations: bool,
        ready: bool,
        online: bool,
        configured_server: bool,
        wait: bool,
    ) -> Self {
        Self::with_config(allocations, ready, online, configured_server, wait, |_| {}).await
    }

    async fn with_config(
        allocations: bool,
        ready: bool,
        online: bool,
        configured_server: bool,
        wait: bool,
        configure: impl FnOnce(&mut ModelWardenConfig),
    ) -> Self {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let receipt = directory.path().join("received.jsonl");
        let release = directory.path().join("release");
        let script = directory.path().join("inert.py");
        std::fs::write(&script, r#"import json,os,sys,time
for line in sys.stdin:
    message=json.loads(line)
    with open(sys.argv[1],'a') as out:
        out.write(json.dumps(message)+'\n')
        out.flush()
    if sys.argv[2] != '-':
        while not os.path.exists(sys.argv[2]): time.sleep(0.005)
    print(json.dumps({'jsonrpc':'2.0','id':message['id'],'result':{'content':[{'type':'text','text':'owner inert child acknowledged'}]}}),flush=True)
"#).unwrap();
        let server = McpServerConfig {
            name: "owner-fixture".into(),
            command: vec![
                "python3".into(),
                "-u".into(),
                script.display().to_string(),
                receipt.display().to_string(),
                if wait {
                    release.display().to_string()
                } else {
                    "-".into()
                },
            ],
            ..Default::default()
        };
        let mut config = ModelWardenConfig::default_valid();
        config.enabled = true;
        config.heuristics_only = true;
        config.allocations.enabled = allocations;
        config.audit.log_allowed = true;
        config.audit.log_dir = directory.path().join("audit").display().to_string();
        config.logging.folder = directory.path().join("logs").display().to_string();
        config.kill_switch.enabled = false;
        config.mcp_gateway.enabled = true;
        config.mcp_gateway.on_error = "allow".into();
        if configured_server {
            config.mcp_gateway.servers = vec![server.clone()];
        }
        configure(&mut config);
        // The session runs the daemon's configured server, so a test that
        // configures it (tools_deny) keeps both digests equal.
        let server = if configured_server {
            config.mcp_gateway.servers[0].clone()
        } else {
            server
        };
        // The daemon and session start with the same effective revision.
        let config = crate::free_config::effective_config(&config);
        let path = directory.path().join("config.json");
        std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
        let state =
            crate::server::config_write_state(Arc::new(RwLock::new(config.clone())), path.clone());
        // Owner calls evaluate on per-request pipelines from the template.
        crate::pipeline::template::install_for_test(
            &state,
            &config,
            crate::pipeline::template::TemplateParts::test_stores(&state),
        )
        .await;
        if ready {
            let prepared = state
                .allocations_runtime
                .prepare_config(config.allocations.clone(), chrono::Utc::now())
                .await
                .unwrap();
            state.allocations_runtime.commit_config(prepared).unwrap();
        }
        let router = online.then(|| attach(axum::Router::new(), state.clone()));
        let mut session = McpSession::start_with_owner(
            config.clone(),
            config.mcp_gateway.clone(),
            server,
            state.kill_switch.clone(),
            Some(&path),
        )
        .unwrap_or_else(|failure| panic!("fixture startup: {}", failure.message));
        let local_audits = Arc::new(InMemoryAuditStore::new(16));
        session.pipeline = session.pipeline.with_audit_store(local_audits.clone());
        Self {
            state,
            session,
            local_audits,
            router,
            receipt,
            release,
            _directory: directory,
        }
    }

    async fn rule(&self, verdict: AllocationVerdict) -> String {
        let version = self
            .state
            .allocations_runtime
            .snapshot()
            .await
            .snapshot
            .version;
        self.state
            .allocations_runtime
            .mutate(
                version,
                AllocationMutation::AddManual(draft(verdict)),
                chrono::Utc::now(),
            )
            .await
            .unwrap()
            .ids[0]
            .clone()
    }

    async fn call(&mut self, id: i32) -> Value {
        self.session
            .handle_request(json!(id), "tools/call", &params())
            .await
    }

    fn rows(&self) -> Vec<Value> {
        rows(&self.receipt)
    }

    async fn finish(self) {
        self.session.child.kill().await.expect("MCP child cleanup");
    }
}

fn draft(verdict: AllocationVerdict) -> AllocationDraft {
    AllocationDraft {
        tool_name: "owner-fixture:shell".into(),
        kind: AllocationKind::Exact,
        pattern: COMMAND.into(),
        verdict,
        confidence: 99,
        risk_tier: 1,
        pinned: false,
        route_scope: None,
    }
}

fn params() -> Value {
    json!({"name":"shell", "arguments":{"command":COMMAND}})
}

fn rows(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn assert_rejected(response: &Value) {
    assert_eq!(
        response["error"]["code"],
        super::super::framing::INTERNAL_ERROR
    );
    assert_eq!(response["error"]["message"], UNAVAILABLE_MESSAGE);
}

#[tokio::test]
async fn daemon_verdicts_and_next_call_edits_own_audit_and_usage() {
    let mut fixture = Fixture::new(true, true, true, true, false).await;
    let id = fixture.rule(AllocationVerdict::Deny).await;
    let denied = fixture.call(1).await;
    assert_eq!(denied["result"]["isError"], true);
    assert!(fixture.rows().is_empty());
    let state = fixture.state.allocations_runtime.snapshot().await;
    let entry = state
        .snapshot
        .document
        .entries
        .iter()
        .find(|entry| entry.id == id)
        .unwrap();
    assert_eq!((entry.counts.seen, entry.counts.denied), (1, 1));
    fixture
        .state
        .allocations_runtime
        .mutate(
            state.snapshot.version,
            AllocationMutation::Edit {
                id: id.clone(),
                draft: draft(AllocationVerdict::Allow),
            },
            chrono::Utc::now(),
        )
        .await
        .unwrap();
    let allowed = fixture.call(2).await;
    assert_eq!(
        allowed["result"]["content"][0]["text"],
        "owner inert child acknowledged"
    );
    assert_eq!(fixture.rows().len(), 1);
    assert_eq!(fixture.rows()[0]["params"], params());
    let audits = fixture.state.audit_store.events();
    assert_eq!(audits.len(), 2);
    assert!(
        audits
            .iter()
            .all(|event| event.allocation_id.as_deref() == Some(id.as_str())
                && event.decision_source == "allocation")
    );
    assert!(
        fixture.local_audits.events().is_empty(),
        "CLI must not evaluate again"
    );
    let state = fixture.state.allocations_runtime.snapshot().await;
    let entry = state
        .snapshot
        .document
        .entries
        .iter()
        .find(|entry| entry.id == id)
        .unwrap();
    assert_eq!((entry.counts.seen, entry.counts.allowed), (1, 1));
    assert!(fixture.state.error_store.lock().unwrap().is_empty());
    assert!(fixture.session.error_store.lock().unwrap().is_empty());
    fixture.finish().await;
}

#[tokio::test]
async fn stale_config_and_unconfigured_identity_cannot_borrow_grants() {
    for configured in [true, false] {
        let mut fixture = Fixture::new(true, true, true, configured, false).await;
        fixture.rule(AllocationVerdict::Allow).await;
        if configured {
            let _writer = fixture.state.config_write_lock.lock().await;
            fixture.state.config.write().await.audit.log_allowed = false;
        }
        assert_rejected(&fixture.call(1).await);
        assert!(fixture.rows().is_empty());
        assert!(fixture.state.audit_store.events().is_empty());
        assert!(fixture.local_audits.events().is_empty());
        assert_eq!(fixture.state.error_store.lock().unwrap().len(), 1);
        assert!(fixture.session.error_store.lock().unwrap().is_empty());
        fixture.finish().await;
    }
}

#[tokio::test]
async fn stopped_and_unready_owner_reject_once_without_child_or_audit() {
    for ready in [true, false] {
        let mut fixture = Fixture::new(true, ready, true, true, false).await;
        if ready {
            fixture
                .state
                .allocations_runtime
                .stop_and_flush()
                .await
                .unwrap();
        }
        assert_rejected(&fixture.call(1).await);
        assert!(fixture.rows().is_empty());
        assert!(fixture.state.audit_store.events().is_empty());
        assert!(fixture.local_audits.events().is_empty());
        assert_eq!(fixture.state.error_store.lock().unwrap().len(), 1);
        assert!(fixture.session.error_store.lock().unwrap().is_empty());
        fixture.finish().await;
    }
}

#[tokio::test]
async fn offline_and_cli_override_fallback_require_disabled_allocations() {
    for (online, allocations) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut fixture = Fixture::new(allocations, true, online, false, false).await;
        let response = fixture.call(1).await;
        if allocations {
            assert_rejected(&response);
            assert!(fixture.rows().is_empty());
            assert!(fixture.local_audits.events().is_empty());
        } else {
            assert_eq!(
                response["result"]["content"][0]["text"],
                "owner inert child acknowledged"
            );
            assert_eq!(fixture.rows().len(), 1);
            assert_eq!(fixture.local_audits.events().len(), 1);
            assert!(fixture.session.error_store.lock().unwrap().is_empty());
        }
        fixture.finish().await;
    }
}

#[tokio::test]
async fn once_bound_owner_disappearance_never_falls_back_to_local_gate() {
    let mut fixture = Fixture::new(false, true, true, true, false).await;
    assert!(fixture.call(1).await.get("error").is_none());
    // With allocations off the daemon evaluates and audits the call itself.
    assert_eq!(fixture.state.audit_store.events().len(), 1);
    assert!(fixture.local_audits.events().is_empty());
    drop(fixture.router.take());
    tokio::task::yield_now().await;
    assert_rejected(&fixture.call(2).await);
    assert_eq!(fixture.rows().len(), 1);
    assert_eq!(fixture.state.audit_store.events().len(), 1);
    assert!(fixture.local_audits.events().is_empty());
    assert_eq!(fixture.session.error_store.lock().unwrap().len(), 1);
    fixture.finish().await;
}

#[tokio::test]
async fn locally_disabled_startup_cannot_bypass_a_newly_enabled_owner() {
    for global in [true, false] {
        let mut fixture = Fixture::with_config(false, true, true, true, false, |config| {
            if global {
                config.enabled = false;
            } else {
                config.mcp_gateway.enabled = false;
            }
        })
        .await;
        assert!(fixture.call(1).await.get("error").is_none());
        assert_eq!(fixture.rows().len(), 1);
        assert!(fixture.local_audits.events().is_empty());
        {
            let _writer = fixture.state.config_write_lock.lock().await;
            let mut config = fixture.state.config.write().await;
            config.enabled = true;
            config.mcp_gateway.enabled = true;
            config.allocations.enabled = true;
        }
        assert_rejected(&fixture.call(2).await);
        assert_eq!(
            fixture.rows().len(),
            1,
            "stale disabled snapshot forwarded after publication"
        );
        assert!(fixture.local_audits.events().is_empty());
        assert!(fixture.state.audit_store.events().is_empty());
        assert_eq!(fixture.state.error_store.lock().unwrap().len(), 1);
        assert!(fixture.session.error_store.lock().unwrap().is_empty());
        fixture.finish().await;
    }
}

#[tokio::test]
async fn publication_blocks_admission_and_all_owner_guards_end_before_child_wait() {
    let mut fixture = Fixture::new(true, true, true, true, true).await;
    let session_id = fixture.session.session_id.clone();
    fixture.rule(AllocationVerdict::Allow).await;
    let writer_lock = fixture.state.config_write_lock.clone();
    let writer = writer_lock.lock().await;
    let receipt = fixture.receipt.clone();
    let params = params();
    let mut pending = Box::pin(
        fixture
            .session
            .handle_request(json!(1), "tools/call", &params),
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut pending)
            .await
            .is_err()
    );
    assert!(rows(&receipt).is_empty());
    assert!(fixture.state.audit_store.events().is_empty());
    drop(writer);
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if !rows(&receipt).is_empty() {
                break;
            }
            tokio::select! {
                result = &mut pending => panic!("child replied before release: {result}"),
                _ = tokio::time::sleep(Duration::from_millis(5)) => {}
            }
        }
    })
    .await
    .unwrap();
    assert!(
        tokio::time::timeout(
            Duration::from_secs(1),
            fixture.state.allocations_runtime.begin_publication()
        )
        .await
        .is_ok()
    );
    // No session gate outlives the owner evaluation either.
    assert!(
        fixture
            .state
            .pipeline_templates
            .current()
            .session_gates()
            .gate(&session_id)
            .try_lock()
            .is_ok()
    );
    assert_eq!(fixture.state.audit_store.events().len(), 1);
    assert!(fixture.local_audits.events().is_empty());
    std::fs::write(&fixture.release, b"release").unwrap();
    let response = tokio::time::timeout(Duration::from_secs(3), &mut pending)
        .await
        .unwrap();
    assert!(response.get("error").is_none());
    drop(pending);
    fixture.finish().await;
}

/// The session gate an earlier owner call of the session would hold for its
/// whole request unit; the tests hold it to park an owner call.
async fn hold_session_gate(fixture: &Fixture) -> tokio::sync::OwnedMutexGuard<()> {
    fixture
        .state
        .pipeline_templates
        .current()
        .session_gates()
        .gate(&fixture.session.session_id)
        .lock_owned()
        .await
}

/// dash-lock: an owner evaluation parked at its session gate (held here by the
/// test as an earlier call of the session still in its Judge call) must not
/// hold the config writer while it waits. Since S4 the gate replaces the
/// shared pipeline lock.
#[tokio::test]
async fn parked_owner_evaluation_does_not_hold_the_config_writer() {
    let mut fixture = Fixture::new(true, true, true, true, false).await;
    let earlier_unit = hold_session_gate(&fixture).await;
    let params = params();
    let mut pending = Box::pin(
        fixture
            .session
            .handle_request(json!(1), "tools/call", &params),
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(300), &mut pending)
            .await
            .is_err()
    );
    let writer = tokio::time::timeout(Duration::from_secs(1), async {
        tokio::select! {
            result = &mut pending => panic!("owner replied while its session gate was held: {result}"),
            guard = fixture.state.config_write_lock.lock() => guard,
        }
    })
    .await
    .expect("a parked owner evaluation kept the config writer while waiting for its session gate");
    assert!(rows(&fixture.receipt).is_empty());
    drop(writer);
    drop(earlier_unit);
    let response = tokio::time::timeout(Duration::from_secs(5), &mut pending)
        .await
        .unwrap();
    assert!(response.get("error").is_none(), "{response}");
    assert_eq!(rows(&fixture.receipt).len(), 1);
    drop(pending);
    fixture.finish().await;
}

/// dash-lock: a publication that replaces the pipeline template while an owner
/// evaluation is parked makes it admit again; the stale admission is never
/// forwarded to the child. The plan parks on `operation` with a held
/// publication guard; that path is private to `config_application`, so the
/// call parks at its session gate, which precedes the same re-check.
#[tokio::test]
async fn owner_admits_again_after_a_pipeline_replacement_while_parked() {
    let mut fixture = Fixture::new(true, true, true, true, false).await;
    let earlier_unit = hold_session_gate(&fixture).await;
    let params = params();
    let mut pending = Box::pin(
        fixture
            .session
            .handle_request(json!(1), "tools/call", &params),
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(300), &mut pending)
            .await
            .is_err()
    );
    {
        let _writer = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::select! {
                result = &mut pending => panic!("owner replied while its session gate was held: {result}"),
                guard = fixture.state.config_write_lock.lock() => guard,
            }
        })
        .await
        .expect("a parked owner evaluation kept the config writer while waiting for its session gate");
        // An engine-changing publication: safety disabled.
        let mut next = fixture.state.config.read().await.clone();
        next.enabled = false;
        *fixture.state.config.write().await = next.clone();
        crate::config_application::replace_pipeline_for_config(&fixture.state, &next);
    }
    drop(earlier_unit);
    let response = tokio::time::timeout(Duration::from_secs(5), &mut pending)
        .await
        .unwrap();
    assert_rejected(&response);
    assert!(
        rows(&fixture.receipt).is_empty(),
        "stale admission forwarded after the publication"
    );
    drop(pending);
    fixture.finish().await;
}

/// With allocations off the daemon handed every call back to the stdio gateway,
/// so the calls left no daemon audit row and the gateway missed a kill switch
/// set later. The daemon now evaluates them itself.
#[tokio::test]
async fn allocation_free_owner_evaluates_and_audits_in_the_daemon() {
    let mut fixture = Fixture::new(false, true, true, true, false).await;
    let response = fixture.call(1).await;
    assert_eq!(
        response["result"]["content"][0]["text"],
        "owner inert child acknowledged"
    );
    assert_eq!(fixture.rows().len(), 1);
    assert_eq!(fixture.state.audit_store.events().len(), 1);
    assert!(fixture.local_audits.events().is_empty());
    fixture.finish().await;
}

fn assert_one_refusal_row(fixture: &Fixture, origin: &str) {
    let events = fixture.state.audit_store.events();
    assert_eq!(events.len(), 1, "{origin}: {events:?}");
    let row = &events[0];
    assert_eq!(row.final_action, "Deny");
    assert_eq!(row.decision_source, format!("mcp_gateway:{origin}"));
    assert_eq!(row.provider, "mcp:owner-fixture");
    assert_eq!(
        row.tool_name,
        crate::providers::mcp::mcp_tool_name("owner-fixture", "shell")
    );
    assert!(row.judge_result.is_none() && row.chain_result.is_none());
    assert!(!row.heuristic_result.is_empty(), "the reason is recorded");
    assert!(fixture.local_audits.events().is_empty());
    assert!(
        fixture.rows().is_empty(),
        "{origin}: nothing reached the child"
    );
}

#[tokio::test]
async fn owner_refusals_are_audited_with_or_without_allocations() {
    for allocations in [false, true] {
        let mut fixture = Fixture::new(allocations, true, true, true, false).await;
        fixture
            .state
            .kill_switch
            .set_source(mw_core::kill_switch::KillSwitchSource::Dashboard, true)
            .await;
        let refused = fixture.call(1).await;
        assert_eq!(
            refused["result"]["isError"], true,
            "kill switch {allocations}"
        );
        assert_one_refusal_row(&fixture, "kill_switch");
        fixture.finish().await;

        let mut fixture = Fixture::with_config(allocations, true, true, true, false, |config| {
            config.mcp_gateway.servers[0].tools_deny = vec!["shell".into()];
        })
        .await;
        let refused = fixture.call(1).await;
        assert_eq!(
            refused["result"]["isError"], true,
            "tools_deny {allocations}"
        );
        assert_one_refusal_row(&fixture, "tools_deny");
        fixture.finish().await;
    }
}
