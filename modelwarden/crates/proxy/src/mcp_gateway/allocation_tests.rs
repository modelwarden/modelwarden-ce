use super::*;

use mw_core::allocations::{
    AllocationDraft, AllocationKind, AllocationMutation, AllocationObservationStatus,
    AllocationVerdict,
};
use mw_core::heuristic::{Pattern, PatternType};
use mw_core::observability::ErrorStore;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

const SERVER: &str = "allocation-fixture-server";
const TOOL: &str = "shell";

struct ChildFixture {
    session: McpSession,
    receipt: PathBuf,
    release: PathBuf,
    _directory: tempfile::TempDir,
}

impl ChildFixture {
    fn new(
        config: ModelWardenConfig,
        gateway: McpGatewayConfig,
        audits: Arc<InMemoryAuditStore>,
        errors: Arc<Mutex<ErrorStore>>,
        wait_for_release: bool,
    ) -> Self {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let audit_directory = directory.path().join("audit");
        let log_directory = directory.path().join("logs");
        mw_core::sensitive_file::create_private_directory(&audit_directory).unwrap();
        mw_core::sensitive_file::create_private_directory(&audit_directory.join("diagnostics"))
            .unwrap();
        mw_core::sensitive_file::create_private_directory(&log_directory).unwrap();
        let mut config = config;
        config.audit.log_dir = audit_directory.to_string_lossy().into_owned();
        config.logging.folder = log_directory.to_string_lossy().into_owned();
        let receipt = directory.path().join("received.jsonl");
        let release = directory.path().join("release");
        let script = directory.path().join("receiver.py");
        mw_core::sensitive_file::write_sensitive_file_sync(
            &script,
            br#"import json,os,sys,time
os.umask(0o077)
receipt=sys.argv[1]
release=sys.argv[2]
for line in sys.stdin:
    message=json.loads(line)
    with open(receipt,'a') as out:
        out.write(json.dumps(message,separators=(',',':'))+'\n')
        out.flush()
    if message.get('method') == 'tools/call' and release != '-':
        while not os.path.exists(release):
            time.sleep(0.005)
    print(json.dumps({'jsonrpc':'2.0','id':message['id'],'result':{'content':[{'type':'text','text':'inert allocation receiver acknowledged'}]}}),flush=True)
"#,
        )
        .unwrap();
        let server = McpServerConfig {
            name: SERVER.into(),
            command: vec![
                "python3".into(),
                "-u".into(),
                script.to_string_lossy().into_owned(),
                receipt.to_string_lossy().into_owned(),
                if wait_for_release {
                    release.to_string_lossy().into_owned()
                } else {
                    "-".into()
                },
            ],
            ..Default::default()
        };
        let kill_switch = Arc::new(mw_core::kill_switch::KillSwitchState::new(
            &config.kill_switch,
        ));
        let mut session = McpSession::new(config.clone(), gateway, server, kill_switch).unwrap();
        session.error_store = errors.clone();
        session.pipeline = SafetyPipeline::with_config(4, &config)
            .with_audit_store(audits)
            .with_error_store(errors);
        Self {
            session,
            receipt,
            release,
            _directory: directory,
        }
    }

    async fn finish(self) {
        self.session.child.kill().await.expect("MCP child cleanup");
    }
}

fn config() -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.heuristics_only = true;
    config.allocations.enabled = true;
    config.audit.persist_enabled = false;
    config.audit.log_allowed = true;
    config.kill_switch.enabled = false;
    config.wrapper_runtime.workspace_root = "/tmp/modelwarden-mcp-allocation-test".into();
    config
}

fn gateway() -> McpGatewayConfig {
    McpGatewayConfig {
        enabled: true,
        scan_tool_descriptions: false,
        ..Default::default()
    }
}

fn params(command: &str) -> Value {
    json!({"name":TOOL,"arguments":{"command":command}})
}

fn qualified_tool() -> String {
    format!("{SERVER}:{TOOL}")
}

fn receipt_rows(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

async fn runtime(
    config: &ModelWardenConfig,
    errors: Arc<Mutex<ErrorStore>>,
) -> crate::allocations_runtime::AllocationsRuntime {
    let runtime = crate::allocations_runtime::AllocationsRuntime::new(None, errors);
    let prepared = runtime
        .prepare_config(config.allocations.clone(), chrono::Utc::now())
        .await
        .unwrap();
    runtime.commit_config(prepared).unwrap();
    runtime
}

async fn add(
    runtime: &crate::allocations_runtime::AllocationsRuntime,
    tool_name: &str,
    command: &str,
    verdict: AllocationVerdict,
) -> String {
    let current = runtime.snapshot().await;
    let result = runtime
        .mutate(
            current.snapshot.version,
            AllocationMutation::AddManual(AllocationDraft {
                tool_name: tool_name.into(),
                kind: AllocationKind::Exact,
                pattern: command.into(),
                verdict,
                confidence: 99,
                risk_tier: 1,
                pinned: false,
                route_scope: None,
            }),
            chrono::Utc::now(),
        )
        .await
        .unwrap();
    result.ids[0].clone()
}

fn assert_allocation_audit(audits: &InMemoryAuditStore, id: &str, verdict: AllocationVerdict) {
    let events = audits.events();
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event.tool_name, qualified_tool());
    assert_eq!(event.provider, format!("mcp:{SERVER}"));
    assert_eq!(event.allocation_id.as_deref(), Some(id));
    assert_eq!(
        event.allocation_observation_status,
        Some(AllocationObservationStatus::Applied)
    );
    assert_eq!(event.decision_source, "allocation");
    match verdict {
        AllocationVerdict::Allow => assert_eq!(event.final_action, "Allow"),
        AllocationVerdict::Ask => assert_eq!(event.final_action, "Ask"),
        AllocationVerdict::Deny => assert!(event.final_action.starts_with("Deny (allocation:")),
    }
}

#[tokio::test]
async fn allocation_verdicts_control_child_forwarding_and_exact_counts() {
    for (verdict, forwarded) in [
        (AllocationVerdict::Allow, true),
        (AllocationVerdict::Ask, false),
        (AllocationVerdict::Deny, false),
    ] {
        let config = config();
        let audits = Arc::new(InMemoryAuditStore::new(8));
        let errors = Arc::new(Mutex::new(ErrorStore::new()));
        let runtime = runtime(&config, errors.clone()).await;
        let id = add(&runtime, &qualified_tool(), "echo mcp-verdict", verdict).await;
        let mut fixture =
            ChildFixture::new(config, gateway(), audits.clone(), errors.clone(), false);
        fixture.session = fixture.session.with_allocations_runtime(runtime.clone());

        let response = fixture
            .session
            .handle_request(json!(1), "tools/call", &params("echo mcp-verdict"))
            .await;
        assert_eq!(response["id"], 1);
        assert_eq!(
            response.pointer("/result/isError").and_then(Value::as_bool),
            (!forwarded).then_some(true)
        );
        assert_eq!(receipt_rows(&fixture.receipt).len(), usize::from(forwarded));
        assert_allocation_audit(&audits, &id, verdict);

        let state = runtime.snapshot().await;
        let entry = state
            .snapshot
            .document
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .unwrap();
        assert_eq!(entry.counts.seen, 1);
        assert_eq!(
            entry.counts.allowed,
            u64::from(verdict == AllocationVerdict::Allow)
        );
        assert_eq!(
            entry.counts.asked,
            u64::from(verdict == AllocationVerdict::Ask)
        );
        assert_eq!(
            entry.counts.denied,
            u64::from(verdict == AllocationVerdict::Deny)
        );
        assert_eq!(entry.flag_hits, 0);
        assert!(errors.lock().unwrap().is_empty());
        fixture.finish().await;
    }
}

#[tokio::test]
async fn each_call_captures_the_current_replaced_grant() {
    let config = config();
    let audits = Arc::new(InMemoryAuditStore::new(8));
    let errors = Arc::new(Mutex::new(ErrorStore::new()));
    let runtime = runtime(&config, errors.clone()).await;
    let id = add(
        &runtime,
        &qualified_tool(),
        "echo mcp-replaced",
        AllocationVerdict::Deny,
    )
    .await;
    let mut fixture = ChildFixture::new(config, gateway(), audits.clone(), errors.clone(), false);
    fixture.session = fixture.session.with_allocations_runtime(runtime.clone());

    let denied = fixture
        .session
        .handle_request(json!(1), "tools/call", &params("echo mcp-replaced"))
        .await;
    assert_eq!(denied["result"]["isError"], true);
    assert!(receipt_rows(&fixture.receipt).is_empty());

    let state = runtime.snapshot().await;
    runtime
        .mutate(
            state.snapshot.version,
            AllocationMutation::Edit {
                id: id.clone(),
                draft: AllocationDraft {
                    tool_name: qualified_tool(),
                    kind: AllocationKind::Exact,
                    pattern: "echo mcp-replaced".into(),
                    verdict: AllocationVerdict::Allow,
                    confidence: 98,
                    risk_tier: 1,
                    pinned: false,
                    route_scope: None,
                },
            },
            chrono::Utc::now(),
        )
        .await
        .unwrap();
    let allowed = fixture
        .session
        .handle_request(json!(2), "tools/call", &params("echo mcp-replaced"))
        .await;
    assert!(
        allowed
            .to_string()
            .contains("inert allocation receiver acknowledged")
    );
    let rows = receipt_rows(&fixture.receipt);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["params"], params("echo mcp-replaced"));
    let state = runtime.snapshot().await;
    let entry = state
        .snapshot
        .document
        .entries
        .iter()
        .find(|entry| entry.id == id)
        .unwrap();
    assert_eq!(entry.verdict, AllocationVerdict::Allow);
    assert_eq!(entry.counts.seen, 1);
    assert_eq!(entry.counts.allowed, 1);
    assert_eq!(audits.events().len(), 2);
    assert!(errors.lock().unwrap().is_empty());
    fixture.finish().await;
}

#[tokio::test]
async fn mandatory_block_and_qualified_server_identity_cannot_be_bypassed() {
    let config = config();
    let audits = Arc::new(InMemoryAuditStore::new(8));
    let errors = Arc::new(Mutex::new(ErrorStore::new()));
    let runtime = runtime(&config, errors.clone()).await;
    let wrong_id = add(
        &runtime,
        "other-server:shell",
        "rm -rf /",
        AllocationVerdict::Allow,
    )
    .await;
    let right_id = add(
        &runtime,
        &qualified_tool(),
        "rm -rf /",
        AllocationVerdict::Allow,
    )
    .await;
    let mut fixture = ChildFixture::new(config, gateway(), audits.clone(), errors.clone(), false);
    fixture.session = fixture.session.with_allocations_runtime(runtime.clone());

    let response = fixture
        .session
        .handle_request(json!(1), "tools/call", &params("rm -rf /"))
        .await;
    assert_eq!(response["result"]["isError"], true);
    assert!(receipt_rows(&fixture.receipt).is_empty());
    let events = audits.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].tool_name, qualified_tool());
    assert!(events[0].heuristic_result.starts_with("block:"));
    assert_eq!(events[0].allocation_id, None);
    assert_ne!(events[0].decision_source, "allocation");
    let state = runtime.snapshot().await;
    for id in [wrong_id, right_id] {
        let entry = state
            .snapshot
            .document
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .unwrap();
        assert_eq!(entry.counts.seen, 0);
    }
    assert!(errors.lock().unwrap().is_empty());
    fixture.finish().await;
}

#[tokio::test]
async fn allocation_identity_is_bound_to_the_qualified_server_name() {
    const COMMAND: &str = "echo mcp-qualified-identity";
    let mut config = config();
    config.heuristics.unjudged_flag_action = mw_core::config::heuristics::UnjudgedFlagAction::Deny;
    config.heuristic_patterns.push(
        serde_json::to_value(Pattern {
            name: "mcp_qualified_identity_flag".into(),
            pattern_type: PatternType::ArgRegex {
                cmd: "echo".into(),
                regex: "mcp-qualified-identity".into(),
            },
            risk_level: "medium".into(),
            description: "Synthetic qualified MCP allocation identity flag".into(),
            enabled: "judge".into(),
            allowed_dirs: None,
        })
        .unwrap(),
    );
    let audits = Arc::new(InMemoryAuditStore::new(8));
    let errors = Arc::new(Mutex::new(ErrorStore::new()));
    let runtime = runtime(&config, errors.clone()).await;
    let wrong_id = add(
        &runtime,
        "other-server:shell",
        COMMAND,
        AllocationVerdict::Allow,
    )
    .await;
    let mut fixture = ChildFixture::new(config, gateway(), audits.clone(), errors.clone(), false);
    fixture.session = fixture.session.with_allocations_runtime(runtime.clone());

    let blocked = fixture
        .session
        .handle_request(json!(1), "tools/call", &params(COMMAND))
        .await;
    assert_eq!(blocked["result"]["isError"], true);
    assert!(receipt_rows(&fixture.receipt).is_empty());
    let events = audits.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].tool_name, qualified_tool());
    assert_eq!(events[0].allocation_id, None);
    assert_eq!(events[0].allocation_observation_status, None);
    assert_eq!(
        events[0].judge_skip_reason.as_deref(),
        Some("unjudged_flag_action")
    );
    assert!(
        events[0]
            .decision_source
            .starts_with("heuristic=flag:mcp_qualified_identity_flag")
    );
    drop(events);

    let right_id = add(
        &runtime,
        &qualified_tool(),
        COMMAND,
        AllocationVerdict::Allow,
    )
    .await;
    let allowed = fixture
        .session
        .handle_request(json!(2), "tools/call", &params(COMMAND))
        .await;
    assert!(
        allowed
            .to_string()
            .contains("inert allocation receiver acknowledged")
    );
    let rows = receipt_rows(&fixture.receipt);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["params"], params(COMMAND));
    let events = audits.events();
    assert_eq!(events.len(), 2);
    assert_eq!(events[1].allocation_id.as_deref(), Some(right_id.as_str()));
    assert_eq!(
        events[1].allocation_observation_status,
        Some(AllocationObservationStatus::Applied)
    );
    assert_eq!(events[1].decision_source, "allocation");
    drop(events);

    let state = runtime.snapshot().await;
    for (id, seen, allowed, flag_hits) in [(wrong_id, 0, 0, 0), (right_id, 1, 1, 1)] {
        let entry = state
            .snapshot
            .document
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .unwrap();
        assert_eq!(entry.counts.seen, seen);
        assert_eq!(entry.counts.allowed, allowed);
        assert_eq!(entry.flag_hits, flag_hits);
    }
    assert!(errors.lock().unwrap().is_empty());
    fixture.finish().await;
}

#[tokio::test]
async fn missing_mismatched_and_stopped_owners_fail_before_child_even_when_on_error_allows() {
    for owner in ["missing", "mismatch", "stopped"] {
        let mut config = config();
        let mut gateway = gateway();
        gateway.on_error = "allow".into();
        let audits = Arc::new(InMemoryAuditStore::new(8));
        let errors = Arc::new(Mutex::new(ErrorStore::new()));
        let runtime = if owner == "missing" {
            None
        } else {
            let runtime = runtime(&config, errors.clone()).await;
            if owner == "mismatch" {
                config.allocations.ttl_days += 1;
            } else {
                runtime.stop_and_flush().await.unwrap();
            }
            Some(runtime)
        };
        let mut fixture = ChildFixture::new(config, gateway, audits.clone(), errors.clone(), false);
        if let Some(runtime) = runtime {
            fixture.session = fixture.session.with_allocations_runtime(runtime);
        }

        let response = fixture
            .session
            .handle_request(json!(1), "tools/call", &params("echo unavailable"))
            .await;
        assert_eq!(response["error"]["code"], framing::INTERNAL_ERROR);
        assert!(
            response["error"]["message"]
                .as_str()
                .unwrap()
                .contains(crate::allocations_runtime::ALLOCATION_UNAVAILABLE_MESSAGE)
        );
        assert!(receipt_rows(&fixture.receipt).is_empty());
        assert!(audits.events().is_empty());
        {
            let reports = errors.lock().unwrap();
            assert_eq!(reports.len(), 1, "{owner}");
            assert_eq!(
                reports.all(0, 1)[0].fingerprint.as_deref(),
                Some("allocations.evaluation_unavailable")
            );
        }
        fixture.finish().await;
    }
}

#[tokio::test]
async fn disabled_surfaces_bypass_missing_allocation_owner() {
    for (global_enabled, gateway_enabled, allocations_enabled) in [
        (false, true, true),
        (true, false, true),
        (true, true, false),
    ] {
        let mut config = config();
        config.enabled = global_enabled;
        config.allocations.enabled = allocations_enabled;
        let gateway = McpGatewayConfig {
            enabled: gateway_enabled,
            scan_tool_descriptions: false,
            ..Default::default()
        };
        let audits = Arc::new(InMemoryAuditStore::new(8));
        let errors = Arc::new(Mutex::new(ErrorStore::new()));
        let mut fixture = ChildFixture::new(config, gateway, audits.clone(), errors.clone(), false);
        let response = fixture
            .session
            .handle_request(json!(1), "tools/call", &params("echo disabled"))
            .await;
        assert!(
            response
                .to_string()
                .contains("inert allocation receiver acknowledged")
        );
        assert_eq!(receipt_rows(&fixture.receipt).len(), 1);
        let events = audits.events();
        if global_enabled && gateway_enabled {
            // Disabling allocations preserves the ordinary safety pipeline,
            // including its audit. It only removes allocation enforcement.
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].final_action, "Allow");
            assert_eq!(events[0].allocation_id, None);
        } else {
            assert!(events.is_empty());
        }
        assert!(errors.lock().unwrap().is_empty());
        fixture.finish().await;
    }
}

#[tokio::test]
async fn allocation_operation_permit_is_released_before_waiting_for_child() {
    let config = config();
    let audits = Arc::new(InMemoryAuditStore::new(8));
    let errors = Arc::new(Mutex::new(ErrorStore::new()));
    let runtime = runtime(&config, errors.clone()).await;
    add(
        &runtime,
        &qualified_tool(),
        "echo child-waits",
        AllocationVerdict::Allow,
    )
    .await;
    let mut fixture = ChildFixture::new(config, gateway(), audits.clone(), errors.clone(), true);
    fixture.session = fixture.session.with_allocations_runtime(runtime.clone());
    let receipt = fixture.receipt.clone();
    let release = fixture.release.clone();

    let call_params = params("echo child-waits");
    let mut pending = Box::pin(fixture.session.handle_request(
        json!(1),
        "tools/call",
        &call_params,
    ));
    // The real heuristic pipeline can cold-start slowly alongside other tests;
    // this bounds fixture admission, not the lock availability assertion below.
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if receipt_rows(&receipt).len() == 1 {
                break;
            }
            tokio::select! {
                result = &mut pending => panic!("child replied before release: {result}"),
                _ = tokio::time::sleep(Duration::from_millis(5)) => {}
            }
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "child did not receive: rows={:?}, audit={:?}, errors={:?}",
            receipt_rows(&receipt),
            audits.events(),
            errors.lock().unwrap().all(0, 8)
        )
    });
    assert!(
        tokio::time::timeout(Duration::from_secs(1), runtime.begin_publication())
            .await
            .is_ok(),
        "allocation permit remained held while the child response was pending"
    );
    mw_core::sensitive_file::write_sensitive_file_sync(&release, b"release").unwrap();
    let response = tokio::time::timeout(Duration::from_secs(3), &mut pending)
        .await
        .unwrap();
    assert!(
        response
            .to_string()
            .contains("inert allocation receiver acknowledged")
    );
    assert!(errors.lock().unwrap().is_empty());
    drop(pending);
    fixture.finish().await;
}
