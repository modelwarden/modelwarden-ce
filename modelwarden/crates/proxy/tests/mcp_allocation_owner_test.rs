//! Process-boundary acceptance for the standalone MCP allocation owner.
//!
//! The public router builder retains the daemon's private owner socket without
//! binding HTTP. One real `mw-proxy mcp` process then serves two calls through
//! an inert Python child while the daemon-owned allocation is edited in place.

#![cfg(unix)]

use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use chrono::Utc;
use mw_core::{
    allocations::{
        AllocationDraft, AllocationKind, AllocationMutation, AllocationObservationStatus,
        AllocationStore, AllocationVerdict,
    },
    config::{McpServerConfig, ModelWardenConfig},
    sensitive_file::write_sensitive_file_sync,
};
use mw_proxy::{
    allocations_runtime::sidecar_path, server::build_router_with_config_path_and_kill_switch,
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdout, Command},
    sync::RwLock,
};

const WAIT: Duration = Duration::from_secs(20);
const SERVER: &str = "owner-process";
const TOOL: &str = "shell";
const COMMAND: &str = "echo owner-process-allocation";
const CHILD_RESULT: &str = "inert owner process child acknowledged";

fn draft(verdict: AllocationVerdict) -> AllocationDraft {
    AllocationDraft {
        tool_name: format!("{SERVER}:{TOOL}"),
        kind: AllocationKind::Exact,
        pattern: COMMAND.into(),
        verdict,
        confidence: 99,
        risk_tier: 1,
        pinned: true,
        route_scope: None,
    }
}

fn params() -> Value {
    json!({"name":TOOL,"arguments":{"command":COMMAND}})
}

fn write_fixture(path: &Path, value: &[u8]) {
    write_sensitive_file_sync(path, value).unwrap();
    assert_eq!(
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

struct Gateway {
    child: Child,
    stdout: BufReader<ChildStdout>,
}

impl Gateway {
    fn spawn(config_path: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_mw-proxy"))
            .arg("mcp")
            .arg("--config")
            .arg(config_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self { child, stdout }
    }

    async fn request(&mut self, id: i64) -> Value {
        let request = json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":params()});
        let input = format!("{request}\n");
        let stdin = self.child.stdin.as_mut().unwrap();
        stdin.write_all(input.as_bytes()).await.unwrap();
        stdin.flush().await.unwrap();
        tokio::time::timeout(WAIT, async {
            loop {
                let mut line = String::new();
                assert_ne!(
                    self.stdout.read_line(&mut line).await.unwrap(),
                    0,
                    "gateway stdout closed before its JSON-RPC reply"
                );
                let response: Value = serde_json::from_str(&line)
                    .expect("gateway stdout must contain only JSON-RPC frames");
                if response.get("id") == Some(&json!(id)) {
                    return response;
                }
            }
        })
        .await
        .expect("bounded gateway response")
    }

    async fn finish(mut self) -> String {
        self.child.stdin.take();
        let status = match tokio::time::timeout(WAIT, self.child.wait()).await {
            Ok(result) => result.unwrap(),
            Err(_) => {
                self.child.kill().await.unwrap();
                self.child.wait().await.unwrap()
            }
        };
        let mut stderr = String::new();
        self.child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .await
            .unwrap();
        assert!(status.success(), "gateway failed: {status}: {stderr}");
        stderr
    }
}

fn received(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).expect("inert child receipt is JSON"))
        .collect()
}

#[tokio::test]
async fn real_cli_uses_daemon_owner_for_saved_deny_and_live_allow_edit() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let config_path = directory.path().join("config.json");
    let sidecar = sidecar_path(&config_path);
    let script = directory.path().join("inert_mcp_child.py");
    let receipt = directory.path().join("child-receipt.jsonl");
    write_fixture(
        &script,
        br#"import json,os,sys
for line in sys.stdin:
    fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as receipt:
        receipt.write(line)
        receipt.flush()
    request = json.loads(line)
    if request.get("method") == "tools/list":
        result = {"tools":[{"name":"shell","inputSchema":{"type":"object","properties":{"command":{"type":"string"}}}}]}
    else:
        result = {"isError":False,"content":[{"type":"text","text":"inert owner process child acknowledged"}]}
    print(json.dumps({"jsonrpc":"2.0","id":request["id"],"result":result}), flush=True)
"#,
    );

    let server = McpServerConfig {
        name: SERVER.into(),
        command: vec![
            "python3".into(),
            "-u".into(),
            script.display().to_string(),
            receipt.display().to_string(),
        ],
        ..Default::default()
    };
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.heuristics_only = true;
    config.judge.provider_chain.clear();
    config.allocations.enabled = true;
    config.audit.log_allowed = true;
    config.audit.log_dir = directory.path().join("audit").display().to_string();
    config.logging.folder = directory.path().join("logs").display().to_string();
    config.kill_switch.enabled = false;
    config.mcp_gateway.enabled = true;
    config.mcp_gateway.on_error = "allow".into();
    config.mcp_gateway.request_timeout_secs = 10;
    config.mcp_gateway.servers = vec![server];
    write_fixture(&config_path, &serde_json::to_vec_pretty(&config).unwrap());
    let saved_config_bytes = std::fs::read(&config_path).unwrap();

    let saved = AllocationStore::new(config.allocations.clone()).unwrap();
    let deny = saved
        .apply(
            saved.snapshot().version,
            AllocationMutation::AddManual(draft(AllocationVerdict::Deny)),
            Utc::now(),
        )
        .unwrap();
    let allocation_id = deny.ids[0].clone();
    write_fixture(
        &sidecar,
        &serde_json::to_vec_pretty(&saved.snapshot().document).unwrap(),
    );
    let saved_deny_bytes = std::fs::read(&sidecar).unwrap();

    let built = build_router_with_config_path_and_kill_switch(
        Arc::new(RwLock::new(config.clone())),
        config_path.clone(),
    );
    let prepared = built
        .allocations_runtime
        .prepare_config(config.allocations.clone(), Utc::now())
        .await
        .unwrap();
    built.allocations_runtime.commit_config(prepared).unwrap();
    let loaded = built.allocations_runtime.snapshot().await;
    assert!(loaded.ready && loaded.snapshot.enabled);
    assert_eq!(loaded.snapshot.document.entries.len(), 1);
    assert_eq!(loaded.snapshot.document.entries[0].id, allocation_id);
    assert_eq!(
        loaded.snapshot.document.entries[0].verdict,
        AllocationVerdict::Deny
    );

    // Retaining this public Router is what retains the daemon's private owner
    // receiver; no HTTP listener is bound for this test.
    let _router = built.router.clone();
    let mut gateway = Gateway::spawn(&config_path);
    let denied = gateway.request(1).await;
    assert_eq!(denied["result"]["isError"], true);
    let denied_rows = received(&receipt);
    assert!(
        denied_rows.iter().all(|row| row["method"] != "tools/call"),
        "Deny reached the child: {denied_rows:?}"
    );
    assert_eq!(
        denied_rows
            .iter()
            .filter(|row| row["method"] == "tools/list")
            .count(),
        1,
        "only the single proactive tools/list scan may contact the child before owner evaluation"
    );
    assert_eq!(denied_rows.len(), 1);

    let denied_state = built.allocations_runtime.snapshot().await;
    let denied_entry = &denied_state.snapshot.document.entries[0];
    assert_eq!(
        (denied_entry.counts.seen, denied_entry.counts.denied),
        (1, 1)
    );
    let edited = built
        .allocations_runtime
        .mutate(
            denied_state.snapshot.version,
            AllocationMutation::Edit {
                id: allocation_id.clone(),
                draft: draft(AllocationVerdict::Allow),
            },
            Utc::now(),
        )
        .await
        .unwrap();
    assert!(edited.changed);

    let allowed = gateway.request(2).await;
    assert_eq!(allowed["result"]["isError"], false);
    assert_eq!(allowed["result"]["content"][0]["text"], CHILD_RESULT);
    let rows = received(&receipt);
    let list_rows: Vec<&Value> = rows
        .iter()
        .filter(|row| row["method"] == "tools/list")
        .collect();
    let call_rows: Vec<&Value> = rows
        .iter()
        .filter(|row| row["method"] == "tools/call")
        .collect();
    assert_eq!(list_rows.len(), 1);
    assert_eq!(
        call_rows.len(),
        1,
        "exactly the allowed call reaches the child"
    );
    assert_eq!(rows.len(), 2);
    let receipt_bytes = std::fs::read(&receipt).unwrap();
    assert_eq!(
        receipt_bytes.iter().filter(|byte| **byte == b'\n').count(),
        2,
        "receipt holds the cached tools/list scan and one allowed tools/call JSON frame"
    );
    assert!(receipt_bytes.ends_with(b"\n"));
    assert_eq!(
        std::fs::symlink_metadata(&receipt)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(call_rows[0]["method"], "tools/call");
    assert_eq!(call_rows[0]["params"], params());

    let stderr = gateway.finish().await;
    assert!(
        !stderr.contains(COMMAND),
        "diagnostics exposed tool arguments"
    );
    assert_eq!(
        std::fs::read(&sidecar).unwrap(),
        saved_deny_bytes,
        "the standalone CLI must not run a second allocation sidecar writer"
    );
    assert_eq!(std::fs::read(&config_path).unwrap(), saved_config_bytes);

    let audits = built.audit_store.events();
    assert_eq!(audits.len(), 2);
    assert!(audits[0].final_action.starts_with("Deny (allocation:"));
    assert_eq!(audits[1].final_action, "Allow");
    for event in &audits {
        assert_eq!(event.tool_name, format!("{SERVER}:{TOOL}"));
        assert_eq!(event.provider, format!("mcp:{SERVER}"));
        assert_eq!(event.allocation_id.as_deref(), Some(allocation_id.as_str()));
        assert_eq!(event.decision_source, "allocation");
        assert_eq!(
            event.allocation_observation_status,
            Some(AllocationObservationStatus::Applied)
        );
    }
    let allowed_state = built.allocations_runtime.snapshot().await;
    let allowed_entry = &allowed_state.snapshot.document.entries[0];
    assert_eq!(allowed_entry.verdict, AllocationVerdict::Allow);
    assert_eq!(
        (allowed_entry.counts.seen, allowed_entry.counts.allowed),
        (1, 1)
    );
    assert!(built.error_store.lock().unwrap().is_empty());

    // Only the daemon-owned runtime publishes the edited grant and usage.
    let writer = built.allocations_runtime.start_persistence_writer();
    built.allocations_runtime.stop_and_flush().await.unwrap();
    writer.await.unwrap();
    let durable: mw_core::allocations::AllocationDocument =
        serde_json::from_slice(&std::fs::read(&sidecar).unwrap()).unwrap();
    assert_eq!(durable.entries.len(), 1);
    assert_eq!(durable.entries[0].id, allocation_id);
    assert_eq!(durable.entries[0].verdict, AllocationVerdict::Allow);
    assert_eq!(
        (
            durable.entries[0].counts.seen,
            durable.entries[0].counts.allowed
        ),
        (1, 1)
    );

    let mut allocations_artifacts = std::fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().contains("allocations"))
        })
        .collect::<Vec<PathBuf>>();
    allocations_artifacts.sort();
    assert_eq!(allocations_artifacts, vec![sidecar]);
}
