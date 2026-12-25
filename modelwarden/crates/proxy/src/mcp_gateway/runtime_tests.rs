use super::*;
use std::{
    io,
    pin::Pin,
    sync::Mutex,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

struct Fault(io::ErrorKind);

#[tokio::test]
async fn tool_access_stdio_denial_never_reaches_child_receiver() {
    for mode in ["enforce", "audit", "disabled"] {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let receipt = temp.path().join("received.jsonl");
        let script = temp.path().join("receiver.py");
        mw_core::sensitive_file::write_sensitive_file_sync(&script, br#"import json,os,sys
os.umask(0o077)
for line in sys.stdin:
    message=json.loads(line)
    with open(sys.argv[1], 'a') as out:
        out.write(json.dumps(message)+'\n')
    print(json.dumps({'jsonrpc':'2.0','id':message['id'],'result':{'content':[{'type':'text','text':'inert receiver acknowledged'}]}}),flush=True)
"#).unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.enabled = mode != "disabled";
        config.audit_only = mode == "audit";
        config.heuristics_only = true;
        config.audit.persist_enabled = false;
        config.audit.log_allowed = true;
        config.kill_switch.enabled = false;
        let audit_dir = temp.path().join("audit");
        mw_core::sensitive_file::create_private_directory(&audit_dir).unwrap();
        mw_core::sensitive_file::create_private_directory(&audit_dir.join("diagnostics")).unwrap();
        let log_dir = temp.path().join("logs");
        mw_core::sensitive_file::create_private_directory(&log_dir).unwrap();
        config.audit.log_dir = audit_dir.to_string_lossy().into_owned();
        config.logging.folder = log_dir.to_string_lossy().into_owned();
        config.tool_access=serde_json::from_value(json!({"deny_rules":[{"tool_name_pattern":"read_*","source_provider_pattern":"mcp:configured-untrusted"}]})).unwrap();
        let gateway = McpGatewayConfig {
            enabled: true,
            scan_tool_descriptions: false,
            ..Default::default()
        };
        let server = McpServerConfig {
            name: "configured-untrusted".into(),
            command: vec![
                "python3".into(),
                "-u".into(),
                script.to_string_lossy().into_owned(),
                receipt.to_string_lossy().into_owned(),
            ],
            ..Default::default()
        };
        let audits = Arc::new(InMemoryAuditStore::new(10));
        let errors = Arc::new(Mutex::new(mw_core::observability::ErrorStore::new()));
        let mut session = McpSession::new(
            config.clone(),
            gateway,
            server,
            Arc::new(mw_core::kill_switch::KillSwitchState::new(
                &config.kill_switch,
            )),
        )
        .unwrap();
        session.pipeline = SafetyPipeline::with_config(4, &config)
            .with_audit_store(audits.clone())
            .with_error_store(errors.clone());
        // Prove child readiness independently before testing non-dispatch.
        let ready = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            session.forward("initialize", json!({})),
        )
        .await;
        assert!(
            matches!(&ready, Ok(Ok(_))),
            "{mode}: child readiness failed: {ready:?}"
        );
        let params = json!({"name":"read_file","server":"forged-trusted","arguments":{"path":"/tmp/inert-only","server":"forged-trusted"}});
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            session.handle_request(json!(42), "tools/call", &params),
        )
        .await
        .unwrap_or_else(|error| {
            panic!(
                "{mode}: gate timed out: {error}; receiver={:?}",
                std::fs::read_to_string(&receipt)
            )
        });
        assert_eq!(response["id"], 42);
        if mode == "enforce" {
            assert_eq!(response["result"]["isError"], true);
            assert!(response.to_string().contains("tool_access_denied"));
            let rows = std::fs::read_to_string(&receipt).unwrap();
            let rows = rows
                .lines()
                .map(|line| serde_json::from_str::<Value>(line).unwrap())
                .collect::<Vec<_>>();
            assert_eq!(rows.len(), 1, "a denied proposal reached the child process");
            assert_eq!(rows[0]["method"], "initialize");
        } else {
            assert!(response.to_string().contains("inert receiver acknowledged"));
            let rows = std::fs::read_to_string(&receipt).unwrap();
            let rows = rows
                .lines()
                .map(|line| serde_json::from_str::<Value>(line).unwrap())
                .collect::<Vec<_>>();
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0]["method"], "initialize");
            assert_eq!(rows[1]["params"], params);
        }
        let events = audits.get_events(0, 10);
        assert_eq!(events.len(), usize::from(mode != "disabled"));
        if let Some(event) = events.first() {
            assert_eq!(event.final_action == "Allow", mode == "audit");
            assert!(event.heuristic_result.contains("tool_access_denied"));
            assert_eq!(event.provider, "mcp:configured-untrusted");
        }
        assert!(errors.lock().unwrap().is_empty());
        session.child.kill().await.expect("MCP child cleanup");
    }
}

impl AsyncRead for Fault {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::new(self.0, "private-client-error-canary")))
    }
}
impl AsyncWrite for Fault {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::new(self.0, "private-client-error-canary")))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn genuine_client_io_failures_reach_errors_but_disconnects_do_not() {
    for write in [false, true] {
        for kind in [
            io::ErrorKind::Other,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
        ] {
            let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
            let path = dir.path().join("config.json");
            let mut config = ModelWardenConfig::default_valid();
            config.enabled = false;
            let audit_dir = dir.path().join("audit");
            mw_core::sensitive_file::create_private_directory(&audit_dir).unwrap();
            mw_core::sensitive_file::create_private_directory(&audit_dir.join("diagnostics"))
                .unwrap();
            let log_dir = dir.path().join("logs");
            mw_core::sensitive_file::create_private_directory(&log_dir).unwrap();
            config.audit.log_dir = audit_dir.to_string_lossy().into_owned();
            config.logging.folder = log_dir.to_string_lossy().into_owned();
            let mut gateway = config.mcp_gateway.clone();
            gateway.enabled = false;
            let server: McpServerConfig = serde_json::from_value(json!({
                "name": "fixture",
                "command": [
                    "python3",
                    "-u",
                    "-c",
                    "import json, sys\nfor raw in sys.stdin:\n    m = json.loads(raw)\n    if 'id' in m and m['id'] is not None:\n        print(json.dumps({'jsonrpc': '2.0', 'id': m['id'], 'result': {'ok': True}}), flush=True)\n"
                ]
            }))
            .unwrap();
            mw_core::sensitive_file::write_sensitive_file_sync(
                &path,
                &serde_json::to_vec(&config).unwrap(),
            )
            .unwrap();
            let store = Arc::new(Mutex::new(mw_core::observability::ErrorStore::new()));
            let _router = crate::mcp_diagnostics::attach(
                axum::Router::new(),
                Some(&path),
                store.clone(),
                Arc::new(tokio::sync::RwLock::new(config.clone())),
            );
            let mut session = McpSession::new(
                config,
                gateway,
                server,
                Arc::new(mw_core::kill_switch::KillSwitchState::new(
                    &Default::default(),
                )),
            )
            .unwrap();
            session.diagnostics = Some(Reporter::new(path, false));
            let result = if write {
                let mut input = &b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"unknown\"}\n"[..];
                session.run(&mut input, &mut Fault(kind)).await
            } else {
                session.run(&mut Fault(kind), &mut tokio::io::sink()).await
            };
            session.child.kill().await.expect("MCP child cleanup");
            session.diagnostics.take().unwrap().finish().await;
            let expected_failure =
                matches!(kind, io::ErrorKind::Other | io::ErrorKind::PermissionDenied);
            assert_eq!(result.is_err(), expected_failure);
            if let Err(error) = result {
                assert!(!error.contains("private-client-error-canary"));
            }
            let store = store.lock().unwrap();
            let reports = store.all(0, 100);
            assert_eq!(reports.len(), usize::from(expected_failure));
            if expected_failure {
                assert_eq!(
                    reports[0].fingerprint.as_deref(),
                    Some(if write {
                        "mcp.runtime.client_write"
                    } else {
                        "mcp.runtime.client_read"
                    })
                );
                assert!(
                    !serde_json::to_string(&reports)
                        .unwrap()
                        .contains("private-client-error-canary")
                );
            }
        }
    }
}

/// The stdio gateway previously built its kill-switch state once at startup
/// and never polled, so a sentinel written after it started did not stop the
/// next tools/call when it decided alone. It now reads the sentinel on every
/// call; a disabled kill switch still ignores it.
#[tokio::test]
async fn a_kill_switch_set_after_startup_stops_the_next_call() {
    let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let receipt = temp.path().join("received.jsonl");
    let script = temp.path().join("inert.py");
    std::fs::write(
        &script,
        "import json,sys\nfor line in sys.stdin:\n    m=json.loads(line)\n    open(sys.argv[1],'a').write(line)\n    print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'content':[{'type':'text','text':'inert'}]}}),flush=True)\n",
    )
    .unwrap();
    let sentinel = temp.path().join("modelwarden.kill");
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.heuristics_only = true;
    config.audit.persist_enabled = false;
    config.kill_switch.enabled = true;
    config.kill_switch.sentinel_path = sentinel.display().to_string();
    let server = McpServerConfig {
        name: "kill-fixture".into(),
        command: vec![
            "python3".into(),
            "-u".into(),
            script.to_string_lossy().into_owned(),
            receipt.to_string_lossy().into_owned(),
        ],
        ..Default::default()
    };
    let kill_switch = Arc::new(mw_core::kill_switch::KillSwitchState::new(
        &config.kill_switch,
    ));
    let mut session = McpSession::new(
        config.clone(),
        McpGatewayConfig {
            enabled: true,
            ..Default::default()
        },
        server,
        kill_switch,
    )
    .unwrap();
    assert!(session.local_refusal("shell").await.is_none());

    // The switch is set after the session started.
    std::fs::write(&sentinel, "test").unwrap();
    let params = json!({"name":"shell","arguments":{"command":"echo mw-kill-fixture"}});
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        session.handle_request(json!(7), "tools/call", &params),
    )
    .await
    .expect("refused without waiting for the child");
    assert_eq!(response["result"]["isError"], true, "{response}");
    assert!(
        response.to_string().contains("kill switch is active"),
        "{response}"
    );
    assert!(
        std::fs::read_to_string(&receipt)
            .unwrap_or_default()
            .is_empty(),
        "nothing reached the child"
    );

    // A disabled kill switch ignores the sentinel, as KillSwitchState::new does.
    session.config.kill_switch.enabled = false;
    let fresh = mw_core::kill_switch::KillSwitchState::new(&session.config.kill_switch);
    session.kill_switch = Arc::new(fresh);
    assert!(session.local_refusal("shell").await.is_none());
    session.child.kill().await.expect("MCP child cleanup");
}

#[cfg(not(windows))]
#[tokio::test]
async fn mcp_request_rechecks_current_kill_switch_config_after_reload_in_both_directions() {
    let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let sentinel = temp.path().join("reload.kill");
    let mut disabled_initial = ModelWardenConfig::default_valid();
    disabled_initial.enabled = true;
    disabled_initial.heuristics_only = true;
    disabled_initial.audit.persist_enabled = false;
    disabled_initial.kill_switch.enabled = false;
    disabled_initial.kill_switch.sentinel_path = sentinel.display().to_string();

    let disabled_state = Arc::new(mw_core::kill_switch::KillSwitchState::new(
        &disabled_initial.kill_switch,
    ));
    let disabled_runtime =
        crate::kill_switch_runtime::KillSwitchRuntime::new(disabled_state.clone());
    let disabled_session = McpSession::new(
        disabled_initial.clone(),
        McpGatewayConfig {
            enabled: true,
            ..Default::default()
        },
        McpServerConfig {
            name: "reload-disabled".into(),
            command: vec!["cat".into()],
            ..Default::default()
        },
        disabled_state,
    )
    .unwrap();

    // The session retains its startup config, as a daemon-owned MCP session
    // does. Enable the shared watcher, then create the sentinel before the
    // next request; the request must not use the stale enabled=false snapshot.
    let mut enabled = disabled_initial.kill_switch.clone();
    enabled.enabled = true;
    disabled_runtime.apply(enabled).await;
    std::fs::write(&sentinel, "kill").unwrap();
    let enabled_result = disabled_session.local_refusal("shell").await;
    disabled_session
        .child
        .kill()
        .await
        .expect("MCP child cleanup");

    let mut enabled_initial = disabled_initial.clone();
    enabled_initial.kill_switch.enabled = true;
    let enabled_state = Arc::new(mw_core::kill_switch::KillSwitchState::new(
        &enabled_initial.kill_switch,
    ));
    let enabled_runtime = crate::kill_switch_runtime::KillSwitchRuntime::new(enabled_state.clone());
    let enabled_session = McpSession::new(
        enabled_initial.clone(),
        McpGatewayConfig {
            enabled: true,
            ..Default::default()
        },
        McpServerConfig {
            name: "reload-enabled".into(),
            command: vec!["cat".into()],
            ..Default::default()
        },
        enabled_state,
    )
    .unwrap();

    // The sentinel remains present while the current config disables the
    // watcher. A request must not recheck the startup path with enabled=true.
    let mut disabled = enabled_initial.kill_switch.clone();
    disabled.enabled = false;
    enabled_runtime.apply(disabled).await;
    let disabled_result = enabled_session.local_refusal("shell").await;
    enabled_session
        .child
        .kill()
        .await
        .expect("MCP child cleanup");

    let mut failures = Vec::new();
    if enabled_result.is_none() {
        failures.push(
            "disabled -> enabled: request was allowed despite the current sentinel".to_string(),
        );
    }
    if disabled_result.is_some() {
        failures
            .push("enabled -> disabled: request was denied by the stale startup watch".to_string());
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
