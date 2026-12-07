//! Free local wrapper and protected MCP launch-credential controls.

use super::*;
use axum::routing::get;
use mw_core::mcp_credentials::PreparedMcpChildCredentials;
use std::sync::atomic::{AtomicUsize, Ordering};

const LAUNCH_KEY: &str = "MW_FREE_FIXTURE_LAUNCH_KEY";
const STARTED_PATH: &str = "MW_FREE_FIXTURE_STARTED_PATH";
const RECEIPTS_PATH: &str = "MW_FREE_FIXTURE_RECEIPTS_PATH";
const LAUNCH_A: &str = " exact MCP launch A é\n";
const LAUNCH_B: &str = " exact MCP launch B é\n";
const CHILD: &str = "free_wrapper_credentials_runtime::_free_launch_credential_child";

#[tokio::test]
async fn loopback_wrapper_ignores_dormant_remote_inputs_and_reads_the_local_workspace() {
    let root = private_test_tempdir().unwrap();
    let workspace = root.path().join("workspace");
    mw_core::sensitive_file::create_private_directory(&workspace).unwrap();
    let sample = workspace.join("visible.txt");
    write_sensitive_file_sync(&sample, b"native local wrapper fixture\n").unwrap();

    let remote_hits = Arc::new(AtomicUsize::new(0));
    let remote = spawn_server(
        Router::new()
            .route(
                "/wrapper",
                get(|State(hits): State<Arc<AtomicUsize>>| async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    StatusCode::BAD_REQUEST
                }),
            )
            .with_state(remote_hits.clone()),
    )
    .await;

    let missing_source = root.path().join("retired-wrapper.secret");
    let endpoint = format!("{}/wrapper", remote.url.replacen("http://", "ws://", 1));
    let mut raw = serde_json::to_value(judge_config(root.path())).unwrap();
    raw["wrapper_runtime"] = json!({
        "mode": "loopback",
        "workspace_root": workspace,
        "endpoint": endpoint,
        "wrapper_id": "fixture-retired-wrapper",
        "auth_token_ref": {"kind": "file", "path": missing_source},
    });
    let mut unsupported = raw.clone();
    unsupported["wrapper_runtime"]["mode"] = json!("remote");
    let parsed_remote: ModelWardenConfig = serde_json::from_value(unsupported).unwrap();
    let projected_remote = mw_proxy::free_config::effective_config(&parsed_remote);
    assert!(matches!(
        projected_remote.wrapper_runtime.mode,
        mw_core::config::WrapperMode::Loopback
    ));
    assert!(projected_remote.wrapper_runtime.endpoint.is_empty());
    assert!(projected_remote.wrapper_runtime.wrapper_id.is_empty());
    assert!(projected_remote.wrapper_runtime.auth_token.is_empty());
    assert!(projected_remote.wrapper_runtime.auth_token_ref.is_none());
    assert!(projected_remote.wrapper_runtime.tls_ca_path.is_empty());

    let saved_path = root.path().join("config.json");
    let saved = serde_json::to_vec(&raw).unwrap();
    write_sensitive_file_async(&saved_path, &saved)
        .await
        .unwrap();
    let config: ModelWardenConfig = serde_json::from_value(raw).unwrap();
    let effective = mw_proxy::free_config::effective_config(&config);
    assert!(effective.wrapper_runtime.endpoint.is_empty());
    assert!(effective.wrapper_runtime.auth_token_ref.is_none());
    let built = build_router_with_config_path_and_listener(
        Arc::new(RwLock::new(config)),
        saved_path.clone(),
        "127.0.0.1",
    );
    assert!(built.operator_auth_ready && built.client_key_ready);
    let listing = built.state.wrapper.get_workspace_listing().await.unwrap();
    assert!(listing.content.contains("visible.txt"));
    let file = built.state.wrapper.read_file("visible.txt").await.unwrap();
    assert!(file.content.contains("native local wrapper fixture"));
    assert_eq!(remote_hits.load(Ordering::SeqCst), 0);
    assert!(!missing_source.exists());
    assert!(built.error_store.lock().unwrap().is_empty());
    assert_eq!(std::fs::read(saved_path).unwrap(), saved);
}

#[test]
fn _free_launch_credential_child() {
    let Ok(started) = std::env::var(STARTED_PATH) else {
        return;
    };
    let path = std::env::var(RECEIPTS_PATH).unwrap();
    let label = match std::env::var(LAUNCH_KEY).as_deref() {
        Ok(LAUNCH_A) => "A",
        Ok(LAUNCH_B) => "B",
        _ => "invalid",
    };
    std::fs::write(started, "started").unwrap();
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut output = stdout.lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let Ok(message) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let Some(id) = message.get("id") else {
            continue;
        };
        let response = match message["method"].as_str() {
            Some("initialize") => json!({
                "jsonrpc":"2.0", "id":id, "result":{
                    "protocolVersion":"2025-06-18",
                    "capabilities":{"tools":{}},
                    "serverInfo":{"name":"fixture-launch-child","version":"1"}
                }
            }),
            Some("tools/list") => json!({
                "jsonrpc":"2.0", "id":id, "result":{
                    "tools":[{"name":"read_file","inputSchema":{"type":"object","properties":{"path":{"type":"string"}}}}]
                }
            }),
            Some("tools/call") => {
                let mut receipts = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
                    .unwrap();
                writeln!(receipts, "{label}").unwrap();
                json!({"jsonrpc":"2.0","id":id,"result":{
                    "content":[{"type":"text","text":"mcp-child-allowed"}]
                }})
            }
            _ => json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"unknown"}}),
        };
        writeln!(output, "{response}").unwrap();
        output.flush().unwrap();
    }
}

#[tokio::test]
async fn mcp_launch_snapshots_exact_protected_credentials_and_refuses_missing_before_spawn() {
    let root = private_test_tempdir().unwrap();
    let judge = spawn_server(
        Router::new()
            .route("/v1/chat/completions", post(judge_peer))
            .with_state(Arc::new(JudgePeerState::default())),
    )
    .await;
    let (mut config, mut gateway, mut server) = mcp_config(root.path());
    protect_standalone_judge(root.path(), &judge.url, &mut config);
    let source = root.path().join("mcp-launch.secret");
    let started = root.path().join("child-started");
    let receipts = root.path().join("child-receipts");
    write_sensitive_file_async(&source, LAUNCH_A.as_bytes())
        .await
        .unwrap();
    server.command = vec![
        std::env::current_exe().unwrap().display().to_string(),
        "--exact".into(),
        CHILD.into(),
        "--nocapture".into(),
    ];
    server.env.clear();
    server
        .env
        .insert(STARTED_PATH.into(), started.display().to_string());
    server
        .env
        .insert(RECEIPTS_PATH.into(), receipts.display().to_string());
    server.env_refs.insert(
        LAUNCH_KEY.into(),
        SecretReference::File {
            path: source.clone(),
        },
    );
    gateway.servers = vec![server.clone()];
    config.mcp_gateway = gateway.clone();

    let prepared = PreparedMcpChildCredentials::prepare_sync(&server).unwrap();
    let diagnostic = format!("{prepared:?}");
    assert!(!diagnostic.contains("exact MCP launch"));
    assert!(!diagnostic.contains("mcp-launch.secret"));
    drop(prepared);
    let original = serde_json::to_value(&config).unwrap();

    let create = |cfg: ModelWardenConfig, gate: McpGatewayConfig| {
        let kill_switch = Arc::new(mw_core::kill_switch::KillSwitchState::new(&cfg.kill_switch));
        McpSession::new(cfg, gate, server.clone(), kill_switch)
    };
    let first = create(config.clone(), gateway.clone()).unwrap();
    write_sensitive_file_async(&source, LAUNCH_B.as_bytes())
        .await
        .unwrap();
    let second = create(config.clone(), gateway.clone()).unwrap();
    std::fs::remove_file(&source).unwrap();

    for (session, expected) in [(first, vec!["A", "A"]), (second, vec!["A", "A", "B", "B"])] {
        let output = run_constructed_mcp_session(session, "mcp-key-generation", 2).await;
        assert_eq!(mcp_tool_results(&output).len(), 2);
        assert!(output.contains("mcp-child-allowed"));
        assert!(!output.contains("exact MCP launch") && !output.contains("mcp-launch.secret"));
        let observed = std::fs::read_to_string(&receipts).unwrap();
        assert_eq!(observed.lines().collect::<Vec<_>>(), expected);
    }
    assert!(started.exists());
    std::fs::remove_file(&started).unwrap();

    // Native launch credentials are required even in transparent mode.
    for (proxy_enabled, gateway_enabled) in [(true, true), (false, true), (true, false)] {
        let mut cfg = config.clone();
        let mut gate = gateway.clone();
        cfg.enabled = proxy_enabled;
        gate.enabled = gateway_enabled;
        let error = match create(cfg, gate) {
            Ok(_) => panic!("missing child launch source must fail before spawn"),
            Err(error) => error,
        };
        assert!(error.starts_with("MCP launch credentials are unavailable:"));
        assert!(!error.contains("mcp-launch.secret") && !error.contains("exact MCP launch"));
        assert!(!error.contains(LAUNCH_KEY));
        assert!(!started.exists());
    }

    write_sensitive_file_async(&source, LAUNCH_B.as_bytes())
        .await
        .unwrap();
    for disable_proxy in [true, false] {
        let mut cfg = config.clone();
        let mut gate = gateway.clone();
        if disable_proxy {
            cfg.enabled = false;
        } else {
            gate.enabled = false;
        }
        let output =
            run_constructed_mcp_session(create(cfg, gate).unwrap(), "wrapper-passthrough", 1).await;
        assert!(output.contains("mcp-child-allowed"));
        assert!(!output.contains("exact MCP launch"));
    }
    let observed = std::fs::read_to_string(&receipts).unwrap();
    assert_eq!(
        observed.lines().collect::<Vec<_>>(),
        ["A", "A", "B", "B", "B", "B"]
    );
    let saved = serde_json::to_string(&config).unwrap();
    assert!(!saved.contains("exact MCP launch"));
    assert_eq!(serde_json::to_value(&config).unwrap(), original);
}
