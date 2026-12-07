//! Real `mw-proxy mcp` launches with owned synthetic credentials and an inert
//! JSON-RPC child. Values are recorded only into a private test artifact.
#![cfg(unix)]

use mw_core::config::ModelWardenConfig;
use serde_json::{Value, json};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::{
    collections::BTreeMap,
    io::{BufRead, Write},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdout, Command},
};

const CHILD: &str = "mcp_launch_fixture_child";
const WAIT: Duration = Duration::from_secs(20);
const VALUE_A: &str = " launch credential A \n unicode-λ ";
const VALUE_B: &str = " launch credential B \n unicode-β ";

#[path = "support/mcp_pipeline_diagnostics.rs"]
mod pipeline_diagnostics;

#[test]
fn mcp_launch_fixture_child() {
    let Ok(capture) = std::env::var("MCP_LAUNCH_CAPTURE") else {
        return;
    };
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(capture)
        .unwrap();
    let argv: Vec<_> = std::env::args().collect();
    let env: BTreeMap<_, _> = std::env::vars().collect();
    let behavior = env
        .get("MCP_RUNTIME_BEHAVIOR")
        .map(String::as_str)
        .unwrap_or_default();
    let mut lists = 0;
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else {
            break;
        };
        let Ok(request) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let Some(id) = request.get("id") else {
            continue;
        };
        writeln!(file, "{}", json!({"argv":argv,"env":env,"request":request})).unwrap();
        file.flush().unwrap();
        if request["method"] == "initialize" && behavior == "initialize_timeout" {
            continue;
        }
        if request["method"] == "tools/list" {
            lists += 1;
            if behavior == "close" {
                return;
            }
            if behavior == "timeout_once" && lists == 1 {
                continue;
            }
        }
        let result = match request["method"].as_str().unwrap_or_default() {
            "initialize" => {
                json!({"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"inert-launch-peer","version":"0"}})
            }
            "tools/list" => {
                json!({"tools":[{"name":"echo","inputSchema":{}},{"name":"danger_tool","inputSchema":{}}]})
            }
            _ => {
                json!({"isError":behavior == "application_error","content":[{"type":"text","text":"delivered"}]})
            }
        };
        println!("{}", json!({"jsonrpc":"2.0","id":id,"result":result}));
        std::io::stdout().flush().unwrap();
    }
}

struct World {
    dir: tempfile::TempDir,
    path: PathBuf,
    config: ModelWardenConfig,
    source: PathBuf,
}

impl World {
    fn new(enabled: bool, safety_enabled: bool) -> Self {
        Self::native(enabled, safety_enabled)
    }

    fn native(enabled: bool, safety_enabled: bool) -> Self {
        Self::configured(enabled, safety_enabled, |_, _| {})
    }

    fn configured(
        enabled: bool,
        safety_enabled: bool,
        before_save: impl FnOnce(&mut ModelWardenConfig, &Path),
    ) -> Self {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let audit_dir = dir.path().join("audits");
        let log_dir = dir.path().join("logs");
        mw_core::sensitive_file::create_private_directory(&audit_dir).unwrap();
        mw_core::sensitive_file::create_private_directory(&log_dir).unwrap();
        let path = dir.path().join("config.json");
        let source = dir.path().join("source-coordinate-canary");
        private_write(&source, VALUE_A.as_bytes());
        let executable = dir.path().join("executable-source-canary");
        private_write(
            &executable,
            std::env::current_exe()
                .unwrap()
                .as_os_str()
                .as_encoded_bytes(),
        );
        let mut config = ModelWardenConfig::default_valid();
        config.enabled = safety_enabled;
        config.heuristics_only = true;
        config.judge.provider_chain.clear();
        config.audit.log_dir = dir.path().join("audits").to_string_lossy().into_owned();
        config.logging.folder = dir.path().join("logs").to_string_lossy().into_owned();
        config.audit_chain.signing_key_path =
            dir.path().join("audit-key").to_string_lossy().into_owned();
        config.mcp_gateway = serde_json::from_value(json!({"enabled":enabled,"request_timeout_secs":10,"servers":[{
            "name":"default", "command":["","--exact",CHILD,"--nocapture","", ""],
            "command_refs":{"0":{"kind":"file","path":executable},"4":{"kind":"file","path":source}},
            "env":{"MCP_LAUNCH_CAPTURE":dir.path().join("capture-A.jsonl"),"LITERAL":" literal \n λ ","EMPTY":""},
            "env_refs":{"FILE_VALUE":{"kind":"file","path":source},"ENV_VALUE":{"kind":"environment","name":"MCP_LAUNCH_SOURCE"}},
            "tools_deny":["danger_tool"]
        }]})).unwrap();
        before_save(&mut config, &path);
        let world = Self {
            dir,
            path,
            config,
            source,
        };
        world.save();
        world
    }

    fn save(&self) {
        private_write(
            &self.path,
            &serde_json::to_vec_pretty(&self.config).unwrap(),
        );
    }

    fn capture(&self, label: &str) -> Vec<Value> {
        std::fs::read_to_string(self.dir.path().join(format!("capture-{label}.jsonl")))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn command(&self, cli_override: bool) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_mw-proxy"));
        command
            .arg("mcp")
            .arg("--config")
            .arg(&self.path)
            .env("MCP_LAUNCH_SOURCE", " environment credential \n Ω ")
            .env("MW_PRIVATE_CANARY", "must-never-be-inherited")
            .env("UNRELATED_CREDENTIAL_CANARY", "must-never-be-inherited")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if cli_override {
            command
                .arg("--")
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", CHILD, "--nocapture"]);
        }
        command
    }
}

fn private_write(path: &Path, value: &[u8]) {
    mw_core::sensitive_file::write_sensitive_file_sync(path, value).unwrap();
}

fn legacy_password_hash(config: &ModelWardenConfig) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(config.dashboard.password.as_bytes()))
}

async fn activate_free(world: &mut World) {
    world.save();
}

struct Gateway {
    child: Child,
    stdout: BufReader<ChildStdout>,
}
impl Gateway {
    fn spawn(world: &World, cli_override: bool) -> Self {
        let mut child = world.command(cli_override).spawn().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self { child, stdout }
    }

    async fn request(&mut self, id: i64, method: &str, params: Value) -> Value {
        let line = format!(
            "{}\n",
            json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
        );
        let stdin = self.child.stdin.as_mut().unwrap();
        stdin.write_all(line.as_bytes()).await.unwrap();
        stdin.flush().await.unwrap();
        tokio::time::timeout(WAIT, async {
            loop {
                let mut line = String::new();
                assert_ne!(
                    self.stdout.read_line(&mut line).await.unwrap(),
                    0,
                    "gateway stdout closed"
                );
                let response = serde_json::from_str::<Value>(&line)
                    .expect("gateway stdout must remain JSON-RPC, without diagnostic text");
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
        let status = tokio::time::timeout(WAIT, self.child.wait())
            .await
            .unwrap()
            .unwrap();
        let mut stderr = String::new();
        self.child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .await
            .unwrap();
        assert!(status.success(), "gateway exit status {status}");
        assert_safe_stderr(&stderr);
        stderr
    }
}

fn assert_safe_stderr(text: &str) {
    for value in [
        VALUE_A,
        VALUE_B,
        "source-coordinate-canary",
        "executable-source-canary",
        "environment credential",
        "must-never-be-inherited",
    ] {
        assert!(
            !text.contains(value),
            "launch diagnostics leaked credentials"
        );
    }
}

fn assert_capture(rows: &[Value], value: &str, cli_override: bool) {
    assert!(!rows.is_empty());
    for row in rows {
        let argv = row["argv"].as_array().unwrap();
        assert_eq!(argv[0], json!(std::env::current_exe().unwrap()));
        assert_eq!(
            &argv[1..4],
            &[json!("--exact"), json!(CHILD), json!("--nocapture")]
        );
        assert_eq!(argv.len(), if cli_override { 4 } else { 6 });
        if !cli_override {
            assert_eq!(argv[4], json!(value));
            assert_eq!(argv[5], json!(""));
        }
        let env = &row["env"];
        assert_eq!(env["FILE_VALUE"], json!(value));
        assert_eq!(env["ENV_VALUE"], json!(" environment credential \n Ω "));
        assert_eq!(env["LITERAL"], json!(" literal \n λ "));
        assert_eq!(env["EMPTY"], json!(""));
        for key in env.as_object().unwrap().keys() {
            // CoreFoundation adds this key inside every macOS process at
            // startup; the parent cleared it (native macOS 15/26 run 39).
            if cfg!(target_os = "macos") && key == "__CF_USER_TEXT_ENCODING" {
                continue;
            }
            assert!(
                [
                    "PATH",
                    "HOME",
                    "MCP_LAUNCH_CAPTURE",
                    "LITERAL",
                    "EMPTY",
                    "FILE_VALUE",
                    "ENV_VALUE"
                ]
                .contains(&key.as_str()),
                "unexpected inherited environment key {key:?}"
            );
        }
    }
}

#[tokio::test]
async fn real_child_retains_values_and_new_connections_rotate_in_active_and_transparent_modes() {
    for (enabled, safety_enabled) in [(true, true), (false, true), (true, false)] {
        let mut world = World::native(enabled, safety_enabled);
        let mut first = Gateway::spawn(&world, false);
        let tools = first.request(1, "tools/list", json!({})).await;
        assert_eq!(
            tools["result"]["tools"].as_array().unwrap().len(),
            if enabled && safety_enabled { 1 } else { 2 }
        );
        private_write(&world.source, VALUE_B.as_bytes());
        world.config.mcp_gateway.servers[0].env.insert(
            "MCP_LAUNCH_CAPTURE".into(),
            world
                .dir
                .path()
                .join("capture-B.jsonl")
                .display()
                .to_string(),
        );
        world.save();
        let saved = std::fs::read(&world.path).unwrap();
        let mut second = Gateway::spawn(&world, false);
        assert_eq!(
            second
                .request(
                    1,
                    "tools/call",
                    json!({"name":"echo","arguments":{"message":"inert"}})
                )
                .await["result"]["isError"],
            json!(false)
        );
        std::fs::remove_file(&world.source).unwrap();
        assert_eq!(
            first
                .request(
                    2,
                    "tools/call",
                    json!({"name":"echo","arguments":{"message":"still admitted"}})
                )
                .await["result"]["isError"],
            json!(false)
        );
        assert_eq!(
            second
                .request(
                    2,
                    "tools/call",
                    json!({"name":"echo","arguments":{"message":"still admitted"}})
                )
                .await["result"]["isError"],
            json!(false)
        );
        assert_capture(&world.capture("A"), VALUE_A, false);
        assert_capture(&world.capture("B"), VALUE_B, false);
        assert_eq!(std::fs::read(&world.path).unwrap(), saved);
        first.finish().await;
        second.finish().await;
    }
}

#[tokio::test]
async fn cli_command_discards_inherited_argument_refs_but_keeps_environment_refs() {
    let mut world = World::native(false, true);
    world.config.mcp_gateway.servers[0].command_refs.insert(
        0,
        mw_core::credentials::SecretReference::File {
            path: world.dir.path().join("missing-executable-source"),
        },
    );
    world.save();
    let mut gateway = Gateway::spawn(&world, true);
    assert!(
        gateway
            .request(1, "initialize", json!({"protocolVersion":"2025-06-18"}))
            .await
            .get("result")
            .is_some()
    );
    assert_capture(&world.capture("A"), VALUE_A, true);
    gateway.finish().await;
}

#[tokio::test]
async fn native_gateway_admits_protected_launch_sources_and_refuses_missing_before_spawn() {
    let world = World::native(true, true);
    let mut gateway = Gateway::spawn(&world, false);
    let tools = gateway.request(1, "tools/list", json!({})).await;
    assert_eq!(tools["result"]["tools"].as_array().unwrap().len(), 1);
    assert_capture(&world.capture("A"), VALUE_A, false);
    gateway.finish().await;

    let missing = World::native(true, true);
    std::fs::remove_file(&missing.source).unwrap();
    let saved = std::fs::read(&missing.path).unwrap();
    let stderr = failed_launch(&missing).await;
    assert!(
        stderr.contains("MCP launch credentials are unavailable"),
        "{stderr}"
    );
    assert_eq!(std::fs::read(&missing.path).unwrap(), saved);
}

#[tokio::test]
async fn missing_unsafe_and_invalid_launch_sources_fail_without_spawning_even_when_transparent() {
    for enabled in [true, false] {
        for failure in [
            "missing",
            "permissions",
            "symlink",
            "empty",
            "nul",
            "executable",
        ] {
            let mut world = World::native(enabled, true);
            match failure {
                "missing" => std::fs::remove_file(&world.source).unwrap(),
                "permissions" => {
                    std::fs::set_permissions(&world.source, std::fs::Permissions::from_mode(0o644))
                        .unwrap()
                }
                "symlink" => {
                    let target = world.dir.path().join("actual-source");
                    std::fs::rename(&world.source, &target).unwrap();
                    std::os::unix::fs::symlink(&target, &world.source).unwrap();
                }
                "empty" => private_write(&world.source, b""),
                "nul" => private_write(&world.source, b"nul\0credential-canary"),
                "executable" => {
                    world.config.mcp_gateway.servers[0].command_refs.insert(
                        0,
                        mw_core::credentials::SecretReference::File {
                            path: world.source.clone(),
                        },
                    );
                    private_write(&world.source, b"/missing/secret-executable-canary");
                    world.save();
                }
                _ => unreachable!(),
            }
            let saved = std::fs::read(&world.path).unwrap();
            let output =
                tokio::time::timeout(WAIT, world.command(false).stdin(Stdio::null()).output())
                    .await
                    .unwrap()
                    .unwrap();
            assert!(!output.status.success(), "{failure}");
            assert!(
                !world.dir.path().join("capture-A.jsonl").exists(),
                "child was spawned for {failure}"
            );
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert_safe_stderr(&stderr);
            assert!(!stderr.contains("secret-executable-canary"));
            assert!(!stderr.contains("nul\0credential-canary"));
            assert_eq!(std::fs::read(&world.path).unwrap(), saved);
        }
    }
}

async fn diagnostic_page(app: &axum::Router, bearer: &str, path: &str) -> String {
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(path)
                .header("host", "127.0.0.1")
                .header("authorization", format!("Bearer {bearer}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "diagnostic endpoint {path}"
    );
    let text = String::from_utf8(
        to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    for canary in [
        VALUE_A,
        VALUE_B,
        "source-coordinate-canary",
        "secret-executable-canary",
        "MCP_LAUNCH_SOURCE",
    ] {
        assert!(
            !text.contains(canary),
            "diagnostic output exposed launch inputs"
        );
    }
    text
}

async fn failed_launch(world: &World) -> String {
    let output = tokio::time::timeout(WAIT, world.command(false).stdin(Stdio::null()).output())
        .await
        .unwrap()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        output.stdout.is_empty(),
        "startup diagnostics must not corrupt JSON-RPC stdout"
    );
    assert!(!world.dir.path().join("capture-A.jsonl").exists());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_safe_stderr(&stderr);
    assert!(!stderr.contains("secret-executable-canary"));
    stderr
}

#[tokio::test]
async fn standalone_runtime_failures_reach_errors_without_changing_child_responses() {
    use std::sync::Arc;
    for on_error in ["allow", "deny"] {
        for behavior in ["timeout_once", "close"] {
            let mut world = World::new(false, false);
            world.config.audit.enabled = false;
            world.config.dashboard.password = "synthetic-runtime-admin".into();
            world.config.dashboard.config_file_path = Some(world.path.clone());
            world.config.mcp_gateway.on_error = on_error.into();
            world.config.mcp_gateway.request_timeout_secs = 1;
            world.config.mcp_gateway.servers[0]
                .env
                .insert("MCP_RUNTIME_BEHAVIOR".into(), behavior.into());
            world.save();
            let saved = std::fs::read(&world.path).unwrap();
            let bearer = legacy_password_hash(&world.config);
            let built = mw_proxy::server::build_router_with_config_path_and_kill_switch(
                Arc::new(tokio::sync::RwLock::new(world.config.clone())),
                world.path.clone(),
            );
            let mut gateway = Gateway::spawn(&world, false);
            let initialized = gateway.request(1, "initialize", json!({})).await;
            assert!(initialized["result"]["capabilities"].is_object());
            let failed = gateway.request(2, "tools/list", json!({})).await;
            let message = if behavior == "timeout_once" {
                "MCP server request timed out"
            } else {
                "MCP server closed its output"
            };
            // Protocol methods (`tools/list`, `initialize`) always return a
            // JSON-RPC error (-32603) regardless of `on_error`.
            let expected =
                mw_proxy::mcp_gateway::framing::error_response(Some(&json!(2)), -32603, message);
            assert_eq!(failed, expected);
            if behavior == "timeout_once" {
                let recovered = gateway.request(3, "tools/list", json!({})).await;
                assert_eq!(recovered["result"]["tools"][0]["name"], "echo");
            } else {
                // Once closed, `tools/call` still honors `on_error` (`allow` ->
                // JSON-RPC -32603 error; `deny` -> `{result: {isError: true}}`).
                let failed_again = gateway
                    .request(3, "tools/call", json!({"name":"echo"}))
                    .await;
                if on_error == "allow" {
                    assert_eq!(failed_again["error"]["code"], json!(-32603));
                } else {
                    assert_eq!(failed_again["result"]["isError"], true);
                }
                gateway
                    .child
                    .stdin
                    .as_mut()
                    .unwrap()
                    .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
                    .await
                    .unwrap();
            }
            let stderr = gateway.finish().await;
            assert!(stderr.contains("recorded in dashboard Errors"));
            assert_eq!(std::fs::read(&world.path).unwrap(), saved);
            let errors = diagnostic_page(&built.router, &bearer, "/admin/api/v1/errors").await;
            let fingerprint = if behavior == "timeout_once" {
                "mcp.runtime.child_timeout"
            } else {
                "mcp.runtime.child_closed"
            };
            assert!(errors.contains(fingerprint));
            let store = built.error_store.lock().unwrap();
            let reports = store.all(0, 100);
            let runtime: Vec<_> = reports
                .iter()
                .filter(|r| {
                    r.fingerprint
                        .as_deref()
                        .is_some_and(|f| f.starts_with("mcp.runtime."))
                })
                .collect();
            assert_eq!(
                runtime.len(),
                if behavior == "timeout_once" { 1 } else { 3 }
            );
            assert!(
                runtime
                    .iter()
                    .all(|r| r.severity == mw_core::observability::ErrorSeverity::Error)
            );
            if behavior == "close" {
                assert!(
                    runtime
                        .iter()
                        .any(|r| r.fingerprint.as_deref() == Some("mcp.runtime.child_transport"))
                );
                assert!(
                    runtime
                        .iter()
                        .any(|r| r.fingerprint.as_deref()
                            == Some("mcp.runtime.notification_delivery"))
                );
            }
            assert!(
                !Path::new(&world.config.audit.log_dir)
                    .join("diagnostics/errors.jsonl")
                    .exists()
            );
        }
    }
}

#[tokio::test]
async fn recovered_initialize_invalid_input_and_application_results_are_not_errors() {
    use std::sync::Arc;
    for behavior in ["initialize_timeout", "application_error", "policy_block"] {
        let policy_block = behavior == "policy_block";
        let mut world = World::native(policy_block, policy_block);
        world.config.audit.enabled = false;
        world.config.dashboard.password = "synthetic-negative-runtime-admin".into();
        world.config.mcp_gateway.request_timeout_secs = 1;
        world.config.mcp_gateway.servers[0]
            .env
            .insert("MCP_RUNTIME_BEHAVIOR".into(), behavior.into());
        world.save();
        let built = mw_proxy::server::build_router_with_config_path_and_kill_switch(
            Arc::new(tokio::sync::RwLock::new(world.config.clone())),
            world.path.clone(),
        );
        let mut gateway = Gateway::spawn(&world, false);
        gateway
            .child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"\xff\nnot json\n")
            .await
            .unwrap();
        let init_resp = gateway.request(1, "initialize", json!({})).await;
        if behavior == "initialize_timeout" {
            // `initialize` transport timeouts surface a real JSON-RPC -32603
            // error while the session still recovers afterwards.
            assert_eq!(init_resp["error"]["code"], json!(-32603));
            assert!(init_resp.get("result").is_none());
        } else {
            assert!(init_resp["result"].is_object());
        }
        assert!(gateway.request(2, "tools/list", json!({})).await["result"]["tools"].is_array());
        let result = gateway
            .request(
                3,
                "tools/call",
                json!({"name":if policy_block {"danger_tool"} else {"echo"}}),
            )
            .await;
        assert_eq!(
            result["result"]["isError"],
            behavior == "application_error" || policy_block
        );
        let unsupported_resp = gateway.request(4, "unsupported", json!({})).await;
        if policy_block {
            assert_eq!(unsupported_resp["error"]["code"], -32601);
        } else {
            assert!(unsupported_resp["result"].is_object(), "{unsupported_resp}");
        }
        let stderr = gateway.finish().await;
        if policy_block {
            assert!(
                world
                    .capture("A")
                    .iter()
                    .all(|row| row["request"]["method"] != "tools/call")
            );
        }
        let runtime_fingerprints: Vec<String> = built
            .error_store
            .lock()
            .unwrap()
            .all(0, 100)
            .into_iter()
            .filter_map(|r| {
                r.fingerprint
                    .as_deref()
                    .filter(|f| f.starts_with("mcp.runtime."))
                    .map(str::to_owned)
            })
            .collect();
        if behavior == "initialize_timeout" {
            assert!(stderr.contains("recorded in dashboard Errors"));
            assert_eq!(runtime_fingerprints, vec!["mcp.runtime.child_timeout"]);
        } else {
            assert!(!stderr.contains("MCP failure recorded"));
            assert!(runtime_fingerprints.is_empty());
        }
    }
}

#[tokio::test]
async fn absent_owner_runtime_failure_is_unconfirmed_without_replay_or_config_mutation() {
    for audit in [false, true] {
        use std::sync::Arc;
        let mut world = World::native(false, false);
        world.config.audit.enabled = audit;
        world.config.dashboard.password = "synthetic-offline-runtime-admin".into();
        world.config.mcp_gateway.request_timeout_secs = 1;
        world.config.mcp_gateway.servers[0]
            .env
            .insert("MCP_RUNTIME_BEHAVIOR".into(), "timeout_once".into());
        world.save();
        let saved = std::fs::read(&world.path).unwrap();
        let mut gateway = Gateway::spawn(&world, false);
        let response = gateway.request(1, "tools/list", json!({})).await;
        assert_eq!(response["error"]["code"], json!(-32603));
        let stderr = gateway.finish().await;
        assert!(stderr.contains("delivery was not confirmed"));
        assert!(!stderr.contains("queued for an eligible dashboard"));
        assert_eq!(std::fs::read(&world.path).unwrap(), saved);
        assert!(!world.path.with_file_name("config.json.mcp-errors").exists());
        let built = mw_proxy::server::build_router_with_config_path_and_kill_switch(
            Arc::new(tokio::sync::RwLock::new(world.config.clone())),
            world.path.clone(),
        );
        assert!(
            built.error_store.lock().unwrap().is_empty(),
            "past failures are not replayed"
        );
        assert!(
            !Path::new(&world.config.audit.log_dir)
                .join("diagnostics/errors.jsonl")
                .exists()
        );
    }
}

#[tokio::test]
async fn standalone_startup_failures_reach_mounted_errors_and_logs_even_with_audit_disabled() {
    use std::sync::Arc;
    for enabled in [true, false] {
        let mut world = World::new(enabled, enabled);
        world.config.audit.enabled = false;
        world.config.dashboard.password = "synthetic-startup-admin".into();
        world.config.dashboard.config_file_path = Some(world.path.clone());
        world.save();
        let bearer = legacy_password_hash(&world.config);
        let built = mw_proxy::server::build_router_with_config_path_and_kill_switch(
            Arc::new(tokio::sync::RwLock::new(world.config.clone())),
            world.path.clone(),
        );
        std::fs::remove_file(&world.source).unwrap();
        let saved = std::fs::read(&world.path).unwrap();
        let (first, second) = tokio::join!(failed_launch(&world), failed_launch(&world));
        assert!(
            first.contains("recorded in dashboard Errors")
                && second.contains("recorded in dashboard Errors")
        );
        assert_eq!(std::fs::read(&world.path).unwrap(), saved);
        private_write(&world.source, VALUE_A.as_bytes());
        world.config.mcp_gateway.servers[0].command_refs.remove(&0);
        world.config.mcp_gateway.servers[0].command[0] = "/missing/secret-executable-canary".into();
        world.save();
        assert!(
            failed_launch(&world)
                .await
                .contains("recorded in dashboard Errors")
        );
        let errors = diagnostic_page(&built.router, &bearer, "/admin/api/v1/errors").await;
        assert!(errors.contains("mcp.startup.credentials") && errors.contains("mcp.startup.spawn"));
        let store = built.error_store.lock().unwrap();
        assert_eq!(
            store
                .all(0, 100)
                .iter()
                .filter(|r| r.fingerprint.as_deref() == Some("mcp.startup.credentials"))
                .count(),
            2
        );
        assert_eq!(
            store
                .all(0, 100)
                .iter()
                .filter(|r| r.fingerprint.as_deref() == Some("mcp.startup.spawn"))
                .count(),
            1
        );
        assert!(
            !Path::new(&world.config.audit.log_dir)
                .join("diagnostics/errors.jsonl")
                .exists()
        );
        assert!(!world.path.with_file_name("config.json.mcp-errors").exists());
    }
}

#[tokio::test]
async fn absent_dashboard_startup_is_unconfirmed_and_new_failures_deliver_when_attached() {
    for audit in [false, true] {
        use std::sync::Arc;
        let mut world = World::native(true, true);
        world.config.audit.enabled = audit;
        world.config.dashboard.password = "synthetic-offline-diagnostic-admin".into();
        world.save();
        std::fs::remove_file(&world.source).unwrap();
        let saved = std::fs::read(&world.path).unwrap();
        let stderr = failed_launch(&world).await;
        assert!(stderr.contains("delivery was not confirmed"));
        assert!(!stderr.contains("queued for an eligible dashboard"));
        assert!(!world.path.with_file_name("config.json.mcp-errors").exists());
        assert_eq!(std::fs::read(&world.path).unwrap(), saved);
        let bearer = {
            use sha2::{Digest, Sha256};
            format!(
                "{:x}",
                Sha256::digest(world.config.dashboard.password.as_bytes())
            )
        };
        let built = mw_proxy::server::build_router_with_config_path_and_kill_switch(
            Arc::new(tokio::sync::RwLock::new(world.config.clone())),
            world.path.clone(),
        );
        assert!(
            built.error_store.lock().unwrap().is_empty(),
            "past failures are not replayed"
        );
        assert!(
            !Path::new(&world.config.audit.log_dir)
                .join("diagnostics/errors.jsonl")
                .exists()
        );
        assert!(
            failed_launch(&world)
                .await
                .contains("recorded in dashboard Errors")
        );
        let errors = diagnostic_page(&built.router, &bearer, "/admin/api/v1/errors").await;
        assert!(errors.contains("mcp.startup.credentials"));
        assert_eq!(
            built
                .error_store
                .lock()
                .unwrap()
                .all(0, 100)
                .iter()
                .filter(|r| r.fingerprint.as_deref() == Some("mcp.startup.credentials"))
                .count(),
            1
        );
        assert_eq!(std::fs::read(&world.path).unwrap(), saved);
    }
}
