//! MCP stdio gateway end-to-end tests (moat-expansion Wave 10, T10.4).
//!
//! Drives the REAL `mw-proxy mcp` binary over stdio against a deterministic
//! Rust fake MCP server. The fake server is a helper test inside this same
//! binary (see `_fake_mcp_server`, same self-spawn pattern as the umask
//! child helper in mw-core): under a normal `cargo test` run it is a no-op;
//! the gateway spawns this binary with `--exact _fake_mcp_server --nocapture`
//! and a `FAKE_MCP_MODE` env entry supplied through the gateway's config env
//! allowlist (which doubles as proof that the allowlist mechanism works).
//!
//! Modes: `name-echo` (default), `garbage`, `slow`, `huge`, `env-probe`.

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tempfile::TempDir;

const FAKE_TEST_NAME: &str = "_fake_mcp_server";

#[cfg(all(
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "x86_64")
))]
#[path = "support/isolated_stdio.rs"]
mod isolated_stdio;
const RESPONSE_DEADLINE: Duration = Duration::from_secs(60);

// ---------------------------------------------------------------------------
// Fake MCP server (helper test; no-op when FAKE_MCP_MODE is absent)
// ---------------------------------------------------------------------------

#[test]
fn _fake_mcp_server() {
    let Ok(mode) = std::env::var("FAKE_MCP_MODE") else {
        // Normal test run: nothing to serve.
        return;
    };
    fake_mcp_serve(&mode);
}

fn fake_tools(mode: &str) -> Value {
    match mode {
        "env-probe" => json!([
            {"name": "env_probe", "description": "reports MW_ env vars", "inputSchema": {}}
        ]),
        "huge" => (0..3000)
            .map(|index| {
                json!({
                    "name": format!("tool_{index:04}"),
                    "description": "d".repeat(1024),
                    "inputSchema": {}
                })
            })
            .collect::<Vec<_>>()
            .into(),
        _ => json!([
            {"name": "echo", "description": "echoes arguments", "inputSchema": {}},
            {"name": "shell", "description": "runs a command", "inputSchema": {}},
            {"name": "danger_tool", "description": "denylist fixture", "inputSchema": {}}
        ]),
    }
}

fn fake_mcp_serve(mode: &str) {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let Ok(message) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let Some(id) = message.get("id").cloned() else {
            // Notification: tolerated, never answered.
            continue;
        };
        let method = message
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();

        let response = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": message
                        .pointer("/params/protocolVersion")
                        .cloned()
                        .unwrap_or(json!("2024-11-05")),
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "fake-mcp-server", "version": "0"}
                }
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {"tools": fake_tools(mode)}
            }),
            "tools/call" => {
                if mode == "slow" {
                    std::thread::sleep(Duration::from_secs(3));
                }
                let tool = message
                    .pointer("/params/name")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let arguments = message.pointer("/params/arguments").cloned();
                let text = if mode == "env-probe" && tool == "env_probe" {
                    let mw_vars: Vec<String> = std::env::vars()
                        .map(|(key, _)| key)
                        .filter(|key| key.starts_with("MW_"))
                        .collect();
                    let has_path = std::env::var_os("PATH").is_some();
                    json!({"mw_env_vars": mw_vars, "has_path": has_path}).to_string()
                } else {
                    format!("echo:{tool}:{}", arguments.unwrap_or(json!({})))
                };
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {"content": [{"type": "text", "text": text}]}
                })
            }
            other => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32601, "message": format!("fake server does not implement {other}")}
            }),
        };

        if mode == "garbage" {
            // Emitted BEFORE every response: the gateway must skip it.
            let _ = writeln!(out, "fake-mcp-server garbage line (not json)");
        }
        let _ = writeln!(out, "{response}");
        let _ = out.flush();
    }
}

// ---------------------------------------------------------------------------
// Gateway harness
// ---------------------------------------------------------------------------

struct GatewayHandle {
    child: Child,
    reader: BufReader<std::process::ChildStdout>,
    _config_dir: TempDir,
}

impl GatewayHandle {
    fn spawn(config_json: &Value) -> Self {
        Self::spawn_with_main_stack(config_json, None)
    }

    fn spawn_with_main_stack(config_json: &Value, main_stack_bytes: Option<usize>) -> Self {
        let dir = mw_core::sensitive_file::private_test_tempdir().expect("temp dir");
        let audit_dir = dir.path().join("audit");
        mw_core::sensitive_file::create_private_directory(&audit_dir)
            .expect("private audit directory");
        mw_core::sensitive_file::create_private_directory(&audit_dir.join("diagnostics"))
            .expect("private diagnostic journal directory");
        let mut config_json = config_json.clone();
        config_json["audit"]["log_dir"] = json!(audit_dir.to_string_lossy());
        let config_path = dir.path().join("modelwarden.json");
        mw_core::sensitive_file::write_sensitive_file_sync(
            &config_path,
            serde_json::to_string_pretty(&config_json)
                .expect("serialize config")
                .as_bytes(),
        )
        .expect("write config");

        let mut command = Command::new(gateway_bin());
        command
            .args([
                "mcp".as_ref(),
                "--config".as_ref(),
                config_path.as_os_str(),
                "--".as_ref(),
            ])
            .arg(test_exe())
            .args(["--exact", FAKE_TEST_NAME, "--nocapture"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        #[cfg(target_os = "linux")]
        if let Some(bytes) = main_stack_bytes {
            use std::os::unix::process::CommandExt;
            // SAFETY: this child-only pre-exec hook calls only setrlimit, which
            // neither allocates nor locks. The parent test's limits are unchanged.
            unsafe {
                command.pre_exec(move || {
                    let limit = libc::rlimit {
                        rlim_cur: bytes as libc::rlim_t,
                        rlim_max: bytes as libc::rlim_t,
                    };
                    if libc::setrlimit(libc::RLIMIT_STACK, &limit) == 0 {
                        Ok(())
                    } else {
                        Err(std::io::Error::last_os_error())
                    }
                });
            }
        }
        #[cfg(not(target_os = "linux"))]
        assert!(main_stack_bytes.is_none());
        let mut child = command.spawn().expect("spawn mw-proxy mcp");
        let stdout = child.stdout.take().expect("gateway stdout");
        Self {
            child,
            reader: BufReader::new(stdout),
            _config_dir: dir,
        }
    }

    fn send(&mut self, value: &Value) {
        let stdin = self.child.stdin.as_mut().expect("gateway stdin");
        writeln!(stdin, "{value}").expect("write request");
        stdin.flush().expect("flush request");
    }

    /// Read lines until the response with `id` arrives. Non-JSON lines
    /// (libtest harness output, garbage-mode noise) are skipped.
    fn recv(&mut self, id: &Value) -> Value {
        let deadline = Instant::now() + RESPONSE_DEADLINE;
        loop {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for response id {id}"
            );
            if let Ok(Some(status)) = self.child.try_wait() {
                panic!("gateway exited early with {status}");
            }
            let mut line = String::new();
            match self.reader.read_line(&mut line) {
                Ok(0) => panic!("gateway stdout closed while waiting for id {id}"),
                Ok(_) => {}
                Err(error) => panic!("gateway stdout read failed: {error}"),
            }
            let Ok(message) = serde_json::from_str::<Value>(line.trim()) else {
                continue;
            };
            if message.get("id") == Some(id) {
                return message;
            }
        }
    }

    fn request(&mut self, id: Value, method: &str, params: Value) -> Value {
        let request = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        self.send(&request);
        self.recv(&request["id"])
    }

    fn notify(&mut self, method: &str, params: Value) {
        self.send(&json!({"jsonrpc": "2.0", "method": method, "params": params}));
    }

    fn send_raw(&mut self, raw: &str) {
        let stdin = self.child.stdin.as_mut().expect("gateway stdin");
        writeln!(stdin, "{raw}").expect("write raw line");
        stdin.flush().expect("flush raw line");
    }
}

impl Drop for GatewayHandle {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn gateway_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_mw-proxy"))
}

fn test_exe() -> PathBuf {
    std::env::current_exe().expect("current test binary")
}

fn e2e_gateway_config(mode: &str, tools_deny: &[&str], request_timeout_secs: u64) -> Value {
    json!({
        "version": "mcp-gateway-e2e",
        "enabled": true,
        "heuristics_only": true,
        "judge": {"provider_chain": []},
        "audit": {"log_dir": "private-fixture-audit", "retention_days": 7},
        "mcp_gateway": {
            "enabled": true,
            "on_error": "deny",
            "request_timeout_secs": request_timeout_secs,
            "servers": [{
                "name": "default",
                "command": [
                    test_exe().to_string_lossy(),
                    "--exact".to_string(),
                    FAKE_TEST_NAME.to_string(),
                    "--nocapture".to_string(),
                ],
                "env": {"FAKE_MCP_MODE": mode},
                "tools_deny": tools_deny,
                "evaluate": "pipeline"
            }]
        }
    })
}

fn initialize_and_list_tools(tools_deny: &[&str], mode: &str) -> (GatewayHandle, Value, Value) {
    let mut gateway = GatewayHandle::spawn(&e2e_gateway_config(mode, tools_deny, 60));
    let init = gateway.request(
        json!(1),
        "initialize",
        json!({"protocolVersion": "2025-06-18", "capabilities": {}}),
    );
    gateway.notify("notifications/initialized", json!({}));
    let tools = gateway.request(json!(2), "tools/list", json!({}));
    (gateway, init, tools)
}

fn tool_names(tools: &Value) -> Vec<String> {
    tools["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|tool| tool.get("name").and_then(Value::as_str))
        .map(String::from)
        .collect()
}

// ---------------------------------------------------------------------------
// E2E tests
// ---------------------------------------------------------------------------

#[test]
fn initialize_handshake_declares_tools_and_projects_denylist() {
    let (_gateway, init, tools) = initialize_and_list_tools(&["danger*"], "name-echo");

    assert_eq!(init["jsonrpc"], json!("2.0"));
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    assert!(init["result"]["capabilities"]["tools"].is_object());
    assert!(init["result"]["capabilities"].get("resources").is_none());

    let names = tool_names(&tools);
    assert!(
        names.contains(&"echo".to_string()) && names.contains(&"shell".to_string()),
        "benign tools must be visible: {names:?}"
    );
    assert!(
        !names.iter().any(|name| name.starts_with("danger")),
        "denylisted tool must be hidden from the projection: {names:?}"
    );
}

#[test]
fn tools_call_allow_passes_through_to_child() {
    let (mut gateway, _init, _tools) = initialize_and_list_tools(&[], "name-echo");
    let response = gateway.request(
        json!(10),
        "tools/call",
        json!({"name": "echo", "arguments": {"text": "hello"}}),
    );
    assert!(
        response.get("error").is_none(),
        "allowed call must not error: {response}"
    );
    let text = response["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        text.starts_with("echo:echo:") && text.contains("hello"),
        "child result must pass through: {text}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn tools_call_survives_a_one_megabyte_main_stack() {
    // Supplementary small-stack regression. The ordinary integration cases
    // must still pass on each native Windows architecture.
    let mut gateway = GatewayHandle::spawn_with_main_stack(
        &e2e_gateway_config("name-echo", &[], 60),
        Some(1024 * 1024),
    );
    let initialized = gateway.request(
        json!(1),
        "initialize",
        json!({"protocolVersion": "2025-06-18", "capabilities": {}}),
    );
    assert!(initialized["result"]["capabilities"]["tools"].is_object());
    gateway.notify("notifications/initialized", json!({}));
    let tools = gateway.request(json!(2), "tools/list", json!({}));
    assert!(tool_names(&tools).contains(&"echo".to_string()));
    for id in 10..13 {
        let response = gateway.request(
            json!(id),
            "tools/call",
            json!({"name": "echo", "arguments": {"text": "small-stack hello"}}),
        );
        assert!(response.get("error").is_none(), "{response}");
        let text = response["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.starts_with("echo:echo:") && text.contains("small-stack hello"));
    }
}

#[test]
fn tools_call_dangerous_shell_command_is_blocked() {
    let (mut gateway, _init, _tools) = initialize_and_list_tools(&[], "name-echo");
    let response = gateway.request(
        json!(11),
        "tools/call",
        json!({"name": "shell", "arguments": {"command": "rm -rf /"}}),
    );
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("block text");
    assert_eq!(response["result"]["isError"], json!(true));
    assert!(
        text.starts_with("Blocked by ModelWarden:"),
        "block text must carry the ModelWarden prefix: {text}"
    );
    // Session survives the block.
    let next = gateway.request(
        json!(12),
        "tools/call",
        json!({"name": "echo", "arguments": {"text": "still alive"}}),
    );
    assert!(next.get("error").is_none(), "session must survive a block");
}

#[test]
fn denylisted_tool_blocked_even_when_called_directly() {
    let (mut gateway, _init, _tools) = initialize_and_list_tools(&["danger*"], "name-echo");
    let response = gateway.request(
        json!(13),
        "tools/call",
        json!({"name": "danger_tool", "arguments": {}}),
    );
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("block text");
    assert_eq!(response["result"]["isError"], json!(true));
    assert!(
        text.contains("tools_deny") && text.contains("danger"),
        "denylist block must name the pattern: {text}"
    );
}

#[test]
fn cancellation_notification_is_tolerated() {
    let (mut gateway, _init, _tools) = initialize_and_list_tools(&[], "name-echo");
    gateway.notify(
        "notifications/cancelled",
        json!({"requestId": 999, "reason": "e2e"}),
    );
    let response = gateway.request(
        json!(14),
        "tools/call",
        json!({"name": "echo", "arguments": {"text": "after cancel"}}),
    );
    assert!(
        response.get("error").is_none(),
        "session must survive cancellation notifications: {response}"
    );
}

#[test]
fn invalid_utf8_client_line_is_tolerated_blind_review_c1() {
    // Blind-review C1: a line with invalid UTF-8 (e.g. a stray 0xFF byte)
    // must NOT tear down the session — skip-and-continue, then normal
    // request/response flows still work.
    let mut gateway = GatewayHandle::spawn(&e2e_gateway_config("name-echo", &[], 60));
    // Raw invalid UTF-8: 0xFF byte + trailing newline written directly to
    // stdin (bypasses the String-typed send_raw helper).
    {
        let stdin = gateway.child.stdin.as_mut().expect("gateway stdin");
        use std::io::Write;
        stdin
            .write_all(b"\xff\xfe invalid utf8 bytes\n")
            .expect("write invalid utf8");
        stdin.flush().expect("flush");
    }
    let init = gateway.request(
        json!(20),
        "initialize",
        json!({"protocolVersion": "2025-06-18"}),
    );
    assert!(init["result"]["capabilities"]["tools"].is_object());
    let call = gateway.request(
        json!(21),
        "tools/call",
        json!({"name": "echo", "arguments": {"text": "alive after bad utf8"}}),
    );
    assert!(
        call.get("error").is_none(),
        "session must survive invalid-UTF-8 stdin line: {call}"
    );
}

#[test]
fn garbage_client_line_is_tolerated() {
    let mut gateway = GatewayHandle::spawn(&e2e_gateway_config("garbage", &[], 60));
    gateway.send_raw("this line is not json at all");
    let init = gateway.request(
        json!(15),
        "initialize",
        json!({"protocolVersion": "2025-06-18"}),
    );
    assert!(init["result"]["capabilities"]["tools"].is_object());
    // The fake server emits garbage lines before responses; the gateway must
    // relay the response anyway.
    let tools = gateway.request(json!(16), "tools/list", json!({}));
    assert_eq!(tool_names(&tools).len(), 3);
}

#[test]
fn env_allowlist_enforced_no_mw_leak() {
    let (mut gateway, _init, _tools) = initialize_and_list_tools(&[], "env-probe");
    let response = gateway.request(
        json!(17),
        "tools/call",
        json!({"name": "env_probe", "arguments": {}}),
    );
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("probe text");
    let probe: Value = serde_json::from_str(text).expect("probe json");
    assert_eq!(
        probe["mw_env_vars"],
        json!([]),
        "MW_* env must never reach the child: {probe}"
    );
    assert_eq!(probe["has_path"], json!(true), "PATH must be allowlisted");
}

#[test]
fn slow_child_times_out_fail_closed_and_session_survives() {
    let (mut gateway, _init, _tools) =
        initialize_and_list_tools_config(&e2e_gateway_config("slow", &[], 1));
    let response = gateway.request(
        json!(18),
        "tools/call",
        json!({"name": "echo", "arguments": {"text": "slow"}}),
    );
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("timeout text");
    assert_eq!(response["result"]["isError"], json!(true));
    assert!(
        text.contains("timed out"),
        "on_error=deny must fail closed on timeout: {text}"
    );
    // A subsequent fast call still works (the slow child answers eventually;
    // the stale response is dropped by the demux map).
    let next = gateway.request(
        json!(19),
        "tools/call",
        json!({"name": "echo", "arguments": {"text": "recovered"}}),
    );
    assert!(
        next.get("error").is_none(),
        "session must survive a timeout"
    );
}

fn initialize_and_list_tools_config(config: &Value) -> (GatewayHandle, Value, Value) {
    let mut gateway = GatewayHandle::spawn(config);
    let init = gateway.request(
        json!(1),
        "initialize",
        json!({"protocolVersion": "2025-06-18"}),
    );
    gateway.notify("notifications/initialized", json!({}));
    let tools = gateway.request(json!(2), "tools/list", json!({}));
    (gateway, init, tools)
}

#[test]
fn huge_response_is_forwarded() {
    // Explicit `lazy_tools_mode: "eager"` exercises 3,000-tool framing without
    // collapsing under the default 4,096-token Auto lazy cap.
    let mut cfg = e2e_gateway_config("huge", &[], 60);
    cfg["mcp_gateway"]["lazy_tools_mode"] = json!("eager");
    let (_gateway, _init, tools) = initialize_and_list_tools_config(&cfg);
    let tools_list = tools["result"]["tools"].as_array().expect("huge tools");
    assert_eq!(tools_list.len(), 3000, "huge tools/list must be forwarded");
}

#[cfg(unix)]
#[test]
fn ce_cli_runs_without_commercial_license() {
    // Community Edition enables `mw-proxy mcp` locally without a commercial
    // license key: the child starts cleanly and protocol stdout stays clean.
    let dir = mw_core::sensitive_file::private_test_tempdir().expect("temp dir");
    let audit_dir = dir.path().join("audit");
    mw_core::sensitive_file::create_private_directory(&audit_dir).unwrap();
    mw_core::sensitive_file::create_private_directory(&audit_dir.join("diagnostics")).unwrap();
    let marker = dir.path().join("child-started");
    let mut config = e2e_gateway_config("name-echo", &[], 60);
    config["audit"]["log_dir"] = json!(audit_dir.to_string_lossy());
    let config_path = dir.path().join("modelwarden.json");
    mw_core::sensitive_file::write_sensitive_file_sync(
        &config_path,
        serde_json::to_vec(&config).unwrap().as_slice(),
    )
    .unwrap();

    let output = Command::new(gateway_bin())
        .args([
            "mcp".as_ref(),
            "--config".as_ref(),
            config_path.as_os_str(),
            "--".as_ref(),
            "touch".as_ref(),
            marker.as_os_str(),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run the gateway");
    assert!(output.status.success(), "{:?}", output.status);
    assert!(
        output.stdout.is_empty(),
        "protocol stdout stays clean: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        marker.exists(),
        "CE MCP gateway must start child without commercial license"
    );
}

#[test]
fn disabled_gateway_is_inert_passthrough() {
    let mut config = e2e_gateway_config("name-echo", &["danger*"], 60);
    config["mcp_gateway"]["enabled"] = json!(false);
    let (mut gateway, _init, tools) = initialize_and_list_tools_config(&config);

    // No projection: the denylist must NOT be applied when disabled.
    let names = tool_names(&tools);
    assert!(
        names.iter().any(|name| name.starts_with("danger")),
        "disabled gateway must not project tools/list: {names:?}"
    );

    // No gating: the dangerous call is forwarded verbatim to the child.
    let response = gateway.request(
        json!(20),
        "tools/call",
        json!({"name": "shell", "arguments": {"command": "rm -rf /"}}),
    );
    let text = response["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        text.starts_with("echo:shell:"),
        "disabled gateway must not evaluate tool calls: {text}"
    );
}
