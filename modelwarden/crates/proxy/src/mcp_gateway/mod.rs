//! MCP stdio gateway (`mw-proxy mcp -- <server>`).
//!
//! A single-client stdio JSON-RPC session that gates MCP tool calls through
//! the standard ModelWarden safety pipeline:
//!
//! - **stdio only** — operates over standard input/output streams.
//! - **Single active session per process** — supervises one child server.
//! - **No hot-reload of children** — config edits apply on the next
//!   `mw-proxy mcp` invocation (documented on [`McpGatewayConfig`]).
//! - **Supported method surface**: `initialize`, `tools/list`,
//!   `tools/call`, and notifications. Everything else (including
//!   `$`-prefixed methods) gets a JSON-RPC method-not-found error; the
//!   session never crashes on unknown input.
//! - **Deny-on-ask** — `Ask` verdicts degrade to `isError` blocks; nothing
//!   is ever held over stdio (approvals have no MCP surface in MVP).
//! - **`enabled: false` → inert passthrough** — framing + forwarding only:
//!   no tools_deny projection, no pipeline evaluation, no audit.
//! - **tools_deny is defense-in-depth** — denied tools are hidden from the
//!   `tools/list` projection AND rejected at `tools/call` time.
//! - Audit rides the pipeline's own recording with `wire_format = "mcp"`;
//!   events keep the full qualified tool name and `mcp:{server}` provider.

pub mod child;
pub mod framing;
pub mod gate;
pub(crate) mod owner;

#[cfg(all(test, unix))]
mod allocation_tests;
#[cfg(all(test, unix))]
mod runtime_tests;

use std::sync::Arc;
use std::time::Duration;

use mw_core::config::{McpGatewayConfig, McpServerConfig, ModelWardenConfig};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::mcp_diagnostics::{FailureKind, Reporter};
use crate::pipeline::SafetyPipeline;
use child::{ChildRequestError, McpChild};
use framing::{FramedLine, blocked_tool_result, error_response, with_id};
use mw_core::audit::InMemoryAuditStore;

/// Denylist wildcard matching, reusing the config.denylist style: `*` is a
/// wildcard segment (`regex::escape` + `\* → .*`, fully anchored), anything
/// else is a literal match. Malformed wildcard regexes never match (the
/// pipeline's denylist pre-check uses the same policy).
pub(crate) fn wildcard_match(pattern: &str, value: &str) -> bool {
    if pattern.contains('*') {
        let regex_pattern = format!("^{}$", regex::escape(pattern).replace(r"\*", ".*"));
        regex::Regex::new(&regex_pattern)
            .map(|re| re.is_match(value))
            .unwrap_or(false)
    } else {
        pattern == value
    }
}

/// Returns the matching deny pattern when `tool` is denied for `server`.
/// Patterns are matched against both the raw child tool name and the
/// qualified `{server}:{tool}` name.
pub(crate) fn denied_tool<'a>(
    server: &str,
    tool: &str,
    tools_deny: &'a [String],
) -> Option<&'a str> {
    let qualified = format!("{server}:{tool}");
    tools_deny
        .iter()
        .find(|pattern| wildcard_match(pattern, tool) || wildcard_match(pattern, &qualified))
        .map(String::as_str)
}

/// tools/list projection: rewrite a child `tools/list` response, dropping
/// tools whose name matches `tools_deny` (raw + qualified matching).
/// Non-array `result.tools` bodies pass through untouched.
pub(crate) fn project_tools_list(response: &Value, server: &str, tools_deny: &[String]) -> Value {
    let mut rewritten = response.clone();
    if tools_deny.is_empty() {
        return rewritten;
    }
    let Some(tools) = rewritten
        .pointer_mut("/result/tools")
        .and_then(Value::as_array_mut)
    else {
        return rewritten;
    };
    tools.retain(|tool| {
        let Some(name) = tool.get("name").and_then(Value::as_str) else {
            return true;
        };
        denied_tool(server, name, tools_deny).is_none()
    });
    rewritten
}

/// Supervise one MCP child and serve one stdio client until shutdown.
pub struct McpSession {
    config: ModelWardenConfig,
    allocations_runtime: Option<crate::allocations_runtime::AllocationsRuntime>,
    owner_client: Option<owner::OwnerClient>,
    error_store: Arc<std::sync::Mutex<mw_core::observability::ErrorStore>>,
    gateway: McpGatewayConfig,
    server: McpServerConfig,
    child: McpChild,
    pipeline: SafetyPipeline,
    kill_switch: Arc<mw_core::kill_switch::KillSwitchState>,
    session_id: String,
    call_counter: usize,
    child_counter: u64,
    diagnostics: Option<Reporter>,
}

struct StartFailure {
    kind: crate::mcp_diagnostics::FailureKind,
    message: String,
}

impl McpSession {
    /// Build a session for one stdio client. Fails when the child cannot be
    /// spawned (the gateway has nothing to proxy in that case).
    pub fn new(
        config: ModelWardenConfig,
        gateway: McpGatewayConfig,
        server: McpServerConfig,
        kill_switch: Arc<mw_core::kill_switch::KillSwitchState>,
    ) -> Result<Self, String> {
        Self::start(config, gateway, server, kill_switch).map_err(|failure| failure.message)
    }

    fn start(
        config: ModelWardenConfig,
        gateway: McpGatewayConfig,
        server: McpServerConfig,
        kill_switch: Arc<mw_core::kill_switch::KillSwitchState>,
    ) -> Result<Self, StartFailure> {
        Self::start_with_owner(config, gateway, server, kill_switch, None)
    }

    fn start_with_owner(
        config: ModelWardenConfig,
        gateway: McpGatewayConfig,
        server: McpServerConfig,
        kill_switch: Arc<mw_core::kill_switch::KillSwitchState>,
        owner_path: Option<&std::path::Path>,
    ) -> Result<Self, StartFailure> {
        let config = crate::free_config::effective_config(&config);
        // Required owner mediation uses the daemon's prepared gate credentials.
        // Offline allocation-disabled sessions retain their admitted local gate.
        // Child launch credentials always remain this process's responsibility.
        let local_gate = config.enabled
            && gateway.enabled
            && !(owner_path.is_some() && config.allocations.enabled);
        let owner_client = owner_path.map(|path| owner::OwnerClient::new(path, &config, &server));
        let credentials = if local_gate {
            mw_core::provider_credentials::PreparedProviderCredentials::prepare_sync(&config)
                .unwrap_or_else(|_| {
                    mw_core::provider_credentials::PreparedProviderCredentials::locked()
                })
        } else {
            mw_core::provider_credentials::PreparedProviderCredentials::locked()
        };
        let logging = Arc::new(if local_gate {
            mw_core::logging_runtime::PreparedLogging::prepare_sync(&config)
        } else {
            mw_core::logging_runtime::PreparedLogging::from_config(&config)
        });
        // Launch credentials are needed even in transparent mode. Resolve the
        // entire selected server before creating any child-side effects.
        let launch = mw_core::mcp_credentials::PreparedMcpChildCredentials::prepare_sync(&server)
            .map_err(|error| StartFailure {
            kind: crate::mcp_diagnostics::FailureKind::LaunchCredentials,
            message: format!("MCP launch credentials are unavailable: {error}"),
        })?;
        let child = McpChild::spawn(launch.command(), launch.environment()).map_err(|error| {
            StartFailure {
                kind: crate::mcp_diagnostics::FailureKind::ChildSpawn,
                message: format!("Failed to start MCP server ({:?}).", error.kind()),
            }
        })?;
        drop(launch);
        let audit_store = Arc::new(InMemoryAuditStore::new(10_000));
        let error_store = Arc::new(std::sync::Mutex::new(
            mw_core::observability::ErrorStore::with_capacity(64),
        ));
        let mut pipeline = SafetyPipeline::with_config(4, &config)
            .with_audit_store(audit_store)
            .with_error_store(error_store.clone());
        pipeline.set_provider_credentials(Some(Arc::new(credentials)));
        pipeline.set_logging_snapshot(Some(logging));
        // A stdio MCP gateway is launched by the agent in the agent's working
        // directory, so that is the root for judge file access. (When a
        // running proxy owns evaluation, the owner sees no root and refuses
        // relative paths rather than reading its own directory.)
        let cwd = std::env::current_dir().ok();
        pipeline.set_judge_client_root(crate::judge_files::JudgeClientRoot::reported(
            cwd.as_deref().and_then(|cwd| cwd.to_str()),
        ));

        Ok(Self {
            config,
            allocations_runtime: None,
            owner_client,
            error_store,
            gateway,
            server,
            child,
            pipeline,
            kill_switch,
            session_id: uuid::Uuid::new_v4().to_string(),
            call_counter: 0,
            child_counter: 0,
            diagnostics: None,
        })
    }

    /// Use the allocation owner shared with the embedding proxy. A standalone
    /// gateway must obtain that owner's admission rather than independently
    /// opening and rewriting its sidecar. Enabled enforcement fails closed
    /// while no allocation owner is attached.
    pub fn with_allocations_runtime(
        mut self,
        runtime: crate::allocations_runtime::AllocationsRuntime,
    ) -> Self {
        self.allocations_runtime = Some(runtime);
        self
    }

    fn with_diagnostics(mut self, path: std::path::PathBuf) -> Self {
        let reporter = Reporter::new(path);
        // The standalone pipeline records locally and forwards fixed live
        // error notices to the owning dashboard's bounded live error store.
        let mut store = mw_core::observability::ErrorStore::with_capacity(64)
            .with_observer(reporter.observer());
        store.set_redact_keys(self.config.redact_keys.clone());
        self.error_store = Arc::new(std::sync::Mutex::new(store));
        self.pipeline = self.pipeline.with_error_store(self.error_store.clone());
        self.diagnostics = Some(reporter);
        self
    }

    fn child_timeout(&self) -> Duration {
        Duration::from_secs(self.gateway.request_timeout_secs.max(1))
    }

    fn next_child_id(&mut self) -> Value {
        self.child_counter += 1;
        json!(self.child_counter)
    }

    /// Evaluate one tools/call through the gate (no-op when the gateway is
    /// disabled — inert passthrough never evaluates).
    /// The refusals this process applies when it decides a call itself.
    ///
    /// Kill switch (mini-cascade HIGH fix): all execution surfaces deny when
    /// the switch is active; MCP tools/call executes on the host. The stdio
    /// gateway runs no polling task, so the sentinel is read fresh on every
    /// call: a switch set after this process started must stop the next call
    /// (with allocations off it did not). A disabled kill switch ignores the
    /// sentinel, as KillSwitchState:new does.
    ///
    /// tools_deny (defense in depth): a tool hidden by the projection must not
    /// become callable by skipping it. Call-time denies are logged with full
    /// correlation.
    async fn local_refusal(&self, tool: &str) -> Option<String> {
        if self.config.kill_switch.enabled {
            self.kill_switch.check_sentinel().await;
        }
        if self.kill_switch.is_active().await {
            return Some("ModelWarden kill switch is active; tool calls are denied".into());
        }
        let gating = self.config.enabled && self.gateway.enabled;
        let pattern =
            denied_tool(&self.server.name, tool, &self.server.tools_deny).filter(|_| gating)?;
        tracing::warn!(
            session = %self.session_id,
            server = %self.server.name,
            tool = %tool,
            pattern = %pattern,
            "mcp tools/call denied by tools_deny"
        );
        Some(format!(
            "tool '{tool}' matches mcp_gateway tools_deny entry '{pattern}'"
        ))
    }

    async fn evaluate(
        &mut self,
        tool: &str,
        params: &Value,
    ) -> Result<gate::GateVerdict, crate::allocations_runtime::AllocationFailure> {
        self.call_counter += 1;
        let trace_id = uuid::Uuid::new_v4();
        // Do not embed the full safety evaluation in every outer request future.
        let result = Box::pin(self.evaluate_with_allocations(tool, params, trace_id)).await;
        if let Err(failure) = result {
            failure.report(Some(&self.error_store), &self.session_id, trace_id);
        }
        result
    }

    async fn evaluate_with_allocations(
        &mut self,
        tool: &str,
        params: &Value,
        trace_id: uuid::Uuid,
    ) -> Result<gate::GateVerdict, crate::allocations_runtime::AllocationFailure> {
        use crate::allocations_runtime::AllocationFailure;
        let deadline = self.child_timeout();
        if let Some(owner) = self.owner_client.as_mut()
            && let Some(verdict) = owner
                .evaluate(
                    trace_id,
                    &self.session_id,
                    self.call_counter,
                    tool,
                    params,
                    deadline,
                )
                .await?
        {
            return Ok(verdict);
        }
        // The owner handed the call back or none is reachable: the local
        // refusals it would have applied apply here.
        if self.owner_client.is_some()
            && let Some(reason) = self.local_refusal(tool).await
        {
            return Ok(gate::GateVerdict {
                allowed: false,
                reason,
            });
        }
        if !self.config.enabled || !self.gateway.enabled {
            return Ok(gate::GateVerdict {
                allowed: true,
                reason: String::new(),
            });
        }
        let (snapshot, permit) = if self.config.allocations.enabled {
            let runtime = self
                .allocations_runtime
                .as_ref()
                .ok_or(AllocationFailure::Admission(
                    mw_core::allocations::AllocationRuntimeError::Unavailable,
                ))?;
            let capture = runtime.begin_request_capture().await;
            let view = capture
                .capture_view(&self.config.allocations)
                .map_err(AllocationFailure::Admission)?;
            drop(capture);
            match view {
                Some(view) => {
                    let permit = view
                        .begin_evaluation()
                        .await
                        .map_err(AllocationFailure::Admission)?;
                    (Some(view.snapshot()), Some(permit))
                }
                None => (None, None),
            }
        } else {
            (None, None)
        };
        let config = &self.config;
        let mut scoped = self.pipeline.scope_allocations(snapshot, permit, false);
        let verdict = gate::evaluate_tool_call(
            &mut scoped,
            &trace_id.to_string(),
            &self.session_id,
            &self.server.name,
            tool,
            params,
            self.call_counter,
            config,
        )
        .await;
        if scoped.allocation_failure().is_some() {
            Err(AllocationFailure::Observation)
        } else {
            Ok(verdict)
        }
    }

    /// Forward a request to the child on a fresh internal id.
    async fn forward(&mut self, method: &str, params: Value) -> Result<Value, ChildRequestError> {
        let child_id = self.next_child_id();
        self.child
            .request(child_id, method, params, self.child_timeout())
            .await
    }

    /// Handle one framed client request and return the response Value(s) to
    /// write back (a plain response, a JSON-RPC error, or a batch array).
    async fn handle_request(&mut self, id: Value, method: &str, params: &Value) -> Value {
        let gating = self.config.enabled && self.gateway.enabled;
        match method {
            "initialize" => {
                // Intercept for the client with honest capabilities, and
                // forward verbatim to the child so it completes its own
                // handshake (real servers require it before tools/list).
                let requested = params.get("protocolVersion").and_then(Value::as_str);
                let response = framing::initialize_response(&id, requested, &self.server.name);
                if let Err(error) = self.forward("initialize", params.clone()).await {
                    tracing::warn!(%error, "MCP child initialize failed; continuing (tools/list will surface the failure)");
                }
                response
            }
            "tools/list" => {
                let forwarded = match self.forward("tools/list", params.clone()).await {
                    Ok(response) => response,
                    Err(error) => return self.child_failure_response(&id, &error),
                };
                if gating {
                    with_id(
                        project_tools_list(&forwarded, &self.server.name, &self.server.tools_deny),
                        &id,
                    )
                } else {
                    with_id(forwarded, &id)
                }
            }
            "tools/call" => {
                let Some(tool) = params.get("name").and_then(Value::as_str) else {
                    return error_response(
                        Some(&id),
                        framing::INVALID_REQUEST,
                        "tools/call requires a string 'name' parameter",
                    );
                };
                // Without a daemon owner this process decides alone: kill
                // switch and tools_deny refuse before any evaluation. With an
                // owner, the owner refuses (and audits) both; the same checks
                // run here only if it hands the call back.
                if self.owner_client.is_none()
                    && let Some(reason) = self.local_refusal(tool).await
                {
                    return json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": blocked_tool_result(&reason),
                    });
                }
                if gating || self.owner_client.is_some() {
                    let verdict = match self.evaluate(tool, params).await {
                        Ok(verdict) => verdict,
                        Err(_) => {
                            return error_response(
                                Some(&id),
                                framing::INTERNAL_ERROR,
                                if self.owner_client.is_some() {
                                    owner::UNAVAILABLE_MESSAGE
                                } else {
                                    crate::allocations_runtime::ALLOCATION_UNAVAILABLE_MESSAGE
                                },
                            );
                        }
                    };
                    if !verdict.allowed {
                        return json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": blocked_tool_result(&verdict.reason),
                        });
                    }
                }
                // Allowed: forward verbatim and relay the child's result.
                let forwarded = match self.forward("tools/call", params.clone()).await {
                    Ok(response) => response,
                    Err(error) => return self.child_failure_response(&id, &error),
                };
                with_id(forwarded, &id)
            }
            other => {
                // Frozen MVP surface: `$`-prefixed (LSP-style) and unknown
                // methods get method-not-found; they are never forwarded.
                framing::method_not_found_response(&id, other)
            }
        }
    }

    fn child_failure_response(&self, id: &Value, error: &ChildRequestError) -> Value {
        self.record_failure(match error {
            ChildRequestError::Timeout => FailureKind::ChildTimeout,
            ChildRequestError::ChildClosed => FailureKind::ChildClosed,
            ChildRequestError::Transport(_) => FailureKind::ChildTransport,
        });
        if self.gateway.on_error == "allow" {
            // Fail transparent: surface the honest transport error.
            error_response(Some(id), framing::INTERNAL_ERROR, &error.to_string())
        } else {
            // Fail closed (default deny): an isError block result.
            with_id(
                json!({"result": blocked_tool_result(&error.to_string())}),
                id,
            )
        }
    }

    fn record_failure(&self, kind: FailureKind) {
        if let Some(reporter) = &self.diagnostics {
            reporter.record(kind);
        }
    }

    /// Run the session to completion: read client lines, dispatch, write
    /// responses. Returns when the client closes stdin (EOF), the child
    /// transport dies, or a stdout write fails.
    pub async fn run(
        &mut self,
        reader: &mut (impl tokio::io::AsyncRead + Unpin),
        writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    ) -> Result<(), String> {
        if !self.gateway.enabled {
            tracing::warn!(
                server = %self.server.name,
                "mcp_gateway is disabled — running as inert passthrough (no gating, no audit)"
            );
        } else if !self.config.enabled {
            tracing::warn!("proxy config.enabled is false — MCP gateway runs as inert passthrough");
        }

        let mut lines = BufReader::new(reader).lines();
        loop {
            let line = match lines.next_line().await {
                Ok(Some(line)) => line,
                Ok(None) => {
                    tracing::info!("MCP client closed stdin; terminating session");
                    break;
                }
                // Invalid-UTF-8 (and other recoverable read errors) must
                // never kill the session — the spec guarantees garbage lines
                // cannot terminate the gateway. Log-and-skip; only EOF ends
                // the session. (Blind-review C1: a stray 0xFF byte on stdin
                // previously returned Err and tore down the session.)
                Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {
                    tracing::warn!(
                        error = %error,
                        "skipping MCP client stdin line with invalid UTF-8"
                    );
                    continue;
                }
                Err(error) if client_disconnected(error.kind()) => {
                    tracing::info!("MCP client disconnected; terminating session");
                    break;
                }
                Err(error) => {
                    self.record_failure(FailureKind::ClientRead);
                    return Err(format!(
                        "failed to read MCP client stdin ({:?})",
                        error.kind()
                    ));
                }
            };

            let mut responses: Vec<Value> = Vec::new();
            for framed in framing::frame_line(&line) {
                match framed {
                    FramedLine::Skip => {
                        tracing::warn!(line = %truncate_for_log(&line), "skipping non-JSON MCP client line");
                    }
                    FramedLine::Error { id, code, message } => {
                        responses.push(error_response(id.as_ref(), code, &message));
                    }
                    FramedLine::Notification { method, params } => {
                        // All client notifications pass through, including
                        // notifications/cancelled — tolerated, not demuxed;
                        // cancellation belongs to the child.
                        if let Err(error) = self.child.notify(&method, params).await {
                            self.record_failure(FailureKind::NotificationDelivery);
                            tracing::warn!(%error, "failed to forward MCP client notification");
                        }
                    }
                    FramedLine::Request { id, method, params } => {
                        let response = self.handle_request(id, &method, &params).await;
                        responses.push(response);
                    }
                }
            }

            // JSON-RPC batch responses must be arrays when the request was
            // a multi-element batch; single responses stay single objects.
            let payload = if responses.len() > 1 {
                Value::Array(responses)
            } else if let Some(single) = responses.into_iter().next() {
                single
            } else {
                continue;
            };
            let write_result = async {
                writer.write_all(payload.to_string().as_bytes()).await?;
                writer.write_all(b"\n").await?;
                writer.flush().await
            };
            if let Err(error) = write_result.await {
                if client_disconnected(error.kind()) {
                    tracing::info!("MCP client disconnected before reading the response");
                    break;
                }
                self.record_failure(FailureKind::ClientWrite);
                return Err(format!(
                    "failed to write MCP client response ({:?})",
                    error.kind()
                ));
            }
        }

        self.child
            .kill()
            .await
            .map_err(|error| cleanup_failure_message(&error))?;
        Ok(())
    }
}

fn cleanup_failure_message(error: &std::io::Error) -> String {
    format!(
        "MCP child cleanup failed: {}",
        truncate_for_log(&error.to_string())
    )
}

fn finish_with_cleanup<T>(
    result: Result<T, String>,
    cleanup: std::io::Result<()>,
) -> Result<T, String> {
    match cleanup {
        Ok(()) => result,
        Err(error) => {
            let cleanup = cleanup_failure_message(&error);
            match result {
                Ok(_) => Err(cleanup),
                Err(primary) => Err(format!("{primary}; {cleanup}")),
            }
        }
    }
}

fn client_disconnected(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
    )
}

fn truncate_for_log(line: &str) -> String {
    if line.chars().count() <= 200 {
        line.to_string()
    } else {
        // Multi-byte-safe: char-bounded truncation (byte-slicing at a UTF-8
        // boundary panics — mini-cascade HIGH fix).
        let cut: String = line.chars().take(200).collect();
        format!("{cut}…")
    }
}

/// Run the gateway entrypoint: build the session, serve the client over
/// this process's stdio, and kill the child on completion. A SIGTERM/SIGINT
/// signal resolves the returned future WITHOUT `process::exit`, so the
/// session (and the child via `kill_on_drop`) is dropped gracefully —
/// blind-review I3: `process::exit` skips destructors and orphans the child.
pub async fn run_gateway(
    config: ModelWardenConfig,
    gateway: McpGatewayConfig,
    server: McpServerConfig,
    kill_switch: Arc<mw_core::kill_switch::KillSwitchState>,
) -> Result<(), String> {
    run_gateway_inner(config, gateway, server, kill_switch, None).await
}

/// CLI-only reporting to the dashboard associated with this saved config.
/// Embedded gateways keep their existing side-effect boundary.
pub async fn run_gateway_with_diagnostics(
    config: ModelWardenConfig,
    gateway: McpGatewayConfig,
    server: McpServerConfig,
    kill_switch: Arc<mw_core::kill_switch::KillSwitchState>,
    config_path: std::path::PathBuf,
) -> Result<(), String> {
    run_gateway_inner(config, gateway, server, kill_switch, Some(config_path)).await
}

async fn run_gateway_inner(
    config: ModelWardenConfig,
    gateway: McpGatewayConfig,
    server: McpServerConfig,
    kill_switch: Arc<mw_core::kill_switch::KillSwitchState>,
    diagnostics: Option<std::path::PathBuf>,
) -> Result<(), String> {
    let owner_path = diagnostics.as_deref();
    let mut session =
        match McpSession::start_with_owner(config, gateway, server, kill_switch, owner_path) {
            Ok(session) => session,
            Err(failure) => {
                if let Some(path) = diagnostics {
                    let delivery = crate::mcp_diagnostics::report(&path, failure.kind).await;
                    eprintln!("{}", delivery.description());
                }
                return Err(failure.message);
            }
        };
    if let Some(path) = diagnostics {
        session = session.with_diagnostics(path);
    }
    let mut reader = tokio::io::stdin();
    let mut writer = tokio::io::stdout();
    let result = tokio::select! {
        // Keep the nested evaluation state off the outer CLI future's stack.
        result = Box::pin(session.run(&mut reader, &mut writer)) => result,
        shutdown = crate::platform_shutdown::wait_for_shutdown() => {
            match shutdown {
                Ok(reason) => {
                    tracing::warn!(%reason, "gateway shutdown requested; shutting down gracefully");
                    Ok(())
                }
                Err(error) => Err(format!("failed to wait for a shutdown signal: {error}")),
            }
        }
    };
    // Stop the child before waiting on diagnostic delivery, including signals
    // and fatal client I/O. Reporter owns and bounds its shutdown work.
    let cleanup = session.child.kill().await;
    if let Some(reporter) = session.diagnostics.take() {
        reporter.finish().await;
    }
    finish_with_cleanup(result, cleanup)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_match_follows_denylist_style() {
        assert!(wildcard_match("danger*", "danger_tool"));
        assert!(wildcard_match("*write", "file_write"));
        assert!(wildcard_match("sh*", "shell"));
        assert!(wildcard_match("exact", "exact"));
        assert!(!wildcard_match("danger*", "echo"));
        assert!(!wildcard_match("exact", "Exact"));
        assert!(wildcard_match("*", "anything"));
        // Malformed patterns never match (same policy as pipeline denylist).
        assert!(!wildcard_match("(unclosed*", "whatever"));
    }

    #[test]
    fn denied_tool_matches_raw_and_qualified_names() {
        let deny = vec!["danger*".to_string()];
        assert_eq!(denied_tool("fs", "danger_tool", &deny), Some("danger*"));
        assert_eq!(denied_tool("fs", "echo", &deny), None);

        let qualified_only = vec!["fs:shell".to_string()];
        assert_eq!(
            denied_tool("fs", "shell", &qualified_only),
            Some("fs:shell")
        );

        let bare_only = vec!["shell".to_string()];
        assert_eq!(denied_tool("fs", "shell", &bare_only), Some("shell"));
        // A different server's same-named tool matches the bare pattern too
        // (per-server config means the pattern applies within this server).
        assert_eq!(denied_tool("other", "shell", &bare_only), Some("shell"));
    }

    #[test]
    fn truncate_for_log_caps_long_lines() {
        let long = "x".repeat(500);
        assert!(truncate_for_log(&long).chars().count() <= 201);
        assert_eq!(truncate_for_log("short"), "short");
    }

    #[test]
    fn cleanup_only_failure_is_returned_with_bounded_secondary_text() {
        let error = finish_with_cleanup::<()>(Ok(()), Err(std::io::Error::other("x".repeat(500))))
            .expect_err("cleanup failure must fail closed");
        assert!(error.starts_with("MCP child cleanup failed: "));
        assert!(error.chars().count() <= "MCP child cleanup failed: ".chars().count() + 201);
    }

    #[test]
    fn earlier_primary_result_remains_primary_when_cleanup_also_fails() {
        let error = finish_with_cleanup::<()>(
            Err("primary client failure".to_string()),
            Err(std::io::Error::other("secondary cleanup failure")),
        )
        .expect_err("primary failure must remain an error");
        assert!(error.starts_with("primary client failure; MCP child cleanup failed: "));
        assert!(error.ends_with("secondary cleanup failure"));
    }

    #[test]
    fn project_tools_list_hides_denied_tools() {
        let child_response = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "result": {"tools": [
                {"name": "echo", "description": "echo"},
                {"name": "danger_tool", "description": "bad"},
                {"name": "file_write", "description": "write"},
                {"name": "read_file", "description": "ok"}
            ]}
        });
        let deny = vec!["danger*".to_string(), "*write".to_string()];
        let projected = project_tools_list(&child_response, "fs", &deny);
        let tools = projected["result"]["tools"].as_array().unwrap();
        let names: Vec<&str> = tools
            .iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .collect();
        assert_eq!(names, vec!["echo", "read_file"]);
        // The envelope (id) is preserved.
        assert_eq!(projected["id"], json!(7));
    }

    #[test]
    fn project_tools_list_passes_through_without_denylist_or_shape() {
        let response = json!({"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "a"}]}});
        assert_eq!(project_tools_list(&response, "fs", &[]), response);

        // Non-array tools bodies are untouched.
        let weird = json!({"jsonrpc": "2.0", "id": 1, "result": {"tools": "not-a-list"}});
        assert_eq!(project_tools_list(&weird, "fs", &["*".to_string()]), weird);

        // Missing result is untouched.
        let error = json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "x"}});
        assert_eq!(project_tools_list(&error, "fs", &["*".to_string()]), error);
    }

    #[tokio::test]
    async fn session_run_survives_garbage_and_answers_initialize() {
        let config = ModelWardenConfig::default_valid();
        let gateway = McpGatewayConfig {
            enabled: true,
            ..Default::default()
        };
        let server = McpServerConfig {
            name: "fake".into(),
            command: vec!["cat".into()],
            ..Default::default()
        };
        let kill_switch = Arc::new(mw_core::kill_switch::KillSwitchState::new(
            &config.kill_switch,
        ));
        let mut session = McpSession::new(config, gateway, server, kill_switch).expect("session");
        // Direct handle_request checks keep this unit fast and deterministic.
        let response = session
            .handle_request(
                json!(1),
                "initialize",
                &json!({"protocolVersion": "2025-06-18"}),
            )
            .await;
        assert_eq!(response["result"]["protocolVersion"], "2025-06-18");
        assert!(response["result"]["capabilities"]["tools"].is_object());

        // Unknown / $-prefixed methods get method-not-found and never crash.
        let response = session
            .handle_request(json!(2), "$/cancel", &json!({}))
            .await;
        assert_eq!(response["error"]["code"], json!(framing::METHOD_NOT_FOUND));
        let response = session
            .handle_request(json!(3), "sampling/createMessage", &json!({}))
            .await;
        assert_eq!(response["error"]["code"], json!(framing::METHOD_NOT_FOUND));

        // tools/call without a name parameter is an invalid request.
        let response = session
            .handle_request(json!(4), "tools/call", &json!({"arguments": {}}))
            .await;
        assert_eq!(response["error"]["code"], json!(framing::INVALID_REQUEST));

        session.child.kill().await.expect("MCP child cleanup");
    }
}
