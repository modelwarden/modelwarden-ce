use crate::credentials::SecretReference;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Transport used by the MCP gateway to reach a configured MCP server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpServerTransport {
    /// Local child process communicating over newline-delimited JSON-RPC stdio.
    #[default]
    Stdio,
    /// Opt-in, offline Linux sandbox. A distinct transport also lets an
    /// older binary reject the request instead of running ordinary stdio.
    IsolatedStdio,
    /// Explicit local Docker Linux guest, pinned by full image ID.
    ContainerStdio,
    /// Remote MCP server speaking Streamable HTTP (`POST` JSON or `text/event-stream`,
    /// tracking `Mcp-Session-Id` and sending `DELETE` on session close).
    StreamableHttp,
    /// Legacy remote MCP server speaking HTTP SSE (`GET` SSE stream advertising
    /// a same-origin `event: endpoint` + `POST` JSON-RPC requests).
    Sse,
}

impl McpServerTransport {
    pub fn is_stdio(&self) -> bool {
        matches!(
            self,
            Self::Stdio | Self::IsolatedStdio | Self::ContainerStdio
        )
    }

    fn is_default_stdio(&self) -> bool {
        *self == Self::Stdio
    }

    pub fn is_remote(&self) -> bool {
        !self.is_stdio()
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Redact query/fragment components of a URL for safe `Debug` output.
pub(crate) fn redacted_url_for_debug(raw: &str) -> String {
    match reqwest::Url::parse(raw.trim()) {
        Ok(mut url) => {
            if url.query().is_some() {
                url.set_query(Some("[REDACTED]"));
            }
            if url.fragment().is_some() {
                url.set_fragment(None);
            }
            let _ = url.set_username("");
            let _ = url.set_password(None);
            url.to_string()
        }
        Err(_) => "[INVALID_URL]".to_string(),
    }
}

/// Per-server entry for the MCP gateway (stdio child or remote HTTP/SSE).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct McpServerConfig {
    /// Logical server name. Surfaced as the ToolCall provider `mcp:{name}`
    /// and in the qualified tool name `{name}:{tool}`.
    pub name: String,

    /// Local stdio (default), isolated stdio, Streamable HTTP, or SSE.
    #[serde(default, skip_serializing_if = "McpServerTransport::is_default_stdio")]
    pub transport: McpServerTransport,

    /// Isolated stdio only. Keys are relative to /work inside the child.
    /// Values are explicit absolute paths to ordinary host files.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub read_only_files: BTreeMap<String, String>,

    /// Public HTTPS origins the host may GET on this isolated server's behalf.
    /// No grant means no broker. The sandbox never receives a network interface.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub https_origins: Vec<String>,
    /// Local Linux image ID for container_stdio. No registry pull or tag lookup.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_image_id: Option<String>,

    /// Child argv (`stdio` transport only). `command[0]` is the executable;
    /// the rest are arguments.
    pub command: Vec<String>,

    /// External values for selected argv indices (`stdio` transport only).
    /// Referenced positions in `command` must contain an empty placeholder.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub command_refs: BTreeMap<usize, SecretReference>,

    /// Explicit additions to a local child's environment. Isolated stdio
    /// uses private HOME and TMPDIR values and a fixed PATH.
    pub env: BTreeMap<String, String>,

    /// External environment values (`stdio` transport only). A key must not
    /// also occur in `env`.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub env_refs: BTreeMap<String, SecretReference>,

    /// Remote MCP endpoint URL (`streamable_http` or `sse` transport only).
    /// Must use `https://` unless `allow_loopback` is true and the target is
    /// a loopback host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,

    /// Optional Bearer authentication secret reference for remote transports.
    /// Applied as `Authorization: Bearer <secret>` at session startup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_ref: Option<SecretReference>,

    /// Additional literal HTTP headers sent on remote MCP requests.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,

    /// External secret-backed HTTP headers sent on remote MCP requests.
    /// Header names must not collide case-insensitively with `headers` or
    /// `auth_ref`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers_refs: BTreeMap<String, SecretReference>,

    /// Explicitly opt in to loopback remote MCP URLs (including local
    /// `http://127.0.0.1:...` / `http://localhost:...`). Disabled by default
    /// so remote MCP configs fail closed against localhost SSRF.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_loopback: bool,

    /// Tool name denylist for this server (denylist wildcard style: `*` is
    /// a wildcard segment, everything else is a literal match). Denied
    /// tools are hidden from `tools/list` projections and rejected at
    /// `tools/call` time.
    pub tools_deny: Vec<String>,

    /// Evaluation mode. MVP frozen surface: only `"pipeline"` (route
    /// synthesized tool calls through the standard heuristic → judge →
    /// arbitration pipeline).
    pub evaluate: String,
}

impl std::fmt::Debug for McpServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let debug_url = self.url.as_deref().map(redacted_url_for_debug);
        f.debug_struct("McpServerConfig")
            .field("name", &self.name)
            .field("transport", &self.transport)
            .field("read_only_files", &self.read_only_files.len())
            .field("https_origins", &self.https_origins.len())
            .field("container_image", &self.container_image_id.is_some())
            .field("command", &"[REDACTED]")
            .field("command_refs", &"[REFERENCES]")
            .field("env", &"[REDACTED]")
            .field("env_refs", &"[REFERENCES]")
            .field("url", &debug_url)
            .field("auth_ref", &self.auth_ref.as_ref().map(|_| "[REFERENCE]"))
            .field("headers", &"[REDACTED]")
            .field("headers_refs", &"[REFERENCES]")
            .field("allow_loopback", &self.allow_loopback)
            .field("tools_deny", &self.tools_deny)
            .field("evaluate", &self.evaluate)
            .finish()
    }
}

impl Default for McpServerConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            transport: McpServerTransport::Stdio,
            read_only_files: BTreeMap::new(),
            https_origins: Vec::new(),
            container_image_id: None,
            command: Vec::new(),
            command_refs: BTreeMap::new(),
            env: BTreeMap::new(),
            env_refs: BTreeMap::new(),
            url: None,
            auth_ref: None,
            headers: BTreeMap::new(),
            headers_refs: BTreeMap::new(),
            allow_loopback: false,
            tools_deny: Vec::new(),
            evaluate: "pipeline".to_string(),
        }
    }
}

/// Action taken when `tools/list` description scanning detects a poisoned MCP
/// tool definition.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpPoisonAction {
    /// Drop poisoned tools from `tools/list` projections and refuse any direct
    /// `tools/call` targeting them. Default (fail closed).
    #[default]
    DropAndBlock,
    /// Strip suspicious invisible/bidi Unicode characters, prepend a visible
    /// warning banner to the tool description, and force Judge review on
    /// `tools/call`.
    Flag,
    /// Pass `tools/list` through unchanged and emit an audit event per
    /// poisoned tool.
    AuditOnly,
}

/// Pinning mode for MCP tool-schema rug-pull protection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpPinMode {
    /// Trust On First Use: first clean observation of a tool is pinned in
    /// `<config_dir>/mcp-tool-pins.json`; any later mutation is flagged as drift.
    #[default]
    Tofu,
    /// Only tools already pinned in `<config_dir>/mcp-tool-pins.json` with a
    /// matching canonical SHA-256 digest are admitted; unpinned tools trigger
    /// `on_drift`.
    StrictLockfile,
}

/// Action taken when an MCP tool's canonical schema digest drifts from its
/// pinned digest (or is unpinned in `strict_lockfile` mode).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpDriftAction {
    /// Quarantine the drifted tool and reject `tools/call` with a clear
    /// digest/diff error and audit event. Default (fail closed).
    #[default]
    Block,
    /// Mark the tool as drifted and route `tools/call` through interactive
    /// operator approval holding the structural diff summary (never silently
    /// mutating the lockfile).
    Ask,
    /// Emit a warning and audit event while allowing `tools/call`.
    Warn,
}

fn default_schema_pinning_enabled() -> bool {
    true
}

fn default_detect_http_session_drift() -> bool {
    true
}

fn default_max_pinned_tools() -> usize {
    4096
}

/// Cryptographic MCP tool-schema pinning & rug-pull drift guard configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct McpSchemaPinningConfig {
    /// Enable cryptographic SHA-256 tool-schema pinning & drift detection.
    /// Default `true`.
    #[serde(default = "default_schema_pinning_enabled")]
    pub enabled: bool,

    /// Pinning policy (`tofu` default | `strict_lockfile`).
    #[serde(default)]
    pub mode: McpPinMode,

    /// Action taken on schema drift or unpinned tool in `strict_lockfile` mode
    /// (`block` default | `ask` | `warn`).
    #[serde(default)]
    pub on_drift: McpDriftAction,

    /// Detect mid-session `tools[]` schema drift on HTTP LLM requests
    /// (`/v1/messages`, `/v1/chat/completions`, `/v1/responses`) using a
    /// bounded in-memory digest LRU. Default `true`.
    #[serde(default = "default_detect_http_session_drift")]
    pub detect_http_session_drift: bool,

    /// Maximum total pinned tool entries retained in `mcp-tool-pins.json`
    /// (`1..=65536`, default `4096`).
    #[serde(default = "default_max_pinned_tools")]
    pub max_pinned_tools: usize,
}

impl Default for McpSchemaPinningConfig {
    fn default() -> Self {
        Self {
            enabled: default_schema_pinning_enabled(),
            mode: McpPinMode::default(),
            on_drift: McpDriftAction::default(),
            detect_http_session_drift: default_detect_http_session_drift(),
            max_pinned_tools: default_max_pinned_tools(),
        }
    }
}

impl McpSchemaPinningConfig {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if self.max_pinned_tools == 0 || self.max_pinned_tools > 65_536 {
            errors.push(
                "mcp_gateway.schema_pinning.max_pinned_tools must be between 1 and 65536"
                    .to_string(),
            );
        }
        errors
    }
}

fn default_scan_tool_descriptions() -> bool {
    true
}

/// MCP stdio gateway configuration.
///
/// # Reload semantics
///
/// Child processes are NOT hot-reloaded. A running `mw-proxy mcp` session
/// keeps its original transport, read-only file grants, command, environment
/// and tool policy for the lifetime of the process. Changes to the
/// configuration take effect on the next gateway connection (the stdio
/// subcommand is one client per process, so restarting `mw-proxy mcp`
/// applies the new configuration). This mirrors the MVP decision that the
/// gateway supervises exactly one child per process.
///
/// # `enabled: false`
///
/// Inspection is inert. The selected transport still applies, including any
/// isolation. The gateway runs as a transparent passthrough (framing and
/// forwarding only — no tools_deny projection, no pipeline evaluation, no
/// audit). Per the workspace decision that a disabled feature never
/// changes default behavior.
///
/// # `on_error`
///
/// Gateway-infrastructure failures (child spawn, per-request timeout,
/// child transport EOF). `"deny"` (default, fail closed) surfaces a
/// `tools/call` JSON-RPC result with `isError: true`; `"allow"` (fail
/// transparent) surfaces a JSON-RPC error object describing the transport
/// failure instead. Neither path ever crashes the session.
/// Controls when `mcp_gateway` collapses a server's `tools/list` catalog into
/// the prefix-cache-safe 2-tool lazy surface (`search_tools` + `call_tool`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LazyToolsMode {
    /// Switch to `[search_tools, call_tool]` automatically when the projected
    /// `tools/list` schema token estimate exceeds `max_eager_schema_tokens`.
    #[default]
    Auto,
    /// Always expose all projected downstream tools directly in `tools/list`.
    Eager,
    /// Always expose the fixed 2-tool `[search_tools, call_tool]` surface.
    Lazy,
}

impl LazyToolsMode {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

fn default_strict_schema_normalize() -> bool {
    true
}

fn is_true(value: &bool) -> bool {
    *value
}

fn default_max_eager_schema_tokens() -> usize {
    4096
}

fn is_default_max_eager_schema_tokens(value: &usize) -> bool {
    *value == default_max_eager_schema_tokens()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct McpGatewayConfig {
    /// Master switch. When false, the gateway is transparent passthrough.
    pub enabled: bool,

    /// Fail-open (`allow`) vs fail-closed (`deny`) for gateway
    /// infrastructure errors. Default deny.
    pub on_error: String,

    /// Configured MCP stdio servers.
    pub servers: Vec<McpServerConfig>,

    /// Per-request timeout for child round-trips (tools/list, tools/call,
    /// initialize forwarding). Default 60 seconds.
    pub request_timeout_secs: u64,

    /// Scan child `tools/list` definitions for prompt-injection and
    /// description-poisoning payloads. Default true (inert when the gateway or
    /// proxy safety is disabled).
    #[serde(default = "default_scan_tool_descriptions")]
    pub scan_tool_descriptions: bool,

    /// Action taken when a tool in `tools/list` matches poisoning detection.
    /// Default `drop_and_block` (fail closed).
    #[serde(default)]
    pub on_poisoned_tool: McpPoisonAction,

    /// Cryptographic MCP tool-schema pinning & rug-pull drift guard.
    #[serde(default, skip_serializing_if = "McpSchemaPinningConfig::is_default")]
    pub schema_pinning: McpSchemaPinningConfig,

    /// Auto-normalize every tool's `inputSchema` so it satisfies OpenAI
    /// `strict: true`, Gemini `functionDeclarations`, and Claude `input_schema`.
    /// Default `true`.
    #[serde(
        default = "default_strict_schema_normalize",
        skip_serializing_if = "is_true"
    )]
    pub strict_schema_normalize: bool,

    /// Token-tax ceiling (`bytes / 4`) above which `LazyToolsMode::Auto`
    /// switches `tools/list` to the deterministic 2-tool lazy surface.
    /// Default `4096`.
    #[serde(
        default = "default_max_eager_schema_tokens",
        skip_serializing_if = "is_default_max_eager_schema_tokens"
    )]
    pub max_eager_schema_tokens: usize,

    /// Lazy-tool exposure mode (`auto`, `eager`, `lazy`). Default `auto`.
    #[serde(default, skip_serializing_if = "LazyToolsMode::is_default")]
    pub lazy_tools_mode: LazyToolsMode,
}

impl Default for McpGatewayConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            on_error: "deny".to_string(),
            servers: Vec::new(),
            request_timeout_secs: 60,
            scan_tool_descriptions: default_scan_tool_descriptions(),
            on_poisoned_tool: McpPoisonAction::default(),
            schema_pinning: McpSchemaPinningConfig::default(),
            strict_schema_normalize: default_strict_schema_normalize(),
            max_eager_schema_tokens: default_max_eager_schema_tokens(),
            lazy_tools_mode: LazyToolsMode::Auto,
        }
    }
}

impl McpGatewayConfig {
    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if !matches!(self.on_error.as_str(), "allow" | "deny") {
            errors.push("mcp_gateway.on_error must be 'allow' or 'deny'".to_string());
        }
        if self.request_timeout_secs == 0 {
            errors.push("mcp_gateway.request_timeout_secs must be greater than 0".to_string());
        }
        if self.max_eager_schema_tokens == 0 {
            errors.push("mcp_gateway.max_eager_schema_tokens must be >= 1".to_string());
        }
        errors.extend(self.schema_pinning.validate());
        let mut seen_names = std::collections::BTreeSet::new();
        for (index, server) in self.servers.iter().enumerate() {
            let prefix = format!("mcp_gateway.servers[{index}]");
            if server.name.trim().is_empty() {
                errors.push(format!("{prefix}.name must be set"));
            } else if !seen_names.insert(server.name.clone()) {
                errors.push(format!(
                    "mcp_gateway server name '{}' is duplicated; server names must be unique",
                    server.name
                ));
            }
            errors.extend(
                server
                    .validate_launch()
                    .into_iter()
                    .map(|error| format!("{prefix}.{error}")),
            );
            for (entry_index, pattern) in server.tools_deny.iter().enumerate() {
                if pattern.trim().is_empty() {
                    errors.push(format!(
                        "{prefix}.tools_deny[{entry_index}] must not be empty"
                    ));
                }
            }
            if server.evaluate != "pipeline" {
                errors.push(format!(
                    "{prefix}.evaluate must be \"pipeline\" (the only supported mode)"
                ));
            }
        }
        errors
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeded_sandbox_grants_are_explicit_exact_and_transport_bound() {
        let mut seed = 0x312c_fed0u32;
        for i in 0..64 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            let host = format!("docs-{seed}.example.test");
            let mut cfg = McpServerConfig {
                name: "reader".into(),
                transport: McpServerTransport::ContainerStdio,
                command: vec!["/opt/reader".into()],
                container_image_id: Some(format!("sha256:{seed:064x}")),
                https_origins: vec![format!("https://{host}:8443")],
                ..Default::default()
            };
            assert!(
                cfg.validate_launch().is_empty(),
                "seed {seed} iteration {i}"
            );
            let encoded = serde_json::to_string(&cfg).unwrap();
            assert_eq!(cfg, serde_json::from_str(&encoded).unwrap());
            for bad in [
                format!("http://{host}"),
                format!("https://{host}/docs"),
                format!("https://*.{host}"),
                format!("https://user@{host}"),
                format!("https://{host}?key=fixture"),
                "https://127.0.0.1".into(),
                "https://[::1]".into(),
            ] {
                cfg.https_origins = vec![bad];
                assert!(
                    !cfg.validate_launch().is_empty(),
                    "seed {seed} iteration {i}"
                );
            }
            cfg.transport = McpServerTransport::Stdio;
            cfg.container_image_id = None;
            cfg.https_origins = vec![format!("https://{host}")];
            assert!(!cfg.validate_launch().is_empty(), "seed {seed}");
        }
    }

    #[test]
    fn isolated_stdio_is_explicit_and_survives_roundtrip() {
        let value = serde_json::json!({
            "name":"notes", "transport":"isolated_stdio",
            "command":["python3", "/work/server.py"],
            "read_only_files":{"server.py":"/srv/notes/server.py"}
        });
        let server: McpServerConfig = serde_json::from_value(value.clone()).unwrap();
        let saved = serde_json::to_value(&server).unwrap();
        assert_eq!(saved["transport"], value["transport"]);
        assert_eq!(saved["read_only_files"], value["read_only_files"]);
        assert!(!server.transport.is_remote());
        assert!(!format!("{server:?}").contains("/srv/notes"));
        let legacy = serde_json::to_value(McpServerConfig::default()).unwrap();
        assert!(legacy.get("transport").is_none());
        assert!(legacy.get("read_only_files").is_none());
    }

    #[test]
    fn a_file_grant_without_isolation_never_falls_back_to_stdio() {
        let server: McpServerConfig = serde_json::from_value(serde_json::json!({
            "name":"notes", "command":["python3","server.py"],
            "read_only_files":{"server.py":"/srv/notes/server.py"}
        }))
        .unwrap();
        assert!(!server.validate_launch().is_empty());
    }

    #[test]
    fn seeded_isolation_grants_are_tied_to_safe_names_and_transport() {
        let mut seed = 0x5c71_0d5a_u32;
        for _ in 0..128 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            let leaf = format!("note-{seed:x}.txt");
            let target = format!("docs/{leaf}");
            let source = format!("/srv/public/{leaf}");
            let mut s = McpServerConfig {
                name: "docs".into(),
                transport: McpServerTransport::IsolatedStdio,
                command: vec!["python3".into(), "server.py".into()],
                read_only_files: BTreeMap::from([(target.clone(), source.clone())]),
                ..Default::default()
            };
            let supported = cfg!(all(
                target_os = "linux",
                any(target_arch = "aarch64", target_arch = "x86_64")
            ));
            assert_eq!(s.validate_launch().is_empty(), supported, "seed={seed:x}");
            for bad in ["../", "./", "/", "docs//", "dir/../", "docs\\", "a\0", "\n"] {
                let mut candidate = s.clone();
                candidate.read_only_files =
                    BTreeMap::from([(format!("{bad}{leaf}"), source.clone())]);
                assert!(
                    !candidate.validate_launch().is_empty(),
                    "seed={seed:x} target={bad:?}"
                );
            }
            for bad in [&leaf, &format!("/tmp/../{leaf}"), &format!("/tmp//{leaf}")] {
                let mut candidate = s.clone();
                candidate
                    .read_only_files
                    .insert(target.clone(), bad.clone());
                assert!(
                    !candidate.validate_launch().is_empty(),
                    "seed={seed:x} invalid source"
                );
            }
            for name in ["HOME", "PATH", "TMPDIR"] {
                let mut candidate = s.clone();
                candidate.env.insert(name.into(), "/work".into());
                assert!(
                    !candidate.validate_launch().is_empty(),
                    "seed={seed:x} name={name}"
                );
            }
            for transport in [
                McpServerTransport::Stdio,
                McpServerTransport::Sse,
                McpServerTransport::StreamableHttp,
            ] {
                let mut candidate = s.clone();
                candidate.transport = transport;
                if transport.is_remote() {
                    candidate.command.clear();
                    candidate.url = Some("https://example.test/mcp".into());
                }
                assert!(
                    !candidate.validate_launch().is_empty(),
                    "seed={seed:x} transport={transport:?}"
                );
            }
            s.read_only_files.insert("docs".into(), source);
            assert!(
                !s.validate_launch().is_empty(),
                "seed={seed:x} overlapping targets"
            );
        }
    }

    #[test]
    fn default_is_disabled_with_deny_and_empty_servers() {
        let config = McpGatewayConfig::default();
        assert!(!config.enabled, "gateway must be opt-in by default");
        assert_eq!(config.on_error, "deny");
        assert!(config.servers.is_empty());
        assert_eq!(config.request_timeout_secs, 60);
        assert!(config.scan_tool_descriptions);
        assert_eq!(config.on_poisoned_tool, McpPoisonAction::DropAndBlock);
    }

    #[test]
    fn server_defaults_use_pipeline_evaluation() {
        let server = McpServerConfig::default();
        assert_eq!(server.evaluate, "pipeline");
        assert!(server.command.is_empty());
        assert!(server.env.is_empty());
        assert!(server.tools_deny.is_empty());
    }

    #[test]
    fn missing_fields_use_defaults() {
        let config: McpGatewayConfig = serde_json::from_str(r#"{"enabled": true}"#).unwrap();
        assert!(config.enabled);
        assert_eq!(config.on_error, "deny");
        assert_eq!(config.request_timeout_secs, 60);
        assert!(config.scan_tool_descriptions);
        assert_eq!(config.on_poisoned_tool, McpPoisonAction::DropAndBlock);
    }

    #[test]
    fn poison_action_variants_deserialize_and_roundtrip() {
        for (raw, expected) in [
            ("drop_and_block", McpPoisonAction::DropAndBlock),
            ("flag", McpPoisonAction::Flag),
            ("audit_only", McpPoisonAction::AuditOnly),
        ] {
            let json_text = format!(
                r#"{{"enabled":true,"scan_tool_descriptions":false,"on_poisoned_tool":"{raw}"}}"#
            );
            let parsed: McpGatewayConfig = serde_json::from_str(&json_text).unwrap();
            assert!(!parsed.scan_tool_descriptions);
            assert_eq!(parsed.on_poisoned_tool, expected);
            let encoded = serde_json::to_string(&parsed).unwrap();
            let reparsed: McpGatewayConfig = serde_json::from_str(&encoded).unwrap();
            assert_eq!(reparsed, parsed);
        }
    }

    #[test]
    fn deserializes_full_server_entry() {
        let config: McpGatewayConfig = serde_json::from_str(
            r#"{
                "enabled": true,
                "on_error": "allow",
                "servers": [{
                    "name": "filesystem",
                    "command": ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
                    "env": {"NODE_ENV": "production"},
                    "tools_deny": ["rm*", "write_*"],
                    "evaluate": "pipeline"
                }]
            }"#,
        )
        .unwrap();
        assert_eq!(config.servers.len(), 1);
        let server = &config.servers[0];
        assert_eq!(server.name, "filesystem");
        assert_eq!(server.command[0], "npx");
        assert_eq!(
            server.env.get("NODE_ENV").map(String::as_str),
            Some("production")
        );
        assert_eq!(server.tools_deny, vec!["rm*", "write_*"]);
        assert_eq!(server.evaluate, "pipeline");
    }

    #[test]
    fn roundtrip_preserves_values() {
        let original = McpGatewayConfig {
            enabled: true,
            on_error: "allow".into(),
            servers: vec![McpServerConfig {
                name: "fake".into(),
                command: vec!["/bin/echo".into()],
                env: [("KEY".to_string(), "value".to_string())]
                    .into_iter()
                    .collect(),
                tools_deny: vec!["danger*".into()],
                evaluate: "pipeline".into(),
                ..Default::default()
            }],
            request_timeout_secs: 30,
            scan_tool_descriptions: false,
            on_poisoned_tool: McpPoisonAction::Flag,
            schema_pinning: McpSchemaPinningConfig {
                enabled: true,
                mode: McpPinMode::StrictLockfile,
                on_drift: McpDriftAction::Ask,
                detect_http_session_drift: false,
                max_pinned_tools: 1024,
            },
            strict_schema_normalize: false,
            max_eager_schema_tokens: 2048,
            lazy_tools_mode: LazyToolsMode::Lazy,
        };
        let serialized = serde_json::to_string(&original).unwrap();
        let deserialized: McpGatewayConfig = serde_json::from_str(&serialized).unwrap();
        assert_eq!(deserialized, original);
    }

    #[test]
    fn validate_rejects_empty_command_bad_on_error_and_zero_timeout() {
        let config: McpGatewayConfig = serde_json::from_str(
            r#"{
                "enabled": true,
                "on_error": "maybe",
                "request_timeout_secs": 0,
                "servers": [{"name": "x", "command": [], "tools_deny": ["", "ok"], "evaluate": "yolo"}]
            }"#,
        )
        .unwrap();
        let errors = config.validate();
        let joined = errors.join("\n");
        assert!(
            joined.contains("on_error must be 'allow' or 'deny'"),
            "{joined}"
        );
        assert!(joined.contains("request_timeout_secs"), "{joined}");
        assert!(joined.contains("command must list"), "{joined}");
        assert!(
            joined.contains("tools_deny[0] must not be empty"),
            "{joined}"
        );
        assert!(
            !joined.contains("tools_deny[1]"),
            "valid entry must pass: {joined}"
        );
        assert!(joined.contains("evaluate must be"), "{joined}");
    }

    #[test]
    fn validate_rejects_duplicate_and_missing_server_names() {
        let config: McpGatewayConfig = serde_json::from_str(
            r#"{
                "enabled": true,
                "servers": [
                    {"name": "dup", "command": ["a"]},
                    {"name": "dup", "command": ["b"]},
                    {"name": "  ", "command": ["c"]}
                ]
            }"#,
        )
        .unwrap();
        let errors = config.validate();
        let joined = errors.join("\n");
        assert!(joined.contains("duplicated"), "{joined}");
        assert!(joined.contains(".name must be set"), "{joined}");
    }

    #[test]
    fn validate_passes_for_valid_config() {
        let config: McpGatewayConfig = serde_json::from_str(
            r#"{
                "enabled": true,
                "servers": [{"name": "fs", "command": ["server"], "tools_deny": ["*"], "evaluate": "pipeline"}]
            }"#,
        )
        .unwrap();
        assert!(config.validate().is_empty(), "{:?}", config.validate());
    }

    #[test]
    fn bare_wildcard_is_a_valid_deny_pattern() {
        let config: McpGatewayConfig = serde_json::from_str(
            r#"{"enabled": true, "servers": [{"name": "x", "command": ["a"], "tools_deny": ["*"]}]}"#,
        )
        .unwrap();
        assert!(config.validate().is_empty());
    }

    #[test]
    fn remote_transport_configs_validate_and_redact_debug() {
        let config: McpGatewayConfig = serde_json::from_str(
            r#"{
                "enabled": true,
                "servers": [
                    {
                        "name": "remote-http",
                        "transport": "streamable_http",
                        "url": "https://mcp.example.test/v1?api_key=super-secret-token",
                        "auth_ref": {"kind": "environment", "name": "MCP_TOKEN"},
                        "headers": {"X-Custom": "secret-header-val"},
                        "headers_refs": {"X-Api-Key": {"kind": "environment", "name": "MCP_KEY"}}
                    },
                    {
                        "name": "local-sse",
                        "transport": "sse",
                        "url": "http://127.0.0.1:8090/sse",
                        "allow_loopback": true
                    }
                ]
            }"#,
        )
        .unwrap();
        assert!(config.validate().is_empty(), "{:?}", config.validate());
        let debug_text = format!("{:?}", config.servers[0]);
        assert!(!debug_text.contains("super-secret-token"), "{debug_text}");
        assert!(!debug_text.contains("secret-header-val"), "{debug_text}");
        assert!(!debug_text.contains("MCP_TOKEN"), "{debug_text}");
        assert!(!debug_text.contains("MCP_KEY"), "{debug_text}");
    }

    #[test]
    fn remote_transport_rejects_imds_loopback_and_plaintext_http() {
        for bad in [
            r#"{"name":"a","transport":"streamable_http","url":"http://mcp.example.test/mcp"}"#,
            r#"{"name":"b","transport":"streamable_http","url":"https://169.254.169.254/latest"}"#,
            r#"{"name":"c","transport":"sse","url":"http://127.0.0.1:8080/sse"}"#,
            r#"{"name":"d","transport":"sse","url":"https://127.0.0.1:8080/sse"}"#,
            r#"{"name":"e","transport":"streamable_http","url":"https://mcp.example.test/mcp","command":["echo"]}"#,
            r#"{"name":"f","transport":"stdio","command":["echo"],"url":"https://mcp.example.test/mcp"}"#,
        ] {
            let config: McpGatewayConfig =
                serde_json::from_str(&format!(r#"{{"enabled":true,"servers":[{bad}]}}"#)).unwrap();
            assert!(
                !config.validate().is_empty(),
                "expected validation failure for {bad}"
            );
        }
    }

    #[test]
    fn schema_pinning_defaults_skip_serialization_and_validate_bounds() {
        let cfg = McpGatewayConfig::default();
        assert!(cfg.schema_pinning.is_default());
        assert!(cfg.schema_pinning.enabled);
        assert_eq!(cfg.schema_pinning.mode, McpPinMode::Tofu);
        assert_eq!(cfg.schema_pinning.on_drift, McpDriftAction::Block);
        assert!(cfg.schema_pinning.detect_http_session_drift);
        assert_eq!(cfg.schema_pinning.max_pinned_tools, 4096);
        let serialized = serde_json::to_value(&cfg).unwrap();
        assert!(
            serialized.get("schema_pinning").is_none(),
            "default schema_pinning should be omitted on disk: {serialized}"
        );

        let mut bad_zero = McpGatewayConfig::default();
        bad_zero.schema_pinning.max_pinned_tools = 0;
        assert!(
            bad_zero
                .validate()
                .iter()
                .any(|e| e.contains("max_pinned_tools"))
        );

        let mut bad_huge = McpGatewayConfig::default();
        bad_huge.schema_pinning.max_pinned_tools = 65_537;
        assert!(
            bad_huge
                .validate()
                .iter()
                .any(|e| e.contains("max_pinned_tools"))
        );
    }
}
