//! Remote MCP transports: Streamable HTTP and Legacy SSE (Idea 030).
//!
//! Security & operational invariants:
//! - Outbound URLs pass [`mw_core::mcp_credentials::validate_remote_mcp_url`]
//!   and use [`mw_core::egress::global_client_factory`] (`no_proxy` unless
//!   explicitly configured, `redirect::Policy::none()`, PQC `rustls`, post-DNS
//!   IP-pinning blocking IMDS/link-local/unspecified/multicast/self-listener,
//!   and loopback blocked unless `allow_loopback: true`).
//! - Legacy SSE `event: endpoint` URLs must pass strict same-origin validation
//!   (identical scheme, normalized host, and effective port) plus egress SSRF
//!   validation before any credentialed POST is ever sent.
//! - Response bodies and SSE frames are strictly bounded by
//!   [`MAX_MCP_LINE_BYTES`] (16 MiB) and concurrency is bounded by
//!   [`MAX_INFLIGHT_REMOTE_REQUESTS`].
//! - Transport errors pass through [`mw_core::egress::format_reqwest_error`]
//!   so bearer tokens, custom headers, and URL query strings never leak.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use mw_core::config::{McpServerConfig, McpServerTransport};
use mw_core::egress::{self, ClientSpec, TrustZone};
use mw_core::mcp_credentials::{PreparedMcpRemoteCredentials, validate_remote_mcp_url};
use reqwest::Url;
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde_json::{Value, json};
use tokio::sync::{RwLock, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use super::child::{
    ChildInboundMessage, ChildNotification, ChildRequestError, DEFAULT_NOTIFY_TIMEOUT,
    RemoteHttpAuthError, classify_child_message,
};
use super::framing::MAX_MCP_LINE_BYTES;

/// Maximum number of concurrent in-flight HTTP requests per remote MCP session.
pub const MAX_INFLIGHT_REMOTE_REQUESTS: usize = 32;
/// Capacity of the bounded remote server → gateway notification channel.
const REMOTE_NOTIFICATION_CHANNEL_CAPACITY: usize = 128;
/// Maximum byte length of a server-issued `Mcp-Session-Id` header value.
const MAX_MCP_SESSION_ID_BYTES: usize = 256;
/// Maximum byte length of a server-issued `MCP-Protocol-Version` header value.
const MAX_MCP_PROTOCOL_VERSION_BYTES: usize = 64;
/// Maximum number of JSON-RPC items accepted in a single remote response array (`R18-L-2`).
const MAX_REMOTE_JSON_BATCH_ITEMS: usize = 256;
/// Maximum number of SSE events accepted from a single transport chunk (`R18-L-2`).
const MAX_REMOTE_SSE_EVENTS_PER_CHUNK: usize = 256;
/// Maximum aggregate decoded event-data bytes accepted from a single transport chunk (`R18-L-2`).
const MAX_REMOTE_SSE_EVENT_BYTES_PER_CHUNK: usize = MAX_MCP_LINE_BYTES;
/// Maximum deadline covering Legacy SSE initial GET headers and `event: endpoint` acquisition (`R18-L-3`).
const LEGACY_SSE_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Bounded timeout for best-effort `DELETE` session termination on shutdown.
const SESSION_DELETE_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum number of `WWW-Authenticate` header values preserved from a remote
/// MCP HTTP `401`/`403` response.
const MAX_WWW_AUTHENTICATE_HEADERS: usize = 8;
/// Maximum byte length per preserved `WWW-Authenticate` header value.
const MAX_WWW_AUTHENTICATE_BYTES: usize = 2048;

/// Extract a preserved [`RemoteHttpAuthError`] when a remote MCP HTTP response
/// returns `401 Unauthorized` or `403 Forbidden`, retaining all valid
/// `WWW-Authenticate` challenge headers transparently for OAuth token refresh.
pub(crate) fn extract_http_auth_challenge(
    status: reqwest::StatusCode,
    headers: &HeaderMap,
) -> Option<RemoteHttpAuthError> {
    if status != reqwest::StatusCode::UNAUTHORIZED && status != reqwest::StatusCode::FORBIDDEN {
        return None;
    }
    let www_authenticate = headers
        .get_all(reqwest::header::WWW_AUTHENTICATE)
        .iter()
        .take(MAX_WWW_AUTHENTICATE_HEADERS)
        .filter_map(|val| val.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
        .map(|s| {
            if s.len() <= MAX_WWW_AUTHENTICATE_BYTES {
                s.to_string()
            } else {
                let mut end = MAX_WWW_AUTHENTICATE_BYTES;
                while end > 0 && !s.is_char_boundary(end) {
                    end -= 1;
                }
                s[..end].to_string()
            }
        })
        .collect();
    Some(RemoteHttpAuthError {
        status: status.as_u16(),
        www_authenticate,
    })
}

#[derive(Clone)]
enum SseEndpointState {
    Pending,
    Ready(Url),
    Closed,
    AuthChallenge(RemoteHttpAuthError),
    Failed(String),
}

fn redacted_url_for_debug(url: &Url) -> String {
    let mut sanitized = url.clone();
    if sanitized.query().is_some() {
        sanitized.set_query(Some("[REDACTED]"));
    }
    if sanitized.fragment().is_some() {
        sanitized.set_fragment(None);
    }
    let _ = sanitized.set_username("");
    let _ = sanitized.set_password(None);
    sanitized.to_string()
}

impl std::fmt::Debug for SseEndpointState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pending => f.write_str("Pending"),
            Self::Ready(url) => f
                .debug_tuple("Ready")
                .field(&redacted_url_for_debug(url))
                .finish(),
            Self::Closed => f.write_str("Closed"),
            Self::AuthChallenge(auth) => {
                f.debug_tuple("AuthChallenge").field(&auth.status).finish()
            }
            Self::Failed(err) => f.debug_tuple("Failed").field(err).finish(),
        }
    }
}

/// Validate a Legacy SSE `event: endpoint` target against the configured base
/// URL. Enforces strict same-origin (scheme, normalized host, effective port)
/// AND full egress SSRF validation so a remote server can never redirect
/// credentialed POST requests to another host, port, scheme, or metadata IP.
pub fn validate_sse_endpoint_url(
    base_url: &Url,
    raw_endpoint: &str,
    allow_loopback: bool,
) -> Result<Url, &'static str> {
    let trimmed = raw_endpoint.trim();
    if trimmed.is_empty() || trimmed.contains(['\r', '\n', '\0']) {
        return Err("SSE endpoint event is empty or contains control characters");
    }
    let resolved = base_url
        .join(trimmed)
        .map_err(|_| "SSE endpoint event is not a valid URL or relative path")?;
    let validated = validate_remote_mcp_url(resolved.as_str(), allow_loopback)?;

    let same_scheme = validated.scheme().eq_ignore_ascii_case(base_url.scheme());
    let base_host = base_url.host_str().map(egress::normalize_domain);
    let target_host = validated.host_str().map(egress::normalize_domain);
    let same_host = base_host.is_some() && base_host == target_host;
    let same_port = validated.port_or_known_default() == base_url.port_or_known_default();

    if !(same_scheme && same_host && same_port) {
        return Err("SSE endpoint event violated strict same-origin policy");
    }
    Ok(validated)
}

fn validate_session_header_token(raw: &str, max_len: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > max_len
        || !trimmed.bytes().all(|b| (0x21..=0x7E).contains(&b))
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn build_auth_headers(prepared: &PreparedMcpRemoteCredentials) -> Result<HeaderMap, String> {
    let mut map = HeaderMap::new();
    for (name, value) in prepared.headers() {
        let header_name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| "MCP remote header name is invalid".to_string())?;
        let mut header_value = HeaderValue::from_str(value)
            .map_err(|_| "MCP remote header value is invalid".to_string())?;
        header_value.set_sensitive(true);
        map.insert(header_name, header_value);
    }
    Ok(map)
}

/// Incremental, strictly memory-bounded SSE frame parser.
#[derive(Debug, Default)]
struct SseFrameParser {
    line_buf: Vec<u8>,
    event_name: String,
    data_lines: Vec<String>,
    data_bytes: usize,
    max_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SseEvent {
    event: String,
    data: String,
}

impl SseFrameParser {
    fn new(max_bytes: usize) -> Self {
        Self {
            line_buf: Vec::new(),
            event_name: String::new(),
            data_lines: Vec::new(),
            data_bytes: 0,
            max_bytes,
        }
    }

    fn push_bytes(&mut self, chunk: &[u8]) -> Result<Vec<SseEvent>, ChildRequestError> {
        let mut events = Vec::new();
        let mut chunk_event_bytes: usize = 0;
        for &byte in chunk {
            if byte == b'\n' {
                if self.line_buf.last() == Some(&b'\r') {
                    self.line_buf.pop();
                }
                let line = std::str::from_utf8(&self.line_buf).map_err(|_| {
                    ChildRequestError::Transport(
                        "remote MCP SSE stream emitted invalid UTF-8".into(),
                    )
                })?;
                let line_owned = line.to_string();
                self.line_buf.clear();
                if let Some(event) = self.process_line(&line_owned)? {
                    if events.len() >= MAX_REMOTE_SSE_EVENTS_PER_CHUNK {
                        return Err(ChildRequestError::Transport(
                            "remote MCP SSE chunk exceeded maximum event count".into(),
                        ));
                    }
                    chunk_event_bytes = chunk_event_bytes
                        .checked_add(event.data.len())
                        .filter(|&total| total <= MAX_REMOTE_SSE_EVENT_BYTES_PER_CHUNK)
                        .ok_or_else(|| {
                            ChildRequestError::Transport(
                                "remote MCP SSE chunk exceeded maximum aggregate event bytes"
                                    .into(),
                            )
                        })?;
                    events.push(event);
                }
            } else {
                if self.line_buf.len() >= self.max_bytes {
                    return Err(ChildRequestError::Transport(
                        "remote MCP SSE line exceeded maximum frame size".into(),
                    ));
                }
                self.line_buf.push(byte);
            }
        }
        Ok(events)
    }

    fn finish(&mut self) -> Result<Option<SseEvent>, ChildRequestError> {
        if !self.line_buf.is_empty() {
            if self.line_buf.last() == Some(&b'\r') {
                self.line_buf.pop();
            }
            let line = std::str::from_utf8(&self.line_buf)
                .map_err(|_| {
                    ChildRequestError::Transport(
                        "remote MCP SSE stream emitted invalid UTF-8".into(),
                    )
                })?
                .to_string();
            self.line_buf.clear();
            let _ = self.process_line(&line)?;
        }
        Ok(self.flush_event())
    }

    fn process_line(&mut self, line: &str) -> Result<Option<SseEvent>, ChildRequestError> {
        if line.is_empty() {
            return Ok(self.flush_event());
        }
        if line.starts_with(':') {
            return Ok(None);
        }
        let (field, value) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "event" => {
                if value.len() > 256 {
                    return Err(ChildRequestError::Transport(
                        "remote MCP SSE event name exceeded limit".into(),
                    ));
                }
                self.event_name.clear();
                self.event_name.push_str(value);
            }
            "data" => {
                let added = value.len().saturating_add(1);
                if self.data_bytes.saturating_add(added) > self.max_bytes {
                    return Err(ChildRequestError::Transport(
                        "remote MCP SSE event payload exceeded maximum frame size".into(),
                    ));
                }
                self.data_bytes = self.data_bytes.saturating_add(added);
                self.data_lines.push(value.to_string());
            }
            _ => {}
        }
        Ok(None)
    }

    fn flush_event(&mut self) -> Option<SseEvent> {
        if self.data_lines.is_empty() {
            self.event_name.clear();
            self.data_bytes = 0;
            return None;
        }
        let event = std::mem::take(&mut self.event_name);
        let data = std::mem::take(&mut self.data_lines).join("\n");
        self.data_bytes = 0;
        Some(SseEvent { event, data })
    }
}

/// Supervised remote MCP transport client (`StreamableHttp` or `Sse`).
pub struct RemoteMcpClient {
    transport: McpServerTransport,
    base_url: Url,
    client: reqwest::Client,
    auth_headers: HeaderMap,
    session_id: Arc<RwLock<Option<String>>>,
    protocol_version: Arc<RwLock<Option<String>>>,
    tools_list_generation: Arc<AtomicU64>,
    notif_tx: mpsc::Sender<ChildNotification>,
    notifications_rx: std::sync::Mutex<Option<mpsc::Receiver<ChildNotification>>>,
    inflight: Arc<Semaphore>,
    // Legacy SSE state (unused for StreamableHttp)
    sse_endpoint_rx: Option<watch::Receiver<SseEndpointState>>,
    sse_cancel_tx: Option<watch::Sender<bool>>,
    sse_pending: Arc<std::sync::Mutex<HashMap<Value, oneshot::Sender<Value>>>>,
    sse_task: std::sync::Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for RemoteMcpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let sse_state = self.sse_endpoint_rx.as_ref().map(|rx| rx.borrow().clone());
        f.debug_struct("RemoteMcpClient")
            .field("transport", &self.transport)
            .field("base_url", &redacted_url_for_debug(&self.base_url))
            .field("auth_headers", &"[REDACTED]")
            .field(
                "tools_list_generation",
                &self.tools_list_generation.load(Ordering::Relaxed),
            )
            .field("sse_endpoint", &sse_state)
            .finish()
    }
}

impl Drop for RemoteMcpClient {
    fn drop(&mut self) {
        if let Some(cancel) = self.sse_cancel_tx.as_ref() {
            let _ = cancel.send(true);
        }
        if let Some(handle) = self
            .sse_task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            handle.abort();
        }
        self.sse_pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

impl RemoteMcpClient {
    /// Connect a remote MCP client using the global hardened egress factory.
    pub fn connect(
        server: &McpServerConfig,
        credentials: &PreparedMcpRemoteCredentials,
    ) -> Result<Self, String> {
        let raw_url = server
            .url
            .as_deref()
            .ok_or_else(|| "remote MCP server url is missing".to_string())?;
        validate_remote_mcp_url(raw_url, server.allow_loopback).map_err(str::to_string)?;
        let spec = ClientSpec::new(TrustZone::OperatorEndpoint)
            .with_block_loopback(!server.allow_loopback)
            .with_pool_max_idle_per_host(8);
        let (validated_url, client) = egress::global_client_factory()
            .client_for_url(raw_url, spec)
            .map_err(|err| format!("remote MCP client setup failed: {err}"))?;
        let auth_headers = build_auth_headers(credentials)?;
        Self::from_validated(
            server.transport,
            validated_url,
            server.allow_loopback,
            client,
            auth_headers,
        )
    }

    fn from_validated(
        transport: McpServerTransport,
        base_url: Url,
        allow_loopback: bool,
        client: reqwest::Client,
        auth_headers: HeaderMap,
    ) -> Result<Self, String> {
        if !transport.is_remote() {
            return Err("RemoteMcpClient requires a remote transport".into());
        }
        let tools_list_generation = Arc::new(AtomicU64::new(0));
        let (notif_tx, notif_rx) =
            mpsc::channel::<ChildNotification>(REMOTE_NOTIFICATION_CHANNEL_CAPACITY);
        let sse_pending: Arc<std::sync::Mutex<HashMap<Value, oneshot::Sender<Value>>>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));

        let (sse_endpoint_rx, sse_cancel_tx, sse_task) = if transport == McpServerTransport::Sse {
            let (ep_tx, ep_rx) = watch::channel(SseEndpointState::Pending);
            let (cancel_tx, cancel_rx) = watch::channel(false);
            let task = spawn_legacy_sse_task(
                base_url.clone(),
                allow_loopback,
                client.clone(),
                auth_headers.clone(),
                ep_tx,
                sse_pending.clone(),
                tools_list_generation.clone(),
                notif_tx.clone(),
                cancel_rx,
            );
            (Some(ep_rx), Some(cancel_tx), Some(task))
        } else {
            (None, None, None)
        };

        Ok(Self {
            transport,
            base_url,
            client,
            auth_headers,
            session_id: Arc::new(RwLock::new(None)),
            protocol_version: Arc::new(RwLock::new(None)),
            tools_list_generation,
            notif_tx,
            notifications_rx: std::sync::Mutex::new(Some(notif_rx)),
            inflight: Arc::new(Semaphore::new(MAX_INFLIGHT_REMOTE_REQUESTS)),
            sse_endpoint_rx,
            sse_cancel_tx,
            sse_pending,
            sse_task: std::sync::Mutex::new(sse_task),
        })
    }

    pub fn tools_list_generation(&self) -> u64 {
        self.tools_list_generation.load(Ordering::SeqCst)
    }

    pub fn take_notifications_rx(&self) -> Option<mpsc::Receiver<ChildNotification>> {
        self.notifications_rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    pub async fn request(
        &self,
        id: Value,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, ChildRequestError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let _permit = tokio::time::timeout_at(deadline, self.inflight.acquire())
            .await
            .map_err(|_| ChildRequestError::Timeout)?
            .map_err(|_| ChildRequestError::ChildClosed)?;

        match self.transport {
            McpServerTransport::StreamableHttp => {
                self.request_streamable_http(id, method, params, deadline)
                    .await
            }
            McpServerTransport::Sse => self.request_legacy_sse(id, method, params, deadline).await,
            McpServerTransport::Stdio | McpServerTransport::IsolatedStdio => Err(
                ChildRequestError::Transport("invalid transport for remote MCP client".into()),
            ),
        }
    }

    pub async fn notify(&self, method: &str, params: Value) -> Result<(), ChildRequestError> {
        self.notify_with_timeout(method, params, DEFAULT_NOTIFY_TIMEOUT)
            .await
    }

    pub async fn notify_with_timeout(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<(), ChildRequestError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let payload = json!({"jsonrpc": "2.0", "method": method, "params": params});
        let target_url = match self.transport {
            McpServerTransport::StreamableHttp => self.base_url.clone(),
            McpServerTransport::Sse => self.wait_sse_endpoint(deadline).await?,
            McpServerTransport::Stdio | McpServerTransport::IsolatedStdio => {
                return Err(ChildRequestError::Transport(
                    "invalid transport for remote MCP client".into(),
                ));
            }
        };

        let req = self.build_post_request(target_url, &payload).await?;
        let resp = tokio::time::timeout_at(deadline, req.send())
            .await
            .map_err(|_| ChildRequestError::Timeout)?
            .map_err(|err| ChildRequestError::Transport(egress::format_reqwest_error(err)))?;
        self.record_response_session_header(resp.headers()).await;
        if resp.status().is_success() {
            Ok(())
        } else if let Some(auth) = extract_http_auth_challenge(resp.status(), resp.headers()) {
            Err(ChildRequestError::HttpAuthChallenge(auth))
        } else {
            Err(ChildRequestError::Transport(format!(
                "remote MCP server returned HTTP {}",
                resp.status().as_u16()
            )))
        }
    }

    pub async fn kill(&self) -> io::Result<()> {
        if let Some(cancel) = self.sse_cancel_tx.as_ref() {
            let _ = cancel.send(true);
        }
        if let Some(handle) = self
            .sse_task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            handle.abort();
        }
        self.sse_pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();

        if self.transport == McpServerTransport::StreamableHttp {
            let sid = self.session_id.write().await.take();
            if let Some(sid) = sid {
                let mut builder = self
                    .client
                    .delete(self.base_url.clone())
                    .headers(self.auth_headers.clone());
                if let Ok(val) = HeaderValue::from_str(&sid) {
                    builder = builder.header("Mcp-Session-Id", val);
                }
                let _ = tokio::time::timeout(SESSION_DELETE_TIMEOUT, builder.send()).await;
            }
        }
        Ok(())
    }

    async fn build_post_request(
        &self,
        url: Url,
        payload: &Value,
    ) -> Result<reqwest::RequestBuilder, ChildRequestError> {
        let body = serde_json::to_vec(payload)
            .map_err(|err| ChildRequestError::Transport(format!("JSON encode failed: {err}")))?;
        let mut builder = self
            .client
            .post(url)
            .headers(self.auth_headers.clone())
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json, text/event-stream");
        if let Some(sid) = self.session_id.read().await.as_deref()
            && let Ok(val) = HeaderValue::from_str(sid)
        {
            builder = builder.header("Mcp-Session-Id", val);
        }
        if let Some(ver) = self.protocol_version.read().await.as_deref()
            && let Ok(val) = HeaderValue::from_str(ver)
        {
            builder = builder.header("MCP-Protocol-Version", val);
        }
        Ok(builder.body(body))
    }

    async fn record_response_session_header(&self, headers: &HeaderMap) {
        if let Some(raw) = headers.get("mcp-session-id").and_then(|v| v.to_str().ok())
            && let Some(valid) = validate_session_header_token(raw, MAX_MCP_SESSION_ID_BYTES)
        {
            *self.session_id.write().await = Some(valid);
        }
    }

    async fn maybe_record_protocol_version(&self, method: &str, response: &Value) {
        if method == "initialize"
            && let Some(raw) = response
                .pointer("/result/protocolVersion")
                .and_then(Value::as_str)
            && let Some(valid) = validate_session_header_token(raw, MAX_MCP_PROTOCOL_VERSION_BYTES)
        {
            *self.protocol_version.write().await = Some(valid);
        }
    }

    async fn request_streamable_http(
        &self,
        id: Value,
        method: &str,
        params: Value,
        deadline: tokio::time::Instant,
    ) -> Result<Value, ChildRequestError> {
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let had_session = self.session_id.read().await.is_some();
        let req = self
            .build_post_request(self.base_url.clone(), &payload)
            .await?;
        let mut resp = tokio::time::timeout_at(deadline, req.send())
            .await
            .map_err(|_| ChildRequestError::Timeout)?
            .map_err(|err| ChildRequestError::Transport(egress::format_reqwest_error(err)))?;

        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND && had_session {
            *self.session_id.write().await = None;
            return Err(ChildRequestError::ChildClosed);
        }
        if !status.is_success() {
            if let Some(auth) = extract_http_auth_challenge(status, resp.headers()) {
                return Err(ChildRequestError::HttpAuthChallenge(auth));
            }
            return Err(ChildRequestError::Transport(format!(
                "remote MCP server returned HTTP {}",
                status.as_u16()
            )));
        }

        self.record_response_session_header(resp.headers()).await;
        let is_sse = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("text/event-stream"));

        let response = if is_sse {
            self.read_streamable_sse_response(&mut resp, &id, deadline)
                .await?
        } else {
            let bytes = read_bounded_body(&mut resp, MAX_MCP_LINE_BYTES, deadline).await?;
            let value: Value = serde_json::from_slice(&bytes).map_err(|_| {
                ChildRequestError::Transport("remote MCP server returned invalid JSON".into())
            })?;
            self.extract_matching_json_response(value, &id)?
        };

        self.maybe_record_protocol_version(method, &response).await;
        Ok(response)
    }

    async fn read_streamable_sse_response(
        &self,
        resp: &mut reqwest::Response,
        expected_id: &Value,
        deadline: tokio::time::Instant,
    ) -> Result<Value, ChildRequestError> {
        let mut parser = SseFrameParser::new(MAX_MCP_LINE_BYTES);
        let mut matched: Option<Value> = None;
        loop {
            let chunk = tokio::time::timeout_at(deadline, resp.chunk())
                .await
                .map_err(|_| ChildRequestError::Timeout)?
                .map_err(|err| ChildRequestError::Transport(egress::format_reqwest_error(err)))?;
            match chunk {
                Some(bytes) => {
                    for event in parser.push_bytes(&bytes)? {
                        if let Some(found) = self.handle_streamable_sse_event(event, expected_id)? {
                            matched = Some(found);
                            break;
                        }
                    }
                    if let Some(found) = matched {
                        return Ok(found);
                    }
                }
                None => break,
            }
        }
        if let Some(event) = parser.finish()?
            && let Some(found) = self.handle_streamable_sse_event(event, expected_id)?
        {
            return Ok(found);
        }
        matched.ok_or(ChildRequestError::ChildClosed)
    }

    fn handle_streamable_sse_event(
        &self,
        event: SseEvent,
        expected_id: &Value,
    ) -> Result<Option<Value>, ChildRequestError> {
        if !event.event.is_empty() && event.event != "message" {
            return Ok(None);
        }
        let Ok(value) = serde_json::from_str::<Value>(&event.data) else {
            tracing::warn!("remote MCP SSE stream emitted non-JSON message frame; skipped");
            return Ok(None);
        };
        self.dispatch_json_frame(value, expected_id)
    }

    fn extract_matching_json_response(
        &self,
        value: Value,
        expected_id: &Value,
    ) -> Result<Value, ChildRequestError> {
        self.dispatch_json_frame(value, expected_id)?
            .ok_or_else(|| {
                ChildRequestError::Transport(
                    "remote MCP response did not contain a matching JSON-RPC response id".into(),
                )
            })
    }

    fn dispatch_json_frame(
        &self,
        value: Value,
        expected_id: &Value,
    ) -> Result<Option<Value>, ChildRequestError> {
        if let Value::Array(items) = value {
            if items.len() > MAX_REMOTE_JSON_BATCH_ITEMS {
                return Err(ChildRequestError::Transport(
                    "remote MCP JSON array exceeded maximum item count".into(),
                ));
            }
            for item in items {
                if let Some(found) = self.dispatch_single_frame(item, expected_id) {
                    return Ok(Some(found));
                }
            }
            return Ok(None);
        }
        Ok(self.dispatch_single_frame(value, expected_id))
    }

    fn dispatch_single_frame(&self, value: Value, expected_id: &Value) -> Option<Value> {
        match classify_child_message(&value) {
            ChildInboundMessage::Response { id } if &id == expected_id => Some(value),
            ChildInboundMessage::Notification { method, params } => {
                if method == "notifications/tools/list_changed" {
                    self.tools_list_generation.fetch_add(1, Ordering::SeqCst);
                }
                let _ = self.notif_tx.try_send(ChildNotification { method, params });
                None
            }
            ChildInboundMessage::Response { .. }
            | ChildInboundMessage::ServerRequest { .. }
            | ChildInboundMessage::Ignore => None,
        }
    }

    async fn wait_sse_endpoint(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<Url, ChildRequestError> {
        let mut rx = self
            .sse_endpoint_rx
            .clone()
            .ok_or(ChildRequestError::ChildClosed)?;
        loop {
            {
                let state = rx.borrow();
                match &*state {
                    SseEndpointState::Ready(url) => return Ok(url.clone()),
                    SseEndpointState::Closed => return Err(ChildRequestError::ChildClosed),
                    SseEndpointState::AuthChallenge(auth) => {
                        return Err(ChildRequestError::HttpAuthChallenge(auth.clone()));
                    }
                    SseEndpointState::Failed(msg) => {
                        return Err(ChildRequestError::Transport(msg.clone()));
                    }
                    SseEndpointState::Pending => {}
                }
            }
            match tokio::time::timeout_at(deadline, rx.changed()).await {
                Ok(Ok(())) => continue,
                Ok(Err(_)) => return Err(ChildRequestError::ChildClosed),
                Err(_) => return Err(ChildRequestError::Timeout),
            }
        }
    }

    async fn request_legacy_sse(
        &self,
        id: Value,
        method: &str,
        params: Value,
        deadline: tokio::time::Instant,
    ) -> Result<Value, ChildRequestError> {
        let endpoint = self.wait_sse_endpoint(deadline).await?;
        let (tx, rx) = oneshot::channel();
        self.sse_pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id.clone(), tx);

        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let req = match self.build_post_request(endpoint, &payload).await {
            Ok(req) => req,
            Err(err) => {
                self.sse_pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&id);
                return Err(err);
            }
        };
        let send_res = tokio::time::timeout_at(deadline, req.send()).await;
        let mut resp = match send_res {
            Ok(Ok(resp)) => resp,
            Ok(Err(err)) => {
                self.sse_pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&id);
                return Err(ChildRequestError::Transport(egress::format_reqwest_error(
                    err,
                )));
            }
            Err(_) => {
                self.sse_pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&id);
                return Err(ChildRequestError::Timeout);
            }
        };
        if !resp.status().is_success() {
            self.sse_pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&id);
            if let Some(auth) = extract_http_auth_challenge(resp.status(), resp.headers()) {
                return Err(ChildRequestError::HttpAuthChallenge(auth));
            }
            return Err(ChildRequestError::Transport(format!(
                "remote MCP SSE endpoint returned HTTP {}",
                resp.status().as_u16()
            )));
        }

        // Some SSE servers answer inline with 200 application/json while others
        // answer 202 Accepted and deliver the response over the GET SSE stream.
        let is_json_inline = resp.status() == reqwest::StatusCode::OK
            && resp
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("application/json"));
        if is_json_inline {
            let bytes = match read_bounded_body(&mut resp, MAX_MCP_LINE_BYTES, deadline).await {
                Ok(bytes) => bytes,
                Err(err) => {
                    self.sse_pending
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&id);
                    return Err(err);
                }
            };
            if !bytes.is_empty()
                && let Ok(val) = serde_json::from_slice::<Value>(&bytes)
                && let Some(found) = match self.dispatch_json_frame(val, &id) {
                    Ok(found) => found,
                    Err(err) => {
                        self.sse_pending
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .remove(&id);
                        return Err(err);
                    }
                }
            {
                self.sse_pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&id);
                self.maybe_record_protocol_version(method, &found).await;
                return Ok(found);
            }
        }

        match tokio::time::timeout_at(deadline, rx).await {
            Ok(Ok(response)) => {
                self.maybe_record_protocol_version(method, &response).await;
                Ok(response)
            }
            Ok(Err(_)) => Err(ChildRequestError::ChildClosed),
            Err(_) => {
                self.sse_pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&id);
                Err(ChildRequestError::Timeout)
            }
        }
    }
}

async fn read_bounded_body(
    resp: &mut reqwest::Response,
    max_bytes: usize,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, ChildRequestError> {
    let mut body = Vec::new();
    while let Some(chunk) = tokio::time::timeout_at(deadline, resp.chunk())
        .await
        .map_err(|_| ChildRequestError::Timeout)?
        .map_err(|err| ChildRequestError::Transport(egress::format_reqwest_error(err)))?
    {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ChildRequestError::Transport(
                "remote MCP response exceeded maximum frame size".into(),
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[allow(clippy::too_many_arguments)]
fn spawn_legacy_sse_task(
    base_url: Url,
    allow_loopback: bool,
    client: reqwest::Client,
    auth_headers: HeaderMap,
    endpoint_tx: watch::Sender<SseEndpointState>,
    pending: Arc<std::sync::Mutex<HashMap<Value, oneshot::Sender<Value>>>>,
    tools_list_generation: Arc<AtomicU64>,
    notif_tx: mpsc::Sender<ChildNotification>,
    cancel_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    spawn_legacy_sse_task_with_timeout(
        base_url,
        allow_loopback,
        client,
        auth_headers,
        endpoint_tx,
        pending,
        tools_list_generation,
        notif_tx,
        LEGACY_SSE_CONNECT_TIMEOUT,
        cancel_rx,
    )
}

#[allow(clippy::too_many_arguments)]
fn spawn_legacy_sse_task_with_timeout(
    base_url: Url,
    allow_loopback: bool,
    client: reqwest::Client,
    auth_headers: HeaderMap,
    endpoint_tx: watch::Sender<SseEndpointState>,
    pending: Arc<std::sync::Mutex<HashMap<Value, oneshot::Sender<Value>>>>,
    tools_list_generation: Arc<AtomicU64>,
    notif_tx: mpsc::Sender<ChildNotification>,
    acquire_timeout: Duration,
    mut cancel_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let acquire_deadline = tokio::time::Instant::now() + acquire_timeout;
        if *cancel_rx.borrow() || endpoint_tx.is_closed() {
            let _ = endpoint_tx.send(SseEndpointState::Closed);
            pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
            return;
        }
        let get_fut = client
            .get(base_url.clone())
            .headers(auth_headers)
            .header(ACCEPT, "text/event-stream")
            .send();
        let resp_res = tokio::select! {
            _ = cancel_rx.changed() => {
                let _ = endpoint_tx.send(SseEndpointState::Closed);
                pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clear();
                return;
            }
            _ = endpoint_tx.closed() => {
                pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clear();
                return;
            }
            res = tokio::time::timeout_at(acquire_deadline, get_fut) => {
                match res {
                    Ok(res) => res,
                    Err(_) => {
                        let _ = endpoint_tx.send(SseEndpointState::Failed(
                            "remote MCP SSE initial GET timed out".into(),
                        ));
                        pending
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .clear();
                        return;
                    }
                }
            }
        };
        let mut resp = match resp_res {
            Ok(resp) if resp.status().is_success() => {
                let is_sse = resp
                    .headers()
                    .get(CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("text/event-stream"));
                if !is_sse {
                    let _ = endpoint_tx.send(SseEndpointState::Failed(
                        "remote MCP SSE endpoint did not return text/event-stream".into(),
                    ));
                    pending
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clear();
                    return;
                }
                resp
            }
            Ok(resp) => {
                if let Some(auth) = extract_http_auth_challenge(resp.status(), resp.headers()) {
                    let _ = endpoint_tx.send(SseEndpointState::AuthChallenge(auth));
                } else {
                    let _ = endpoint_tx.send(SseEndpointState::Failed(format!(
                        "remote MCP SSE stream returned HTTP {}",
                        resp.status().as_u16()
                    )));
                }
                pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clear();
                return;
            }
            Err(err) => {
                let _ =
                    endpoint_tx.send(SseEndpointState::Failed(egress::format_reqwest_error(err)));
                pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clear();
                return;
            }
        };

        let mut parser = SseFrameParser::new(MAX_MCP_LINE_BYTES);
        let mut fatal_error: Option<String> = None;
        loop {
            let awaiting_endpoint = matches!(*endpoint_tx.borrow(), SseEndpointState::Pending);
            let next_chunk = if awaiting_endpoint {
                tokio::select! {
                    _ = cancel_rx.changed() => break,
                    _ = endpoint_tx.closed() => break,
                    res = tokio::time::timeout_at(acquire_deadline, resp.chunk()) => {
                        match res {
                            Ok(chunk) => chunk,
                            Err(_) => {
                                fatal_error = Some(
                                    "remote MCP SSE endpoint acquisition timed out".into(),
                                );
                                break;
                            }
                        }
                    }
                }
            } else {
                tokio::select! {
                    _ = cancel_rx.changed() => break,
                    _ = endpoint_tx.closed() => break,
                    chunk = resp.chunk() => chunk,
                }
            };
            match next_chunk {
                Ok(Some(chunk)) => match parser.push_bytes(&chunk) {
                    Ok(events) => {
                        for event in events {
                            if let Err(err) = handle_legacy_sse_event(
                                &base_url,
                                allow_loopback,
                                event,
                                &endpoint_tx,
                                &pending,
                                &tools_list_generation,
                                &notif_tx,
                            ) {
                                fatal_error = Some(err);
                                break;
                            }
                        }
                        if fatal_error.is_some() {
                            break;
                        }
                    }
                    Err(err) => {
                        fatal_error = Some(err.to_string());
                        break;
                    }
                },
                Ok(None) => {
                    if let Ok(Some(event)) = parser.finish()
                        && let Err(err) = handle_legacy_sse_event(
                            &base_url,
                            allow_loopback,
                            event,
                            &endpoint_tx,
                            &pending,
                            &tools_list_generation,
                            &notif_tx,
                        )
                    {
                        fatal_error = Some(err);
                    }
                    break;
                }
                Err(err) => {
                    fatal_error = Some(egress::format_reqwest_error(err));
                    break;
                }
            }
        }

        if let Some(err) = fatal_error {
            let _ = endpoint_tx.send(SseEndpointState::Failed(err));
        } else if matches!(*endpoint_tx.borrow(), SseEndpointState::Pending) {
            let _ = endpoint_tx.send(SseEndpointState::Failed(
                "remote MCP SSE stream closed before advertising endpoint".into(),
            ));
        } else {
            let _ = endpoint_tx.send(SseEndpointState::Closed);
        }
        pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    })
}

fn handle_legacy_sse_event(
    base_url: &Url,
    allow_loopback: bool,
    event: SseEvent,
    endpoint_tx: &watch::Sender<SseEndpointState>,
    pending: &std::sync::Mutex<HashMap<Value, oneshot::Sender<Value>>>,
    tools_list_generation: &AtomicU64,
    notif_tx: &mpsc::Sender<ChildNotification>,
) -> Result<(), String> {
    if event.event == "endpoint" {
        let validated = validate_sse_endpoint_url(base_url, &event.data, allow_loopback)
            .map_err(|err| format!("remote MCP SSE endpoint rejected: {err}"))?;
        let _ = endpoint_tx.send(SseEndpointState::Ready(validated));
        return Ok(());
    }
    if !event.event.is_empty() && event.event != "message" {
        return Ok(());
    }
    let Ok(value) = serde_json::from_str::<Value>(&event.data) else {
        tracing::warn!("remote MCP SSE stream emitted non-JSON message frame; skipped");
        return Ok(());
    };
    let items = match value {
        Value::Array(items) => {
            if items.len() > MAX_REMOTE_JSON_BATCH_ITEMS {
                return Err("remote MCP SSE JSON array exceeded maximum item count".into());
            }
            items
        }
        single => vec![single],
    };
    for item in items {
        match classify_child_message(&item) {
            ChildInboundMessage::Response { id } => {
                let sender = pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&id);
                if let Some(sender) = sender {
                    let _ = sender.send(item);
                }
            }
            ChildInboundMessage::Notification { method, params } => {
                if method == "notifications/tools/list_changed" {
                    tools_list_generation.fetch_add(1, Ordering::SeqCst);
                }
                let _ = notif_tx.try_send(ChildNotification { method, params });
            }
            ChildInboundMessage::ServerRequest { .. } | ChildInboundMessage::Ignore => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_endpoint_enforces_strict_same_origin_and_ssrf() {
        let base = Url::parse("https://mcp.example.test:8443/v1/sse").unwrap();
        assert_eq!(
            validate_sse_endpoint_url(&base, "/v1/messages?sid=abc", false)
                .unwrap()
                .as_str(),
            "https://mcp.example.test:8443/v1/messages?sid=abc"
        );
        assert_eq!(
            validate_sse_endpoint_url(&base, "https://mcp.example.test:8443/messages", false)
                .unwrap()
                .as_str(),
            "https://mcp.example.test:8443/messages"
        );
        for evil in [
            "https://evil.example.test:8443/messages",
            "https://mcp.example.test:9443/messages",
            "http://mcp.example.test:8443/messages",
            "https://169.254.169.254/latest/meta-data/",
            "https://user:pass@mcp.example.test:8443/messages",
            "//evil.example.test/messages",
            "/messages\r\nX-Injected: 1",
            "",
        ] {
            assert!(
                validate_sse_endpoint_url(&base, evil, false).is_err(),
                "expected same-origin/SSRF rejection for {evil:?}"
            );
        }
    }

    #[test]
    fn sse_frame_parser_handles_chunked_multiline_and_rejects_oversized() {
        let mut parser = SseFrameParser::new(128);
        let events1 = parser
            .push_bytes(b": keepalive\nevent: message\ndata: {\"a\":")
            .unwrap();
        assert!(events1.is_empty());
        let events2 = parser.push_bytes(b"1}\r\n\r\n").unwrap();
        assert_eq!(events2.len(), 1);
        assert_eq!(events2[0].event, "message");
        assert_eq!(events2[0].data, "{\"a\":1}");

        let mut tiny = SseFrameParser::new(16);
        let err = tiny
            .push_bytes(b"data: 01234567890123456789\n\n")
            .unwrap_err();
        assert!(matches!(err, ChildRequestError::Transport(_)));
    }

    #[test]
    fn debug_redacts_query_strings_and_auth_headers() {
        let state = SseEndpointState::Ready(
            Url::parse("https://mcp.example.test/messages?api_key=super-secret-val").unwrap(),
        );
        let state_dbg = format!("{state:?}");
        assert!(
            !state_dbg.contains("super-secret-val"),
            "SseEndpointState Debug leaked query string: {state_dbg}"
        );
        assert!(state_dbg.contains("[REDACTED]"), "{state_dbg}");

        let server = McpServerConfig {
            name: "dbg-test".into(),
            transport: McpServerTransport::StreamableHttp,
            url: Some("https://mcp.example.test/mcp?token=top-secret-query".into()),
            headers: [("X-Secret".to_string(), "header-secret-val".to_string())]
                .into_iter()
                .collect(),
            ..Default::default()
        };
        let creds = PreparedMcpRemoteCredentials::prepare_sync(&server).unwrap();
        let client = RemoteMcpClient::connect(&server, &creds).unwrap();
        let client_dbg = format!("{client:?}");
        assert!(
            !client_dbg.contains("top-secret-query"),
            "RemoteMcpClient Debug leaked URL query: {client_dbg}"
        );
        assert!(
            !client_dbg.contains("header-secret-val"),
            "RemoteMcpClient Debug leaked header: {client_dbg}"
        );
    }

    #[test]
    fn extract_http_auth_challenge_preserves_401_and_403_www_authenticate_headers() {
        let mut headers = HeaderMap::new();
        headers.append(
            reqwest::header::WWW_AUTHENTICATE,
            HeaderValue::from_static(
                r#"Bearer realm="mcp", resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource", error="invalid_token""#,
            ),
        );
        let c401 =
            extract_http_auth_challenge(reqwest::StatusCode::UNAUTHORIZED, &headers).unwrap();
        assert_eq!(c401.status, 401);
        assert_eq!(c401.www_authenticate.len(), 1);
        assert!(c401.www_authenticate[0].contains("resource_metadata="));

        let mut headers_403 = HeaderMap::new();
        headers_403.append(
            reqwest::header::WWW_AUTHENTICATE,
            HeaderValue::from_static(r#"Bearer error="insufficient_scope", scope="files:write""#),
        );
        let c403 =
            extract_http_auth_challenge(reqwest::StatusCode::FORBIDDEN, &headers_403).unwrap();
        assert_eq!(c403.status, 403);
        assert_eq!(
            c403.www_authenticate,
            vec![r#"Bearer error="insufficient_scope", scope="files:write""#.to_string()]
        );

        assert!(
            extract_http_auth_challenge(reqwest::StatusCode::INTERNAL_SERVER_ERROR, &headers)
                .is_none()
        );
        assert!(extract_http_auth_challenge(reqwest::StatusCode::OK, &headers).is_none());
    }

    #[test]
    fn r18_l2_rejects_excessive_sse_chunk_events_and_json_arrays() {
        let mut parser = SseFrameParser::new(1024);
        let mut chunk = Vec::new();
        for i in 0..=MAX_REMOTE_SSE_EVENTS_PER_CHUNK {
            chunk.extend_from_slice(format!("data: {i}\n\n").as_bytes());
        }
        let err = parser.push_bytes(&chunk).unwrap_err();
        assert!(
            matches!(err, ChildRequestError::Transport(ref msg) if msg.contains("event count")),
            "{err:?}"
        );

        let oversized_array = Value::Array(
            (0..=MAX_REMOTE_JSON_BATCH_ITEMS)
                .map(|i| json!({"jsonrpc": "2.0", "id": i, "result": {}}))
                .collect(),
        );
        let (ep_tx, _ep_rx) = watch::channel(SseEndpointState::Pending);
        let pending = std::sync::Mutex::new(HashMap::new());
        let tools_gen = AtomicU64::new(0);
        let (notif_tx, _notif_rx) = mpsc::channel(4);
        let base = Url::parse("https://mcp.example.test/sse").unwrap();
        let err = handle_legacy_sse_event(
            &base,
            false,
            SseEvent {
                event: "message".into(),
                data: serde_json::to_string(&oversized_array).unwrap(),
            },
            &ep_tx,
            &pending,
            &tools_gen,
            &notif_tx,
        )
        .unwrap_err();
        assert!(err.contains("item count"), "{err}");

        let server = McpServerConfig {
            name: "fanout-test".into(),
            transport: McpServerTransport::StreamableHttp,
            url: Some("https://mcp.example.test/mcp".into()),
            ..Default::default()
        };
        let creds = PreparedMcpRemoteCredentials::prepare_sync(&server).unwrap();
        let client = RemoteMcpClient::connect(&server, &creds).unwrap();
        let err = client
            .dispatch_json_frame(oversized_array, &json!(1))
            .unwrap_err();
        assert!(
            matches!(err, ChildRequestError::Transport(ref msg) if msg.contains("item count")),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn r18_l3_legacy_sse_acquisition_times_out_and_cancels() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n: wait\n\n")
                .await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let base = Url::parse(&format!("http://{addr}/sse")).unwrap();
        let (ep_tx, ep_rx) = watch::channel(SseEndpointState::Pending);
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let pending = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let tools_gen = Arc::new(AtomicU64::new(0));
        let (notif_tx, _notif_rx) = mpsc::channel(4);
        let task = spawn_legacy_sse_task_with_timeout(
            base,
            true,
            reqwest::Client::new(),
            HeaderMap::new(),
            ep_tx,
            pending,
            tools_gen,
            notif_tx,
            Duration::from_millis(100),
            cancel_rx,
        );
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("legacy SSE task must terminate on acquisition timeout")
            .unwrap();
        assert!(
            matches!(&*ep_rx.borrow(), SseEndpointState::Failed(msg) if msg.contains("timed out")),
            "{:?}",
            *ep_rx.borrow()
        );
        server.abort();
    }
}
