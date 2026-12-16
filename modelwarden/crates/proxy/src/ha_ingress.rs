//! Native local High-Availability (HA) reverse-proxy ingress (`mw-proxy ha`).
//!
//! Provides a lightweight, zero-external-dependency local ingress listener with:
//! - Active parallel `/health` probing with configurable `unhealthy_threshold`
//!   and `healthy_threshold`
//! - Priority-tiered failover (`priority: 1` primary -> `priority: 2` standby)
//!   with instant connect-error failover and automatic failback once a
//!   recovered higher-priority peer passes `healthy_threshold` consecutive probes
//! - Deterministic `session_id`-sticky load balancing across healthy
//!   equal-priority peers (64-bit FNV-1a)
//! - Zero-extra-buffering streaming passthrough for SSE (`text/event-stream`)
//! - Transparent WebSocket upgrade failover & bidirectional RFC 6455 bridging
//! - Pure-`rustls` + FIPS 203 hybrid PQC (`X25519MLKEM768` + `ring`) inbound
//!   and outbound TLS with per-peer custom CA roots and owner-only bearer token
//!   files
//! - Fail-closed `503 Service Unavailable` when zero peers are healthy.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::{
    Json, Router,
    body::{Body, Bytes, to_bytes},
    extract::{
        ConnectInfo, FromRequestParts, Request, State, WebSocketUpgrade,
        ws::{CloseFrame, Message, WebSocket},
    },
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use base64::Engine as _;
use futures::{SinkExt as _, StreamExt as _};
use mw_core::config::ProxyTlsConfig;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, oneshot};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::ClientConfig;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use zeroize::Zeroizing;

use crate::response::PeerConnectAddr;
use crate::tls_listener::{
    DynamicTlsAcceptor, MAX_CONCURRENT_TLS_HANDSHAKES, TLS_HANDSHAKE_TIMEOUT, TlsListener,
    build_tls_acceptor,
};

pub const DEFAULT_HEALTH_CHECK_INTERVAL_MS: u64 = 3_000;
pub const DEFAULT_PROBE_TIMEOUT_MS: u64 = 1_000;
pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 1_000;
pub const DEFAULT_UNHEALTHY_THRESHOLD: u32 = 2;
pub const DEFAULT_HEALTHY_THRESHOLD: u32 = 2;
pub const DEFAULT_PEER_PRIORITY: u32 = 1;

/// Upper bound for buffering a client HTTP request body so a pre-header connect
/// failure can transparently replay the exact body against the next healthy peer.
pub const MAX_BUFFERED_REQUEST_BYTES: usize = 16 * 1024 * 1024;
const MAX_SESSION_BODY_SNIFF_BYTES: usize = 256 * 1024;
const MAX_HA_CONFIG_BYTES: usize = 256 * 1024;
const MAX_BEARER_TOKEN_BYTES: usize = 16 * 1024;
const MAX_WS_HANDSHAKE_HEADER_BYTES: usize = 32 * 1024;
const MAX_WS_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MIN_HEALTH_CHECK_INTERVAL_MS: u64 = 50;
const WS_ACCEPT_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

fn default_health_check_interval_ms() -> u64 {
    DEFAULT_HEALTH_CHECK_INTERVAL_MS
}

fn default_probe_timeout_ms() -> u64 {
    DEFAULT_PROBE_TIMEOUT_MS
}

fn default_connect_timeout_ms() -> u64 {
    DEFAULT_CONNECT_TIMEOUT_MS
}

fn default_unhealthy_threshold() -> u32 {
    DEFAULT_UNHEALTHY_THRESHOLD
}

fn default_healthy_threshold() -> u32 {
    DEFAULT_HEALTHY_THRESHOLD
}

fn default_peer_priority() -> u32 {
    DEFAULT_PEER_PRIORITY
}

/// CLI subcommand action for `mw-proxy ha <serve|check> --config <path>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaAction {
    Serve { config: PathBuf },
    Check { config: PathBuf },
}

impl HaAction {
    pub fn config_path(&self) -> &Path {
        match self {
            Self::Serve { config } | Self::Check { config } => config,
        }
    }
}

/// Configuration document for `mw-proxy ha`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HaIngressConfig {
    pub listen: SocketAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<ProxyTlsConfig>,
    pub peers: Vec<HaPeerConfig>,
    #[serde(default = "default_health_check_interval_ms")]
    pub health_check_interval_ms: u64,
    #[serde(default = "default_probe_timeout_ms")]
    pub probe_timeout_ms: u64,
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    #[serde(default = "default_unhealthy_threshold")]
    pub unhealthy_threshold: u32,
    #[serde(default = "default_healthy_threshold")]
    pub healthy_threshold: u32,
}

/// Upstream ModelWarden proxy peer definition for `mw-proxy ha`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HaPeerConfig {
    pub id: String,
    pub base_url: String,
    #[serde(default = "default_peer_priority")]
    pub priority: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_token_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_quantum_key_exchange: Option<bool>,
}

impl HaIngressConfig {
    /// Validate HA ingress settings. Note that `listen.port() == 0` is permitted
    /// here so tests may call [`serve_with_listener`] with ephemeral ports; the
    /// CLI entrypoint [`run`] rejects port `0` separately.
    pub fn validate(&self) -> Result<(), String> {
        let mut errors = Vec::new();
        if self.peers.is_empty() {
            errors.push("peers must contain at least one peer".to_string());
        }
        if self.unhealthy_threshold == 0 {
            errors.push("unhealthy_threshold must be >= 1".to_string());
        }
        if self.healthy_threshold == 0 {
            errors.push("healthy_threshold must be >= 1".to_string());
        }
        if self.health_check_interval_ms < MIN_HEALTH_CHECK_INTERVAL_MS {
            errors.push(format!(
                "health_check_interval_ms must be >= {MIN_HEALTH_CHECK_INTERVAL_MS}"
            ));
        }
        if self.probe_timeout_ms == 0 {
            errors.push("probe_timeout_ms must be >= 1".to_string());
        }
        if self.connect_timeout_ms == 0 {
            errors.push("connect_timeout_ms must be >= 1".to_string());
        }
        if let Some(tls) = &self.tls
            && tls.enabled
        {
            if tls.cert_path.trim().is_empty() {
                errors.push("tls.cert_path must be set when tls.enabled is true".to_string());
            }
            if tls.key_path.trim().is_empty() {
                errors.push("tls.key_path must be set when tls.enabled is true".to_string());
            }
        }
        let mut seen_ids = HashSet::new();
        for (index, peer) in self.peers.iter().enumerate() {
            let prefix = format!("peers[{index}]");
            if peer.id.trim().is_empty() || peer.id.chars().any(char::is_control) {
                errors.push(format!(
                    "{prefix}.id must be a non-empty identifier without control characters"
                ));
            } else if !seen_ids.insert(peer.id.as_str()) {
                errors.push(format!("{prefix}.id {:?} is duplicated", peer.id));
            }
            if peer.priority == 0 {
                errors.push(format!("{prefix}.priority must be >= 1"));
            }
            if let Err(reason) = validate_peer_base_url(&peer.base_url) {
                errors.push(format!("{prefix}.base_url {reason}"));
            }
            if let Some(ca_cert_path) = &peer.ca_cert_path
                && is_empty_or_invalid_path(ca_cert_path)
            {
                errors.push(format!("{prefix}.ca_cert_path must not be empty"));
            }
            if let Some(bearer_token_file) = &peer.bearer_token_file
                && is_empty_or_invalid_path(bearer_token_file)
            {
                errors.push(format!("{prefix}.bearer_token_file must not be empty"));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    pub fn effective_pqc(&self) -> bool {
        self.tls
            .as_ref()
            .is_none_or(|tls| tls.post_quantum_key_exchange)
    }
}

fn validate_peer_base_url(raw: &str) -> Result<(), &'static str> {
    if raw.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err("must not contain whitespace or control characters");
    }
    if !(raw.starts_with("http://") || raw.starts_with("https://")) {
        return Err("must start with http:// or https://");
    }
    let parsed = reqwest::Url::parse(raw).map_err(|_| "is not a valid HTTP(S) URL")?;
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err("must include a valid host");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("must not contain embedded credentials");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("must not contain a query string or fragment");
    }
    Ok(())
}

fn is_empty_or_invalid_path(path: &Path) -> bool {
    path.as_os_str().is_empty()
        || path
            .to_str()
            .is_some_and(|text| text.trim().is_empty() || text.contains('\0'))
}

/// Read the TLS post-quantum key exchange preference from an HA config file
/// before installing the process-wide `rustls` default crypto provider.
/// Defaults to `true` unless `tls.post_quantum_key_exchange` is explicitly `false`.
pub fn read_pqc_preference(path: &Path) -> bool {
    mw_core::sensitive_file::read_sensitive_file_sync(path, MAX_HA_CONFIG_BYTES)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(bytes.as_slice()).ok())
        .and_then(|value| {
            value
                .pointer("/tls/post_quantum_key_exchange")
                .and_then(Value::as_bool)
        })
        .unwrap_or(true)
}

/// Read and parse an HA ingress config file through the owner-only sensitive
/// file boundary.
pub fn load_config(path: &Path) -> Result<HaIngressConfig, String> {
    let bytes = mw_core::sensitive_file::read_sensitive_file_sync(path, MAX_HA_CONFIG_BYTES)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    serde_json::from_slice(bytes.as_slice())
        .map_err(|error| format!("invalid HA config {}: {error}", path.display()))
}

/// Redacted per-peer runtime status returned by `GET /ha/status`.
/// Never includes bearer tokens, secret values, or local file paths.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerStatus {
    pub id: String,
    pub base_url: String,
    pub priority: u32,
    pub healthy: bool,
    pub consecutive_ok: u32,
    pub consecutive_fail: u32,
    pub last_latency_ms: Option<u64>,
    pub last_error: Option<String>,
}

/// Pure, deterministic peer health & candidate selection state machine.
#[derive(Debug, Clone)]
pub struct PeerPool {
    peers: Vec<PeerStatus>,
    unhealthy_threshold: u32,
    healthy_threshold: u32,
}

impl PeerPool {
    pub fn new(peers: &[HaPeerConfig], unhealthy_threshold: u32, healthy_threshold: u32) -> Self {
        let statuses = peers
            .iter()
            .map(|peer| PeerStatus {
                id: peer.id.clone(),
                base_url: peer.base_url.clone(),
                priority: peer.priority,
                healthy: true,
                consecutive_ok: 0,
                consecutive_fail: 0,
                last_latency_ms: None,
                last_error: None,
            })
            .collect();
        Self {
            peers: statuses,
            unhealthy_threshold: unhealthy_threshold.max(1),
            healthy_threshold: healthy_threshold.max(1),
        }
    }

    /// Record a successful active health probe. Returns `true` when the peer
    /// transitioned from unhealthy to healthy (enabling automatic failback).
    pub fn record_probe_ok(&mut self, index: usize, latency_ms: u64) -> bool {
        let Some(peer) = self.peers.get_mut(index) else {
            return false;
        };
        peer.consecutive_fail = 0;
        peer.consecutive_ok = peer.consecutive_ok.saturating_add(1);
        peer.last_latency_ms = Some(latency_ms);
        peer.last_error = None;
        if !peer.healthy && peer.consecutive_ok >= self.healthy_threshold {
            peer.healthy = true;
            return true;
        }
        false
    }

    /// Record a failed active health probe. Returns `true` when the peer
    /// transitioned from healthy to unhealthy after reaching `unhealthy_threshold`.
    pub fn record_probe_err(&mut self, index: usize, error: String) -> bool {
        let Some(peer) = self.peers.get_mut(index) else {
            return false;
        };
        peer.consecutive_ok = 0;
        peer.consecutive_fail = peer.consecutive_fail.saturating_add(1);
        peer.last_error = Some(error);
        if peer.healthy && peer.consecutive_fail >= self.unhealthy_threshold {
            peer.healthy = false;
            return true;
        }
        false
    }

    /// Immediately eject a peer on a live request connect/transport failure so
    /// traffic shifts to the next candidate on the very first failed connect.
    /// Returns `true` if the peer was previously healthy.
    pub fn mark_unhealthy_now(&mut self, index: usize, error: String) -> bool {
        let Some(peer) = self.peers.get_mut(index) else {
            return false;
        };
        let was_healthy = peer.healthy;
        peer.healthy = false;
        peer.consecutive_ok = 0;
        peer.consecutive_fail = self.unhealthy_threshold;
        peer.last_error = Some(error);
        was_healthy
    }

    /// Return ordered peer indices to attempt for `session_key`.
    ///
    /// Only healthy peers are returned, grouped by ascending `priority`.
    /// Within each priority tier of size `K > 1`, peers are rotated using a
    /// deterministic 64-bit FNV-1a hash of `session_key` so equal-priority
    /// peers provide sticky session routing with deterministic intra-tier failover.
    pub fn select_candidates(&self, session_key: &str) -> Vec<usize> {
        let mut by_priority: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
        for (index, peer) in self.peers.iter().enumerate() {
            if peer.healthy {
                by_priority.entry(peer.priority).or_default().push(index);
            }
        }
        if by_priority.is_empty() {
            return Vec::new();
        }
        let hash = fnv1a_64(session_key.as_bytes());
        let mut ordered = Vec::with_capacity(self.peers.len());
        for group in by_priority.into_values() {
            let k = group.len();
            if k == 1 {
                ordered.push(group[0]);
            } else {
                let offset = (hash as usize) % k;
                for step in 0..k {
                    ordered.push(group[(offset + step) % k]);
                }
            }
        }
        ordered
    }

    pub fn healthy_count(&self) -> usize {
        self.peers.iter().filter(|peer| peer.healthy).count()
    }

    pub fn total_count(&self) -> usize {
        self.peers.len()
    }

    /// Return the ID of the lowest-priority-number healthy peer (config order
    /// breaks ties), or `None` if zero peers are healthy.
    pub fn active_primary_id(&self) -> Option<String> {
        self.peers
            .iter()
            .filter(|peer| peer.healthy)
            .min_by_key(|peer| peer.priority)
            .map(|peer| peer.id.clone())
    }

    pub fn statuses(&self) -> Vec<PeerStatus> {
        self.peers.clone()
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET_BASIS;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

struct RuntimePeer {
    id: String,
    base_url: String,
    priority: u32,
    forward_client: reqwest::Client,
    probe_client: reqwest::Client,
    ws_tls_config: Arc<ClientConfig>,
    bearer_token: Option<Zeroizing<String>>,
    connect_timeout: Duration,
}

impl fmt::Debug for RuntimePeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimePeer")
            .field("id", &self.id)
            .field("base_url", &self.base_url)
            .field("priority", &self.priority)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish_non_exhaustive()
    }
}

struct HaRuntimeState {
    peers: Vec<RuntimePeer>,
    pool: RwLock<PeerPool>,
}

fn build_runtime_peers(config: &HaIngressConfig) -> Result<Vec<RuntimePeer>, String> {
    let default_pqc = config.effective_pqc();
    let connect_timeout = Duration::from_millis(config.connect_timeout_ms);
    let probe_timeout = Duration::from_millis(config.probe_timeout_ms);
    let probe_connect_timeout = probe_timeout.min(connect_timeout);

    let mut runtime_peers = Vec::with_capacity(config.peers.len());
    for peer in &config.peers {
        let extra_roots = match &peer.ca_cert_path {
            Some(path) => load_ca_certs(path, &peer.id)?,
            None => Vec::new(),
        };
        let bearer_token = match &peer.bearer_token_file {
            Some(path) => Some(load_bearer_token(path, &peer.id)?),
            None => None,
        };
        let peer_pqc = peer.post_quantum_key_exchange.unwrap_or(default_pqc);
        let http_tls = mw_core::tls::build_client_config(
            peer_pqc,
            true,
            &extra_roots,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        )
        .map_err(|error| format!("peer '{}': TLS config error: {error}", peer.id))?;
        let ws_tls = mw_core::tls::build_client_config(
            peer_pqc,
            true,
            &extra_roots,
            vec![b"http/1.1".to_vec()],
        )
        .map_err(|error| format!("peer '{}': WebSocket TLS config error: {error}", peer.id))?;

        let forward_client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(connect_timeout)
            .pool_idle_timeout(Some(Duration::from_secs(30)))
            .use_preconfigured_tls(http_tls.clone())
            .build()
            .map_err(|error| format!("peer '{}': failed to build HTTP client: {error}", peer.id))?;

        let probe_client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(probe_connect_timeout)
            .timeout(probe_timeout)
            .pool_max_idle_per_host(0)
            .use_preconfigured_tls(http_tls)
            .build()
            .map_err(|error| {
                format!("peer '{}': failed to build probe client: {error}", peer.id)
            })?;

        runtime_peers.push(RuntimePeer {
            id: peer.id.clone(),
            base_url: peer.base_url.trim_end_matches('/').to_string(),
            priority: peer.priority,
            forward_client,
            probe_client,
            ws_tls_config: Arc::new(ws_tls),
            bearer_token,
            connect_timeout,
        });
    }
    Ok(runtime_peers)
}

fn load_ca_certs(path: &Path, peer_id: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let bytes = mw_core::sensitive_file::read_bounded_regular_file_sync(
        path,
        mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
    )
    .map_err(|error| {
        format!(
            "peer '{peer_id}': failed to read ca_cert_path {}: {error}",
            path.display()
        )
    })?;
    let certs = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| {
            format!(
                "peer '{peer_id}': failed to parse ca_cert_path {}: {error}",
                path.display()
            )
        })?;
    if certs.is_empty() {
        return Err(format!(
            "peer '{peer_id}': ca_cert_path {} did not contain any PEM certificates",
            path.display()
        ));
    }
    Ok(certs)
}

fn load_bearer_token(path: &Path, peer_id: &str) -> Result<Zeroizing<String>, String> {
    let bytes = mw_core::sensitive_file::read_sensitive_file_sync(path, MAX_BEARER_TOKEN_BYTES)
        .map_err(|error| {
            format!(
                "peer '{peer_id}': failed to read bearer_token_file {}: {error}",
                path.display()
            )
        })?;
    let text = std::str::from_utf8(bytes.as_slice())
        .map_err(|_| format!("peer '{peer_id}': bearer_token_file is not valid UTF-8"))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(format!("peer '{peer_id}': bearer_token_file is empty"));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(format!(
            "peer '{peer_id}': bearer_token_file contains invalid control characters"
        ));
    }
    // Validate HTTP header formatting without echoing the secret on error.
    let probe_header = Zeroizing::new(format!("Bearer {trimmed}"));
    if HeaderValue::from_str(&probe_header).is_err() {
        return Err(format!(
            "peer '{peer_id}': bearer_token_file contains characters invalid in an Authorization header"
        ));
    }
    Ok(Zeroizing::new(trimmed.to_owned()))
}

/// Execute `mw-proxy ha <serve|check> --config <path>`.
pub async fn run(action: &HaAction) -> Result<(), String> {
    let config = load_config(action.config_path())?;
    config.validate()?;
    if config.listen.port() == 0 {
        return Err(
            "listen port 0 (OS-assigned) is not supported for `mw-proxy ha`; choose a fixed port in `listen`"
                .to_string(),
        );
    }
    match action {
        HaAction::Check { .. } => {
            let runtime_peers = build_runtime_peers(&config)?;
            if let Some(tls) = &config.tls
                && tls.enabled
            {
                let _ = build_tls_acceptor(tls).await?;
            }
            let report = json!({
                "status": "ok",
                "mode": "ha",
                "listen": config.listen.to_string(),
                "tls_enabled": config.tls.as_ref().is_some_and(|tls| tls.enabled),
                "post_quantum_key_exchange": config.effective_pqc(),
                "health_check_interval_ms": config.health_check_interval_ms,
                "probe_timeout_ms": config.probe_timeout_ms,
                "connect_timeout_ms": config.connect_timeout_ms,
                "unhealthy_threshold": config.unhealthy_threshold,
                "healthy_threshold": config.healthy_threshold,
                "peers": runtime_peers
                    .iter()
                    .map(|peer| {
                        json!({
                            "id": peer.id,
                            "base_url": peer.base_url,
                            "priority": peer.priority,
                            "has_bearer_token": peer.bearer_token.is_some(),
                        })
                    })
                    .collect::<Vec<_>>(),
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|error| error.to_string())?
            );
            Ok(())
        }
        HaAction::Serve { .. } => {
            let listener = TcpListener::bind(config.listen)
                .await
                .map_err(|error| format!("failed to bind {}: {error}", config.listen))?;
            let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
            tokio::spawn(async move {
                match crate::platform_shutdown::wait_for_shutdown().await {
                    Ok(reason) => tracing::info!(%reason, "ha ingress shutdown signal received"),
                    Err(error) => tracing::error!(%error, "ha ingress shutdown listener failed"),
                }
                let _ = shutdown_tx.send(());
            });
            serve_with_listener(listener, config, shutdown_rx).await
        }
    }
}

/// Serve the HA ingress reverse proxy on an already-bound `TcpListener` until
/// `shutdown_rx` resolves. Permits `config.listen.port() == 0` for tests.
pub async fn serve_with_listener(
    listener: TcpListener,
    config: HaIngressConfig,
    shutdown_rx: oneshot::Receiver<()>,
) -> Result<(), String> {
    config.validate()?;
    let runtime_peers = build_runtime_peers(&config)?;
    let pool = PeerPool::new(
        &config.peers,
        config.unhealthy_threshold,
        config.healthy_threshold,
    );
    let tls_acceptor = match &config.tls {
        Some(tls) if tls.enabled => Some(build_tls_acceptor(tls).await?),
        _ => None,
    };

    let state = Arc::new(HaRuntimeState {
        peers: runtime_peers,
        pool: RwLock::new(pool),
    });

    // Seed initial health state immediately before serving so `/health` and the
    // first request immediately reflect unreachable peers without waiting for
    // `unhealthy_threshold` background probe intervals.
    probe_all_peers(&state, true).await;

    let probe_stop = Arc::new(Notify::new());
    let probe_state = Arc::clone(&state);
    let probe_stop_worker = Arc::clone(&probe_stop);
    let interval = Duration::from_millis(config.health_check_interval_ms);
    let probe_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                () = probe_stop_worker.notified() => break,
                () = tokio::time::sleep(interval) => {
                    probe_all_peers(&probe_state, false).await;
                }
            }
        }
    });

    let bound = listener
        .local_addr()
        .map_err(|error| format!("listener local_addr unavailable: {error}"))?;
    let app = build_router(Arc::clone(&state));
    let shutdown = async move {
        let _ = shutdown_rx.await;
    };

    let serve_result = if let Some(acceptor) = tls_acceptor {
        use axum::serve::ListenerExt as _;
        tracing::info!(%bound, peers = state.peers.len(), "mw-proxy ha listening with TLS");
        let tls_listener = TlsListener::new(
            listener,
            DynamicTlsAcceptor::new(acceptor),
            TLS_HANDSHAKE_TIMEOUT,
            MAX_CONCURRENT_TLS_HANDSHAKES,
        )
        .map_err(|error| format!("failed to initialize HA TLS listener: {error}"))?;
        axum::serve(
            tls_listener.tap_io(|_| {}),
            app.into_make_service_with_connect_info::<PeerConnectAddr>(),
        )
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|error| format!("ha server error: {error}"))
    } else {
        tracing::info!(%bound, peers = state.peers.len(), "mw-proxy ha listening");
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<PeerConnectAddr>(),
        )
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|error| format!("ha server error: {error}"))
    };

    probe_stop.notify_waiters();
    probe_task.abort();
    let _ = probe_task.await;
    serve_result
}

fn build_router(state: Arc<HaRuntimeState>) -> Router {
    Router::new()
        .route("/health", get(handle_health))
        .route("/ha/status", get(handle_status))
        .fallback(handle_proxy)
        .with_state(state)
}

async fn probe_all_peers(state: &Arc<HaRuntimeState>, initial_wave: bool) {
    let futures = state
        .peers
        .iter()
        .enumerate()
        .map(|(index, peer)| async move {
            let started = Instant::now();
            let health_url = join_peer_url(&peer.base_url, "/health");
            let mut request = peer.probe_client.get(&health_url);
            if let Some(token) = &peer.bearer_token {
                let auth = Zeroizing::new(format!("Bearer {}", token.as_str()));
                if let Ok(value) = reqwest::header::HeaderValue::from_str(&auth) {
                    request = request.header(reqwest::header::AUTHORIZATION, value);
                }
            }
            let outcome = match request.send().await {
                Ok(response) if response.status().is_success() => {
                    Ok(started.elapsed().as_millis().min(u64::MAX as u128) as u64)
                }
                Ok(response) => Err(format!("health probe returned HTTP {}", response.status())),
                Err(error) => Err(format!("health probe failed: {}", error.without_url())),
            };
            (index, outcome)
        });

    let results = futures::future::join_all(futures).await;
    let mut pool = state
        .pool
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    for (index, outcome) in results {
        let peer_id = &state.peers[index].id;
        match outcome {
            Ok(latency_ms) => {
                if pool.record_probe_ok(index, latency_ms) {
                    tracing::info!(
                        peer_id = %peer_id,
                        priority = state.peers[index].priority,
                        latency_ms,
                        "HA peer recovered and rejoined pool"
                    );
                }
            }
            Err(reason) => {
                let flipped = if initial_wave {
                    pool.mark_unhealthy_now(index, reason.clone())
                } else {
                    pool.record_probe_err(index, reason.clone())
                };
                if flipped {
                    tracing::warn!(
                        peer_id = %peer_id,
                        priority = state.peers[index].priority,
                        %reason,
                        "HA peer marked unhealthy"
                    );
                }
            }
        }
    }
}

async fn handle_health(State(state): State<Arc<HaRuntimeState>>) -> Response {
    let (healthy_peers, total_peers, active_primary) = {
        let pool = state
            .pool
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (
            pool.healthy_count(),
            pool.total_count(),
            pool.active_primary_id(),
        )
    };
    let (status, status_label) = if healthy_peers >= 1 {
        (StatusCode::OK, "ok")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "unavailable")
    };
    (
        status,
        Json(json!({
            "status": status_label,
            "mode": "ha",
            "healthy_peers": healthy_peers,
            "total_peers": total_peers,
            "active_primary": active_primary,
        })),
    )
        .into_response()
}

async fn handle_status(State(state): State<Arc<HaRuntimeState>>) -> Json<Vec<PeerStatus>> {
    let statuses = {
        let pool = state
            .pool
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pool.statuses()
    };
    Json(statuses)
}

async fn handle_proxy(
    State(state): State<Arc<HaRuntimeState>>,
    connect_info: Option<axum::Extension<ConnectInfo<PeerConnectAddr>>>,
    req: Request,
) -> Response {
    let peer_ip = connect_info.map(|axum::Extension(ConnectInfo(PeerConnectAddr(addr)))| {
        addr.ip().to_canonical().to_string()
    });

    if is_websocket_upgrade(req.method(), req.headers()) {
        let (mut parts, _body) = req.into_parts();
        let ws = match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
            Ok(ws) => ws,
            Err(rejection) => return rejection.into_response(),
        };
        let session_key = extract_session_key(&parts.headers, parts.uri.query(), None, peer_ip);
        return handle_websocket_proxy(state, parts, ws, session_key).await;
    }

    let (parts, body) = req.into_parts();
    let body_bytes = match to_bytes(body, MAX_BUFFERED_REQUEST_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({
                    "error": "payload_too_large",
                    "message": "request body exceeds HA ingress buffering limit",
                })),
            )
                .into_response();
        }
    };

    let session_key = extract_session_key(
        &parts.headers,
        parts.uri.query(),
        Some(&body_bytes),
        peer_ip,
    );
    let candidates = {
        let pool = state
            .pool
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pool.select_candidates(&session_key)
    };
    if candidates.is_empty() {
        return all_peers_unhealthy_response();
    }

    let path_and_query = parts
        .uri
        .path_and_query()
        .map_or("/", axum::http::uri::PathAndQuery::as_str);
    let Ok(method) = reqwest::Method::from_bytes(parts.method.as_str().as_bytes()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid_method",
                "message": "unsupported HTTP method",
            })),
        )
            .into_response();
    };
    let connection_tokens = connection_header_tokens(&parts.headers);

    for (attempt_idx, &peer_idx) in candidates.iter().enumerate() {
        let has_more_candidates = attempt_idx + 1 < candidates.len();
        let peer = &state.peers[peer_idx];
        let target_url = join_peer_url(&peer.base_url, path_and_query);
        let mut builder = peer.forward_client.request(method.clone(), &target_url);

        for (name, value) in &parts.headers {
            let lower = name.as_str();
            if is_hop_by_hop_header(lower, &connection_tokens)
                || lower == "host"
                || lower == "content-length"
            {
                continue;
            }
            if peer.bearer_token.is_some() && lower == "authorization" {
                continue;
            }
            if let (Ok(req_name), Ok(req_value)) = (
                reqwest::header::HeaderName::from_bytes(lower.as_bytes()),
                reqwest::header::HeaderValue::from_bytes(value.as_bytes()),
            ) {
                builder = builder.header(req_name, req_value);
            }
        }
        if let Some(token) = &peer.bearer_token {
            let auth = Zeroizing::new(format!("Bearer {}", token.as_str()));
            if let Ok(value) = reqwest::header::HeaderValue::from_str(&auth) {
                builder = builder.header(reqwest::header::AUTHORIZATION, value);
            }
        }
        if !body_bytes.is_empty() {
            builder = builder.body(body_bytes.clone());
        }

        match builder.send().await {
            Ok(upstream_resp) => {
                let status_u16 = upstream_resp.status().as_u16();
                if matches!(status_u16, 502..=504) && has_more_candidates {
                    tracing::warn!(
                        peer_id = %peer.id,
                        status = status_u16,
                        "HA peer returned transient gateway/unavailable status; failing over to next candidate"
                    );
                    continue;
                }
                return convert_upstream_response(upstream_resp);
            }
            Err(error) => {
                let is_builder = error.is_builder();
                let reason = error.without_url().to_string();
                if !is_builder {
                    let flipped = state
                        .pool
                        .write()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .mark_unhealthy_now(peer_idx, reason.clone());
                    if flipped {
                        tracing::warn!(
                            peer_id = %peer.id,
                            %reason,
                            "HA peer connect/transport failed; ejected immediately"
                        );
                    }
                    if has_more_candidates {
                        continue;
                    }
                }
                return all_peers_unhealthy_response();
            }
        }
    }

    all_peers_unhealthy_response()
}

fn convert_upstream_response(upstream_resp: reqwest::Response) -> Response {
    let status =
        StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let resp_connection_tokens = connection_header_tokens_reqwest(upstream_resp.headers());
    let mut response_headers = HeaderMap::new();
    for (name, value) in upstream_resp.headers() {
        let lower = name.as_str();
        if is_hop_by_hop_header(lower, &resp_connection_tokens) {
            continue;
        }
        if let (Ok(ax_name), Ok(ax_value)) = (
            HeaderName::from_bytes(lower.as_bytes()),
            HeaderValue::from_bytes(value.as_bytes()),
        ) {
            response_headers.append(ax_name, ax_value);
        }
    }
    let mut response = Response::new(Body::from_stream(upstream_resp.bytes_stream()));
    *response.status_mut() = status;
    *response.headers_mut() = response_headers;
    response
}

fn all_peers_unhealthy_response() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({
            "error": "all_peers_unhealthy",
            "message": "no healthy ModelWarden proxy peers available",
        })),
    )
        .into_response()
}

fn join_peer_url(base_url: &str, path_and_query: &str) -> String {
    let base = base_url.trim_end_matches('/');
    if path_and_query.starts_with('/') {
        format!("{base}{path_and_query}")
    } else {
        format!("{base}/{path_and_query}")
    }
}

fn extract_session_key(
    headers: &HeaderMap,
    query: Option<&str>,
    body_bytes: Option<&Bytes>,
    peer_ip: Option<String>,
) -> String {
    for header_name in ["x-modelwarden-session-id", "x-session-id"] {
        if let Some(value) = headers
            .get(header_name)
            .and_then(|raw| raw.to_str().ok())
            .map(str::trim)
            .filter(|text| !text.is_empty())
        {
            return value.to_owned();
        }
    }
    if let Some(query_str) = query
        && let Some(session_id) = extract_query_session_id(query_str)
    {
        return session_id;
    }
    if let Some(body) = body_bytes
        && !body.is_empty()
        && body.len() <= MAX_SESSION_BODY_SNIFF_BYTES
        && let Ok(parsed) = serde_json::from_slice::<Value>(body)
    {
        for field in ["session_id", "conversation_id"] {
            if let Some(value) = parsed
                .get(field)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|text| !text.is_empty())
            {
                return value.to_owned();
            }
        }
    }
    peer_ip.unwrap_or_else(|| "default".to_string())
}

fn extract_query_session_id(query: &str) -> Option<String> {
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        if key == "session_id" {
            let decoded = percent_decode(value);
            let trimmed = decoded.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(hi), Some(lo)) =
                (hex_nibble(bytes[index + 1]), hex_nibble(bytes[index + 2]))
        {
            out.push((hi << 4) | lo);
            index += 3;
            continue;
        }
        if bytes[index] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[index]);
        }
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn connection_header_tokens(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|text| text.split(','))
        .map(|token| token.trim().to_ascii_lowercase())
        .filter(|token| !token.is_empty())
        .collect()
}

fn connection_header_tokens_reqwest(headers: &reqwest::header::HeaderMap) -> Vec<String> {
    headers
        .get_all(reqwest::header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|text| text.split(','))
        .map(|token| token.trim().to_ascii_lowercase())
        .filter(|token| !token.is_empty())
        .collect()
}

fn is_hop_by_hop_header(lower_name: &str, connection_tokens: &[String]) -> bool {
    matches!(
        lower_name,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
    ) || connection_tokens.iter().any(|token| token == lower_name)
}

fn is_websocket_upgrade(method: &Method, headers: &HeaderMap) -> bool {
    if *method != Method::GET {
        return false;
    }
    let has_ws_upgrade = headers
        .get(header::UPGRADE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("websocket"))
        });
    let has_conn_upgrade = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|value| {
            value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
        });
    has_ws_upgrade && has_conn_upgrade
}

// ---------------------------------------------------------------------------
// Pure-Rust RFC 6455 WebSocket Failover & Bidirectional Bridge
// ---------------------------------------------------------------------------

enum PeerStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for PeerStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for PeerStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

struct UpstreamWs {
    stream: PeerStream,
    leftover: Vec<u8>,
    selected_protocol: Option<String>,
}

enum UpstreamWsOutcome {
    Upgraded(UpstreamWs),
    RetryableStatus(u16),
    RejectedStatus(u16),
}

async fn handle_websocket_proxy(
    state: Arc<HaRuntimeState>,
    parts: axum::http::request::Parts,
    ws: WebSocketUpgrade,
    session_key: String,
) -> Response {
    let candidates = {
        let pool = state
            .pool
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pool.select_candidates(&session_key)
    };
    if candidates.is_empty() {
        return all_peers_unhealthy_response();
    }
    let path_and_query = parts
        .uri
        .path_and_query()
        .map_or("/", axum::http::uri::PathAndQuery::as_str);
    let connection_tokens = connection_header_tokens(&parts.headers);

    for (attempt_idx, &peer_idx) in candidates.iter().enumerate() {
        let has_more_candidates = attempt_idx + 1 < candidates.len();
        let peer = &state.peers[peer_idx];
        match dial_upstream_websocket(peer, path_and_query, &parts.headers, &connection_tokens)
            .await
        {
            Ok(UpstreamWsOutcome::Upgraded(upstream)) => {
                let ws = match upstream.selected_protocol.clone() {
                    Some(protocol) => ws.protocols([protocol]),
                    None => ws,
                };
                return ws.on_upgrade(move |client_ws| bridge_websocket(client_ws, upstream));
            }
            Ok(UpstreamWsOutcome::RetryableStatus(status)) => {
                if has_more_candidates {
                    tracing::warn!(
                        peer_id = %peer.id,
                        status,
                        "HA peer returned retryable status on WebSocket upgrade; failing over"
                    );
                    continue;
                }
                return StatusCode::from_u16(status)
                    .unwrap_or(StatusCode::BAD_GATEWAY)
                    .into_response();
            }
            Ok(UpstreamWsOutcome::RejectedStatus(status)) => {
                return StatusCode::from_u16(status)
                    .unwrap_or(StatusCode::BAD_GATEWAY)
                    .into_response();
            }
            Err(reason) => {
                let flipped = state
                    .pool
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .mark_unhealthy_now(peer_idx, reason.clone());
                if flipped {
                    tracing::warn!(
                        peer_id = %peer.id,
                        %reason,
                        "HA peer WebSocket connect failed; ejected immediately"
                    );
                }
                if has_more_candidates {
                    continue;
                }
                return all_peers_unhealthy_response();
            }
        }
    }

    all_peers_unhealthy_response()
}

async fn dial_upstream_websocket(
    peer: &RuntimePeer,
    path_and_query: &str,
    client_headers: &HeaderMap,
    connection_tokens: &[String],
) -> Result<UpstreamWsOutcome, String> {
    let parsed = reqwest::Url::parse(&peer.base_url)
        .map_err(|error| format!("invalid peer base_url: {error}"))?;
    let is_tls = parsed.scheme() == "https";
    let raw_host = parsed.host_str().ok_or("peer base_url missing host")?;
    let bare_host = raw_host.trim_start_matches('[').trim_end_matches(']');
    let port = parsed
        .port_or_known_default()
        .ok_or("peer base_url missing port")?;

    let tcp = tokio::time::timeout(peer.connect_timeout, TcpStream::connect((bare_host, port)))
        .await
        .map_err(|_| "WebSocket TCP connect timed out".to_string())?
        .map_err(|error| format!("WebSocket TCP connect failed: {error}"))?;

    let mut stream = if is_tls {
        let server_name = ServerName::try_from(bare_host.to_owned())
            .map_err(|_| "invalid TLS server name for peer".to_string())?;
        let connector = TlsConnector::from(Arc::clone(&peer.ws_tls_config));
        let tls_stream =
            tokio::time::timeout(peer.connect_timeout, connector.connect(server_name, tcp))
                .await
                .map_err(|_| "WebSocket TLS handshake timed out".to_string())?
                .map_err(|error| format!("WebSocket TLS handshake failed: {error}"))?;
        PeerStream::Tls(Box::new(tls_stream))
    } else {
        PeerStream::Plain(tcp)
    };

    let host_header = match parsed.port() {
        Some(explicit_port) => format!("{raw_host}:{explicit_port}"),
        None => raw_host.to_string(),
    };
    let base_path = parsed.path().trim_end_matches('/');
    let request_target = if base_path.is_empty() {
        if path_and_query.starts_with('/') {
            path_and_query.to_string()
        } else {
            format!("/{path_and_query}")
        }
    } else if path_and_query.starts_with('/') {
        format!("{base_path}{path_and_query}")
    } else {
        format!("{base_path}/{path_and_query}")
    };

    let ws_key = base64::engine::general_purpose::STANDARD.encode(uuid::Uuid::new_v4().as_bytes());
    let expected_accept = ws_accept_key(&ws_key);

    let mut raw_request = Zeroizing::new(format!(
        "GET {request_target} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Sec-WebSocket-Version: 13\r\n"
    ));
    for (name, value) in client_headers {
        let lower = name.as_str();
        if is_hop_by_hop_header(lower, connection_tokens)
            || matches!(
                lower,
                "host"
                    | "content-length"
                    | "sec-websocket-key"
                    | "sec-websocket-version"
                    | "sec-websocket-extensions"
            )
        {
            continue;
        }
        if peer.bearer_token.is_some() && lower == "authorization" {
            continue;
        }
        if let Ok(text) = value.to_str()
            && !text.contains('\r')
            && !text.contains('\n')
        {
            raw_request.push_str(lower);
            raw_request.push_str(": ");
            raw_request.push_str(text);
            raw_request.push_str("\r\n");
        }
    }
    if let Some(token) = &peer.bearer_token {
        raw_request.push_str("authorization: Bearer ");
        raw_request.push_str(token.as_str());
        raw_request.push_str("\r\n");
    }
    raw_request.push_str("\r\n");

    tokio::time::timeout(peer.connect_timeout, async {
        stream.write_all(raw_request.as_bytes()).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| "WebSocket upgrade request write timed out".to_string())?
    .map_err(|error| format!("WebSocket upgrade request write failed: {error}"))?;

    let mut buf = Vec::with_capacity(1024);
    let mut temp = [0u8; 1024];
    let header_end = tokio::time::timeout(peer.connect_timeout, async {
        loop {
            if let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
                return Ok::<usize, String>(pos + 4);
            }
            if buf.len() >= MAX_WS_HANDSHAKE_HEADER_BYTES {
                return Err("WebSocket upgrade response headers exceeded limit".to_string());
            }
            let read = stream
                .read(&mut temp)
                .await
                .map_err(|error| format!("WebSocket upgrade response read failed: {error}"))?;
            if read == 0 {
                return Err(
                    "WebSocket peer closed before completing HTTP 101 handshake".to_string()
                );
            }
            buf.extend_from_slice(&temp[..read]);
        }
    })
    .await
    .map_err(|_| "WebSocket upgrade response timed out".to_string())??;

    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| "WebSocket upgrade response headers are not valid UTF-8".to_string())?;
    let leftover = buf[header_end..].to_vec();
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "empty WebSocket upgrade response".to_string())?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| "malformed WebSocket upgrade status line".to_string())?;

    if matches!(status, 502..=504) {
        return Ok(UpstreamWsOutcome::RetryableStatus(status));
    }
    if status != 101 {
        return Ok(UpstreamWsOutcome::RejectedStatus(status));
    }

    let mut accept_ok = false;
    let mut selected_protocol = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("sec-websocket-accept") && value == expected_accept {
            accept_ok = true;
        } else if name.eq_ignore_ascii_case("sec-websocket-protocol") && !value.is_empty() {
            selected_protocol = Some(value.to_owned());
        }
    }
    if !accept_ok {
        return Err("WebSocket peer returned invalid Sec-WebSocket-Accept".to_string());
    }
    Ok(UpstreamWsOutcome::Upgraded(UpstreamWs {
        stream,
        leftover,
        selected_protocol,
    }))
}

struct PrefixedReader<R> {
    prefix: Vec<u8>,
    pos: usize,
    inner: R,
    frag_opcode: Option<u8>,
    frag_buf: Vec<u8>,
}

impl<R: AsyncRead + Unpin> PrefixedReader<R> {
    async fn read_exact_or_eof(&mut self, buf: &mut [u8]) -> io::Result<bool> {
        let mut filled = 0;
        while filled < buf.len() {
            if self.pos < self.prefix.len() {
                let avail = self.prefix.len() - self.pos;
                let take = avail.min(buf.len() - filled);
                buf[filled..filled + take].copy_from_slice(&self.prefix[self.pos..self.pos + take]);
                self.pos += take;
                filled += take;
                if self.pos == self.prefix.len() {
                    self.prefix.clear();
                    self.pos = 0;
                }
            } else {
                let n = self.inner.read(&mut buf[filled..]).await?;
                if n == 0 {
                    if filled == 0 {
                        return Ok(false);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "upstream websocket closed mid-frame",
                    ));
                }
                filled += n;
            }
        }
        Ok(true)
    }

    async fn read_exact_bytes(&mut self, buf: &mut [u8]) -> io::Result<()> {
        if self.read_exact_or_eof(buf).await? {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "upstream websocket closed unexpectedly",
            ))
        }
    }
}

async fn bridge_websocket(client_ws: WebSocket, upstream: UpstreamWs) {
    let (mut client_tx, mut client_rx) = client_ws.split();
    let (upstream_read, mut upstream_write) = tokio::io::split(upstream.stream);
    let mut reader = PrefixedReader {
        prefix: upstream.leftover,
        pos: 0,
        inner: upstream_read,
        frag_opcode: None,
        frag_buf: Vec::new(),
    };

    let client_to_upstream = async {
        while let Some(Ok(message)) = client_rx.next().await {
            let write_result = match message {
                Message::Text(text) => {
                    write_ws_client_frame(&mut upstream_write, 0x1, text.as_str().as_bytes()).await
                }
                Message::Binary(data) => {
                    write_ws_client_frame(&mut upstream_write, 0x2, &data).await
                }
                Message::Ping(data) => write_ws_client_frame(&mut upstream_write, 0x9, &data).await,
                Message::Pong(data) => write_ws_client_frame(&mut upstream_write, 0xA, &data).await,
                Message::Close(frame) => {
                    let mut payload = Vec::new();
                    if let Some(frame) = frame {
                        payload.extend_from_slice(&frame.code.to_be_bytes());
                        payload.extend_from_slice(frame.reason.as_str().as_bytes());
                    }
                    let _ = write_ws_client_frame(&mut upstream_write, 0x8, &payload).await;
                    break;
                }
            };
            if write_result.is_err() {
                break;
            }
        }
        let _ = upstream_write.shutdown().await;
    };

    let upstream_to_client = async {
        while let Ok(Some(message)) = read_ws_server_message(&mut reader).await {
            let is_close = matches!(message, Message::Close(_));
            if client_tx.send(message).await.is_err() || is_close {
                break;
            }
        }
        let _ = client_tx.close().await;
    };

    tokio::select! {
        () = client_to_upstream => {}
        () = upstream_to_client => {}
    }
}

async fn write_ws_client_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
) -> io::Result<()> {
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(0x80 | (opcode & 0x0F));
    if payload.len() <= 125 {
        frame.push(0x80 | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    let rand_bytes = *uuid::Uuid::new_v4().as_bytes();
    let mask = [rand_bytes[0], rand_bytes[1], rand_bytes[2], rand_bytes[3]];
    frame.extend_from_slice(&mask);
    for (index, &byte) in payload.iter().enumerate() {
        frame.push(byte ^ mask[index & 3]);
    }
    writer.write_all(&frame).await?;
    writer.flush().await
}

async fn read_ws_server_message<R: AsyncRead + Unpin>(
    reader: &mut PrefixedReader<R>,
) -> io::Result<Option<Message>> {
    loop {
        let mut header = [0u8; 2];
        if !reader.read_exact_or_eof(&mut header).await? {
            if reader.frag_opcode.is_none() {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "upstream websocket closed mid-fragment",
            ));
        }
        let fin = (header[0] & 0x80) != 0;
        let opcode = header[0] & 0x0F;
        let masked = (header[1] & 0x80) != 0;
        let len7 = header[1] & 0x7F;
        let payload_len: usize = match len7 {
            0..=125 => usize::from(len7),
            126 => {
                let mut ext = [0u8; 2];
                reader.read_exact_bytes(&mut ext).await?;
                usize::from(u16::from_be_bytes(ext))
            }
            127 => {
                let mut ext = [0u8; 8];
                reader.read_exact_bytes(&mut ext).await?;
                let raw_len = u64::from_be_bytes(ext);
                if raw_len > MAX_WS_FRAME_BYTES as u64 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "upstream websocket frame exceeds size limit",
                    ));
                }
                raw_len as usize
            }
            _ => unreachable!(),
        };
        if reader.frag_buf.len().saturating_add(payload_len) > MAX_WS_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "upstream websocket message exceeds size limit",
            ));
        }
        let mask = if masked {
            let mut key = [0u8; 4];
            reader.read_exact_bytes(&mut key).await?;
            Some(key)
        } else {
            None
        };
        let mut payload = vec![0u8; payload_len];
        if payload_len > 0 {
            reader.read_exact_bytes(&mut payload).await?;
        }
        if let Some(key) = mask {
            for (index, byte) in payload.iter_mut().enumerate() {
                *byte ^= key[index & 3];
            }
        }

        match opcode {
            0x8 => {
                let close = if payload.len() >= 2 {
                    let code = u16::from_be_bytes([payload[0], payload[1]]);
                    let reason = String::from_utf8_lossy(&payload[2..]).into_owned();
                    Some(CloseFrame {
                        code,
                        reason: reason.into(),
                    })
                } else {
                    None
                };
                return Ok(Some(Message::Close(close)));
            }
            0x9 => return Ok(Some(Message::Ping(Bytes::from(payload)))),
            0xA => return Ok(Some(Message::Pong(Bytes::from(payload)))),
            0x1 | 0x2 => {
                if reader.frag_opcode.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "received new data frame while fragmented message is active",
                    ));
                }
                if fin {
                    return Ok(Some(finalize_ws_data_message(opcode, payload)?));
                }
                reader.frag_opcode = Some(opcode);
                reader.frag_buf = payload;
            }
            0x0 => {
                let Some(active_opcode) = reader.frag_opcode else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected continuation frame without initial data frame",
                    ));
                };
                reader.frag_buf.extend_from_slice(&payload);
                if fin {
                    reader.frag_opcode = None;
                    let complete = std::mem::take(&mut reader.frag_buf);
                    return Ok(Some(finalize_ws_data_message(active_opcode, complete)?));
                }
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unsupported websocket opcode",
                ));
            }
        }
    }
}

fn finalize_ws_data_message(opcode: u8, payload: Vec<u8>) -> io::Result<Message> {
    if opcode == 0x1 {
        let text = String::from_utf8(payload)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 text frame"))?;
        Ok(Message::Text(text.into()))
    } else {
        Ok(Message::Binary(Bytes::from(payload)))
    }
}

/// RFC 6455 §1.3 `Sec-WebSocket-Accept` computation (`base64(SHA-1(key || GUID))`).
fn ws_accept_key(sec_websocket_key: &str) -> String {
    let mut input = Vec::with_capacity(sec_websocket_key.len() + WS_ACCEPT_GUID.len());
    input.extend_from_slice(sec_websocket_key.as_bytes());
    input.extend_from_slice(WS_ACCEPT_GUID.as_bytes());
    let digest = sha1_rfc6455(&input);
    base64::engine::general_purpose::STANDARD.encode(digest)
}

/// Pure-Rust FIPS 180-4 SHA-1 used solely for RFC 6455 `Sec-WebSocket-Accept`
/// handshake validation (not for passwords, tokens, or cryptographic signing).
fn sha1_rfc6455(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (index, word) in chunk.chunks_exact(4).enumerate() {
            w[index] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for index in 16..80 {
            w[index] = (w[index - 3] ^ w[index - 8] ^ w[index - 14] ^ w[index - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (index, &word) in w.iter().enumerate() {
            let (f, k) = match index {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut digest = [0u8; 20];
    digest[0..4].copy_from_slice(&h0.to_be_bytes());
    digest[4..8].copy_from_slice(&h1.to_be_bytes());
    digest[8..12].copy_from_slice(&h2.to_be_bytes());
    digest[12..16].copy_from_slice(&h3.to_be_bytes());
    digest[16..20].copy_from_slice(&h4.to_be_bytes());
    digest
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_peer(id: &str, url: &str, priority: u32) -> HaPeerConfig {
        HaPeerConfig {
            id: id.to_string(),
            base_url: url.to_string(),
            priority,
            ca_cert_path: None,
            bearer_token_file: None,
            post_quantum_key_exchange: None,
        }
    }

    #[test]
    fn rfc6455_websocket_accept_vector_matches_spec() {
        assert_eq!(
            ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn config_validation_rejects_invalid_topologies_and_thresholds() {
        let base = HaIngressConfig {
            listen: "127.0.0.1:3758".parse().unwrap(),
            tls: None,
            peers: vec![sample_peer("p1", "http://127.0.0.1:3759", 1)],
            health_check_interval_ms: 3_000,
            probe_timeout_ms: 1_000,
            connect_timeout_ms: 1_000,
            unhealthy_threshold: 2,
            healthy_threshold: 2,
        };
        assert!(base.validate().is_ok());

        let mut empty_peers = base.clone();
        empty_peers.peers.clear();
        assert!(empty_peers.validate().is_err());

        let mut dup_id = base.clone();
        dup_id
            .peers
            .push(sample_peer("p1", "http://127.0.0.1:3760", 2));
        assert!(dup_id.validate().is_err());

        let mut zero_priority = base.clone();
        zero_priority.peers[0].priority = 0;
        assert!(zero_priority.validate().is_err());

        for bad_url in [
            "ws://127.0.0.1:3759",
            "https://",
            "http://user:pass@127.0.0.1:3759",
            "http://127.0.0.1:3759/v1?x=1",
            "http://127.0.0.1:3759/ bad",
        ] {
            let mut bad = base.clone();
            bad.peers[0].base_url = bad_url.to_string();
            assert!(
                bad.validate().is_err(),
                "invalid base_url must fail validation: {bad_url}"
            );
        }

        let mut bad_interval = base.clone();
        bad_interval.health_check_interval_ms = 49;
        assert!(bad_interval.validate().is_err());

        let mut zero_unhealthy = base.clone();
        zero_unhealthy.unhealthy_threshold = 0;
        assert!(zero_unhealthy.validate().is_err());

        let mut zero_healthy = base.clone();
        zero_healthy.healthy_threshold = 0;
        assert!(zero_healthy.validate().is_err());

        let mut zero_probe = base.clone();
        zero_probe.probe_timeout_ms = 0;
        assert!(zero_probe.validate().is_err());

        let mut zero_connect = base.clone();
        zero_connect.connect_timeout_ms = 0;
        assert!(zero_connect.validate().is_err());

        assert!(
            serde_json::from_str::<HaIngressConfig>(
                r#"{"listen":"127.0.0.1:3758","peers":[{"id":"p1","base_url":"http://127.0.0.1:3759","bearer_token":"inline-secret"}]}"#
            )
            .is_err(),
            "deny_unknown_fields must reject inline secrets on HaPeerConfig"
        );
    }

    #[test]
    fn session_key_extraction_follows_exact_precedence() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-modelwarden-session-id",
            HeaderValue::from_static("mw-sess-1"),
        );
        headers.insert("x-session-id", HeaderValue::from_static("x-sess-2"));
        let body =
            Bytes::from_static(br#"{"session_id":"body-sess-3","conversation_id":"conv-4"}"#);
        assert_eq!(
            extract_session_key(
                &headers,
                Some("session_id=query-sess"),
                Some(&body),
                Some("127.0.0.1".into())
            ),
            "mw-sess-1"
        );

        headers.remove("x-modelwarden-session-id");
        assert_eq!(
            extract_session_key(
                &headers,
                Some("session_id=query-sess"),
                Some(&body),
                Some("127.0.0.1".into())
            ),
            "x-sess-2"
        );

        headers.remove("x-session-id");
        assert_eq!(
            extract_session_key(
                &headers,
                Some("foo=1&session_id=query%20sess"),
                Some(&body),
                Some("127.0.0.1".into())
            ),
            "query sess"
        );

        assert_eq!(
            extract_session_key(&headers, None, Some(&body), Some("127.0.0.1".into())),
            "body-sess-3"
        );

        let conv_body = Bytes::from_static(br#"{"conversation_id":"conv-4"}"#);
        assert_eq!(
            extract_session_key(&headers, None, Some(&conv_body), Some("127.0.0.1".into())),
            "conv-4"
        );

        assert_eq!(
            extract_session_key(&headers, None, None, Some("127.0.0.1".into())),
            "127.0.0.1"
        );
        assert_eq!(extract_session_key(&headers, None, None, None), "default");
    }

    /// Deterministic seeded property test sweeping random peer topologies,
    /// probe failure/recovery sequences, priority failover, automatic failback
    /// after `healthy_threshold`, equal-priority `session_id` stickiness, and
    /// `0`-healthy fail-closed invariants.
    #[test]
    fn seeded_ha_priority_failback_and_sticky_invariants() {
        const SEED: u64 = 0x4841_494E_4752_4553;
        let cases: usize = std::env::var("MW_PROP_CASES")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(128);
        let mut rng = SEED;
        let mut next_u64 = || -> u64 {
            rng = rng.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = rng;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };

        for case in 0..cases {
            let peer_count = ((next_u64() as usize) % 7) + 1;
            let unhealthy_threshold = ((next_u64() as u32) % 4) + 1;
            let healthy_threshold = ((next_u64() as u32) % 4) + 1;

            let peers: Vec<HaPeerConfig> = (0..peer_count)
                .map(|idx| {
                    let priority = ((next_u64() as u32) % 4) + 1;
                    sample_peer(
                        &format!("peer-{idx}"),
                        &format!("http://127.0.0.1:{}", 3800 + idx),
                        priority,
                    )
                })
                .collect();
            let mut pool = PeerPool::new(&peers, unhealthy_threshold, healthy_threshold);

            let steps = ((next_u64() as usize) % 24) + 8;
            for step in 0..steps {
                let target = (next_u64() as usize) % peer_count;
                let action = next_u64() % 3;
                let before = pool.statuses()[target].clone();

                match action {
                    0 => {
                        let transitioned = pool.record_probe_ok(target, (next_u64() % 50) + 1);
                        let after = &pool.statuses()[target];
                        assert_eq!(
                            after.consecutive_fail, 0,
                            "seed={SEED:#x} case={case} step={step}: probe_ok must reset consecutive_fail"
                        );
                        if !before.healthy && before.consecutive_ok + 1 < healthy_threshold {
                            assert!(
                                !after.healthy && !transitioned,
                                "seed={SEED:#x} case={case} step={step}: peer must not recover before healthy_threshold"
                            );
                        }
                        if !before.healthy && before.consecutive_ok + 1 >= healthy_threshold {
                            assert!(
                                after.healthy && transitioned,
                                "seed={SEED:#x} case={case} step={step}: peer must automatically fail back once healthy_threshold is reached"
                            );
                        }
                    }
                    1 => {
                        let transitioned = pool.record_probe_err(target, "probe timeout".into());
                        let after = &pool.statuses()[target];
                        assert_eq!(
                            after.consecutive_ok, 0,
                            "seed={SEED:#x} case={case} step={step}: probe_err must reset consecutive_ok"
                        );
                        if before.healthy && before.consecutive_fail + 1 < unhealthy_threshold {
                            assert!(
                                after.healthy && !transitioned,
                                "seed={SEED:#x} case={case} step={step}: peer must stay healthy below unhealthy_threshold"
                            );
                        }
                        if before.healthy && before.consecutive_fail + 1 >= unhealthy_threshold {
                            assert!(
                                !after.healthy && transitioned,
                                "seed={SEED:#x} case={case} step={step}: peer must flip unhealthy at unhealthy_threshold"
                            );
                        }
                    }
                    _ => {
                        let transitioned =
                            pool.mark_unhealthy_now(target, "connect refused".into());
                        let after = &pool.statuses()[target];
                        assert!(
                            !after.healthy,
                            "seed={SEED:#x} case={case} step={step}: mark_unhealthy_now must immediately mark peer unhealthy"
                        );
                        assert_eq!(
                            transitioned, before.healthy,
                            "seed={SEED:#x} case={case} step={step}: mark_unhealthy_now return value mismatch"
                        );
                    }
                }

                // Verify core selection invariants after every mutation.
                let statuses = pool.statuses();
                let healthy_indices: Vec<usize> = statuses
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, s)| s.healthy.then_some(idx))
                    .collect();
                assert_eq!(pool.healthy_count(), healthy_indices.len());

                let session_key = format!("sess-{case}-{step}");
                let candidates = pool.select_candidates(&session_key);
                let repeat_candidates = pool.select_candidates(&session_key);
                assert_eq!(
                    candidates, repeat_candidates,
                    "seed={SEED:#x} case={case} step={step}: selection must be deterministic for identical session_key"
                );

                if healthy_indices.is_empty() {
                    assert!(
                        candidates.is_empty(),
                        "seed={SEED:#x} case={case} step={step}: 0 healthy peers must yield empty candidates"
                    );
                    assert!(
                        pool.active_primary_id().is_none(),
                        "seed={SEED:#x} case={case} step={step}: 0 healthy peers must have no active primary"
                    );
                } else {
                    assert_eq!(
                        candidates.len(),
                        healthy_indices.len(),
                        "seed={SEED:#x} case={case} step={step}: every healthy peer must appear once"
                    );
                    let unique: HashSet<usize> = candidates.iter().copied().collect();
                    assert_eq!(unique.len(), candidates.len());
                    for window in candidates.windows(2) {
                        assert!(
                            statuses[window[0]].priority <= statuses[window[1]].priority,
                            "seed={SEED:#x} case={case} step={step}: candidates must be strictly ordered by ascending priority"
                        );
                    }
                    let min_healthy_priority = healthy_indices
                        .iter()
                        .map(|&idx| statuses[idx].priority)
                        .min()
                        .unwrap();
                    assert_eq!(
                        statuses[candidates[0]].priority, min_healthy_priority,
                        "seed={SEED:#x} case={case} step={step}: first candidate must come from lowest healthy priority tier"
                    );
                }
            }

            // Explicit fail-closed + automatic failback round-trip on the generated topology.
            for idx in 0..peer_count {
                pool.mark_unhealthy_now(idx, "all down".into());
            }
            assert_eq!(
                pool.healthy_count(),
                0,
                "seed={SEED:#x} case={case}: all peers down must yield 0 healthy"
            );
            assert!(pool.select_candidates("any").is_empty());
            assert!(pool.active_primary_id().is_none());

            // Recover peer 0 with exactly `healthy_threshold` probes.
            for probe in 1..=healthy_threshold {
                let flipped = pool.record_probe_ok(0, 5);
                if probe < healthy_threshold {
                    assert!(
                        !flipped && pool.select_candidates("any").is_empty(),
                        "seed={SEED:#x} case={case}: premature recovery at probe {probe}/{healthy_threshold}"
                    );
                } else {
                    assert!(
                        flipped && pool.select_candidates("any") == vec![0],
                        "seed={SEED:#x} case={case}: peer 0 failed to recover at probe {probe}/{healthy_threshold}"
                    );
                }
            }
        }

        // Equal-priority stickiness and distribution sweep: K=3 equal-priority peers
        // must distribute distinct session IDs across every peer without starvation.
        let equal_peers = vec![
            sample_peer("eq-a", "http://127.0.0.1:3901", 1),
            sample_peer("eq-b", "http://127.0.0.1:3902", 1),
            sample_peer("eq-c", "http://127.0.0.1:3903", 1),
        ];
        let equal_pool = PeerPool::new(&equal_peers, 2, 2);
        let mut hit_counts = [0usize; 3];
        for i in 0..90 {
            let key = format!("sticky-session-{i}");
            let first = equal_pool.select_candidates(&key);
            let second = equal_pool.select_candidates(&key);
            assert_eq!(first, second);
            assert_eq!(first.len(), 3);
            hit_counts[first[0]] += 1;
        }
        assert!(
            hit_counts.iter().all(|&count| count > 0),
            "seed={SEED:#x}: equal-priority peers must all receive sessions, got {hit_counts:?}"
        );
    }
}
