//! Multi-Proxy Peer Cluster Coordination & Configurable Config Sync (`mw-proxy`).
//!
//! Provides authenticated peer-to-peer coordination across multiple
//! ModelWarden proxy instances without external databases or control planes:
//! - Constant-time HMAC-SHA256 request signing with `±60s` clock skew and a
//!   bounded replay-nonce cache (`4,096` entries, `120s` TTL)
//! - Pure-`rustls` + FIPS 203 hybrid PQC (`X25519MLKEM768` + `ring`) outbound
//!   client with per-peer custom CA roots
//! - Background mutual health probing (`GET /v1/peers/status` every `5s`)
//! - Low-latency runtime session replication (`POST /v1/peers/session-event`):
//!   session goals, session modes, file leases, and queued approval pre-grants
//! - Configurable portable config synchronization (`Off` / `Primary` /
//!   `Replica` / `Bidirectional`) with edit forwarding (`POST /v1/peers/config-forward`),
//!   pull (`GET /v1/peers/config-bundle`), push (`POST /v1/peers/config-sync`),
//!   deterministic conflict detection & resolution, loop-prevention suppression
//!   guards, and strict TLS-only credential gating.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::{
    Json, Router,
    body::Bytes,
    extract::State,
    http::{Extensions, HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use hmac::{Hmac, Mac};
use mw_core::approvals::{
    ApprovalLifecycleEvent, HoldClass, PendingState, TerminalStatus, TokenStatus,
};
use mw_core::config::{
    InboundSyncOutcome, ModelWardenConfig, PeerClusterConfig, PeerConflictResolution,
    PeerNodeConfig, PeerSyncScopes, PeerSyncState, PeerSyncTopology, PortableConfigBundle,
    bundle_digest, evaluate_inbound_sync, extract_portable_bundle, is_valid_peer_node_id,
    merge_portable_bundle, portable_digest,
};
use mw_core::file_leases::{AcquireLeaseRequest, FileLeaseMode, now_epoch_ms};
use mw_core::sensitive_file::{
    MAX_TRACKED_CONFIG_BYTES, read_bounded_regular_file_sync, read_sensitive_file_async,
    read_sensitive_file_sync, write_protected_file_sync,
};
use mw_core::session_modes::{MAX_DURATION_SECS, MIN_DURATION_SECS, Mode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio_rustls::rustls::pki_types::{CertificateDer, pem::PemObject};
use zeroize::Zeroizing;

use crate::config_publication::ConfigApplyError;
use crate::server::AppState;

type HmacSha256 = Hmac<Sha256>;

pub const HEADER_PEER_NODE: &str = "x-mw-peer-node";
pub const HEADER_PEER_TIMESTAMP: &str = "x-mw-peer-timestamp";
pub const HEADER_PEER_NONCE: &str = "x-mw-peer-nonce";
pub const HEADER_PEER_SIGNATURE: &str = "x-mw-peer-signature";
pub const HEADER_PEER_SCOPES: &str = "x-mw-peer-scopes";

pub const PATH_PEER_STATUS: &str = "/v1/peers/status";
pub const PATH_PEER_SESSION_EVENT: &str = "/v1/peers/session-event";
pub const PATH_PEER_CONFIG_SYNC: &str = "/v1/peers/config-sync";
pub const PATH_PEER_CONFIG_BUNDLE: &str = "/v1/peers/config-bundle";
pub const PATH_PEER_CONFIG_FORWARD: &str = "/v1/peers/config-forward";

/// Maximum permitted clock skew between cluster peers in seconds.
pub const MAX_PEER_CLOCK_SKEW_SECS: i64 = 60;
/// Replay-cache retention window in seconds (`2 * MAX_PEER_CLOCK_SKEW_SECS`).
pub const REPLAY_NONCE_TTL_SECS: i64 = 120;
/// Upper bound on cached replay nonces.
pub const MAX_REPLAY_NONCES: usize = 4_096;
/// Minimum trimmed character length of the shared peer-cluster secret.
pub const MIN_SHARED_SECRET_LEN: usize = 32;
/// Maximum size in bytes of the shared peer-cluster secret file.
pub const MAX_SHARED_SECRET_BYTES: usize = 16 * 1024;
/// Maximum persisted `peer-cluster-state.json` size read from disk.
const MAX_STATE_FILE_BYTES: usize = 4 * 1024 * 1024;
/// Background mutual health-check cadence.
pub const HEALTH_PROBE_INTERVAL: Duration = Duration::from_secs(5);
/// Timeout for lightweight peer probes and session-event broadcasts.
pub const PEER_FAST_TIMEOUT: Duration = Duration::from_millis(1_500);
/// Timeout for portable config bundle push/pull/forward operations.
pub const PEER_SYNC_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum cached per-peer HTTP clients before eviction.
const MAX_CACHED_PEER_CLIENTS: usize = 64;
/// Maximum TTL accepted for a replicated file lease (1 hour).
const MAX_REPLICATED_LEASE_TTL_MS: u64 = 3_600_000;

/// Request extension injected by the TLS listener layer so handlers can verify
/// whether an inbound peer request genuinely arrived over TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InboundTlsTransport(pub bool);

/// Fail-closed check for whether the current inbound request arrived over TLS.
/// Never trusts HTTP headers or `config.proxy.tls.enabled` alone.
fn request_arrived_over_tls(state: &AppState, extensions: &Extensions) -> bool {
    if let Some(InboundTlsTransport(is_tls)) = extensions.get::<InboundTlsTransport>() {
        return *is_tls;
    }
    state.tls_acceptor_handle().is_some()
}

/// Live health and sync status for one configured peer node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerLiveHealth {
    pub id: String,
    pub base_url: String,
    pub priority: u32,
    pub enabled: bool,
    pub healthy: bool,
    pub latency_ms: Option<u64>,
    pub remote_node_id: Option<String>,
    pub remote_version: Option<String>,
    pub remote_topology: Option<PeerSyncTopology>,
    pub in_sync: Option<bool>,
    pub last_error: Option<String>,
    pub checked_at_epoch_secs: u64,
}

/// Authenticated payload returned by `GET /v1/peers/status`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerStatusResponse {
    pub node_id: String,
    pub version: String,
    pub sync_topology: PeerSyncTopology,
    pub sync_revision: u64,
    pub portable_digest: String,
    pub scopes: PeerSyncScopes,
    pub conflict_paused: bool,
    pub healthy: bool,
}

/// Ephemeral runtime session coordination event replicated over
/// `POST /v1/peers/session-event`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PeerSessionEvent {
    GoalUpsert {
        scope: String,
        goal_text: String,
        now_secs: u64,
    },
    GoalClear {
        scope: String,
    },
    SessionModeSet {
        harness: String,
        session_id: String,
        mode: String,
        until_epoch_secs: u64,
    },
    SessionModeEnd {
        harness: String,
        session_id: String,
    },
    SessionModeEndAll,
    FileLeaseAcquire {
        session_id: String,
        harness: String,
        paths: Vec<String>,
        ttl_ms: u64,
    },
    FileLeaseReleasePath {
        session_id: String,
        path: String,
    },
    FileLeaseReleaseSession {
        session_id: String,
    },
    ApprovalPreGrant {
        session_id: String,
        tool_name: String,
        call_digest_hex: String,
    },
}

/// Wire envelope for `POST /v1/peers/session-event`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerSessionEventEnvelope {
    pub origin_node_id: String,
    pub event: PeerSessionEvent,
}

/// Wire request body for `POST /v1/peers/config-sync`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerConfigSyncRequest {
    pub source_node_id: String,
    pub sync_revision: u64,
    pub bundle: PortableConfigBundle,
    pub bundle_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_base_digest: Option<String>,
    #[serde(default)]
    pub force_resolve: bool,
}

/// Wire response body for `POST /v1/peers/config-sync` on HTTP 200.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerConfigSyncResponse {
    pub applied: bool,
    pub digest: String,
    pub sync_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub responder_node_id: Option<String>,
}

/// Wire response body for `GET /v1/peers/config-bundle`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerConfigBundleResponse {
    pub node_id: String,
    pub sync_topology: PeerSyncTopology,
    pub sync_revision: u64,
    pub bundle: PortableConfigBundle,
    pub bundle_digest: String,
}

/// Wire request body for `POST /v1/peers/config-forward`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerConfigForwardRequest {
    pub source_node_id: String,
    pub bundle: PortableConfigBundle,
    pub bundle_digest: String,
}

/// Wire response body for `POST /v1/peers/config-forward`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerConfigForwardResponse {
    pub applied_digest: String,
    pub sync_revision: u64,
}

/// RAII guard suppressing outbound config pushes while applying an inbound
/// peer sync or conflict resolution so peers never ping-pong updates.
pub struct OutboundPushSuppressGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for OutboundPushSuppressGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Debug, Default)]
struct NonceReplayCache {
    order: VecDeque<(String, i64)>,
    seen: HashSet<String>,
}

impl NonceReplayCache {
    fn check_and_insert(&mut self, nonce: &str, now_secs: i64) -> bool {
        while let Some((_, ts)) = self.order.front() {
            if now_secs.abs_diff(*ts) > REPLAY_NONCE_TTL_SECS as u64 {
                if let Some((expired_nonce, _)) = self.order.pop_front() {
                    self.seen.remove(&expired_nonce);
                }
            } else {
                break;
            }
        }
        if self.seen.contains(nonce) {
            return false;
        }
        while self.seen.len() >= MAX_REPLAY_NONCES {
            let Some((oldest, _)) = self.order.pop_front() else {
                self.seen.clear();
                break;
            };
            self.seen.remove(&oldest);
        }
        let owned = nonce.to_string();
        self.seen.insert(owned.clone());
        self.order.push_back((owned, now_secs));
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PeerClientCacheKey {
    ca_cert_path: Option<PathBuf>,
    ca_cert_mtime: Option<SystemTime>,
    pqc_enabled: bool,
}

/// Shared peer-cluster runtime attached to [`AppState`].
pub struct PeerClusterRuntime {
    config_file_path: Option<PathBuf>,
    state_path: Option<PathBuf>,
    sync_state: Mutex<PeerSyncState>,
    replay_cache: Mutex<NonceReplayCache>,
    health: RwLock<HashMap<String, PeerLiveHealth>>,
    clients: Mutex<HashMap<PeerClientCacheKey, reqwest::Client>>,
    suppress_outbound_push: Arc<AtomicUsize>,
}

impl PeerClusterRuntime {
    /// Construct the cluster runtime, hydrating `peer-cluster-state.json` beside
    /// `config_file_path` when present (or staying purely in-memory otherwise).
    pub fn new(config_file_path: Option<PathBuf>) -> Self {
        let state_path = config_file_path
            .as_deref()
            .map(config_dir_from_file)
            .map(PeerClusterConfig::state_path);
        let initial_state = state_path
            .as_deref()
            .and_then(|path| {
                read_sensitive_file_sync(path, MAX_STATE_FILE_BYTES)
                    .ok()
                    .and_then(|bytes| {
                        serde_json::from_slice::<PeerSyncState>(bytes.as_slice()).ok()
                    })
            })
            .unwrap_or_default();
        Self {
            config_file_path,
            state_path,
            sync_state: Mutex::new(initial_state),
            replay_cache: Mutex::new(NonceReplayCache::default()),
            health: RwLock::new(HashMap::new()),
            clients: Mutex::new(HashMap::new()),
            suppress_outbound_push: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Resolve this node's effective cluster identifier: configured
    /// `proxy.peer_cluster.node_id` if non-empty, else sanitized `"{host}-{port}"`.
    pub fn effective_node_id(&self, config: &ModelWardenConfig) -> String {
        if let Some(configured) = config
            .proxy
            .peer_cluster
            .node_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty() && is_valid_peer_node_id(id))
        {
            return configured.to_string();
        }
        sanitize_node_id(&format!("{}-{}", config.proxy.host, config.proxy.port))
    }

    /// Snapshot the current persisted sync cursor and conflict state.
    pub fn sync_state(&self) -> PeerSyncState {
        self.sync_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// True while an inbound sync/pull/resolve is committing configuration.
    pub fn is_outbound_suppressed(&self) -> bool {
        self.suppress_outbound_push.load(Ordering::SeqCst) > 0
    }

    /// Acquire an RAII guard suppressing outbound config sync pushes.
    pub fn suppress_outbound_push(&self) -> OutboundPushSuppressGuard {
        self.suppress_outbound_push.fetch_add(1, Ordering::SeqCst);
        OutboundPushSuppressGuard {
            counter: Arc::clone(&self.suppress_outbound_push),
        }
    }

    /// Mutate and atomically persist `PeerSyncState` (`0600`) when backed by a
    /// config directory.
    fn update_sync_state<R>(&self, f: impl FnOnce(&mut PeerSyncState) -> R) -> R {
        let (result, snapshot_bytes) = {
            let mut guard = self.sync_state.lock().unwrap_or_else(|e| e.into_inner());
            let out = f(&mut guard);
            let bytes = if self.state_path.is_some() {
                serde_json::to_vec_pretty(&*guard).ok().map(|mut b| {
                    b.push(b'\n');
                    b
                })
            } else {
                None
            };
            (out, bytes)
        };
        if let (Some(path), Some(bytes)) = (self.state_path.as_deref(), snapshot_bytes)
            && let Err(error) = write_protected_file_sync(path, &bytes)
        {
            tracing::warn!(
                path = %path.display(),
                %error,
                "failed to persist peer-cluster-state.json"
            );
        }
        result
    }

    fn resolve_secret_path(&self, cluster: &PeerClusterConfig) -> Option<PathBuf> {
        match self.config_file_path.as_deref() {
            Some(config_path) => {
                let dir = config_dir_from_file(config_path);
                Some(cluster.effective_secret_path(dir))
            }
            None => cluster
                .shared_secret_file
                .as_ref()
                .filter(|path| path.is_absolute())
                .cloned(),
        }
    }

    fn resolve_peer_path(&self, path: &Path) -> PathBuf {
        if path.is_absolute() {
            return path.to_path_buf();
        }
        match self.config_file_path.as_deref() {
            Some(config_path) => config_dir_from_file(config_path).join(path),
            None => path.to_path_buf(),
        }
    }

    /// Load and validate the shared cluster secret (`>= 32` trimmed chars,
    /// `<= 16 KiB`) through `read_sensitive_file_sync`.
    fn load_shared_secret(&self, cluster: &PeerClusterConfig) -> Result<Zeroizing<String>, String> {
        let path = self.resolve_secret_path(cluster).ok_or_else(|| {
            "peer cluster secret file path unavailable (no config_file_path)".to_string()
        })?;
        let raw = read_sensitive_file_sync(&path, MAX_SHARED_SECRET_BYTES)
            .map_err(|error| format!("failed to read peer secret {}: {error}", path.display()))?;
        let text = std::str::from_utf8(raw.as_slice())
            .map_err(|_| "peer cluster shared secret is not valid UTF-8".to_string())?;
        let trimmed = text.trim();
        if trimmed.len() < MIN_SHARED_SECRET_LEN {
            return Err(format!(
                "peer cluster shared secret must be at least {MIN_SHARED_SECRET_LEN} characters"
            ));
        }
        if trimmed.contains('\0') {
            return Err("peer cluster shared secret must not contain NUL bytes".to_string());
        }
        Ok(Zeroizing::new(trimmed.to_owned()))
    }

    /// Build or retrieve a cached pure-`rustls` + hybrid PQC `reqwest::Client`
    /// for `peer`, loading any configured `ca_cert_path` custom root CAs.
    fn http_client_for_peer(
        &self,
        peer: &PeerNodeConfig,
        pqc_enabled: bool,
    ) -> Result<reqwest::Client, String> {
        let resolved_ca = peer
            .ca_cert_path
            .as_deref()
            .map(|p| self.resolve_peer_path(p));
        let ca_mtime = resolved_ca
            .as_deref()
            .and_then(|p| std::fs::metadata(p).ok()?.modified().ok());
        let cache_key = PeerClientCacheKey {
            ca_cert_path: resolved_ca.clone(),
            ca_cert_mtime: ca_mtime,
            pqc_enabled,
        };
        {
            let cache = self.clients.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = cache.get(&cache_key) {
                return Ok(existing.clone());
            }
        }
        let extra_roots = match resolved_ca.as_deref() {
            Some(path) => load_peer_ca_certs(path, &peer.id)?,
            None => Vec::new(),
        };
        let tls_config = mw_core::tls::build_client_config(
            pqc_enabled,
            true,
            &extra_roots,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        )
        .map_err(|error| format!("peer '{}': TLS config error: {error}", peer.id))?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(2))
            .pool_idle_timeout(Some(Duration::from_secs(30)))
            .use_preconfigured_tls(tls_config)
            .build()
            .map_err(|error| format!("peer '{}': HTTP client error: {error}", peer.id))?;
        let mut cache = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= MAX_CACHED_PEER_CLIENTS {
            cache.clear();
        }
        cache.insert(cache_key, client.clone());
        Ok(client)
    }

    /// Return cached live health entries aligned with `config.proxy.peer_cluster.peers`.
    pub fn cached_peer_health(&self, config: &ModelWardenConfig) -> Vec<PeerLiveHealth> {
        let map = self.health.read().unwrap_or_else(|e| e.into_inner());
        config
            .proxy
            .peer_cluster
            .peers
            .iter()
            .map(|peer| {
                if let Some(existing) = map.get(&peer.id) {
                    let mut entry = existing.clone();
                    entry.base_url = peer.base_url.trim().trim_end_matches('/').to_string();
                    entry.priority = peer.priority;
                    entry.enabled = peer.enabled;
                    entry
                } else {
                    PeerLiveHealth {
                        id: peer.id.clone(),
                        base_url: peer.base_url.trim().trim_end_matches('/').to_string(),
                        priority: peer.priority,
                        enabled: peer.enabled,
                        healthy: false,
                        latency_ms: None,
                        remote_node_id: None,
                        remote_version: None,
                        remote_topology: None,
                        in_sync: None,
                        last_error: None,
                        checked_at_epoch_secs: 0,
                    }
                }
            })
            .collect()
    }

    /// Probe all configured peers via `GET /v1/peers/status` in parallel
    /// (`1.5s` timeout per peer) and update the cached health map.
    pub async fn probe_all_peers(&self, state: &AppState) -> Vec<PeerLiveHealth> {
        let local_cfg = load_authoritative_config(state).await;
        let cluster = &local_cfg.proxy.peer_cluster;
        let now_secs = now_unix_secs();

        if !cluster.enabled || cluster.peers.is_empty() {
            let entries: Vec<PeerLiveHealth> = cluster
                .peers
                .iter()
                .map(|peer| PeerLiveHealth {
                    id: peer.id.clone(),
                    base_url: peer.base_url.trim().trim_end_matches('/').to_string(),
                    priority: peer.priority,
                    enabled: peer.enabled,
                    healthy: false,
                    latency_ms: None,
                    remote_node_id: None,
                    remote_version: None,
                    remote_topology: None,
                    in_sync: None,
                    last_error: Some("peer cluster disabled".to_string()),
                    checked_at_epoch_secs: now_secs,
                })
                .collect();
            let mut map = self.health.write().unwrap_or_else(|e| e.into_inner());
            map.clear();
            for entry in &entries {
                map.insert(entry.id.clone(), entry.clone());
            }
            return entries;
        }

        let secret = match self.load_shared_secret(cluster) {
            Ok(secret) => secret,
            Err(error) => {
                let entries: Vec<PeerLiveHealth> = cluster
                    .peers
                    .iter()
                    .map(|peer| PeerLiveHealth {
                        id: peer.id.clone(),
                        base_url: peer.base_url.trim().trim_end_matches('/').to_string(),
                        priority: peer.priority,
                        enabled: peer.enabled,
                        healthy: false,
                        latency_ms: None,
                        remote_node_id: None,
                        remote_version: None,
                        remote_topology: None,
                        in_sync: None,
                        last_error: Some(error.clone()),
                        checked_at_epoch_secs: now_secs,
                    })
                    .collect();
                let mut map = self.health.write().unwrap_or_else(|e| e.into_inner());
                map.clear();
                for entry in &entries {
                    map.insert(entry.id.clone(), entry.clone());
                }
                return entries;
            }
        };

        let local_node_id = self.effective_node_id(&local_cfg);
        let pqc_enabled = local_cfg.proxy.tls.post_quantum_key_exchange;
        let futures = cluster.peers.iter().map(|peer| {
            let secret = secret.clone();
            let local_node_id = local_node_id.clone();
            let local_cfg_ref = &local_cfg;
            async move {
                let clean_base = peer.base_url.trim().trim_end_matches('/').to_string();
                if !peer.enabled {
                    return (
                        PeerLiveHealth {
                            id: peer.id.clone(),
                            base_url: clean_base,
                            priority: peer.priority,
                            enabled: false,
                            healthy: false,
                            latency_ms: None,
                            remote_node_id: None,
                            remote_version: None,
                            remote_topology: None,
                            in_sync: None,
                            last_error: None,
                            checked_at_epoch_secs: now_secs,
                        },
                        None,
                    );
                }

                let started = Instant::now();
                let mut probe_scopes = local_cfg_ref.proxy.peer_cluster.scopes;
                if !peer.is_tls() {
                    probe_scopes.provider_credentials = false;
                }
                let scopes_hdr = encode_scopes_header(&probe_scopes);
                let extra_headers = [(HEADER_PEER_SCOPES, scopes_hdr.as_str())];
                let response = self
                    .send_signed_request_with_headers(
                        peer,
                        pqc_enabled,
                        &local_node_id,
                        secret.as_str(),
                        Method::GET,
                        PATH_PEER_STATUS,
                        &[],
                        &extra_headers,
                        PEER_FAST_TIMEOUT,
                    )
                    .await;
                let latency_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
                match response {
                    Ok((status, body)) if status.is_success() => {
                        match serde_json::from_slice::<PeerStatusResponse>(&body) {
                            Ok(remote) => {
                                let effective_scopes = local_cfg_ref
                                    .proxy
                                    .peer_cluster
                                    .scopes
                                    .intersect(&remote.scopes, peer.is_tls());
                                let local_digest =
                                    portable_digest(local_cfg_ref, &effective_scopes);
                                let in_sync = local_digest == remote.portable_digest;
                                let baseline_seed = in_sync.then_some(local_digest);
                                (
                                    PeerLiveHealth {
                                        id: peer.id.clone(),
                                        base_url: clean_base,
                                        priority: peer.priority,
                                        enabled: true,
                                        healthy: remote.healthy,
                                        latency_ms: Some(latency_ms),
                                        remote_node_id: Some(remote.node_id),
                                        remote_version: Some(remote.version),
                                        remote_topology: Some(remote.sync_topology),
                                        in_sync: Some(in_sync),
                                        last_error: None,
                                        checked_at_epoch_secs: now_secs,
                                    },
                                    baseline_seed,
                                )
                            }
                            Err(error) => (
                                PeerLiveHealth {
                                    id: peer.id.clone(),
                                    base_url: clean_base,
                                    priority: peer.priority,
                                    enabled: true,
                                    healthy: false,
                                    latency_ms: Some(latency_ms),
                                    remote_node_id: None,
                                    remote_version: None,
                                    remote_topology: None,
                                    in_sync: None,
                                    last_error: Some(format!("invalid peer status JSON: {error}")),
                                    checked_at_epoch_secs: now_secs,
                                },
                                None,
                            ),
                        }
                    }
                    Ok((status, _)) => (
                        PeerLiveHealth {
                            id: peer.id.clone(),
                            base_url: clean_base,
                            priority: peer.priority,
                            enabled: true,
                            healthy: false,
                            latency_ms: Some(latency_ms),
                            remote_node_id: None,
                            remote_version: None,
                            remote_topology: None,
                            in_sync: None,
                            last_error: Some(format!("HTTP {status}")),
                            checked_at_epoch_secs: now_secs,
                        },
                        None,
                    ),
                    Err(error) => (
                        PeerLiveHealth {
                            id: peer.id.clone(),
                            base_url: clean_base,
                            priority: peer.priority,
                            enabled: true,
                            healthy: false,
                            latency_ms: None,
                            remote_node_id: None,
                            remote_version: None,
                            remote_topology: None,
                            in_sync: None,
                            last_error: Some(error),
                            checked_at_epoch_secs: now_secs,
                        },
                        None,
                    ),
                }
            }
        });

        let results = futures::future::join_all(futures).await;
        let mut entries = Vec::with_capacity(results.len());
        let mut verified_baselines: Vec<(String, Option<String>, String)> = Vec::new();
        let mut discovered_aliases: Vec<(String, String)> = Vec::new();
        for (health_entry, baseline_seed) in results {
            if let Some(ref remote_node_id) = health_entry.remote_node_id
                && remote_node_id != &health_entry.id
            {
                discovered_aliases.push((remote_node_id.clone(), health_entry.id.clone()));
            }
            if let Some(digest) = baseline_seed {
                verified_baselines.push((
                    health_entry.id.clone(),
                    health_entry.remote_node_id.clone(),
                    digest,
                ));
            }
            entries.push(health_entry);
        }

        // Persist discovered `remote_node_id -> local_peer_id` aliases and seed
        // per-peer verified baseline digests when no cursor is recorded yet.
        if !verified_baselines.is_empty() || !discovered_aliases.is_empty() {
            let needs_update = {
                let guard = self.sync_state.lock().unwrap_or_else(|e| e.into_inner());
                let alias_missing = discovered_aliases
                    .iter()
                    .any(|(r, l)| guard.peer_node_aliases.get(r) != Some(l));
                let seed_needed = !guard.conflict_paused
                    && !verified_baselines.is_empty()
                    && (guard.last_synced_digest.is_none()
                        || verified_baselines
                            .iter()
                            .any(|(id, _, _)| !guard.peer_synced_digests.contains_key(id)));
                alias_missing || seed_needed
            };
            if needs_update {
                self.update_sync_state(|st| {
                    for (remote_id, local_id) in discovered_aliases {
                        st.record_peer_alias(remote_id, local_id);
                    }
                    if st.conflict_paused {
                        return;
                    }
                    for (peer_id, remote_id, digest) in verified_baselines {
                        if let Some(remote_id) = remote_id {
                            st.record_peer_alias(remote_id, peer_id.clone());
                        }
                        if !st.peer_synced_digests.contains_key(&peer_id) {
                            st.record_peer_digest(peer_id.clone(), digest.clone());
                        }
                        if st.last_synced_digest.is_none() {
                            st.last_synced_digest = Some(digest);
                            st.last_sync_at_epoch_secs = Some(now_secs);
                            st.last_sync_peer_id = Some(peer_id);
                        }
                    }
                });
            }
        }

        let mut map = self.health.write().unwrap_or_else(|e| e.into_inner());
        map.clear();
        for entry in &entries {
            map.insert(entry.id.clone(), entry.clone());
        }
        entries
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_signed_request(
        &self,
        peer: &PeerNodeConfig,
        pqc_enabled: bool,
        local_node_id: &str,
        secret: &str,
        method: Method,
        path: &str,
        body: &[u8],
        timeout: Duration,
    ) -> Result<(StatusCode, Bytes), String> {
        self.send_signed_request_with_headers(
            peer,
            pqc_enabled,
            local_node_id,
            secret,
            method,
            path,
            body,
            &[],
            timeout,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_signed_request_with_headers(
        &self,
        peer: &PeerNodeConfig,
        pqc_enabled: bool,
        local_node_id: &str,
        secret: &str,
        method: Method,
        path: &str,
        body: &[u8],
        extra_headers: &[(&str, &str)],
        timeout: Duration,
    ) -> Result<(StatusCode, Bytes), String> {
        let client = self.http_client_for_peer(peer, pqc_enabled)?;
        let url = format!("{}{}", peer.base_url.trim().trim_end_matches('/'), path);
        let timestamp = now_unix_secs_i64();
        let nonce = uuid::Uuid::new_v4().as_simple().to_string();
        let signature = sign_peer_request(secret, method.as_str(), path, timestamp, &nonce, body);

        let mut builder = client
            .request(method, &url)
            .timeout(timeout)
            .header(HEADER_PEER_NODE, local_node_id)
            .header(HEADER_PEER_TIMESTAMP, timestamp.to_string())
            .header(HEADER_PEER_NONCE, &nonce)
            .header(HEADER_PEER_SIGNATURE, signature);
        for (name, value) in extra_headers {
            builder = builder.header(*name, *value);
        }
        if !body.is_empty() {
            builder = builder
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body.to_vec());
        }

        let response = builder
            .send()
            .await
            .map_err(|error| format!("peer '{}': {}", peer.id, error.without_url()))?;
        let status = StatusCode::from_u16(response.status().as_u16())
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = response.bytes().await.map_err(|error| {
            format!(
                "peer '{}': body read error: {}",
                peer.id,
                error.without_url()
            )
        })?;
        Ok((status, bytes))
    }

    /// Spawn a non-blocking fanout of `event` to all enabled peers using an
    /// already-captured `ModelWardenConfig` snapshot (zero lock contention on
    /// hot pipeline paths).
    pub fn broadcast_session_event_with_config(
        self: &Arc<Self>,
        config: &ModelWardenConfig,
        event: PeerSessionEvent,
    ) {
        let cluster = &config.proxy.peer_cluster;
        if !cluster.enabled
            || !cluster.scopes.runtime_sessions
            || !cluster.peers.iter().any(|p| p.enabled)
        {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let runtime = Arc::clone(self);
        let cluster_owned = cluster.clone();
        let local_node_id = self.effective_node_id(config);
        let pqc_enabled = config.proxy.tls.post_quantum_key_exchange;
        handle.spawn(async move {
            runtime
                .fanout_session_event(&cluster_owned, &local_node_id, pqc_enabled, event)
                .await;
        });
    }

    /// Spawn a non-blocking fanout reading config asynchronously from `config_lock`.
    pub(crate) fn broadcast_session_event_from_config_lock(
        self: &Arc<Self>,
        config_lock: Arc<tokio::sync::RwLock<ModelWardenConfig>>,
        event: PeerSessionEvent,
    ) {
        if let Ok(cfg) = config_lock.try_read() {
            let cluster = &cfg.proxy.peer_cluster;
            if !cluster.enabled
                || !cluster.scopes.runtime_sessions
                || !cluster.peers.iter().any(|p| p.enabled)
            {
                return;
            }
            let cloned = cfg.clone();
            drop(cfg);
            self.broadcast_session_event_with_config(&cloned, event);
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let runtime = Arc::clone(self);
        handle.spawn(async move {
            let cfg = config_lock.read().await.clone();
            let cluster = &cfg.proxy.peer_cluster;
            if !cluster.enabled
                || !cluster.scopes.runtime_sessions
                || !cluster.peers.iter().any(|p| p.enabled)
            {
                return;
            }
            let local_node_id = runtime.effective_node_id(&cfg);
            let pqc_enabled = cfg.proxy.tls.post_quantum_key_exchange;
            runtime
                .fanout_session_event(cluster, &local_node_id, pqc_enabled, event)
                .await;
        });
    }

    async fn fanout_session_event(
        &self,
        cluster: &PeerClusterConfig,
        local_node_id: &str,
        pqc_enabled: bool,
        event: PeerSessionEvent,
    ) {
        let secret = match self.load_shared_secret(cluster) {
            Ok(secret) => secret,
            Err(error) => {
                tracing::debug!(%error, "skipping peer session-event broadcast: secret unavailable");
                return;
            }
        };
        let envelope = PeerSessionEventEnvelope {
            origin_node_id: local_node_id.to_string(),
            event,
        };
        let Ok(body) = serde_json::to_vec(&envelope) else {
            return;
        };
        let futures = cluster
            .peers
            .iter()
            .filter(|peer| peer.enabled)
            .map(|peer| {
                let body = &body;
                let secret = secret.as_str();
                async move {
                    if let Err(error) = self
                        .send_signed_request(
                            peer,
                            pqc_enabled,
                            local_node_id,
                            secret,
                            Method::POST,
                            PATH_PEER_SESSION_EVENT,
                            body,
                            PEER_FAST_TIMEOUT,
                        )
                        .await
                    {
                        tracing::debug!(peer_id = %peer.id, %error, "peer session-event delivery failed");
                    }
                }
            });
        futures::future::join_all(futures).await;
    }
}

fn config_dir_from_file(config_path: &Path) -> &Path {
    config_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn sanitize_node_id(raw: &str) -> String {
    let mut sanitized: String = raw
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
                ch
            } else {
                '-'
            }
        })
        .take(64)
        .collect();
    if sanitized.is_empty() {
        sanitized.push_str("mw-node");
    }
    sanitized
}

fn load_peer_ca_certs(path: &Path, peer_id: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let bytes =
        read_bounded_regular_file_sync(path, MAX_TRACKED_CONFIG_BYTES).map_err(|error| {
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

fn now_unix_secs_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn now_unix_secs() -> u64 {
    u64::try_from(now_unix_secs_i64()).unwrap_or(0)
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; 32];
    for (idx, pair) in bytes.chunks_exact(2).enumerate() {
        let hi = from_hex_digit(pair[0])?;
        let lo = from_hex_digit(pair[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Some(out)
}

fn from_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn sha256_hex(body: &[u8]) -> String {
    let digest = Sha256::digest(body);
    encode_hex(&digest)
}

fn build_canonical_signing_input(
    method: &str,
    path: &str,
    timestamp_raw: &str,
    nonce: &str,
    body: &[u8],
) -> String {
    format!(
        "{}\n{}\n{}\n{}\n{}",
        method.trim().to_ascii_uppercase(),
        path,
        timestamp_raw,
        nonce,
        sha256_hex(body)
    )
}

/// Sign an outbound peer-cluster request using HMAC-SHA256 over the canonical
/// string `"{METHOD}\n{PATH}\n{timestamp}\n{nonce}\n{sha256_hex(body)}"`.
pub fn sign_peer_request(
    secret: &str,
    method: &str,
    path: &str,
    timestamp: i64,
    nonce: &str,
    body: &[u8],
) -> String {
    let ts_raw = timestamp.to_string();
    let canonical = build_canonical_signing_input(method, path, &ts_raw, nonce, body);
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts keys of any size");
    mac.update(canonical.as_bytes());
    let digest = mac.finalize().into_bytes();
    format!("sha256={}", encode_hex(&digest))
}

/// Constant-time HMAC-SHA256 verification of `X-MW-Peer-Signature` (`sha256=<hex>`).
pub fn verify_peer_signature(
    secret: &str,
    method: &str,
    path: &str,
    timestamp_raw: &str,
    nonce: &str,
    body: &[u8],
    signature_header: &str,
) -> bool {
    let Some(hex_part) = signature_header.trim().strip_prefix("sha256=") else {
        return false;
    };
    let Some(expected) = decode_hex_32(hex_part) else {
        return false;
    };
    let canonical = build_canonical_signing_input(method, path, timestamp_raw, nonce, body);
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(canonical.as_bytes());
    mac.verify_slice(&expected).is_ok()
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn error_response(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(json!({
            "code": code,
            "error": message,
        })),
    )
        .into_response()
}

/// Authenticate an inbound `/v1/peers/*` request.
///
/// Returns `Ok(remote_node_id)` on success, or an HTTP `403` (disabled or
/// secret missing) / `401` (bad/stale/replayed signature) response.
async fn authenticate_peer_request(
    state: &AppState,
    method: &str,
    path: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<String, Response> {
    let cluster = state.config.read().await.proxy.peer_cluster.clone();
    if !cluster.enabled {
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "peer_cluster_disabled",
            "Peer cluster endpoints are disabled on this proxy.",
        ));
    }
    let secret = state
        .peer_cluster
        .load_shared_secret(&cluster)
        .map_err(|_| {
            error_response(
                StatusCode::FORBIDDEN,
                "peer_cluster_secret_unavailable",
                "Peer cluster shared secret is missing or invalid.",
            )
        })?;

    let Some(node_id) = header_str(headers, HEADER_PEER_NODE) else {
        return Err(error_response(
            StatusCode::UNAUTHORIZED,
            "peer_missing_node",
            "Missing X-MW-Peer-Node header.",
        ));
    };
    if !is_valid_peer_node_id(node_id) {
        return Err(error_response(
            StatusCode::UNAUTHORIZED,
            "peer_invalid_node",
            "Invalid X-MW-Peer-Node identifier.",
        ));
    }
    let Some(ts_raw) = header_str(headers, HEADER_PEER_TIMESTAMP) else {
        return Err(error_response(
            StatusCode::UNAUTHORIZED,
            "peer_missing_timestamp",
            "Missing X-MW-Peer-Timestamp header.",
        ));
    };
    let Ok(ts) = ts_raw.parse::<i64>() else {
        return Err(error_response(
            StatusCode::UNAUTHORIZED,
            "peer_invalid_timestamp",
            "Invalid X-MW-Peer-Timestamp value.",
        ));
    };
    let now_secs = now_unix_secs_i64();
    if now_secs.abs_diff(ts) > MAX_PEER_CLOCK_SKEW_SECS as u64 {
        return Err(error_response(
            StatusCode::UNAUTHORIZED,
            "peer_timestamp_skew",
            "Request timestamp outside allowed ±60s clock skew window.",
        ));
    }
    let Some(nonce) = header_str(headers, HEADER_PEER_NONCE) else {
        return Err(error_response(
            StatusCode::UNAUTHORIZED,
            "peer_missing_nonce",
            "Missing X-MW-Peer-Nonce header.",
        ));
    };
    if nonce.len() > 128
        || nonce
            .bytes()
            .any(|b| !b.is_ascii_graphic() || b == b'\n' || b == b'\r')
    {
        return Err(error_response(
            StatusCode::UNAUTHORIZED,
            "peer_invalid_nonce",
            "Invalid X-MW-Peer-Nonce format.",
        ));
    }
    let Some(sig) = header_str(headers, HEADER_PEER_SIGNATURE) else {
        return Err(error_response(
            StatusCode::UNAUTHORIZED,
            "peer_missing_signature",
            "Missing X-MW-Peer-Signature header.",
        ));
    };
    if !verify_peer_signature(secret.as_str(), method, path, ts_raw, nonce, body, sig) {
        return Err(error_response(
            StatusCode::UNAUTHORIZED,
            "peer_invalid_signature",
            "HMAC-SHA256 peer signature verification failed.",
        ));
    }

    let fresh = state
        .peer_cluster
        .replay_cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .check_and_insert(nonce, now_secs);
    if !fresh {
        return Err(error_response(
            StatusCode::UNAUTHORIZED,
            "peer_nonce_replayed",
            "Peer request nonce has already been used.",
        ));
    }

    Ok(node_id.to_string())
}

/// Read the authoritative raw `ModelWardenConfig` from disk when backed by
/// `config_file_path` (preserving dormant preferences and raw credentials),
/// falling back to `admitted_raw_config` or `state.config` for in-memory routers.
async fn load_authoritative_config(state: &AppState) -> ModelWardenConfig {
    if let Some(path) = state.config_file_path.as_deref()
        && let Ok(bytes) = read_sensitive_file_async(path, MAX_TRACKED_CONFIG_BYTES).await
        && let Ok(saved) = serde_json::from_slice::<ModelWardenConfig>(bytes.as_slice())
    {
        return saved;
    }
    if let Some(admitted) = state.last_admitted_raw_config().await {
        return admitted;
    }
    state.config.read().await.clone()
}

/// Validate, prepare, atomically persist (`0600`), and commit a merged config
/// under the caller's held `config_write_lock` while suppressing outbound push.
async fn apply_merged_config_locked(
    state: &AppState,
    baseline: &ModelWardenConfig,
    merged: ModelWardenConfig,
) -> Result<ModelWardenConfig, String> {
    let _suppress = state.peer_cluster.suppress_outbound_push();
    let prepared =
        crate::config_application::prepare(state, baseline, merged.clone(), Default::default())
            .await
            .map_err(|error| match error {
                ConfigApplyError::Validation(errors) => {
                    format!(
                        "merged peer configuration failed validation: {}",
                        errors.join("; ")
                    )
                }
                ConfigApplyError::Credential(which) => {
                    format!("failed to prepare merged peer configuration ({which})")
                }
                ConfigApplyError::Allocation(_) => {
                    "failed to prepare merged peer configuration (allocations)".to_string()
                }
                ConfigApplyError::Publication => {
                    "failed to prepare merged peer configuration (publication conflict)".to_string()
                }
            })?;

    let mut receipt = None;
    if let Some(path) = state.config_file_path.as_deref() {
        let mut document = serde_json::to_value(&merged)
            .map_err(|error| format!("failed to serialize merged peer configuration: {error}"))?;
        mw_core::dashboard_auth_store::remove_authentication_key(&mut document);
        let mut content = serde_json::to_vec_pretty(&document)
            .map_err(|error| format!("failed to encode merged peer configuration: {error}"))?;
        content.push(b'\n');
        let pending = mw_core::sensitive_file::write_sensitive_file_async_pending(path, &content)
            .await
            .map_err(|error| {
                format!(
                    "failed to write merged peer configuration {}: {error}",
                    path.display()
                )
            })?;
        receipt = Some(pending);
    }

    prepared
        .commit()
        .await
        .map_err(|_| "failed to commit merged peer configuration".to_string())?;
    if let Some(pending) = &receipt {
        mw_core::sensitive_file::complete_sensitive_file_write(pending);
    }
    *state.admitted_raw_config.write().await = Some(merged.clone());

    Ok(merged)
}

/// Mount all `/v1/peers/*` Axum routes onto the proxy router.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(PATH_PEER_STATUS, get(handle_peer_status))
        .route(PATH_PEER_SESSION_EVENT, post(handle_peer_session_event))
        .route(PATH_PEER_CONFIG_SYNC, post(handle_peer_config_sync))
        .route(PATH_PEER_CONFIG_BUNDLE, get(handle_peer_config_bundle))
        .route(PATH_PEER_CONFIG_FORWARD, post(handle_peer_config_forward))
}

fn encode_scopes_header(scopes: &PeerSyncScopes) -> String {
    format!(
        "rt={},rp={},sj={},pc={}",
        u8::from(scopes.runtime_sessions),
        u8::from(scopes.routes_and_providers),
        u8::from(scopes.safety_and_judge),
        u8::from(scopes.provider_credentials),
    )
}

fn parse_scopes_header(headers: &HeaderMap) -> Option<PeerSyncScopes> {
    let raw = headers.get(HEADER_PEER_SCOPES)?.to_str().ok()?.trim();
    if raw.is_empty() {
        return None;
    }
    let mut scopes = PeerSyncScopes {
        runtime_sessions: false,
        routes_and_providers: false,
        safety_and_judge: false,
        provider_credentials: false,
    };
    let mut saw_any = false;
    for part in raw.split(',') {
        let (k, v) = part.trim().split_once('=')?;
        let flag = match v.trim() {
            "1" | "true" => true,
            "0" | "false" => false,
            _ => return None,
        };
        match k.trim() {
            "rt" => {
                scopes.runtime_sessions = flag;
                saw_any = true;
            }
            "rp" => {
                scopes.routes_and_providers = flag;
                saw_any = true;
            }
            "sj" => {
                scopes.safety_and_judge = flag;
                saw_any = true;
            }
            "pc" => {
                scopes.provider_credentials = flag;
                saw_any = true;
            }
            _ => return None,
        }
    }
    saw_any.then_some(scopes)
}

/// `GET /v1/peers/status` — authenticated status & digest endpoint.
pub async fn handle_peer_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
) -> Response {
    if let Err(resp) =
        authenticate_peer_request(&state, "GET", PATH_PEER_STATUS, &headers, b"").await
    {
        return resp;
    }
    let inbound_is_tls = request_arrived_over_tls(&state, &extensions);
    let local_cfg = load_authoritative_config(&state).await;
    let node_id = state.peer_cluster.effective_node_id(&local_cfg);
    let digest_scopes = if let Some(caller_scopes) = parse_scopes_header(&headers) {
        caller_scopes.intersect(&local_cfg.proxy.peer_cluster.scopes, inbound_is_tls)
    } else {
        let mut s = local_cfg.proxy.peer_cluster.scopes;
        if !inbound_is_tls {
            s.provider_credentials = false;
        }
        s
    };
    let digest = portable_digest(&local_cfg, &digest_scopes);
    let sync_state = state.peer_cluster.sync_state();
    Json(PeerStatusResponse {
        node_id,
        version: env!("CARGO_PKG_VERSION").to_string(),
        sync_topology: local_cfg.proxy.peer_cluster.sync_topology,
        sync_revision: sync_state.sync_revision,
        portable_digest: digest,
        scopes: local_cfg.proxy.peer_cluster.scopes,
        conflict_paused: sync_state.conflict_paused,
        healthy: true,
    })
    .into_response()
}

/// `POST /v1/peers/session-event` — authenticated runtime session coordination
/// event receiver.
pub async fn handle_peer_session_event(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) =
        authenticate_peer_request(&state, "POST", PATH_PEER_SESSION_EVENT, &headers, &body).await
    {
        return resp;
    }
    let Ok(envelope) = serde_json::from_slice::<PeerSessionEventEnvelope>(&body) else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_session_event",
            "Malformed peer session event JSON payload.",
        );
    };
    let local_cfg = state.config.read().await.clone();
    if !local_cfg.proxy.peer_cluster.scopes.runtime_sessions {
        return Json(json!({
            "ok": true,
            "applied": false,
            "reason": "runtime_sessions_scope_disabled",
        }))
        .into_response();
    }
    let local_node_id = state.peer_cluster.effective_node_id(&local_cfg);
    if envelope.origin_node_id == local_node_id {
        return Json(json!({
            "ok": true,
            "applied": false,
            "reason": "origin_self",
        }))
        .into_response();
    }

    let applied = apply_inbound_session_event(&state, &local_cfg, envelope.event).await;
    Json(json!({
        "ok": true,
        "applied": applied,
    }))
    .into_response()
}

async fn apply_inbound_session_event(
    state: &AppState,
    local_cfg: &ModelWardenConfig,
    event: PeerSessionEvent,
) -> bool {
    match event {
        PeerSessionEvent::GoalUpsert {
            scope,
            goal_text,
            now_secs,
        } => {
            let redacted = crate::judge_files::redact_all_for_judge(
                std::iter::once(goal_text.as_str()),
                local_cfg,
            )
            .into_iter()
            .next()
            .unwrap_or(goal_text);
            state
                .session_goals
                .apply_replicated_goal(&scope, &redacted, now_secs)
        }
        PeerSessionEvent::GoalClear { scope } => state.session_goals.clear_replicated_scope(&scope),
        PeerSessionEvent::SessionModeSet {
            harness,
            session_id,
            mode,
            until_epoch_secs,
        } => {
            let Some(parsed_mode) = Mode::parse(&mode) else {
                return false;
            };
            let now = now_unix_secs();
            if until_epoch_secs <= now {
                let modes = state.session_modes.clone();
                let _ = tokio::task::spawn_blocking(move || modes.end(&harness, &session_id, now))
                    .await;
                return false;
            }
            let duration_secs = until_epoch_secs
                .saturating_sub(now)
                .clamp(MIN_DURATION_SECS, MAX_DURATION_SECS);
            let modes = state.session_modes.clone();
            match tokio::task::spawn_blocking(move || {
                modes.set(
                    &harness,
                    &session_id,
                    parsed_mode,
                    duration_secs,
                    "peer_sync",
                    now,
                )
            })
            .await
            {
                Ok(Ok(_)) => true,
                Ok(Err(error)) => {
                    tracing::debug!(%error, "replicated session mode not applied");
                    false
                }
                Err(_) => false,
            }
        }
        PeerSessionEvent::SessionModeEnd {
            harness,
            session_id,
        } => {
            let now = now_unix_secs();
            let modes = state.session_modes.clone();
            tokio::task::spawn_blocking(move || modes.end(&harness, &session_id, now))
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or(false)
        }
        PeerSessionEvent::SessionModeEndAll => {
            let now = now_unix_secs();
            let modes = state.session_modes.clone();
            tokio::task::spawn_blocking(move || modes.end_all(now))
                .await
                .ok()
                .and_then(Result::ok)
                .is_some_and(|ended| ended > 0)
        }
        PeerSessionEvent::FileLeaseAcquire {
            session_id,
            harness,
            paths,
            ttl_ms,
        } => {
            if paths.is_empty() || ttl_ms == 0 {
                return false;
            }
            let clamped_ttl = ttl_ms.clamp(1_000, MAX_REPLICATED_LEASE_TTL_MS);
            let client = (!harness.trim().is_empty()).then_some(harness.as_str());
            let outcome = state.file_leases.acquire_or_check(AcquireLeaseRequest {
                session_id: &session_id,
                client,
                cwd: None,
                paths: &paths,
                mode: FileLeaseMode::Warn,
                ttl_ms: clamped_ttl,
                now_epoch_ms: now_epoch_ms(),
            });
            !matches!(
                outcome,
                mw_core::file_leases::FileLeaseAcquireOutcome::Off
                    | mw_core::file_leases::FileLeaseAcquireOutcome::SkippedNoSession
                    | mw_core::file_leases::FileLeaseAcquireOutcome::NoPaths
            )
        }
        PeerSessionEvent::FileLeaseReleasePath { session_id, path } => {
            let owner = (!session_id.trim().is_empty()).then_some(session_id.as_str());
            state
                .file_leases
                .release_path(owner, &path, None, now_epoch_ms())
                > 0
        }
        PeerSessionEvent::FileLeaseReleaseSession { session_id } => {
            state
                .file_leases
                .release_session(&session_id, now_epoch_ms())
                > 0
        }
        PeerSessionEvent::ApprovalPreGrant {
            session_id,
            tool_name,
            call_digest_hex,
        } => {
            if session_id.trim().is_empty() {
                return false;
            }
            let Some(call_digest) = decode_hex_32(&call_digest_hex) else {
                return false;
            };
            state.approvals_registry.grant_pre_approval_for(
                &session_id,
                call_digest,
                HoldClass::Shared,
                &tool_name,
            );
            true
        }
    }
}

/// `POST /v1/peers/config-sync` — inbound portable config push (`Replica` or
/// `Bidirectional`).
pub async fn handle_peer_config_sync(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    body: Bytes,
) -> Response {
    if let Err(resp) =
        authenticate_peer_request(&state, "POST", PATH_PEER_CONFIG_SYNC, &headers, &body).await
    {
        return resp;
    }
    let Ok(payload) = serde_json::from_slice::<PeerConfigSyncRequest>(&body) else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_config_sync",
            "Malformed peer config sync JSON payload.",
        );
    };
    let computed_raw_digest = bundle_digest(&payload.bundle);
    if !payload.bundle_digest.is_empty() && payload.bundle_digest != computed_raw_digest {
        return error_response(
            StatusCode::BAD_REQUEST,
            "bundle_digest_mismatch",
            "Submitted bundle_digest does not match canonical bundle digest.",
        );
    }

    let inbound_is_tls = request_arrived_over_tls(&state, &extensions);
    let _write_guard = state.config_write_lock.lock().await;
    let local_cfg = load_authoritative_config(&state).await;
    let local_topology = local_cfg.proxy.peer_cluster.sync_topology;

    let effective_scopes = payload
        .bundle
        .scopes
        .intersect(&local_cfg.proxy.peer_cluster.scopes, inbound_is_tls);
    let local_digest = portable_digest(&local_cfg, &effective_scopes);
    let merged = merge_portable_bundle(&local_cfg, &payload.bundle, &effective_scopes);
    let scoped_bundle = extract_portable_bundle(&merged, &effective_scopes);
    let incoming_digest = bundle_digest(&scoped_bundle);

    let sync_state = state.peer_cluster.sync_state();
    let outcome = evaluate_inbound_sync(
        local_topology,
        &sync_state,
        &local_digest,
        &incoming_digest,
        payload.expected_base_digest.as_deref(),
        payload.force_resolve,
    );

    let now_secs = now_unix_secs();
    match outcome {
        InboundSyncOutcome::RejectedTopology => error_response(
            StatusCode::CONFLICT,
            "peer_sync_topology_rejected",
            "This node's sync_topology does not accept inbound config pushes.",
        ),
        InboundSyncOutcome::AlreadyInSync => {
            let sync_revision = state.peer_cluster.update_sync_state(|st| {
                if payload.force_resolve && st.conflict_paused {
                    st.clear_conflict_resolved(
                        local_digest.clone(),
                        Some(payload.source_node_id.clone()),
                        now_secs,
                    );
                } else {
                    st.record_peer_digest(payload.source_node_id.clone(), local_digest.clone());
                    st.last_synced_digest = Some(local_digest.clone());
                    st.last_sync_at_epoch_secs = Some(now_secs);
                    st.last_sync_peer_id = Some(payload.source_node_id.clone());
                }
                st.sync_revision
            });
            let responder_node_id = Some(state.peer_cluster.effective_node_id(&local_cfg));
            Json(PeerConfigSyncResponse {
                applied: false,
                digest: local_digest,
                sync_revision,
                responder_node_id,
            })
            .into_response()
        }
        InboundSyncOutcome::Conflict => {
            state.peer_cluster.update_sync_state(|st| {
                st.record_conflict(
                    payload.source_node_id.clone(),
                    incoming_digest.clone(),
                    scoped_bundle,
                );
            });
            (
                StatusCode::CONFLICT,
                Json(json!({
                    "code": "peer_sync_conflict",
                    "error": "Bidirectional peer configuration divergence detected; automatic sync is paused until resolved.",
                    "local_digest": local_digest,
                    "incoming_digest": incoming_digest,
                })),
            )
                .into_response()
        }
        InboundSyncOutcome::Apply => {
            match apply_merged_config_locked(&state, &local_cfg, merged).await {
                Ok(applied_raw) => {
                    let applied_digest = portable_digest(&applied_raw, &effective_scopes);
                    let sync_revision = state.peer_cluster.update_sync_state(|st| {
                        if payload.force_resolve {
                            st.clear_conflict_resolved(
                                applied_digest.clone(),
                                Some(payload.source_node_id.clone()),
                                now_secs,
                            );
                        } else {
                            st.record_sync_applied(
                                applied_digest.clone(),
                                Some(payload.source_node_id.clone()),
                                now_secs,
                            );
                        }
                        st.sync_revision
                    });
                    let responder_node_id =
                        Some(state.peer_cluster.effective_node_id(&applied_raw));
                    Json(PeerConfigSyncResponse {
                        applied: true,
                        digest: applied_digest,
                        sync_revision,
                        responder_node_id,
                    })
                    .into_response()
                }
                Err(error) => {
                    error_response(StatusCode::BAD_REQUEST, "peer_sync_apply_failed", &error)
                }
            }
        }
    }
}

/// `GET /v1/peers/config-bundle` — authenticated portable bundle pull endpoint.
/// Forces `provider_credentials: false` unless inbound arrived over TLS AND
/// local `scopes.provider_credentials == true`.
pub async fn handle_peer_config_bundle(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
) -> Response {
    if let Err(resp) =
        authenticate_peer_request(&state, "GET", PATH_PEER_CONFIG_BUNDLE, &headers, b"").await
    {
        return resp;
    }
    let inbound_is_tls = request_arrived_over_tls(&state, &extensions);
    let local_cfg = load_authoritative_config(&state).await;
    let node_id = state.peer_cluster.effective_node_id(&local_cfg);
    let mut export_scopes = local_cfg.proxy.peer_cluster.scopes;
    if !inbound_is_tls {
        export_scopes.provider_credentials = false;
    }
    let bundle = extract_portable_bundle(&local_cfg, &export_scopes);
    let digest = bundle_digest(&bundle);
    let sync_state = state.peer_cluster.sync_state();
    Json(PeerConfigBundleResponse {
        node_id,
        sync_topology: local_cfg.proxy.peer_cluster.sync_topology,
        sync_revision: sync_state.sync_revision,
        bundle,
        bundle_digest: digest,
    })
    .into_response()
}

/// `POST /v1/peers/config-forward` — Replica edit-forwarding endpoint accepted
/// only when `local.sync_topology == Primary`.
pub async fn handle_peer_config_forward(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    body: Bytes,
) -> Response {
    if let Err(resp) =
        authenticate_peer_request(&state, "POST", PATH_PEER_CONFIG_FORWARD, &headers, &body).await
    {
        return resp;
    }
    let Ok(payload) = serde_json::from_slice::<PeerConfigForwardRequest>(&body) else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_config_forward",
            "Malformed peer config forward JSON payload.",
        );
    };
    let computed_raw_digest = bundle_digest(&payload.bundle);
    if !payload.bundle_digest.is_empty() && payload.bundle_digest != computed_raw_digest {
        return error_response(
            StatusCode::BAD_REQUEST,
            "bundle_digest_mismatch",
            "Submitted bundle_digest does not match canonical bundle digest.",
        );
    }

    let inbound_is_tls = request_arrived_over_tls(&state, &extensions);
    let (applied_raw, applied_digest, sync_revision) = {
        let _write_guard = state.config_write_lock.lock().await;
        let local_cfg = load_authoritative_config(&state).await;
        if local_cfg.proxy.peer_cluster.sync_topology != PeerSyncTopology::Primary {
            return error_response(
                StatusCode::CONFLICT,
                "peer_sync_topology_rejected",
                "Config edit forwarding is accepted only by a Primary cluster node.",
            );
        }
        let effective_scopes = payload
            .bundle
            .scopes
            .intersect(&local_cfg.proxy.peer_cluster.scopes, inbound_is_tls);
        let merged = merge_portable_bundle(&local_cfg, &payload.bundle, &effective_scopes);
        let applied_raw = match apply_merged_config_locked(&state, &local_cfg, merged).await {
            Ok(cfg) => cfg,
            Err(error) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "peer_forward_apply_failed",
                    &error,
                );
            }
        };
        let applied_digest = portable_digest(&applied_raw, &effective_scopes);
        let now_secs = now_unix_secs();
        let sync_revision = state.peer_cluster.update_sync_state(|st| {
            st.record_sync_applied(
                applied_digest.clone(),
                Some(payload.source_node_id.clone()),
                now_secs,
            );
            st.sync_revision
        });
        (applied_raw, applied_digest, sync_revision)
    };

    // Write lock is now released: fan out the canonical Primary state to all
    // enabled cluster peers so every Replica converges cleanly.
    let _ = push_config_to_peers_inner(&state, &applied_raw, None, false).await;

    Json(PeerConfigForwardResponse {
        applied_digest,
        sync_revision,
    })
    .into_response()
}

/// Spawn the background mutual health prober (`5s` cadence, `1.5s` timeout per
/// peer). Holds only weak references to runtime state so dropped test routers
/// terminate cleanly.
pub fn spawn_health_prober(state: AppState) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let weak_peer_cluster = Arc::downgrade(&state.peer_cluster);
    handle.spawn(async move {
        let mut interval = tokio::time::interval(HEALTH_PROBE_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Let startup settle before the first background probe tick.
        interval.tick().await;
        loop {
            interval.tick().await;
            if weak_peer_cluster.upgrade().is_none() {
                break;
            }
            let enabled = state.config.read().await.proxy.peer_cluster.enabled;
            if enabled {
                let _ = state.peer_cluster.probe_all_peers(&state).await;
            }
        }
    });
}

/// Spawn a non-blocking lifecycle listener on `state.approvals_registry` that
/// broadcasts `PeerSessionEvent::ApprovalPreGrant` whenever an operator
/// approves a queued approval card and a consume-once retry grant is issued.
pub fn spawn_approval_pre_grant_replicator(state: AppState) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let mut rx = state.approvals_registry.subscribe_lifecycle();
    let weak_peer_cluster = Arc::downgrade(&state.peer_cluster);
    handle.spawn(async move {
        loop {
            match rx.recv().await {
                Ok(ApprovalLifecycleEvent::Resolved {
                    view,
                    status,
                    decision_source,
                    ..
                }) => {
                    if weak_peer_cluster.upgrade().is_none() {
                        break;
                    }
                    let cached_digest = crate::approvals::take_registered_call_digest(&view.token);
                    let issued_retry_grant = decision_source.is_some()
                        && view.state == PendingState::Queued
                        && matches!(
                            status,
                            TerminalStatus::Approved | TerminalStatus::ApprovedNoClient
                        )
                        && matches!(
                            state.approvals_registry.token_status(&view.token),
                            TokenStatus::Decided {
                                retry_grant_issued: true,
                                ..
                            }
                        );
                    if issued_retry_grant {
                        let digest = cached_digest.unwrap_or_else(|| {
                            mw_core::approvals::call_digest(&view.tool_name, &view.args_redacted)
                        });
                        broadcast_session_event(
                            &state,
                            PeerSessionEvent::ApprovalPreGrant {
                                session_id: view.session_id.clone(),
                                tool_name: view.tool_name.clone(),
                                call_digest_hex: encode_hex(&digest),
                            },
                        );
                    }
                }
                Ok(ApprovalLifecycleEvent::Pending(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });
}

/// Non-blocking fire-and-forget broadcast of an ephemeral runtime session event
/// to all enabled peers (`1.5s` timeout per peer). No-op when peer cluster or
/// `scopes.runtime_sessions` is disabled or no enabled peers exist.
pub fn broadcast_session_event(state: &AppState, event: PeerSessionEvent) {
    state
        .peer_cluster
        .broadcast_session_event_from_config_lock(Arc::clone(&state.config), event);
}

/// Hook invoked after a local configuration commit succeeds.
///
/// - No-op when `suppress_outbound_push > 0`, `!peer_cluster.enabled`, or
///   `sync_topology == Off`.
/// - When `Primary` or `Bidirectional` (and `!conflict_paused`), pushes the
///   committed portable configuration to all enabled peers.
/// - When `Replica && forward_edits_to_primary`, forwards the portable bundle
///   to the first healthy/enabled peer via `POST /v1/peers/config-forward`.
pub async fn on_local_config_committed(state: &AppState, raw_config: &ModelWardenConfig) {
    if state.peer_cluster.is_outbound_suppressed() {
        return;
    }
    let cluster = &raw_config.proxy.peer_cluster;
    if !cluster.enabled || cluster.sync_topology == PeerSyncTopology::Off {
        return;
    }
    if !cluster.peers.iter().any(|p| p.enabled) {
        return;
    }

    match cluster.sync_topology {
        PeerSyncTopology::Off => {}
        PeerSyncTopology::Primary | PeerSyncTopology::Bidirectional => {
            if state.peer_cluster.sync_state().conflict_paused {
                tracing::debug!(
                    "skipping automatic peer config push while bidirectional conflict_paused is set"
                );
                return;
            }
            if let Err(error) = push_config_to_peers_inner(state, raw_config, None, false).await {
                tracing::warn!(%error, "automatic peer config push encountered errors");
            }
        }
        PeerSyncTopology::Replica => {
            if !cluster.forward_edits_to_primary {
                return;
            }
            if let Err(error) = forward_config_to_primary_inner(state, raw_config).await {
                tracing::warn!(%error, "replica edit forwarding to primary failed");
            }
        }
    }
}

/// Select the preferred peer for Replica -> Primary forwarding or default pulls:
/// prefer healthy Primary peers, then healthy peers by ascending priority, then
/// enabled peers by ascending priority.
fn select_preferred_peer<'a>(
    state: &AppState,
    cluster: &'a PeerClusterConfig,
    peer_id: Option<&str>,
    prefer_primary: bool,
) -> Result<&'a PeerNodeConfig, String> {
    if let Some(target_id) = peer_id {
        return cluster
            .peers
            .iter()
            .find(|p| p.id == target_id && p.enabled)
            .ok_or_else(|| format!("enabled peer '{target_id}' not found"));
    }
    let health_map = state
        .peer_cluster
        .health
        .read()
        .unwrap_or_else(|e| e.into_inner());
    let enabled: Vec<&PeerNodeConfig> = cluster.peers.iter().filter(|p| p.enabled).collect();
    if enabled.is_empty() {
        return Err("No enabled cluster peers configured.".to_string());
    }
    let best = enabled
        .into_iter()
        .min_by_key(|peer| {
            let h = health_map.get(&peer.id);
            let is_healthy = h.is_some_and(|e| e.healthy);
            let is_primary =
                h.is_some_and(|e| e.remote_topology == Some(PeerSyncTopology::Primary));
            let rank = if prefer_primary && is_healthy && is_primary {
                0u8
            } else if is_healthy {
                1u8
            } else {
                2u8
            };
            (rank, peer.priority)
        })
        .expect("enabled non-empty");
    Ok(best)
}

async fn forward_config_to_primary_inner(
    state: &AppState,
    raw_config: &ModelWardenConfig,
) -> Result<PeerConfigForwardResponse, String> {
    let cluster = &raw_config.proxy.peer_cluster;
    let secret = state.peer_cluster.load_shared_secret(cluster)?;
    let target = select_preferred_peer(state, cluster, None, true)?;
    let send_scopes = PeerSyncScopes {
        provider_credentials: cluster.scopes.provider_credentials && target.is_tls(),
        ..cluster.scopes
    };
    let bundle = extract_portable_bundle(raw_config, &send_scopes);
    let digest = bundle_digest(&bundle);
    let local_node_id = state.peer_cluster.effective_node_id(raw_config);
    let req_body = serde_json::to_vec(&PeerConfigForwardRequest {
        source_node_id: local_node_id.clone(),
        bundle,
        bundle_digest: digest,
    })
    .map_err(|error| format!("failed to encode config-forward request: {error}"))?;

    let (status, body) = state
        .peer_cluster
        .send_signed_request(
            target,
            raw_config.proxy.tls.post_quantum_key_exchange,
            &local_node_id,
            secret.as_str(),
            Method::POST,
            PATH_PEER_CONFIG_FORWARD,
            &req_body,
            PEER_SYNC_TIMEOUT,
        )
        .await?;
    if !status.is_success() {
        let detail = serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_string))
            .unwrap_or_else(|| format!("HTTP {status}"));
        return Err(format!("peer '{}' rejected forward: {detail}", target.id));
    }
    let resp: PeerConfigForwardResponse = serde_json::from_slice(&body)
        .map_err(|error| format!("invalid config-forward response: {error}"))?;
    let now_secs = now_unix_secs();
    state.peer_cluster.update_sync_state(|st| {
        st.record_peer_digest(target.id.clone(), resp.applied_digest.clone());
        st.last_synced_digest = Some(resp.applied_digest.clone());
        st.last_sync_at_epoch_secs = Some(now_secs);
        st.last_sync_peer_id = Some(target.id.clone());
        st.sync_revision = st.sync_revision.max(resp.sync_revision);
    });
    Ok(resp)
}

async fn push_config_to_peers_inner(
    state: &AppState,
    raw_config: &ModelWardenConfig,
    peer_id: Option<&str>,
    force_resolve: bool,
) -> Result<String, String> {
    let cluster = &raw_config.proxy.peer_cluster;
    if !cluster.enabled {
        return Err("Peer cluster is disabled.".to_string());
    }
    if !matches!(
        cluster.sync_topology,
        PeerSyncTopology::Primary | PeerSyncTopology::Bidirectional
    ) {
        return Err(format!(
            "Local sync_topology '{}' cannot push config directly.",
            cluster.sync_topology.as_str()
        ));
    }
    let targets: Vec<&PeerNodeConfig> = match peer_id {
        Some(id) => {
            let found = cluster
                .peers
                .iter()
                .find(|p| p.id == id && p.enabled)
                .ok_or_else(|| format!("enabled peer '{id}' not found"))?;
            vec![found]
        }
        None => cluster.peers.iter().filter(|p| p.enabled).collect(),
    };
    if targets.is_empty() {
        return Err("No enabled cluster peers configured.".to_string());
    }

    let secret = state.peer_cluster.load_shared_secret(cluster)?;
    let local_node_id = state.peer_cluster.effective_node_id(raw_config);
    let pqc_enabled = raw_config.proxy.tls.post_quantum_key_exchange;
    let current_state = state.peer_cluster.sync_state();
    let next_revision = current_state.sync_revision.saturating_add(1);

    let mut succeeded = Vec::new();
    let mut accepted_digests: Vec<(String, Option<String>, String)> = Vec::new();
    let mut errors = Vec::new();
    let mut saw_conflict = false;

    for peer in targets {
        let send_scopes = PeerSyncScopes {
            provider_credentials: cluster.scopes.provider_credentials && peer.is_tls(),
            ..cluster.scopes
        };
        let bundle = extract_portable_bundle(raw_config, &send_scopes);
        let digest = bundle_digest(&bundle);
        let expected_base_digest = current_state
            .base_digest_for_peer(&peer.id)
            .map(str::to_string);
        let payload = PeerConfigSyncRequest {
            source_node_id: local_node_id.clone(),
            sync_revision: next_revision,
            bundle,
            bundle_digest: digest.clone(),
            expected_base_digest,
            force_resolve,
        };
        let req_body = serde_json::to_vec(&payload)
            .map_err(|error| format!("failed to encode config-sync payload: {error}"))?;

        match state
            .peer_cluster
            .send_signed_request(
                peer,
                pqc_enabled,
                &local_node_id,
                secret.as_str(),
                Method::POST,
                PATH_PEER_CONFIG_SYNC,
                &req_body,
                PEER_SYNC_TIMEOUT,
            )
            .await
        {
            Ok((status, body)) if status.is_success() => {
                // Record the exact canonical digest accepted by this peer under
                // its intersected `effective_scopes` (prevents false conflicts
                // when peers intentionally opt into asymmetric scopes) plus its
                // `responder_node_id` alias so alternating pushes never drift.
                let parsed_resp = serde_json::from_slice::<PeerConfigSyncResponse>(&body).ok();
                let accepted_digest = parsed_resp
                    .as_ref()
                    .map(|r| r.digest.clone())
                    .filter(|d| !d.is_empty())
                    .unwrap_or(digest);
                let responder_node_id = parsed_resp.and_then(|r| r.responder_node_id);
                succeeded.push(peer.id.clone());
                accepted_digests.push((peer.id.clone(), responder_node_id, accepted_digest));
            }
            Ok((StatusCode::CONFLICT, body)) => {
                let parsed = serde_json::from_slice::<Value>(&body).ok();
                let code = parsed
                    .as_ref()
                    .and_then(|v| v.get("code").and_then(Value::as_str))
                    .unwrap_or("conflict");
                if code == "peer_sync_conflict" {
                    saw_conflict = true;
                    let remote_digest = parsed
                        .as_ref()
                        .and_then(|v| v.get("local_digest").and_then(Value::as_str))
                        .map(str::to_string);
                    // Best-effort fetch of remote bundle so operator can resolve from either node.
                    let pulled_bundle = fetch_remote_bundle_from_peer(
                        state,
                        peer,
                        pqc_enabled,
                        &local_node_id,
                        secret.as_str(),
                    )
                    .await
                    .ok();
                    let effective_scopes = pulled_bundle
                        .as_ref()
                        .map(|b| b.bundle.scopes.intersect(&cluster.scopes, peer.is_tls()));
                    let sanitized_remote =
                        pulled_bundle
                            .as_ref()
                            .zip(effective_scopes)
                            .map(|(b, scopes)| {
                                let merged_preview =
                                    merge_portable_bundle(raw_config, &b.bundle, &scopes);
                                extract_portable_bundle(&merged_preview, &scopes)
                            });
                    state.peer_cluster.update_sync_state(|st| {
                        if let Some(remote_bundle) = sanitized_remote {
                            let d = bundle_digest(&remote_bundle);
                            st.record_conflict(peer.id.clone(), d, remote_bundle);
                        } else {
                            st.conflict_paused = true;
                            st.conflict_remote_node_id = Some(peer.id.clone());
                            st.conflict_remote_digest = remote_digest.clone();
                        }
                    });
                    errors.push(format!("peer '{}': peer_sync_conflict", peer.id));
                } else {
                    let msg = parsed
                        .as_ref()
                        .and_then(|v| v.get("error").and_then(Value::as_str))
                        .unwrap_or(code);
                    errors.push(format!("peer '{}': {msg}", peer.id));
                }
            }
            Ok((status, body)) => {
                let detail = serde_json::from_slice::<Value>(&body)
                    .ok()
                    .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_string))
                    .unwrap_or_else(|| format!("HTTP {status}"));
                errors.push(format!("peer '{}': {detail}", peer.id));
            }
            Err(error) => {
                errors.push(error);
            }
        }
    }

    if !succeeded.is_empty() && !saw_conflict && !accepted_digests.is_empty() {
        let now_secs = now_unix_secs();
        state.peer_cluster.update_sync_state(|st| {
            for (peer_id, responder_node_id, peer_digest) in &accepted_digests {
                if let Some(remote_id) = responder_node_id {
                    st.record_peer_alias(remote_id.clone(), peer_id.clone());
                    st.record_peer_digest(remote_id.clone(), peer_digest.clone());
                }
                st.record_peer_digest(peer_id.clone(), peer_digest.clone());
            }
            if let Some((last_peer, _, digest)) = accepted_digests.last().cloned() {
                if force_resolve {
                    st.clear_conflict_resolved(digest, Some(last_peer), now_secs);
                } else {
                    st.record_sync_applied(digest, Some(last_peer), now_secs);
                }
            }
        });
    }

    if saw_conflict || succeeded.is_empty() {
        Err(errors.join("; "))
    } else if !errors.is_empty() {
        Ok(format!(
            "Pushed configuration to {} peer(s) ({}); partial failures: {}",
            succeeded.len(),
            succeeded.join(", "),
            errors.join("; ")
        ))
    } else {
        Ok(format!(
            "Pushed configuration to {} peer(s) ({}).",
            succeeded.len(),
            succeeded.join(", ")
        ))
    }
}

async fn fetch_remote_bundle_from_peer(
    state: &AppState,
    peer: &PeerNodeConfig,
    pqc_enabled: bool,
    local_node_id: &str,
    secret: &str,
) -> Result<PeerConfigBundleResponse, String> {
    let (status, body) = state
        .peer_cluster
        .send_signed_request(
            peer,
            pqc_enabled,
            local_node_id,
            secret,
            Method::GET,
            PATH_PEER_CONFIG_BUNDLE,
            &[],
            PEER_SYNC_TIMEOUT,
        )
        .await?;
    if !status.is_success() {
        return Err(format!(
            "peer '{}' returned HTTP {status} for config-bundle",
            peer.id
        ));
    }
    let resp: PeerConfigBundleResponse = serde_json::from_slice(&body)
        .map_err(|error| format!("peer '{}': invalid config-bundle JSON: {error}", peer.id))?;
    let computed = bundle_digest(&resp.bundle);
    if !resp.bundle_digest.is_empty() && resp.bundle_digest != computed {
        return Err(format!("peer '{}': config-bundle digest mismatch", peer.id));
    }
    Ok(resp)
}

/// Push local portable configuration to a specific peer (or all enabled peers).
pub async fn push_to_peers(
    state: &AppState,
    peer_id: Option<&str>,
    force_resolve: bool,
) -> Result<String, String> {
    let raw_config = load_authoritative_config(state).await;
    push_config_to_peers_inner(state, &raw_config, peer_id, force_resolve).await
}

/// Pull portable configuration from a specific peer (or the preferred enabled
/// peer) and merge/commit locally under `config_write_lock`.
pub async fn pull_from_peer(
    state: &AppState,
    peer_id: Option<&str>,
    force_resolve: bool,
) -> Result<String, String> {
    let initial_cfg = load_authoritative_config(state).await;
    let cluster = &initial_cfg.proxy.peer_cluster;
    if !cluster.enabled {
        return Err("Peer cluster is disabled.".to_string());
    }
    if !matches!(
        cluster.sync_topology,
        PeerSyncTopology::Replica | PeerSyncTopology::Bidirectional
    ) {
        return Err(format!(
            "Local sync_topology '{}' does not accept pulled configuration.",
            cluster.sync_topology.as_str()
        ));
    }
    let secret = state.peer_cluster.load_shared_secret(cluster)?;
    let target = select_preferred_peer(
        state,
        cluster,
        peer_id,
        cluster.sync_topology == PeerSyncTopology::Replica,
    )?
    .clone();
    let local_node_id = state.peer_cluster.effective_node_id(&initial_cfg);
    let remote = fetch_remote_bundle_from_peer(
        state,
        &target,
        initial_cfg.proxy.tls.post_quantum_key_exchange,
        &local_node_id,
        secret.as_str(),
    )
    .await?;

    let _write_guard = state.config_write_lock.lock().await;
    let saved = load_authoritative_config(state).await;
    let effective_scopes = remote
        .bundle
        .scopes
        .intersect(&saved.proxy.peer_cluster.scopes, target.is_tls());
    let local_digest = portable_digest(&saved, &effective_scopes);
    let merged = merge_portable_bundle(&saved, &remote.bundle, &effective_scopes);
    let scoped_bundle = extract_portable_bundle(&merged, &effective_scopes);
    let incoming_digest = bundle_digest(&scoped_bundle);

    let sync_state = state.peer_cluster.sync_state();
    let expected_base = sync_state.base_digest_for_peer(&target.id);
    let outcome = evaluate_inbound_sync(
        saved.proxy.peer_cluster.sync_topology,
        &sync_state,
        &local_digest,
        &incoming_digest,
        expected_base,
        force_resolve,
    );
    let now_secs = now_unix_secs();

    match outcome {
        InboundSyncOutcome::RejectedTopology => {
            Err("Local sync_topology does not allow pulling configuration.".to_string())
        }
        InboundSyncOutcome::AlreadyInSync => {
            state.peer_cluster.update_sync_state(|st| {
                if force_resolve && st.conflict_paused {
                    st.clear_conflict_resolved(
                        local_digest.clone(),
                        Some(target.id.clone()),
                        now_secs,
                    );
                } else {
                    st.record_peer_digest(target.id.clone(), local_digest.clone());
                    st.last_synced_digest = Some(local_digest.clone());
                    st.last_sync_at_epoch_secs = Some(now_secs);
                    st.last_sync_peer_id = Some(target.id.clone());
                }
            });
            Ok(format!("Already in sync with peer '{}'.", target.id))
        }
        InboundSyncOutcome::Conflict => {
            state.peer_cluster.update_sync_state(|st| {
                st.record_conflict(target.id.clone(), incoming_digest, scoped_bundle);
            });
            Err(format!(
                "peer_sync_conflict: local configuration diverged from peer '{}'. Resolve conflict before pulling.",
                target.id
            ))
        }
        InboundSyncOutcome::Apply => {
            let applied_raw = apply_merged_config_locked(state, &saved, merged).await?;
            let applied_digest = portable_digest(&applied_raw, &effective_scopes);
            state.peer_cluster.update_sync_state(|st| {
                if force_resolve {
                    st.clear_conflict_resolved(applied_digest, Some(target.id.clone()), now_secs);
                } else {
                    st.record_sync_applied(applied_digest, Some(target.id.clone()), now_secs);
                }
            });
            Ok(format!(
                "Pulled and applied configuration from peer '{}'.",
                target.id
            ))
        }
    }
}

/// Resolve an active bidirectional `conflict_paused` state by either keeping
/// local config (force-pushing to peers) or accepting the remote peer's bundle.
pub async fn resolve_conflict(
    state: &AppState,
    resolution: PeerConflictResolution,
) -> Result<String, String> {
    let current = state.peer_cluster.sync_state();
    if !current.conflict_paused {
        return Err("No active peer sync conflict to resolve.".to_string());
    }
    let now_secs = now_unix_secs();

    match resolution {
        PeerConflictResolution::KeepLocal => {
            let raw_cfg = load_authoritative_config(state).await;
            let all_tls = raw_cfg
                .proxy
                .peer_cluster
                .peers
                .iter()
                .filter(|p| p.enabled)
                .all(PeerNodeConfig::is_tls);
            let scopes = PeerSyncScopes {
                provider_credentials: raw_cfg.proxy.peer_cluster.scopes.provider_credentials
                    && all_tls,
                ..raw_cfg.proxy.peer_cluster.scopes
            };
            let local_digest = portable_digest(&raw_cfg, &scopes);
            state.peer_cluster.update_sync_state(|st| {
                st.clear_conflict_resolved(local_digest, None, now_secs);
            });
            let push_summary = push_config_to_peers_inner(state, &raw_cfg, None, true).await?;
            Ok(format!("Resolved conflict (keep_local): {push_summary}"))
        }
        PeerConflictResolution::AcceptRemote => {
            if let Some(remote_bundle) = current.conflict_remote_bundle {
                let applied_raw = {
                    let _write_guard = state.config_write_lock.lock().await;
                    let saved = load_authoritative_config(state).await;
                    let effective_scopes = remote_bundle.scopes.intersect(
                        &saved.proxy.peer_cluster.scopes,
                        remote_bundle.credentials_included,
                    );
                    let merged = merge_portable_bundle(&saved, &remote_bundle, &effective_scopes);
                    let applied_raw = apply_merged_config_locked(state, &saved, merged).await?;
                    let applied_digest = portable_digest(&applied_raw, &effective_scopes);
                    state.peer_cluster.update_sync_state(|st| {
                        st.clear_conflict_resolved(
                            applied_digest,
                            current.conflict_remote_node_id.clone(),
                            now_secs,
                        );
                    });
                    applied_raw
                };
                // Notify peers with `force_resolve: true` so any peer that also
                // paused on the same conflict clears its conflict flag cleanly.
                let _ = push_config_to_peers_inner(state, &applied_raw, None, true).await;
                Ok("Resolved conflict (accept_remote): applied remote configuration.".to_string())
            } else {
                let target_id = current.conflict_remote_node_id.as_deref();
                let summary = pull_from_peer(state, target_id, true).await?;
                let applied_raw = load_authoritative_config(state).await;
                let _ = push_config_to_peers_inner(state, &applied_raw, None, true).await;
                Ok(format!("Resolved conflict (accept_remote): {summary}"))
            }
        }
    }
}

/// Return a snapshot of `(effective_node_id, PeerSyncState, Vec<PeerLiveHealth>)`
/// for runtime status inspection.
pub async fn live_status_snapshot(
    state: &AppState,
) -> (String, PeerSyncState, Vec<PeerLiveHealth>) {
    let cfg = state.config.read().await.clone();
    let node_id = state.peer_cluster.effective_node_id(&cfg);
    let sync_state = state.peer_cluster.sync_state();
    let health = state.peer_cluster.cached_peer_health(&cfg);
    (node_id, sync_state, health)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use mw_core::config::PEER_CLUSTER_SECRET_FILE;
    use mw_core::sensitive_file::{private_test_tempdir, write_sensitive_file_sync};

    struct SplitMix64(u64);

    impl SplitMix64 {
        fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn next_bytes(&mut self, len: usize) -> Vec<u8> {
            (0..len).map(|_| (self.next_u64() & 0xff) as u8).collect()
        }

        fn next_hex(&mut self, bytes: usize) -> String {
            encode_hex(&self.next_bytes(bytes))
        }
    }

    #[test]
    fn hmac_signing_and_tamper_invariants_seeded_sweep() {
        const SEED: u64 = 0x5045_4552_484D_4143;
        let mut rng = SplitMix64::new(SEED);
        let methods = ["GET", "POST", "PUT", "DELETE"];
        let paths = [
            PATH_PEER_STATUS,
            PATH_PEER_SESSION_EVENT,
            PATH_PEER_CONFIG_SYNC,
            PATH_PEER_CONFIG_BUNDLE,
            PATH_PEER_CONFIG_FORWARD,
        ];

        for case in 0..128 {
            let secret = rng.next_hex(24); // 48 chars
            let method = methods[(rng.next_u64() as usize) % methods.len()];
            let path = paths[(rng.next_u64() as usize) % paths.len()];
            let ts = 1_700_000_000i64 + (rng.next_u64() % 100_000) as i64;
            let nonce = rng.next_hex(16);
            let body_len = (rng.next_u64() % 256) as usize;
            let body = rng.next_bytes(body_len);

            let sig = sign_peer_request(&secret, method, path, ts, &nonce, &body);
            let ts_str = ts.to_string();
            assert!(
                verify_peer_signature(&secret, method, path, &ts_str, &nonce, &body, &sig),
                "seed={SEED:#x} case={case}: valid signature must verify"
            );

            // Method case normalization matches
            assert!(
                verify_peer_signature(
                    &secret,
                    &method.to_ascii_lowercase(),
                    path,
                    &ts_str,
                    &nonce,
                    &body,
                    &sig
                ),
                "seed={SEED:#x} case={case}: lowercase method must canonicalize identically"
            );

            // Tampering ANY field must fail verification
            let wrong_secret = format!("{secret}x");
            assert!(
                !verify_peer_signature(&wrong_secret, method, path, &ts_str, &nonce, &body, &sig),
                "seed={SEED:#x} case={case}: wrong secret must fail"
            );
            let alt_method = methods[((rng.next_u64() as usize) + 1) % methods.len()];
            if alt_method != method {
                assert!(
                    !verify_peer_signature(&secret, alt_method, path, &ts_str, &nonce, &body, &sig),
                    "seed={SEED:#x} case={case}: tampered method must fail"
                );
            }
            let alt_path = format!("{path}/extra");
            assert!(
                !verify_peer_signature(&secret, method, &alt_path, &ts_str, &nonce, &body, &sig),
                "seed={SEED:#x} case={case}: tampered path must fail"
            );
            let alt_ts = (ts + 1).to_string();
            assert!(
                !verify_peer_signature(&secret, method, path, &alt_ts, &nonce, &body, &sig),
                "seed={SEED:#x} case={case}: tampered timestamp must fail"
            );
            let alt_nonce = format!("{nonce}0");
            assert!(
                !verify_peer_signature(&secret, method, path, &ts_str, &alt_nonce, &body, &sig),
                "seed={SEED:#x} case={case}: tampered nonce must fail"
            );
            let mut tampered_body = body.clone();
            tampered_body.push(0x42);
            assert!(
                !verify_peer_signature(
                    &secret,
                    method,
                    path,
                    &ts_str,
                    &nonce,
                    &tampered_body,
                    &sig
                ),
                "seed={SEED:#x} case={case}: tampered body must fail"
            );
            assert!(
                !verify_peer_signature(
                    &secret,
                    method,
                    path,
                    &ts_str,
                    &nonce,
                    &body,
                    sig.trim_start_matches("sha256=")
                ),
                "seed={SEED:#x} case={case}: missing sha256= prefix must fail"
            );
        }
    }

    #[test]
    fn replay_nonce_cache_enforces_uniqueness_pruning_and_capacity_bound() {
        let mut cache = NonceReplayCache::default();
        let base_ts = 1_800_000_000i64;
        assert!(cache.check_and_insert("nonce-1", base_ts));
        assert!(
            !cache.check_and_insert("nonce-1", base_ts + 30),
            "replayed nonce within TTL must be rejected"
        );
        // After 121 seconds, old nonce is pruned and accepted again.
        assert!(
            cache.check_and_insert("nonce-1", base_ts + REPLAY_NONCE_TTL_SECS + 1),
            "expired nonce beyond TTL must be pruned"
        );

        // Fill beyond MAX_REPLAY_NONCES and confirm bounded memory invariant.
        for i in 0..(MAX_REPLAY_NONCES + 250) {
            let nonce = format!("n-{i:06}");
            assert!(cache.check_and_insert(&nonce, base_ts + 200));
            assert!(cache.seen.len() <= MAX_REPLAY_NONCES);
            assert!(cache.order.len() <= MAX_REPLAY_NONCES);
        }
        assert_eq!(cache.seen.len(), MAX_REPLAY_NONCES);
    }

    #[test]
    fn effective_node_id_sanitizes_host_and_port_when_unset() {
        let rt = PeerClusterRuntime::new(None);
        let mut cfg = ModelWardenConfig::default_valid();
        cfg.proxy.host = "::1".into();
        cfg.proxy.port = 3758;
        let id = rt.effective_node_id(&cfg);
        assert!(is_valid_peer_node_id(&id), "sanitized id={id:?}");
        assert!(id.ends_with("-3758"));

        cfg.proxy.peer_cluster.node_id = Some("prod-east-01".into());
        assert_eq!(rt.effective_node_id(&cfg), "prod-east-01");
    }

    #[test]
    fn suppress_guard_is_raii_nested_and_restores_zero() {
        let rt = PeerClusterRuntime::new(None);
        assert!(!rt.is_outbound_suppressed());
        {
            let _g1 = rt.suppress_outbound_push();
            assert!(rt.is_outbound_suppressed());
            {
                let _g2 = rt.suppress_outbound_push();
                assert!(rt.is_outbound_suppressed());
            }
            assert!(rt.is_outbound_suppressed());
        }
        assert!(!rt.is_outbound_suppressed());
    }

    #[test]
    fn secret_loading_rejects_short_and_persists_sync_state_atomically() {
        let dir = private_test_tempdir().unwrap();
        let config_path = dir.path().join("config.json");
        let secret_path = dir.path().join(PEER_CLUSTER_SECRET_FILE);

        write_sensitive_file_sync(&secret_path, b"too-short-secret").unwrap();
        let rt = PeerClusterRuntime::new(Some(config_path.clone()));
        let cluster = PeerClusterConfig::default();
        assert!(
            rt.load_shared_secret(&cluster).is_err(),
            "secret shorter than 32 chars must be rejected"
        );

        let valid_secret = "a-very-strong-peer-cluster-shared-secret-value-0123456789";
        write_sensitive_file_sync(&secret_path, format!("  {valid_secret}\n").as_bytes()).unwrap();
        let loaded = rt.load_shared_secret(&cluster).unwrap();
        assert_eq!(loaded.as_str(), valid_secret);

        // Persist sync state and reload from disk
        rt.update_sync_state(|st| {
            st.record_sync_applied("digest-abc", Some("peer-1".into()), 1_800_000_000);
        });
        let reloaded = PeerClusterRuntime::new(Some(config_path));
        let st = reloaded.sync_state();
        assert_eq!(st.sync_revision, 1);
        assert_eq!(st.last_synced_digest.as_deref(), Some("digest-abc"));
        assert_eq!(st.last_sync_peer_id.as_deref(), Some("peer-1"));
    }

    #[tokio::test]
    async fn authenticate_peer_request_enforces_enabled_secret_skew_and_replay() {
        let dir = private_test_tempdir().unwrap();
        let config_path = dir.path().join("config.json");
        let secret_path = dir.path().join(PEER_CLUSTER_SECRET_FILE);
        let secret = "cluster-shared-secret-minimum-32-characters-long-9999";

        let mut cfg = ModelWardenConfig::default_valid();
        cfg.proxy.peer_cluster.enabled = false;
        let state = crate::server::config_write_state(
            Arc::new(tokio::sync::RwLock::new(cfg)),
            config_path.clone(),
        );

        // 1. Disabled cluster -> 403
        let err =
            authenticate_peer_request(&state, "GET", PATH_PEER_STATUS, &HeaderMap::new(), b"")
                .await
                .unwrap_err();
        assert_eq!(err.status(), StatusCode::FORBIDDEN);

        // 2. Enabled cluster without secret file -> 403
        state.config.write().await.proxy.peer_cluster.enabled = true;
        let err =
            authenticate_peer_request(&state, "GET", PATH_PEER_STATUS, &HeaderMap::new(), b"")
                .await
                .unwrap_err();
        assert_eq!(err.status(), StatusCode::FORBIDDEN);

        // 3. Valid secret, signed request -> Ok, then replay -> 401
        write_sensitive_file_sync(&secret_path, secret.as_bytes()).unwrap();
        let now = now_unix_secs_i64();
        let nonce = "abcdef0123456789";
        let sig = sign_peer_request(secret, "GET", PATH_PEER_STATUS, now, nonce, b"");
        let mut headers = HeaderMap::new();
        headers.insert(HEADER_PEER_NODE, HeaderValue::from_static("peer-alpha"));
        headers.insert(
            HEADER_PEER_TIMESTAMP,
            HeaderValue::from_str(&now.to_string()).unwrap(),
        );
        headers.insert(HEADER_PEER_NONCE, HeaderValue::from_static(nonce));
        headers.insert(HEADER_PEER_SIGNATURE, HeaderValue::from_str(&sig).unwrap());

        let node = authenticate_peer_request(&state, "GET", PATH_PEER_STATUS, &headers, b"")
            .await
            .expect("valid signed request must pass");
        assert_eq!(node, "peer-alpha");

        // Replaying the exact same request must return 401
        let replay = authenticate_peer_request(&state, "GET", PATH_PEER_STATUS, &headers, b"")
            .await
            .unwrap_err();
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);

        // Stale timestamp (> 60s skew) must return 401
        let stale_ts = now - 65;
        let stale_sig = sign_peer_request(
            secret,
            "GET",
            PATH_PEER_STATUS,
            stale_ts,
            "fresh-nonce-1",
            b"",
        );
        let mut stale_headers = HeaderMap::new();
        stale_headers.insert(HEADER_PEER_NODE, HeaderValue::from_static("peer-alpha"));
        stale_headers.insert(
            HEADER_PEER_TIMESTAMP,
            HeaderValue::from_str(&stale_ts.to_string()).unwrap(),
        );
        stale_headers.insert(HEADER_PEER_NONCE, HeaderValue::from_static("fresh-nonce-1"));
        stale_headers.insert(
            HEADER_PEER_SIGNATURE,
            HeaderValue::from_str(&stale_sig).unwrap(),
        );
        let stale = authenticate_peer_request(&state, "GET", PATH_PEER_STATUS, &stale_headers, b"")
            .await
            .unwrap_err();
        assert_eq!(stale.status(), StatusCode::UNAUTHORIZED);
    }
}
