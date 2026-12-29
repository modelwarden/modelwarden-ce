//! Community Edition fail-closed stub for multi-proxy peer clustering.
//!
//! Multi-proxy HA failover, load balancing, and peer sync are commercial
//! Professional & Enterprise capabilities licensed strictly 1-to-1 (`N`
//! clustered proxies = `N` unique paid licenses). Portable `proxy.peer_cluster`
//! configuration blocks remain schema-valid in Community Edition and are
//! stripped at runtime by [`crate::free_config::effective_config`]:
//! - Every inbound `/v1/peers/*` endpoint fails closed with HTTP `403 Forbidden`
//!   and `{"error": "license_required_for_peer_cluster", ...}`.
//! - Background peer probing, approval pre-grant replication, outbound session
//!   event broadcasts, and outbound config sync are inert no-ops.

use std::path::PathBuf;
use std::sync::Arc;

use axum::{
    Json, Router,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use mw_core::config::{ModelWardenConfig, PeerSyncTopology};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::server::AppState;

pub const PEER_CLUSTER_LICENSE_ERROR_CODE: &str = "license_required_for_peer_cluster";
pub const PEER_CLUSTER_LICENSE_MESSAGE: &str = "Multi-proxy failover, load balancing, and peer sync require a unique paid Professional or Enterprise license on each proxy (https://modelwarden.ai/pricing).";

pub const PATH_PEER_STATUS: &str = "/v1/peers/status";
pub const PATH_PEER_SESSION_EVENT: &str = "/v1/peers/session-event";
pub const PATH_PEER_CONFIG_SYNC: &str = "/v1/peers/config-sync";
pub const PATH_PEER_CONFIG_BUNDLE: &str = "/v1/peers/config-bundle";
pub const PATH_PEER_CONFIG_FORWARD: &str = "/v1/peers/config-forward";
pub const PATH_PEER_PAIR: &str = "/v1/peers/pair";
pub const PATH_PEER_REGISTER_RECIPROCAL: &str = "/v1/peers/register-reciprocal";
pub const PATH_PEER_UNPAIR: &str = "/v1/peers/unpair";
pub const PATH_PEER_APPROVAL_RESOLVE: &str = "/v1/peers/approvals/resolve";
pub const PATH_PEER_ROUTES_ANNOUNCE: &str = "/v1/peers/routes-announce";
pub const PATH_PEER_FORWARD: &str = "/v1/peers/forward";

/// Request extension injected by the TLS listener layer so handlers can detect
/// whether an inbound request arrived over TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InboundTlsTransport(pub bool);

/// Live health snapshot entry for one configured peer node (always empty in CE).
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

/// Ephemeral runtime session coordination event (inert in Community Edition).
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

/// Community Edition no-op peer cluster runtime.
#[derive(Debug, Default)]
pub struct PeerClusterRuntime;

impl PeerClusterRuntime {
    pub fn new(_config_file_path: Option<PathBuf>) -> Self {
        Self
    }

    pub fn is_outbound_suppressed(&self) -> bool {
        true
    }

    /// Inert in Community Edition: never probes remote peers.
    pub async fn probe_all_peers(&self, _state: &AppState) -> Vec<PeerLiveHealth> {
        Vec::new()
    }

    /// Inert in Community Edition: never broadcasts session events to peers.
    pub fn broadcast_session_event_with_config(
        self: &Arc<Self>,
        _config: &ModelWardenConfig,
        _event: PeerSessionEvent,
    ) {
    }

    /// Inert in Community Edition: never broadcasts session events to peers.
    pub(crate) fn broadcast_session_event_from_config_lock(
        self: &Arc<Self>,
        _config_lock: Arc<tokio::sync::RwLock<ModelWardenConfig>>,
        _event: PeerSessionEvent,
    ) {
    }
}

fn ce_peer_cluster_forbidden() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "error": PEER_CLUSTER_LICENSE_ERROR_CODE,
            "message": PEER_CLUSTER_LICENSE_MESSAGE,
        })),
    )
        .into_response()
}

/// Mount all `/v1/peers/*` Axum routes onto the proxy router. Every endpoint
/// fails closed with `403 Forbidden` in Community Edition.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(PATH_PEER_STATUS, get(handle_peer_status))
        .route(PATH_PEER_SESSION_EVENT, post(handle_peer_session_event))
        .route(PATH_PEER_CONFIG_SYNC, post(handle_peer_config_sync))
        .route(PATH_PEER_CONFIG_BUNDLE, get(handle_peer_config_bundle))
        .route(PATH_PEER_CONFIG_FORWARD, post(handle_peer_config_forward))
        .route(PATH_PEER_PAIR, post(handle_peer_pair))
        .route(
            PATH_PEER_REGISTER_RECIPROCAL,
            post(handle_peer_register_reciprocal),
        )
        .route(PATH_PEER_UNPAIR, post(handle_peer_unpair))
        .route(
            PATH_PEER_APPROVAL_RESOLVE,
            post(handle_peer_approval_resolve),
        )
        .route(PATH_PEER_ROUTES_ANNOUNCE, post(handle_peer_routes_announce))
        .route(PATH_PEER_FORWARD, post(handle_peer_forward))
}

/// `POST /v1/peers/routes-announce` — fail closed in Community Edition.
pub async fn handle_peer_routes_announce() -> Response {
    ce_peer_cluster_forbidden()
}

/// `POST /v1/peers/forward` — fail closed in Community Edition.
pub async fn handle_peer_forward() -> Response {
    ce_peer_cluster_forbidden()
}

/// `GET /v1/peers/status` — fail closed in Community Edition.
pub async fn handle_peer_status() -> Response {
    ce_peer_cluster_forbidden()
}

/// `POST /v1/peers/session-event` — fail closed in Community Edition.
pub async fn handle_peer_session_event() -> Response {
    ce_peer_cluster_forbidden()
}

/// `POST /v1/peers/config-sync` — fail closed in Community Edition.
pub async fn handle_peer_config_sync() -> Response {
    ce_peer_cluster_forbidden()
}

/// `GET /v1/peers/config-bundle` — fail closed in Community Edition.
pub async fn handle_peer_config_bundle() -> Response {
    ce_peer_cluster_forbidden()
}

/// `POST /v1/peers/config-forward` — fail closed in Community Edition.
pub async fn handle_peer_config_forward() -> Response {
    ce_peer_cluster_forbidden()
}

/// `POST /v1/peers/pair` — fail closed in Community Edition.
pub async fn handle_peer_pair() -> Response {
    ce_peer_cluster_forbidden()
}

/// `POST /v1/peers/register-reciprocal` — fail closed in Community Edition.
pub async fn handle_peer_register_reciprocal() -> Response {
    ce_peer_cluster_forbidden()
}

/// `POST /v1/peers/unpair` — fail closed in Community Edition.
pub async fn handle_peer_unpair() -> Response {
    ce_peer_cluster_forbidden()
}

/// `POST /v1/peers/approvals/resolve` — fail closed in Community Edition.
pub async fn handle_peer_approval_resolve() -> Response {
    ce_peer_cluster_forbidden()
}

/// Inert no-op in Community Edition: never spawns background peer health probes.
pub fn spawn_health_prober(_state: AppState) {}

/// Inert no-op in Community Edition: never spawns approval pre-grant replication.
pub fn spawn_approval_pre_grant_replicator(_state: AppState) {}

/// Inert no-op in Community Edition: never broadcasts session events.
pub fn broadcast_session_event(_state: &AppState, _event: PeerSessionEvent) {}

/// Inert no-op in Community Edition: never pushes or forwards configs to peers.
pub async fn on_local_config_committed(_state: &AppState, _raw_config: &ModelWardenConfig) {}

/// Inert no-op in Community Edition: never probes or reconciles peers.
pub async fn reconcile_peer_cluster_tick(_state: &AppState) {}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    #[tokio::test]
    async fn every_inbound_peer_handler_fails_closed_with_403_license_required() {
        let responses = [
            ("status", handle_peer_status().await),
            ("session-event", handle_peer_session_event().await),
            ("config-sync", handle_peer_config_sync().await),
            ("config-bundle", handle_peer_config_bundle().await),
            ("config-forward", handle_peer_config_forward().await),
            ("pair", handle_peer_pair().await),
            (
                "register-reciprocal",
                handle_peer_register_reciprocal().await,
            ),
            ("unpair", handle_peer_unpair().await),
            ("approval-resolve", handle_peer_approval_resolve().await),
            ("routes-announce", handle_peer_routes_announce().await),
            ("forward", handle_peer_forward().await),
        ];

        for (label, response) in responses {
            assert_eq!(
                response.status(),
                StatusCode::FORBIDDEN,
                "{label}: expected 403 Forbidden"
            );
            let bytes = to_bytes(response.into_body(), 16 * 1024)
                .await
                .expect("read body");
            let json: serde_json::Value =
                serde_json::from_slice(&bytes).expect("valid JSON response");
            assert_eq!(
                json,
                json!({
                    "error": PEER_CLUSTER_LICENSE_ERROR_CODE,
                    "message": PEER_CLUSTER_LICENSE_MESSAGE,
                }),
                "{label}: unexpected response body"
            );
        }
    }
}
