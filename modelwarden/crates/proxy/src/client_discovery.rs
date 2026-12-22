//! Local client discovery file for host plugins.
//!
//! Host plugins that run beside the proxy (the Claude Code hook plugin) read
//! this owner-only file to learn where the proxy listens and where its client
//! key lives, so a plugin installed without settings still reaches the right
//! instance. The file points at the key file the operator already configured
//! instead of copying it; only an inline operator key is repeated, into a
//! file with the same owner-only protection as the configuration itself.
//!
//! The executable publishes the file from the production router builder and
//! the returned [`ClientDiscoveryGuard`] removes it on shutdown or an early
//! startup error, but only while it still records this process's pid. The
//! pid lets readers ignore a file left behind by a killed process.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use mw_core::config::ModelWardenConfig;
use mw_core::credentials::SecretReference;
use mw_core::sensitive_file::{
    ProtectedFileAccess, open_protected_file, remove_protected_file_if_identity,
    write_protected_file_sync,
};
use serde_json::{Value, json};

/// Default file name, written beside the active configuration file.
pub const CLIENT_DISCOVERY_FILE_NAME: &str = "client.json";
const DISCOVERY_VERSION: u64 = 1;
const MAX_DISCOVERY_BYTES: u64 = 64 * 1024;

#[derive(Clone, Default)]
pub struct ClientDiscovery(Arc<Mutex<DiscoveryState>>);

#[derive(Default)]
struct DiscoveryState {
    /// Present once the production builder activates publication.
    identity: Option<DiscoveryIdentity>,
    /// Path and exact bytes of the file this process last wrote.
    published: Option<(PathBuf, Vec<u8>)>,
}

struct DiscoveryIdentity {
    config_path: PathBuf,
    pid: u32,
    started_at: String,
    bound_base_url: Option<String>,
}

impl fmt::Debug for ClientDiscovery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientDiscovery([REDACTED])")
    }
}

impl ClientDiscovery {
    /// Activate publication for the executable's configuration and write the
    /// first file. Failures are logged; discovery never blocks startup.
    pub fn start(&self, config_path: &Path, config: &ModelWardenConfig) {
        self.start_with_base_url(config_path, config, None);
    }

    pub(crate) fn start_on_listener(
        &self,
        config_path: &Path,
        config: &ModelWardenConfig,
        address: SocketAddr,
        tls: bool,
    ) {
        let url = client_base_url(&address.ip().to_string(), address.port(), tls);
        self.start_with_base_url(config_path, config, Some(url));
    }

    fn start_with_base_url(
        &self,
        config_path: &Path,
        config: &ModelWardenConfig,
        bound_base_url: Option<String>,
    ) {
        let config_path = std::path::absolute(config_path).unwrap_or_else(|_| config_path.into());
        {
            let mut state = self.lock();
            state.identity = Some(DiscoveryIdentity {
                config_path,
                pid: std::process::id(),
                started_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                bound_base_url,
            });
        }
        self.refresh(config);
    }

    /// Re-render after an applied configuration. Unchanged content is not
    /// rewritten; a disabled or moved file is removed from its old path.
    pub fn refresh(&self, config: &ModelWardenConfig) {
        let mut guard = self.lock();
        let DiscoveryState {
            identity,
            published,
        } = &mut *guard;
        let Some(identity) = identity.as_ref() else {
            return;
        };
        let target = config
            .proxy
            .client_discovery
            .enabled
            .then(|| discovery_path(config, &identity.config_path));
        let bytes = target.as_ref().map(|path| render(config, identity, path));
        if let (Some(path), Some(bytes)) = (&target, &bytes)
            && published
                .as_ref()
                .is_some_and(|(old_path, old_bytes)| old_path == path && old_bytes == bytes)
        {
            return;
        }
        if let Some((old_path, _)) = published.as_ref().map(|(p, b)| (p.clone(), b.clone()))
            && target.as_ref() != Some(&old_path)
            && remove_if_own(&old_path, identity.pid)
        {
            *published = None;
        }
        let (Some(path), Some(bytes)) = (target, bytes) else {
            return;
        };
        match write_protected_file_sync(&path, &bytes) {
            Ok(()) => {
                tracing::info!(path = %path.display(), "published client discovery file");
                *published = Some((path, bytes));
            }
            Err(error) => {
                tracing::warn!(path = %path.display(), %error, "client discovery file could not be written; host plugins need explicit settings");
                if error.was_replaced() {
                    *published = Some((path, bytes));
                }
            }
        }
    }

    /// This process's `{pid, started_at}`, exactly as `client.json` renders
    /// it. The pair is fixed once `start` has run: `refresh` reuses it and
    /// never reads the clock again (review #8702 R3).
    pub fn instance(&self) -> Option<mw_core::session_modes::Instance> {
        let state = self.lock();
        state
            .identity
            .as_ref()
            .map(|identity| mw_core::session_modes::Instance {
                pid: identity.pid,
                started_at: identity.started_at.clone(),
            })
    }

    /// Canonical parent directory of the published/pinned discovery file (R8-1).
    pub fn pinned_discovery_dir(&self) -> Option<PathBuf> {
        let state = self.lock();
        state
            .published
            .as_ref()
            .and_then(|(path, _)| mw_core::discovery_pin::canonical_parent(path))
            .or_else(|| {
                state
                    .identity
                    .as_ref()
                    .and_then(|identity| mw_core::discovery_pin::pinned_dir(&identity.config_path))
            })
    }

    /// Remove the published file if it still records this process.
    /// Keeps `published` recorded if removal fails so shutdown can retry (R15-C-4).
    pub fn withdraw(&self) {
        let mut state = self.lock();
        let Some(pid) = state.identity.as_ref().map(|identity| identity.pid) else {
            return;
        };
        let Some((path, _)) = state
            .published
            .as_ref()
            .map(|(p, id)| (p.clone(), id.clone()))
        else {
            return;
        };
        if remove_if_own(&path, pid) {
            state.published = None;
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, DiscoveryState> {
        self.0.lock().unwrap_or_else(|error| error.into_inner())
    }
}

/// Withdraws the discovery file when the executable's router build is dropped
/// (graceful shutdown or an early startup error).
#[derive(Debug, Default)]
pub struct ClientDiscoveryGuard(ClientDiscovery);

impl ClientDiscoveryGuard {
    pub fn new(discovery: ClientDiscovery) -> Self {
        Self(discovery)
    }
}

impl Drop for ClientDiscoveryGuard {
    fn drop(&mut self) {
        self.0.withdraw();
    }
}

/// The discovery file, and with it the owner-mode folder: the pinned path
/// once the proxy's first start has pinned one (plan dashboard-auth-store.md,
/// review #24059 option B), otherwise the configured path, or `client.json`
/// beside the configuration file. A configuration edit never moves it.
pub fn discovery_path(config: &ModelWardenConfig, config_path: &Path) -> PathBuf {
    mw_core::discovery_pin::effective(
        config_path,
        configured_discovery_path(config, config_path),
        default_discovery_path(config_path),
    )
}

/// What the configuration names, before the pin.
pub fn configured_discovery_path(config: &ModelWardenConfig, config_path: &Path) -> PathBuf {
    config
        .proxy
        .client_discovery
        .path
        .clone()
        .unwrap_or_else(|| default_discovery_path(config_path))
}

/// `client.json` beside the configuration file.
pub fn default_discovery_path(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join(CLIENT_DISCOVERY_FILE_NAME)
}

/// The proxy's own startup, before anything uses the discovery folder: pin
/// the configured path when no pin exists, or keep the pin and report a
/// configuration that names another. The launch environment never moves it
/// (review #24063): `MODELWARDEN_DISCOVERY_FILE` is the plugins' hint only.
pub fn pin_at_startup(
    config: &ModelWardenConfig,
    config_path: &Path,
) -> (PathBuf, mw_core::discovery_pin::PinOutcome) {
    mw_core::discovery_pin::resolve_at_startup(
        config_path,
        &configured_discovery_path(config, config_path),
        &default_discovery_path(config_path),
    )
}

fn client_base_url(listen_host: &str, port: u16, tls: bool) -> String {
    let raw = listen_host.trim();
    let host = match raw
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
    {
        Ok(IpAddr::V4(ip)) if ip.is_unspecified() => "127.0.0.1".to_owned(),
        Ok(IpAddr::V6(ip)) if ip.is_unspecified() => "[::1]".to_owned(),
        Ok(IpAddr::V6(ip)) => format!("[{ip}]"),
        _ if raw.is_empty() || raw == "*" => "127.0.0.1".to_owned(),
        _ => raw.to_owned(),
    };
    let scheme = if tls { "https" } else { "http" };
    format!("{scheme}://{host}:{port}")
}

fn normalize_discovery_url(raw: &str) -> &str {
    raw.trim().trim_end_matches('/')
}

fn render(config: &ModelWardenConfig, identity: &DiscoveryIdentity, target_path: &Path) -> Vec<u8> {
    let primary_url = identity.bound_base_url.clone().unwrap_or_else(|| {
        client_base_url(
            &config.proxy.host,
            config.proxy.port,
            config.proxy.tls.enabled,
        )
    });
    let primary_key = client_key_location(config);
    let peer_cluster = &config.proxy.peer_cluster;
    let include_peers = peer_cluster.enabled && peer_cluster.auto_publish_client_discovery;
    let extra_peer_cap = if include_peers {
        peer_cluster.peers.len()
    } else {
        0
    };
    let mut endpoints = Vec::with_capacity(
        1 + config.proxy.client_discovery.failover_endpoints.len() + extra_peer_cap,
    );
    let mut seen_urls = std::collections::HashSet::new();
    seen_urls.insert(normalize_discovery_url(&primary_url).to_string());
    endpoints.push(json!({
        "base_url": &primary_url,
        "priority": 1,
        "client_key": &primary_key,
    }));
    for endpoint in &config.proxy.client_discovery.failover_endpoints {
        let normalized = normalize_discovery_url(&endpoint.base_url);
        if normalized.is_empty() || !seen_urls.insert(normalized.to_string()) {
            continue;
        }
        let mut entry = serde_json::Map::new();
        entry.insert("base_url".into(), json!(endpoint.base_url));
        entry.insert("priority".into(), json!(endpoint.priority));
        if let Some(ca_cert_path) = &endpoint.ca_cert_path {
            entry.insert("ca_cert_path".into(), json!(ca_cert_path));
        }
        if let Some(api_key_file) = &endpoint.api_key_file {
            entry.insert(
                "client_key".into(),
                json!({"kind": "file", "path": api_key_file}),
            );
        }
        endpoints.push(Value::Object(entry));
    }
    if include_peers {
        for peer in &peer_cluster.peers {
            if !peer.enabled {
                continue;
            }
            let normalized = normalize_discovery_url(&peer.base_url);
            if normalized.is_empty() || !seen_urls.insert(normalized.to_string()) {
                continue;
            }
            let mut entry = serde_json::Map::new();
            entry.insert("base_url".into(), json!(normalized));
            entry.insert("priority".into(), json!(peer.priority));
            if let Some(ca_cert_path) = &peer.ca_cert_path {
                entry.insert("ca_cert_path".into(), json!(ca_cert_path));
            }
            if let Some(pinned_cert_sha256) = &peer.pinned_cert_sha256 {
                entry.insert("pinned_cert_sha256".into(), json!(pinned_cert_sha256));
            }
            if let Some(api_key_file) = &peer.client_api_key_file {
                entry.insert(
                    "client_key".into(),
                    json!({"kind": "file", "path": api_key_file}),
                );
            }
            endpoints.push(Value::Object(entry));
        }
    }
    let mut document = json!({
        "version": DISCOVERY_VERSION,
        "base_url": primary_url,
        "pid": identity.pid,
        "started_at": identity.started_at,
        "config_path": identity.config_path,
        "client_key": primary_key,
        "endpoints": endpoints,
    });
    if let Some(pinned_dir) = mw_core::discovery_pin::canonical_parent(target_path)
        .or_else(|| mw_core::discovery_pin::pinned_dir(&identity.config_path))
        && let Some(obj) = document.as_object_mut()
    {
        obj.insert("pinned_discovery_dir".into(), json!(pinned_dir));
    }
    let mut bytes = serde_json::to_vec_pretty(&document).unwrap_or_default();
    bytes.push(b'\n');
    bytes
}

/// Where a local client finds the proxy client key. Environment references
/// cannot be resolved by another process, so they are reported unavailable.
fn client_key_location(config: &ModelWardenConfig) -> Value {
    match &config.api_key_ref {
        Some(SecretReference::File { path }) => json!({"kind": "file", "path": path}),
        Some(SecretReference::Environment { .. }) => json!({"kind": "unavailable"}),
        None if !config.api_key.is_empty() => json!({"kind": "inline", "value": config.api_key}),
        None => json!({"kind": "none"}),
    }
}

/// Returns `true` when the file is confirmed gone, owned by another process,
/// or successfully removed; returns `false` on I/O errors so callers retain
/// `published` and retry removal later (R15-C-4).
fn remove_if_own(path: &Path, pid: u32) -> bool {
    let handle = match open_protected_file(path, ProtectedFileAccess::ReadOnly) {
        Ok(handle) => handle,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return true,
        Err(error) => {
            tracing::warn!(path = %path.display(), %error, "client discovery file could not be inspected for removal");
            return false;
        }
    };
    let mut content = Vec::new();
    let recorded_pid = {
        use std::io::Read;
        handle
            .file()
            .take(MAX_DISCOVERY_BYTES)
            .read_to_end(&mut content)
            .ok()
            .and_then(|_| serde_json::from_slice::<Value>(&content).ok())
            .and_then(|document| document.get("pid").and_then(Value::as_u64))
    };
    if recorded_pid != Some(u64::from(pid)) {
        tracing::info!(path = %path.display(), "client discovery file belongs to another instance; left in place");
        return true;
    }
    if let Err(error) = remove_protected_file_if_identity(path, handle.identity()) {
        tracing::warn!(path = %path.display(), %error, "client discovery file could not be removed");
        return false;
    }
    true
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod listener_url_tests {
    use super::*;

    #[test]
    fn discovery_uses_the_bound_transport_and_address_across_config_changes() {
        let mut cfg = ModelWardenConfig::default_valid();
        cfg.proxy.host = "127.0.0.1".into();
        cfg.proxy.port = 3758;
        cfg.proxy.tls.enabled = false;
        let address: SocketAddr = "[::1]:45678".parse().unwrap();
        let identity = DiscoveryIdentity {
            config_path: PathBuf::from("modelwarden.json"),
            pid: 123,
            started_at: "2026-01-01T00:00:00Z".into(),
            bound_base_url: Some(client_base_url(
                &address.ip().to_string(),
                address.port(),
                true,
            )),
        };
        let read: serde_json::Value =
            serde_json::from_slice(&render(&cfg, &identity, Path::new("client.json"))).unwrap();
        assert_eq!(read["base_url"], "https://[::1]:45678");
        assert_eq!(read["pid"], 123);
        let fallback = DiscoveryIdentity {
            bound_base_url: None,
            ..identity
        };
        let read: serde_json::Value =
            serde_json::from_slice(&render(&cfg, &fallback, Path::new("client.json"))).unwrap();
        assert_eq!(read["base_url"], "http://127.0.0.1:3758");
    }
}

#[cfg(test)]
mod offline_instance_tests {
    use std::{net::TcpListener, sync::Arc};

    use mw_core::{
        config::ModelWardenConfig,
        credentials::SecretReference,
        sensitive_file::{
            create_private_directory, private_test_tempdir, write_sensitive_file_sync,
        },
    };
    use serde_json::Value;
    use tokio::sync::RwLock;

    use super::CLIENT_DISCOVERY_FILE_NAME;

    /// The policy carries the very same `{pid, started_at}` pair (type and
    /// value) that `client.json` carries, and the derived switch is off by
    /// default.
    #[tokio::test]
    async fn client_json_and_the_policy_show_the_same_instance_pair() {
        let root = private_test_tempdir().unwrap();
        let directory = root.path().join("protected");
        create_private_directory(&directory).unwrap();
        let config_path = directory.join("config.json");
        let key_path = directory.join("client-key");
        write_sensitive_file_sync(&key_path, b"fixture-offline-instance-client").unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.api_key_ref = Some(SecretReference::File { path: key_path });
        config.audit.enabled = false;
        config.audit.log_dir = directory.join("audit").display().to_string();
        config.logging.folder = directory.join("logs").display().to_string();
        config.kill_switch.sentinel_path = directory.join("kill-switch").display().to_string();
        write_sensitive_file_sync(&config_path, &serde_json::to_vec(&config).unwrap()).unwrap();

        let built = crate::server::build_router_with_config_path_and_listener(
            Arc::new(RwLock::new(config)),
            config_path.clone(),
            "127.0.0.1",
        );
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        built
            .start_bound_listener(listener.local_addr().unwrap(), false)
            .await
            .unwrap();
        let client: Value = serde_json::from_slice(
            &std::fs::read(config_path.with_file_name(CLIENT_DISCOVERY_FILE_NAME)).unwrap(),
        )
        .unwrap();
        let policy: Value = serde_json::from_slice(
            &std::fs::read(directory.join(mw_core::session_modes::POLICY_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(client["pid"], policy["instance"]["pid"], "same pid value");
        assert_eq!(
            client["started_at"], policy["instance"]["started_at"],
            "same started_at value"
        );
        assert!(client["pid"].is_u64());
        assert!(policy["instance"]["pid"].is_u64(), "the pid stays a number");
        assert!(client["started_at"].is_string());
        assert!(
            policy["instance"]["started_at"].is_string(),
            "started_at stays a string"
        );
        assert_eq!(policy["version"], 1);
        assert_eq!(policy["offline_when_unreachable"], false, "off by default");
        drop(built);
    }
}

#[cfg(test)]
mod failover_endpoints_tests {
    use std::path::PathBuf;

    use mw_core::config::{ClientDiscoveryEndpoint, ModelWardenConfig};
    use mw_core::sensitive_file::{private_test_tempdir, write_sensitive_file_sync};
    use serde_json::{Value, json};

    use super::{CLIENT_DISCOVERY_FILE_NAME, ClientDiscovery};

    #[test]
    fn default_empty_failover_endpoints_emits_single_primary_endpoint() {
        let directory = private_test_tempdir().unwrap();
        let config_path = directory.path().join("config.json");
        let config = ModelWardenConfig::default_valid();
        let discovery = ClientDiscovery::default();
        discovery.start(&config_path, &config);

        let path = directory.path().join(CLIENT_DISCOVERY_FILE_NAME);
        let document: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(document["base_url"], "http://127.0.0.1:3758");
        assert_eq!(document["client_key"], json!({"kind": "none"}));
        let endpoints = document["endpoints"].as_array().expect("endpoints array");
        assert_eq!(endpoints.len(), 1);
        assert_eq!(
            endpoints[0],
            json!({
                "base_url": "http://127.0.0.1:3758",
                "priority": 1,
                "client_key": {"kind": "none"},
            })
        );
    }

    #[test]
    fn configured_standbys_preserve_coordinates_without_copying_secret_contents() {
        let directory = private_test_tempdir().unwrap();
        let config_path = directory.path().join("config.json");
        let key_file = directory.path().join("standby.key");
        let secret_sentinel = "mw-standby-secret-never-copy-into-client-json";
        write_sensitive_file_sync(&key_file, secret_sentinel.as_bytes()).unwrap();

        let mut config = ModelWardenConfig::default_valid();
        config.proxy.port = 3758;
        config.proxy.client_discovery.failover_endpoints = vec![
            ClientDiscoveryEndpoint {
                base_url: "https://standby-1.example.test:3758".into(),
                priority: 2,
                ca_cert_path: Some(PathBuf::from("/etc/modelwarden/standby-ca.pem")),
                api_key_file: Some(key_file.clone()),
            },
            ClientDiscoveryEndpoint {
                base_url: "http://127.0.0.1:3759".into(),
                priority: 3,
                ca_cert_path: None,
                api_key_file: None,
            },
        ];

        let discovery = ClientDiscovery::default();
        discovery.start(&config_path, &config);

        let path = directory.path().join(CLIENT_DISCOVERY_FILE_NAME);
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(
            !raw.contains(secret_sentinel),
            "client.json must never inline contents of standby api_key_file"
        );
        let document: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(document["base_url"], "http://127.0.0.1:3758");
        let endpoints = document["endpoints"].as_array().expect("endpoints array");
        assert_eq!(endpoints.len(), 3);
        assert_eq!(
            endpoints[0],
            json!({
                "base_url": "http://127.0.0.1:3758",
                "priority": 1,
                "client_key": {"kind": "none"},
            })
        );
        assert_eq!(
            endpoints[1],
            json!({
                "base_url": "https://standby-1.example.test:3758",
                "priority": 2,
                "ca_cert_path": "/etc/modelwarden/standby-ca.pem",
                "client_key": {"kind": "file", "path": key_file},
            })
        );
        assert_eq!(
            endpoints[2],
            json!({
                "base_url": "http://127.0.0.1:3759",
                "priority": 3,
            })
        );
        assert!(endpoints[2].get("ca_cert_path").is_none());
        assert!(endpoints[2].get("client_key").is_none());
    }

    #[test]
    fn peer_cluster_auto_publish_appends_priority_peers_and_deduplicates() {
        use mw_core::config::PeerNodeConfig;

        let directory = private_test_tempdir().unwrap();
        let config_path = directory.path().join("config.json");
        let peer_key_file = directory.path().join("peer-lb.key");
        let secret_sentinel = "mw-peer-cluster-key-never-copy-inline";
        write_sensitive_file_sync(&peer_key_file, secret_sentinel.as_bytes()).unwrap();

        let mut config = ModelWardenConfig::default_valid();
        config.proxy.port = 3758;
        config.proxy.client_discovery.failover_endpoints = vec![ClientDiscoveryEndpoint {
            base_url: "https://manual-standby.example.test:3758".into(),
            priority: 2,
            ca_cert_path: None,
            api_key_file: None,
        }];
        config.proxy.peer_cluster.enabled = true;
        config.proxy.peer_cluster.auto_publish_client_discovery = true;
        config.proxy.peer_cluster.peers = vec![
            // Duplicate of primary with trailing slash -> must be deduplicated
            PeerNodeConfig {
                id: "dup-primary".into(),
                base_url: "http://127.0.0.1:3758/".into(),
                priority: 1,
                enabled: true,
                ca_cert_path: None,
                client_api_key_file: None,
                pinned_cert_sha256: None,
                share_approvals: false,
            },
            // Duplicate of manual failover with trailing slash -> must be deduplicated
            PeerNodeConfig {
                id: "dup-manual".into(),
                base_url: "https://manual-standby.example.test:3758/".into(),
                priority: 2,
                enabled: true,
                ca_cert_path: None,
                client_api_key_file: None,
                pinned_cert_sha256: None,
                share_approvals: false,
            },
            // Priority-1 load-balanced peer
            PeerNodeConfig {
                id: "peer-lb-1".into(),
                base_url: "https://peer-lb.example.test:3758/".into(),
                priority: 1,
                enabled: true,
                ca_cert_path: Some(PathBuf::from("/etc/modelwarden/cluster-ca.pem")),
                client_api_key_file: Some(peer_key_file.clone()),
                pinned_cert_sha256: Some("a".repeat(64)),
                share_approvals: false,
            },
            // Priority-2 standby peer
            PeerNodeConfig {
                id: "peer-standby-2".into(),
                base_url: "http://127.0.0.1:3760".into(),
                priority: 2,
                enabled: true,
                ca_cert_path: None,
                client_api_key_file: None,
                pinned_cert_sha256: None,
                share_approvals: false,
            },
            // Disabled peer -> must be omitted
            PeerNodeConfig {
                id: "peer-disabled".into(),
                base_url: "http://127.0.0.1:3761".into(),
                priority: 2,
                enabled: false,
                ca_cert_path: None,
                client_api_key_file: None,
                pinned_cert_sha256: None,
                share_approvals: false,
            },
        ];

        let discovery = ClientDiscovery::default();
        discovery.start(&config_path, &config);

        let path = directory.path().join(CLIENT_DISCOVERY_FILE_NAME);
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains(secret_sentinel));
        let document: Value = serde_json::from_str(&raw).unwrap();
        let endpoints = document["endpoints"].as_array().expect("endpoints array");
        assert_eq!(endpoints.len(), 4);
        assert_eq!(endpoints[0]["base_url"], "http://127.0.0.1:3758");
        assert_eq!(endpoints[0]["priority"], 1);
        assert_eq!(
            endpoints[1]["base_url"],
            "https://manual-standby.example.test:3758"
        );
        assert_eq!(endpoints[1]["priority"], 2);
        assert_eq!(
            endpoints[2],
            json!({
                "base_url": "https://peer-lb.example.test:3758",
                "priority": 1,
                "ca_cert_path": "/etc/modelwarden/cluster-ca.pem",
                "pinned_cert_sha256": "a".repeat(64),
                "client_key": {"kind": "file", "path": peer_key_file},
            })
        );
        assert_eq!(
            endpoints[3],
            json!({
                "base_url": "http://127.0.0.1:3760",
                "priority": 2,
            })
        );
    }

    #[test]
    fn peer_cluster_endpoints_omitted_when_auto_publish_or_cluster_disabled() {
        use mw_core::config::PeerNodeConfig;

        let directory = private_test_tempdir().unwrap();
        let config_path = directory.path().join("config.json");

        let mut config = ModelWardenConfig::default_valid();
        config.proxy.peer_cluster.enabled = true;
        config.proxy.peer_cluster.auto_publish_client_discovery = false;
        config.proxy.peer_cluster.peers = vec![PeerNodeConfig {
            id: "peer-b".into(),
            base_url: "http://127.0.0.1:3760".into(),
            priority: 1,
            enabled: true,
            ca_cert_path: None,
            client_api_key_file: None,
            pinned_cert_sha256: None,
            share_approvals: false,
        }];

        let discovery = ClientDiscovery::default();
        discovery.start(&config_path, &config);
        let path = directory.path().join(CLIENT_DISCOVERY_FILE_NAME);
        let doc1: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(doc1["endpoints"].as_array().unwrap().len(), 1);

        // Now turn auto_publish on but peer_cluster.enabled off -> still omitted
        config.proxy.peer_cluster.enabled = false;
        config.proxy.peer_cluster.auto_publish_client_discovery = true;
        discovery.refresh(&config);
        let doc2: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(doc2["endpoints"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn published_discovery_includes_canonical_pinned_discovery_dir() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let config_path = directory.path().join("config.json");
        let config = ModelWardenConfig::default_valid();
        let discovery = ClientDiscovery::default();
        discovery.start(&config_path, &config);

        let canonical_dir = std::fs::canonicalize(directory.path())
            .unwrap_or_else(|_| directory.path().to_path_buf());
        let path = directory.path().join(CLIENT_DISCOVERY_FILE_NAME);
        let document: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(document["pinned_discovery_dir"], json!(canonical_dir));
        assert_eq!(discovery.pinned_discovery_dir(), Some(canonical_dir));
    }
}
