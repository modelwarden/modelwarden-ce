//! Signed Tool Supply-Chain Catalog startup loader, manual/offline import,
//! and scheduled background refresh (`mw-proxy`).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Mutex as AsyncMutex, RwLock};
use tokio::time::MissedTickBehavior;

use mw_core::config::ModelWardenConfig;
use mw_core::tool_supply_chain::{
    ToolCatalogError, VerifiedToolCatalog, apply_signed_bundle, catalog_cache_path_for_config,
    default_trusted_catalog_keys, global_tool_catalog, load_persisted_catalog,
    load_persisted_state, save_persisted_catalog, save_persisted_state,
    supply_state_path_for_config,
};

const CHECK_SECS: u64 = 600;
const HTTP_TIMEOUT_SECS: u64 = 20;

static SYNC_IN_FLIGHT: std::sync::OnceLock<AsyncMutex<()>> = std::sync::OnceLock::new();

fn sync_lock() -> &'static AsyncMutex<()> {
    SYNC_IN_FLIGHT.get_or_init(|| AsyncMutex::new(()))
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ToolCatalogSyncReport {
    pub mode: String,
    pub head_seq: u64,
    pub active_entries: usize,
    pub key_id: Option<String>,
    pub issued_at_unix: Option<i64>,
    pub expires_at_unix: Option<i64>,
    pub stale: bool,
    pub not_modified: bool,
}

fn report_from_catalog(
    cat: &VerifiedToolCatalog,
    mode: &str,
    not_modified: bool,
) -> ToolCatalogSyncReport {
    let now = unix_now();
    ToolCatalogSyncReport {
        mode: mode.to_string(),
        head_seq: cat.head_seq(),
        active_entries: cat.entries.len(),
        key_id: cat.checkpoint.as_ref().map(|c| c.key_id.clone()),
        issued_at_unix: cat.checkpoint.as_ref().map(|c| c.issued_at_unix),
        expires_at_unix: cat.checkpoint.as_ref().map(|c| c.expires_at_unix),
        stale: cat.is_stale_at(now),
        not_modified,
    }
}

/// Load and strictly verify the persisted local catalog cache at startup.
pub fn load_startup_tool_catalog(config: &ModelWardenConfig, config_path: Option<&Path>) {
    let Some(cfg_path) = config_path else {
        return;
    };
    let cache_path = catalog_cache_path_for_config(cfg_path);
    let state_path = supply_state_path_for_config(cfg_path);
    let trusted_keys = default_trusted_catalog_keys(&config.tool_supply_chain.trusted_catalog_keys);
    match load_persisted_catalog(&cache_path, &state_path, &trusted_keys) {
        Ok(cat) => {
            let head_seq = cat.head_seq();
            let count = cat.entries.len();
            *global_tool_catalog()
                .write()
                .unwrap_or_else(|e| e.into_inner()) = cat;
            if head_seq > 0 {
                tracing::info!(
                    head_seq,
                    active_entries = count,
                    "loaded verified offline tool supply-chain catalog"
                );
            }
        }
        Err(err) => {
            tracing::warn!(
                error = %err,
                "failed to verify persisted tool supply-chain catalog; keeping fail-closed empty cache until re-synced"
            );
        }
    }
}

/// Verify and persist an offline or fetched signed catalog bundle bytes.
pub async fn import_tool_catalog_bytes(
    config: &ModelWardenConfig,
    config_path: &Path,
    raw_bytes: &[u8],
    etag: Option<String>,
) -> Result<ToolCatalogSyncReport, ToolCatalogError> {
    let _guard = sync_lock().lock().await;
    import_tool_catalog_bytes_locked(config, config_path, raw_bytes, etag)
}

fn import_tool_catalog_bytes_locked(
    config: &ModelWardenConfig,
    config_path: &Path,
    raw_bytes: &[u8],
    etag: Option<String>,
) -> Result<ToolCatalogSyncReport, ToolCatalogError> {
    let cache_path = catalog_cache_path_for_config(config_path);
    let state_path = supply_state_path_for_config(config_path);
    let trusted_keys = default_trusted_catalog_keys(&config.tool_supply_chain.trusted_catalog_keys);

    let current = global_tool_catalog()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let _state_guard = mw_core::tool_supply_chain::tool_supply_state_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let state = load_persisted_state(&state_path)?;
    let (next_cat, mut next_state) =
        apply_signed_bundle(raw_bytes, &trusted_keys, &current, &state, unix_now(), etag)?;
    if next_state.max_seen_head_seq < state.max_seen_head_seq {
        next_state.max_seen_head_seq = state.max_seen_head_seq;
    }

    // Persist catalog cache BEFORE anti-rollback state so a failed/disk-full
    // cache write never advances the rollback floor past what is on disk.
    save_persisted_catalog(&cache_path, &next_cat)?;
    save_persisted_state(&state_path, &next_state)?;
    *global_tool_catalog()
        .write()
        .unwrap_or_else(|e| e.into_inner()) = next_cat.clone();

    Ok(report_from_catalog(&next_cat, "imported", false))
}

async fn read_bounded_catalog_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, ToolCatalogError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(ToolCatalogError::Invalid(format!(
            "catalog response exceeds {max_bytes} byte safety cap"
        )));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| ToolCatalogError::Io(format!("read catalog response failed: {e}")))?
    {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ToolCatalogError::Invalid(format!(
                "catalog response exceeds {max_bytes} byte safety cap"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Fetch signed tool catalog snapshot or `?since_seq=` delta from configured URL.
pub async fn sync_tool_catalog_from_url(
    config: &ModelWardenConfig,
    config_path: &Path,
    override_url: Option<&str>,
) -> Result<ToolCatalogSyncReport, ToolCatalogError> {
    let _guard = sync_lock().lock().await;

    let base_url = override_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| config.tool_supply_chain.catalog_url.trim());
    if base_url.is_empty() {
        return Err(ToolCatalogError::Invalid(
            "tool_supply_chain.catalog_url is empty; pass --url or --file for offline import"
                .into(),
        ));
    }
    if let Err(err) = mw_core::egress::validate_http_url(
        base_url,
        mw_core::egress::TrustZone::OperatorEndpoint,
        None,
    ) {
        return Err(ToolCatalogError::Invalid(format!(
            "tool_supply_chain.catalog_url rejected by egress policy: {err}"
        )));
    }

    let current = global_tool_catalog()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let since_seq = current.head_seq();
    let url = if since_seq > 0 {
        let sep = if base_url.contains('?') { '&' } else { '?' };
        format!("{base_url}{sep}since_seq={since_seq}")
    } else {
        base_url.to_string()
    };

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| ToolCatalogError::Io(format!("HTTP client build failed: {e}")))?;

    let mut req = client
        .get(&url)
        .header(reqwest::header::ACCEPT, "application/json")
        .header(reqwest::header::ACCEPT_ENCODING, "gzip");
    if let Some(ref etag) = current.etag {
        req = req.header(reqwest::header::IF_NONE_MATCH, etag);
    }

    let resp = req
        .send()
        .await
        .map_err(|e| ToolCatalogError::Io(format!("fetch {url} failed: {e}")))?;

    if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
        let mut updated = current.clone();
        updated.synced_at_unix = unix_now();
        let cache_path = catalog_cache_path_for_config(config_path);
        let _ = save_persisted_catalog(&cache_path, &updated);
        *global_tool_catalog()
            .write()
            .unwrap_or_else(|e| e.into_inner()) = updated.clone();
        return Ok(report_from_catalog(&updated, "not_modified", true));
    }

    if !resp.status().is_success() {
        return Err(ToolCatalogError::Io(format!(
            "catalog endpoint returned HTTP {}",
            resp.status()
        )));
    }

    let etag = resp
        .headers()
        .get(reqwest::header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body =
        read_bounded_catalog_body(resp, mw_core::tool_supply_chain::MAX_TOOL_CATALOG_BYTES).await?;

    match import_tool_catalog_bytes_locked(config, config_path, &body, etag.clone()) {
        Ok(report) => Ok(report),
        Err(err) if since_seq > 0 => {
            // Fall back cleanly to full snapshot when delta cannot chain onto local cache.
            tracing::warn!(
                error = %err,
                since_seq,
                "delta tool catalog sync did not apply cleanly; retrying full snapshot"
            );
            let resp_full = client
                .get(base_url)
                .header(reqwest::header::ACCEPT, "application/json")
                .header(reqwest::header::ACCEPT_ENCODING, "gzip")
                .send()
                .await
                .map_err(|e| ToolCatalogError::Io(format!("full snapshot fetch failed: {e}")))?;
            if !resp_full.status().is_success() {
                return Err(ToolCatalogError::Io(format!(
                    "full snapshot endpoint returned HTTP {}",
                    resp_full.status()
                )));
            }
            let etag_full = resp_full
                .headers()
                .get(reqwest::header::ETAG)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let body_full = read_bounded_catalog_body(
                resp_full,
                mw_core::tool_supply_chain::MAX_TOOL_CATALOG_BYTES,
            )
            .await?;
            import_tool_catalog_bytes_locked(config, config_path, &body_full, etag_full)
        }
        Err(err) => Err(err),
    }
}

pub struct ToolCatalogRefresh {
    config: Arc<RwLock<ModelWardenConfig>>,
    config_file_path: Option<PathBuf>,
}

impl ToolCatalogRefresh {
    pub fn new(config: Arc<RwLock<ModelWardenConfig>>, config_file_path: Option<PathBuf>) -> Self {
        Self {
            config,
            config_file_path,
        }
    }

    pub async fn run(&self) {
        let mut interval = tokio::time::interval(Duration::from_secs(CHECK_SECS));
        interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            let cfg = self.config.read().await.clone();
            if !cfg.tool_supply_chain.enabled
                || cfg.tool_supply_chain.refresh_hours == 0
                || cfg.tool_supply_chain.catalog_url.trim().is_empty()
            {
                continue;
            }
            let Some(ref cfg_path) = self.config_file_path else {
                continue;
            };
            let synced_at = global_tool_catalog()
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .synced_at_unix;
            let now = unix_now();
            let interval_secs = i64::from(cfg.tool_supply_chain.refresh_hours) * 3600;
            let due = synced_at <= 0 || now < synced_at || (now - synced_at) >= interval_secs;
            if !due {
                continue;
            }
            match sync_tool_catalog_from_url(&cfg, cfg_path, None).await {
                Ok(report) => {
                    tracing::info!(
                        head_seq = report.head_seq,
                        active_entries = report.active_entries,
                        not_modified = report.not_modified,
                        "scheduled tool supply-chain catalog sync completed"
                    );
                }
                Err(err) => {
                    tracing::debug!(
                        error = %err,
                        "scheduled tool supply-chain catalog sync failed; retaining last verified offline cache"
                    );
                }
            }
        }
    }
}
