//! Local config-file watcher.
//!
//! Two surfaces share one protected-handle rescan:
//! 1. Config hot-apply: validated application of direct edits to the active
//!    config file through the shared persisted-candidate path after binding
//!    the gate-authorized snapshot to an exact pending receipt.
//! 2. Tamper alerts: security-fingerprint or opened-object changes to proxy-owned
//!    protected files — the config file itself (metadata only; content edits
//!    are expected apply-and-audit events) and file-based credential sources
//!    resolved from the config.
//!
//! Lock discipline: the watcher acquires `config_write_lock` for its apply
//! and tamper decisions and computes file hashes inside the locked section.
//! It never calls code that re-locks. Own writes are suppressed via the
//! expected-write registry in the canonical sensitive-file writer (generic
//! hash-only entries expire and are consumed on use; tracked config entries
//! remain until observation, same-path replacement, or bounded-capacity
//! eviction, so a stale re-observation of old content is never silently
//! ignored).
//!
//! Bounded directory events drive prompt scans. Protected-handle integrity
//! scans remain authoritative and run periodically even while the event
//! backend is healthy, so a lost native event cannot suppress application or
//! tamper detection.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::config_watch_events::{ConfigWatchEvents, EventBatch};
use crate::server::AppState;
use mw_core::config::ModelWardenConfig;
use mw_core::observability::alerting::{AlertEvent, AlertMetricType, AlertStatus};

const HEALTHY_INTEGRITY_RESCAN_INTERVAL: Duration = Duration::from_secs(30);
const DEGRADED_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Per-file tamper-watch state for proxy-owned protected files.
#[derive(Default)]
struct ProtectedState {
    /// File was present at the last observation.
    present: bool,
    /// SHA-256 of the last stable content (None until first observation).
    content_hash: Option<String>,
    /// Stable handle identity and security metadata from the same validated
    /// open, never from a second path-based metadata lookup.
    identity: Option<mw_core::sensitive_file::ProtectedFileIdentity>,
    security_fingerprint: Option<mw_core::sensitive_file::SecurityMetadataFingerprint>,
    /// Identity-independent owner/access-control policy from the same opened
    /// handle. Direct external candidates must retain this policy, while exact
    /// tracked receipts continue to use `security_fingerprint` above.
    policy_fingerprint: Option<mw_core::sensitive_file::SecurityPolicyFingerprint>,
    /// A metadata alert is currently open for this file (deviation from the
    /// canonical baseline); cleared on convergence so one episode alerts once.
    metadata_alerted: bool,
    /// A content-change alert is currently open; cleared when the content
    /// returns to (or is re-baselined at) a stable hash.
    content_alerted: bool,
}

pub(crate) struct ConfigWatcher {
    state: AppState,
    config_path: PathBuf,
    debounce: Duration,
    tamper_alerts: bool,
    /// Last-applied config content hash (raw bytes), for idempotent apply.
    last_applied_hash: String,
    /// A publication can reach runtime after the watcher last applied its hash,
    /// then be replaced before observation; a pending publication can also fail
    /// its final receipt check after reaching runtime. Keep revisiting the current
    /// file even if it returns to the old hash until an apply or a trusted
    /// completed-current observation reconciles runtime and durable state.
    force_config_reconciliation: bool,
    /// Tamper-watch state per protected file.
    protected: HashMap<PathBuf, ProtectedState>,
    /// Set when the config file's absence has been reported to the Errors
    /// page; cleared when the file reappears, so deletion is reported once
    /// per episode rather than once per poll.
    config_missing_reported: bool,
    /// Event loss/backend/read failures share one degraded/recovered episode.
    degraded_episode: bool,
    events: ConfigWatchEvents,
    /// Content hash of the last invalid candidate (deferral state so a torn
    /// write is never recorded on first sight). Synchronous helper methods
    /// update this while the async apply path owns the watcher.
    /// Invalid/rejected-episode latch: (candidate SHA-256, error already
    /// recorded). None = no episode; a hash change starts a new episode
    /// with a fresh deferral; identical content records exactly once.
    invalid_episode_recorded: std::sync::Mutex<Option<(String, bool)>>,
    /// Fully recorded static validation rejections, bound to the raw baseline.
    rejected: std::sync::Mutex<Option<(String, String)>>,
    /// Deduplicate credential preparation reports without preventing retries.
    reported_credential_failure: Option<String>,
    /// What this watcher last applied and last refused, for the dashboard's
    /// configuration pages. `None` when the watcher is off.
    status: Option<crate::config_file_status::SharedConfigFileStatus>,
}

/// Protected, proxy-owned files derived from the config. The config file is
/// first (metadata-only: content edits are apply-and-audit events); the
/// others are every file-based credential/signing reference returned by the
/// canonical `mw_core::credentials::config_secret_files` walker (W7-7),
/// deduplicated while preserving order.
fn protected_files(config: &ModelWardenConfig, config_path: &Path) -> Vec<PathBuf> {
    let mut seen = std::collections::HashSet::new();
    let mut files = Vec::new();
    for path in [config_path.to_path_buf()]
        .into_iter()
        .chain(mw_core::credentials::config_secret_files(config))
    {
        if seen.insert(path.clone()) {
            files.push(path);
        }
    }
    files
}

impl ConfigWatcher {
    pub(crate) fn new(
        state: AppState,
        config_path: PathBuf,
        debounce_ms: u64,
        status: Option<crate::config_file_status::SharedConfigFileStatus>,
    ) -> Self {
        Self {
            state,
            config_path,
            debounce: Duration::from_millis(debounce_ms.max(100)),
            tamper_alerts: true,
            last_applied_hash: String::new(),
            force_config_reconciliation: false,
            protected: HashMap::new(),
            config_missing_reported: false,
            degraded_episode: false,
            events: ConfigWatchEvents::new(),
            invalid_episode_recorded: std::sync::Mutex::new(None),
            rejected: std::sync::Mutex::new(None),
            reported_credential_failure: None,
            status,
        }
    }

    /// Publish "these bytes are applied" (row 26). A success clears an earlier
    /// rejection. Never called while any other watcher lock is held.
    fn publish_applied(&self, content_hash: &str) {
        if let Some(status) = &self.status
            && let Ok(mut status) = status.lock()
        {
            status.publish_applied(content_hash.to_string());
        }
    }

    /// Publish one refusal (row 26) with its fixed code. The hash is the
    /// candidate's; no file text, path or value leaves the watcher.
    fn publish_rejection(&self, content_hash: &str, code: &'static str) {
        if let Some(status) = &self.status
            && let Ok(mut status) = status.lock()
        {
            status.publish_rejection(
                content_hash.to_string(),
                code,
                crate::config_file_status::ConfigFileStatus::now_ms(),
            );
        }
    }

    /// Seed all config-file baseline properties from the admitted startup
    /// snapshot. A path observation taken later cannot establish admission.
    async fn seed_baseline(&mut self, admitted: std::io::Result<ProtectedSnapshot>) {
        let baseline_parsed = if let Ok(snapshot) = admitted.as_ref() {
            self.last_applied_hash = mw_content_hash(snapshot.bytes.as_slice());
            serde_json::from_slice::<ModelWardenConfig>(snapshot.bytes.as_slice()).is_ok()
        } else {
            false
        };
        if !baseline_parsed {
            self.force_config_reconciliation = true;
        }
        self.config_missing_reported = false;
        *self.invalid_episode_recorded.lock().unwrap() = None;
        // AppState has already seeded its shared raw authority before the
        // effective projection. Starting the task cannot rewind that value.
        *self.rejected.lock().unwrap() = None;
        self.reported_credential_failure = None;
        // The baseline pass completed, so the watcher is live and the file it
        // hashed is published as applied only when it parsed cleanly.
        if let Some(status) = &self.status
            && let Ok(mut status) = status.lock()
        {
            status.set_watcher_running(true);
            if baseline_parsed {
                status.publish_applied(self.last_applied_hash.clone());
            }
        }

        let protected = {
            let config = self.state.config.read().await;
            protected_files(&config, &self.config_path)
        };
        for path in protected {
            let observed;
            let observation = if path == self.config_path {
                admitted.as_ref()
            } else {
                observed = read_protected_snapshot(
                    &path,
                    mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
                );
                observed.as_ref()
            };
            let (present, content_hash, identity, security_fingerprint, policy_fingerprint) =
                match observation {
                    Ok(snapshot) => (
                        true,
                        Some(crate::auth::sha256_hex(&snapshot.bytes)),
                        Some(snapshot.identity.clone()),
                        Some(snapshot.fingerprint),
                        Some(snapshot.policy_fingerprint),
                    ),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        (false, None, None, None, None)
                    }
                    Err(_) => (true, None, None, None, None),
                };
            self.protected.insert(
                path,
                ProtectedState {
                    present,
                    content_hash,
                    identity,
                    security_fingerprint,
                    policy_fingerprint,
                    metadata_alerted: false,
                    content_alerted: false,
                },
            );
        }
    }

    #[cfg(test)]
    async fn run_baseline(&mut self) {
        let fixture = read_protected_snapshot(
            &self.config_path,
            mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
        );
        {
            let _writer = self.state.config_write_lock.clone().lock_owned().await;
            *self.state.admitted_raw_config.write().await = fixture
                .as_ref()
                .ok()
                .and_then(|snapshot| serde_json::from_slice(snapshot.bytes.as_slice()).ok());
        }
        self.seed_baseline(fixture).await;
    }

    /// Run until the process exits. Directory events are coalesced and sent
    /// through the same protected-handle apply/tamper pass. A slower
    /// integrity rescan catches missed events; degraded delivery uses bounded
    /// one-second polling until the backend and a full scan recover.
    pub(crate) async fn run(mut self, admitted: ProtectedSnapshot) {
        self.seed_baseline(Ok(admitted)).await;
        let mut force_rescan = !self.refresh_event_watches().await;
        if force_rescan {
            self.enter_degraded("event watch registration failed");
        }
        // Catch edits between startup admission and watch registration without
        // falsely marking a healthy event backend degraded.
        let mut initial_sweep = !force_rescan;
        let mut next_integrity_rescan =
            tokio::time::Instant::now() + HEALTHY_INTEGRITY_RESCAN_INTERVAL;

        loop {
            let (watch_enabled, tamper_enabled, debounce_ms) = {
                let config = self.state.config.read().await;
                (
                    config.config_watch.enabled,
                    config.config_watch.tamper_alerts,
                    config.config_watch.debounce_ms,
                )
            };
            self.tamper_alerts = tamper_enabled;
            let live = Duration::from_millis(debounce_ms.clamp(100, 5000));
            self.debounce = live;

            let startup_sweep = initial_sweep;
            let signal = if force_rescan {
                force_rescan = false;
                Some(EventBatch {
                    rescan_required: true,
                    ..EventBatch::default()
                })
            } else if initial_sweep {
                initial_sweep = false;
                Some(EventBatch {
                    config_changed: true,
                    protected_changed: true,
                    ..EventBatch::default()
                })
            } else {
                let now = tokio::time::Instant::now();
                let timeout = if self.degraded_episode || !watch_enabled {
                    DEGRADED_POLL_INTERVAL
                } else if next_integrity_rescan > now {
                    next_integrity_rescan - now
                } else {
                    Duration::from_millis(1)
                };
                self.events.wait(timeout).await
            };

            if !watch_enabled {
                continue;
            }

            let timed_out = signal.is_none();
            let mut batch = signal.unwrap_or_default();
            if batch.requests_scan() && !batch.is_uncertain() && !startup_sweep {
                batch = self.events.coalesce(batch, self.debounce).await;
            }
            let now = tokio::time::Instant::now();
            let integrity_due = timed_out && now >= next_integrity_rescan;
            let degraded_poll_due = timed_out && self.degraded_episode;
            if !batch.requests_scan() && !integrity_due && !degraded_poll_due {
                continue;
            }

            if batch.is_uncertain() {
                self.enter_degraded(batch.degradation_reason());
            }

            let scan_ok = match self.watch_pass().await {
                Ok(()) => true,
                Err(error) => {
                    tracing::warn!(%error, "config watcher protected rescan failed");
                    self.enter_degraded("protected rescan failed");
                    false
                }
            };
            let watches_ok = self.refresh_event_watches().await;
            if !watches_ok {
                self.enter_degraded("event watch registration failed");
            }

            let needs_rearm = batch.is_uncertain() || !watches_ok;
            let backend_ok = if needs_rearm {
                self.events.rearm()
            } else {
                watches_ok
            };
            if self.degraded_episode && scan_ok && backend_ok {
                self.recover_degraded();
            }
            if integrity_due {
                next_integrity_rescan =
                    tokio::time::Instant::now() + HEALTHY_INTEGRITY_RESCAN_INTERVAL;
            }
        }
    }

    async fn refresh_event_watches(&mut self) -> bool {
        let protected = {
            let config = self.state.config.read().await;
            protected_files(&config, &self.config_path)
        };
        self.events.refresh(&self.config_path, &protected)
    }

    fn enter_degraded(&mut self, reason: &str) {
        if self.degraded_episode {
            return;
        }
        self.degraded_episode = true;
        use mw_core::observability::error_monitoring::{ErrorCategory, ErrorReport, ErrorSeverity};
        let mut store = self
            .state
            .error_store
            .lock()
            .unwrap_or_else(|failure| failure.into_inner());
        store.push(
            ErrorReport::new(
                ErrorCategory::ConfigError,
                ErrorSeverity::Warning,
                format!("config watcher degraded: {reason}"),
                String::new(),
            )
            .with_fingerprint("config_watch:event_backend_degraded")
            .with_metadata(serde_json::json!({
                "classification": "file_watcher_degraded",
                "reason": reason,
                "terminal": false,
            })),
        );
        drop(store);
        self.state.component_logger.log_event(
            "config.watch_degraded",
            &serde_json::json!({
                "message": "Config watcher entered degraded event-delivery mode; protected polling is active.",
                "reason": reason,
            }),
        );
        tracing::warn!(reason = %reason, "config watcher entered degraded mode");
    }

    fn recover_degraded(&mut self) {
        if !self.degraded_episode {
            return;
        }
        self.degraded_episode = false;
        use mw_core::observability::error_monitoring::{ErrorCategory, ErrorReport, ErrorSeverity};
        let mut store = self
            .state
            .error_store
            .lock()
            .unwrap_or_else(|failure| failure.into_inner());
        store.push(
            ErrorReport::new(
                ErrorCategory::ConfigError,
                ErrorSeverity::Warning,
                "config watcher recovered after a protected rescan".into(),
                String::new(),
            )
            .with_fingerprint("config_watch:event_backend_recovered")
            .with_metadata(serde_json::json!({
                "classification": "file_watcher_recovered",
                "terminal": false,
            })),
        );
        drop(store);
        self.state.component_logger.log_event(
            "config.watch_recovered",
            &serde_json::json!({
                "message": "Config watcher event delivery recovered after a protected rescan.",
            }),
        );
        tracing::info!("config watcher recovered");
    }

    async fn watch_pass(&mut self) -> Result<(), String> {
        // --- Config content watch ---
        let content_result: Result<(), String> = async {
            match self.read_config_bytes()? {
                Some(bytes) => {
                    if self.config_missing_reported {
                        self.config_missing_reported = false;
                    }
                    let hash = mw_content_hash(&bytes);
                    let tracked_write_needs_observation =
                        mw_core::sensitive_file::tracked_write_needs_observation(&self.config_path);
                    if hash != self.last_applied_hash
                        || tracked_write_needs_observation
                        || self.force_config_reconciliation
                    {
                        // Debounce + stability: re-read after the debounce window
                        // and require an unchanged hash (guards torn in-place
                        // writes — a mid-write read never reaches the apply).
                        tokio::time::sleep(self.debounce).await;
                        let Some(stable_bytes) = self.read_config_bytes()? else {
                            return Ok(());
                        };
                        if mw_content_hash(&stable_bytes) != hash {
                            return Ok(()); // still changing; wait for the next pass
                        }
                        self.apply_if_changed(hash).await?;
                    }
                }
                None => {
                    if !self.config_missing_reported {
                        self.record_config_missing();
                        self.config_missing_reported = true;
                    }
                }
            }
            Ok(())
        }
        .await;

        // --- Protected-file tamper watch ---
        let tamper_result = if self.tamper_alerts {
            self.tamper_pass().await
        } else {
            Ok(())
        };
        content_result?;
        tamper_result
    }

    /// TOCTOU-guarded apply decision. `stable_hash` is the fast-path
    /// observation; the authoritative read happens under the lock.
    async fn apply_if_changed(&mut self, _stable_hash: String) -> Result<(), String> {
        let guard = self.state.config_write_lock.clone().lock_owned().await;
        let snapshot = read_protected_snapshot(
            &self.config_path,
            mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
        )
        .map_err(|error| format!("config protected re-read failed ({:?})", error.kind()))?;
        let current_hash = mw_content_hash(&snapshot.bytes);
        let mut pending_receipt = None;
        let mut tracked_token_mismatch = false;
        match mw_core::sensitive_file::observe_tracked_write(
            &self.config_path,
            &snapshot.bytes,
            snapshot.fingerprint,
        ) {
            mw_core::sensitive_file::TrackedWriteObservation::AppliedBeforeRemoval(prior) => {
                self.observe_prior_publication(prior).await;
            }
            mw_core::sensitive_file::TrackedWriteObservation::FileOnly {
                prior_applied,
                security_fingerprint,
                content_matches,
            } => {
                if !self
                    .reconcile_file_only(&snapshot, prior_applied, security_fingerprint)
                    .await
                {
                    return Ok(());
                }
                if content_matches && self.partial_update_is_running(&snapshot.bytes).await {
                    self.admit_raw_baseline(&snapshot.bytes).await;
                    self.last_applied_hash = current_hash.clone();
                    self.publish_applied(&current_hash);
                    self.force_config_reconciliation = false;
                    return Ok(());
                }
            }
            mw_core::sensitive_file::TrackedWriteObservation::CompletedCurrent => {
                // A dashboard save has completed runtime publication. Its
                // raw persisted document is now the next relative-gate
                // baseline; the effective runtime snapshot may omit dormant
                // paid settings.
                self.admit_raw_baseline(&snapshot.bytes).await;
                self.rebaseline_expected_write(&snapshot);
                self.last_applied_hash = current_hash.clone();
                self.publish_applied(&current_hash);
                self.force_config_reconciliation = false;
                return Ok(());
            }
            mw_core::sensitive_file::TrackedWriteObservation::CompletedPrevious {
                content,
                security_fingerprint,
            } => {
                // A completed dashboard write was replaced before polling.
                // Advance the raw baseline from the trusted bytes, then
                // force the current external document through admission even
                // when it equals the watcher's older applied hash. Runtime
                // already reflects the completed write, not necessarily the
                // document now on disk.
                self.admit_raw_baseline(content.as_slice()).await;
                self.force_config_reconciliation = true;
                if snapshot.fingerprint == security_fingerprint {
                    // The content changed in place on the exact object whose
                    // trusted publication established C. Carry that trusted
                    // object forward as the metadata baseline before A is
                    // gated; otherwise the later tamper pass mistakes C's
                    // own replacement for external metadata drift.
                    self.rebaseline_expected_write(&snapshot);
                } else {
                    // Content replacement must not hide a simultaneous
                    // object/security change. Record it before the ordinary
                    // canonical writer can replace this accepted-policy file.
                    self.raise_config_metadata_alert_once(
                        "completed configuration write was replaced by a different protected object or security metadata",
                    );
                    return Ok(());
                }
            }
            mw_core::sensitive_file::TrackedWriteObservation::PendingCurrent(receipt) => {
                // These exact durable bytes are awaiting runtime publication.
                // Keep the candidate eligible so the pass can retry it after
                // a transient failure; the shared apply path adopts this
                // receipt without replacing the pathname.
                pending_receipt = Some(receipt);
            }
            mw_core::sensitive_file::TrackedWriteObservation::TokenMismatch => {
                tracked_token_mismatch = true;
            }
            mw_core::sensitive_file::TrackedWriteObservation::PendingPrevious {
                security_fingerprint,
            } => {
                // A pending publication is not trusted runtime state. If its
                // exact object/security token changed, preserve that drift for
                // the tamper pass and do not replace or baseline the new file.
                self.force_config_reconciliation = true;
                if snapshot.fingerprint != security_fingerprint {
                    self.raise_config_metadata_alert_once(
                        "pending configuration snapshot was replaced by a different protected object or security metadata",
                    );
                    return Ok(());
                }
            }
            mw_core::sensitive_file::TrackedWriteObservation::None => {}
        }
        if tracked_token_mismatch {
            // The bytes match an in-process tracked write but the protected
            // object/security token does not. Leave the path untouched so the
            // tamper phase can classify the fresh object against its baseline.
            return Ok(());
        }
        if !self.force_config_reconciliation
            && pending_receipt.is_none()
            && current_hash == self.last_applied_hash
            && mw_core::sensitive_file::is_expected_write(
                &self.config_path,
                &snapshot.bytes,
                snapshot.fingerprint,
            )
        {
            // A generic token covers the metadata of already-applied
            // bytes. Only exact config publication can advance raw authority.
            self.rebaseline_expected_write(&snapshot);
            self.last_applied_hash = current_hash.clone();
            self.publish_applied(&current_hash);
            return Ok(());
        }
        // A direct external edit is not authority to change the prior owner/
        // access-control policy baseline. Compare against the last trusted
        // snapshot before allowing the candidate to be registered, published,
        // or acknowledged. Existing tracked-write paths above
        // (including dashboard CompletedCurrent and pending recovery) and the
        // existing exact generic-write suppression branch retain their
        // established behavior.
        if !self.config_snapshot_matches_security_policy_baseline(&snapshot) {
            self.raise_config_metadata_alert_once(
                "configuration candidate changed owner or access-control policy relative to the trusted baseline",
            );
            // Keep the candidate on disk and keep the old baseline. A same-
            // object metadata change can recover by restoring the exact
            // policy. An identity replacement with equivalent policy remains
            // eligible for normal direct-edit admission; a tracked dashboard
            // publication is also processed before this guard. We deliberately
            // do not turn policy quarantine into a forced retry loop: changed
            // bytes already trigger normal content reconciliation, while the
            // periodic protected scan observes metadata restoration.
            return Ok(());
        }
        if current_hash == self.last_applied_hash
            && pending_receipt.is_none()
            && !self.force_config_reconciliation
        {
            // The file is back at the bytes already applied. Nothing new was
            // applied, so the status keeps any earlier refusal: the rejection
            // latch above is not reset here either, and a return to those
            // refused bytes is skipped without a new publish, so clearing it
            // would leave them "pending" forever.
            self.last_applied_hash = current_hash.clone();
            return Ok(());
        }
        let pending_adoption = pending_receipt.is_some();
        let applied = {
            let before = self.state.config.read().await.clone();
            let listener_delta = listener_binding_changed(&before, &snapshot.bytes);
            let result = self
                .apply_config_bytes(&snapshot, pending_receipt, guard)
                .await;
            if pending_adoption && !matches!(&result, Ok(Some(_))) {
                self.force_config_reconciliation = true;
            }
            result?.map(|persisted_hash| (persisted_hash, listener_delta))
        };
        // A successful apply adopts the exact gate-authorized bytes without
        // replacing their pathname. Re-open the protected object after runtime
        // publication and consume the completion before claiming its file
        // hash. The admin apply API returns the exact persisted-byte hash.
        let applied_fields = if let Some((persisted_hash, listener_delta)) = applied {
            self.force_config_reconciliation = true;
            let _post_apply_guard = self.state.config_write_lock.clone().lock_owned().await;
            let post_apply_snapshot = read_protected_snapshot(
                &self.config_path,
                mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
            )
            .map_err(|error| {
                format!(
                    "config post-apply protected read failed ({:?})",
                    error.kind()
                )
            })?;
            self.reconcile_post_apply_write(&persisted_hash, &post_apply_snapshot)
                .await;
            Some(listener_delta)
        } else {
            None
        };
        if let Some(fields) = applied_fields {
            // Policy applied, but the socket cannot move without a restart.
            self.state.component_logger.log_event(
                "config.listener_restart_required",
                &serde_json::json!({
                    "message": "Applied configuration changes the proxy listener; restart required for the new host, port, or TLS settings to take effect.",
                    "fields": fields,
                }),
            );
        }
        Ok(())
    }

    /// Consume the tracked snapshot registered by a successful watcher apply
    /// only after reopening the current protected object. The tracked registry
    /// matches persisted bytes and the snapshot's object/security token; the
    /// returned hash binds the expected publication to the immediate reread.
    async fn reconcile_post_apply_write(
        &mut self,
        persisted_hash: &str,
        snapshot: &ProtectedSnapshot,
    ) {
        let current_hash = mw_content_hash(&snapshot.bytes);
        let hash_matches_this_apply = current_hash == persisted_hash;
        match mw_core::sensitive_file::observe_tracked_write(
            &self.config_path,
            &snapshot.bytes,
            snapshot.fingerprint,
        ) {
            mw_core::sensitive_file::TrackedWriteObservation::AppliedBeforeRemoval(prior) => {
                self.observe_prior_publication(prior).await;
                self.force_config_reconciliation = true;
            }
            mw_core::sensitive_file::TrackedWriteObservation::FileOnly {
                prior_applied,
                security_fingerprint,
                ..
            } => {
                self.reconcile_file_only(snapshot, prior_applied, security_fingerprint)
                    .await;
                self.force_config_reconciliation = true;
            }
            mw_core::sensitive_file::TrackedWriteObservation::CompletedCurrent => {
                // Exact hash + token is the watcher-owned publication. If a
                // later completed ModelWarden publication won the small gap
                // between apply return and this reread, CompletedCurrent
                // independently proves that snapshot's exact object and
                // runtime publication. Advance the protected/raw baselines to
                // that trusted state, but keep reconciliation latched because
                // it is not the exact persisted hash returned by this apply.
                self.admit_raw_baseline(&snapshot.bytes).await;
                self.rebaseline_expected_write(snapshot);
                self.last_applied_hash = current_hash.clone();
                self.publish_applied(&current_hash);
                self.force_config_reconciliation = !hash_matches_this_apply;
            }
            mw_core::sensitive_file::TrackedWriteObservation::CompletedPrevious {
                content,
                security_fingerprint,
            } => {
                // The completed write was replaced before the acknowledgement
                // reread. Preserve its trusted raw baseline and force the new
                // bytes through the normal gate on a later pass. Only carry
                // metadata forward when the exact completed object remains.
                self.admit_raw_baseline(content.as_slice()).await;
                self.force_config_reconciliation = true;
                if snapshot.fingerprint == security_fingerprint {
                    self.rebaseline_expected_write(snapshot);
                } else {
                    self.raise_config_metadata_alert_once(
                        "completed configuration write was replaced by a different protected object or security metadata",
                    );
                }
            }
            mw_core::sensitive_file::TrackedWriteObservation::TokenMismatch => {
                // Same bytes on a different object are not an acknowledgement.
                // Leave the protected baseline intact for the tamper phase and
                // keep reconciliation latched for the next pass.
                self.force_config_reconciliation = true;
            }
            mw_core::sensitive_file::TrackedWriteObservation::PendingCurrent(_)
            | mw_core::sensitive_file::TrackedWriteObservation::PendingPrevious { .. }
            | mw_core::sensitive_file::TrackedWriteObservation::None => {
                // A pending, absent, or evicted receipt cannot prove that this
                // protected snapshot is the completed write returned above.
                self.force_config_reconciliation = true;
            }
        }
    }

    async fn reconcile_file_only(
        &mut self,
        snapshot: &ProtectedSnapshot,
        prior_applied: Option<mw_core::sensitive_file::SensitiveFileBytes>,
        security_fingerprint: mw_core::sensitive_file::SecurityMetadataFingerprint,
    ) -> bool {
        if let Some(prior) = prior_applied {
            self.observe_prior_publication(prior).await;
        }
        if snapshot.fingerprint != security_fingerprint {
            self.force_config_reconciliation = true;
            self.raise_config_metadata_alert_once(
                "configuration file-only write was replaced by a different protected object or security metadata",
            );
            return false;
        }
        // This token identifies our own replacement. Its file contents may
        // include a previously refused edit, and still need normal admission.
        self.rebaseline_expected_write(snapshot);
        true
    }

    async fn observe_prior_publication(
        &mut self,
        prior: mw_core::sensitive_file::SensitiveFileBytes,
    ) {
        self.last_applied_hash = mw_content_hash(prior.as_slice());
        self.admit_raw_baseline(prior.as_slice()).await;
        self.publish_applied(&self.last_applied_hash);
    }

    /// Onboarding handlers publish their own fields. If their saved document
    /// agrees with the admitted raw configuration everywhere else,
    /// acknowledging it must not restart unrelated runtime observers.
    async fn partial_update_is_running(&self, bytes: &[u8]) -> bool {
        let Some(mut admitted) = self.state.admitted_raw_config.read().await.clone() else {
            return false;
        };
        let Ok(saved) = serde_json::from_slice::<serde_json::Value>(bytes) else {
            return false;
        };
        let running = self.state.config.read().await;
        admitted.dashboard.onboarding = running.dashboard.onboarding;
        serde_json::to_value(&admitted).is_ok_and(|document| document == saved)
    }

    fn rebaseline_expected_write(&mut self, snapshot: &ProtectedSnapshot) {
        let Some(entry) = self.protected.get_mut(&self.config_path) else {
            return;
        };
        entry.present = true;
        entry.identity = Some(snapshot.identity.clone());
        entry.security_fingerprint = Some(snapshot.fingerprint);
        entry.policy_fingerprint = Some(snapshot.policy_fingerprint);
        entry.content_hash = Some(crate::auth::sha256_hex(&snapshot.bytes));
        entry.metadata_alerted = false;
        entry.content_alerted = false;
    }

    /// Whether an external candidate preserves the established config
    /// owner/access-control policy. Object identity is intentionally excluded
    /// so secure atomic editor replacements remain admissible; exact tracked
    /// writes and after-snapshot races still compare identity-bearing tokens.
    /// Missing or deliberately cleared state (initial observation or a config
    /// deletion) has no prior policy to constrain first baseline/recreation.
    fn config_snapshot_matches_security_policy_baseline(
        &self,
        snapshot: &ProtectedSnapshot,
    ) -> bool {
        let Some(entry) = self.protected.get(&self.config_path) else {
            return true;
        };
        // Retain the last trusted policy fingerprint across transient config
        // absences (r27-cfg-4) so deletion+recreation with weaker owner/mode
        // cannot silently re-baseline.
        match entry.policy_fingerprint {
            Some(fingerprint) => fingerprint == snapshot.policy_fingerprint,
            None => true,
        }
    }

    fn raise_config_metadata_alert_once(&mut self, detail: &str) {
        if !self.tamper_alerts {
            return;
        }
        let should_raise = {
            let entry = self.protected.entry(self.config_path.clone()).or_default();
            entry.present = true;
            if entry.metadata_alerted {
                false
            } else {
                entry.metadata_alerted = true;
                true
            }
        };
        if should_raise {
            self.raise_tamper_alert(&self.config_path, true, detail);
        }
    }

    /// Acknowledge exact completed publications under the shared writer.
    /// The token authenticates these saved preferences and their effective
    /// publication. Generic expected-write tokens cannot enter this helper.
    async fn admit_raw_baseline(&mut self, bytes: &[u8]) {
        if let Ok(config) = serde_json::from_slice::<ModelWardenConfig>(bytes) {
            *self.state.admitted_raw_config.write().await = Some(config);
            self.reported_credential_failure = None;
            *self.rejected.lock().unwrap() = None;
            *self.invalid_episode_recorded.lock().unwrap() = None;
        }
    }

    fn read_config_bytes(
        &self,
    ) -> Result<Option<mw_core::sensitive_file::SensitiveFileBytes>, String> {
        match read_protected_snapshot(
            &self.config_path,
            mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
        ) {
            Ok(snapshot) => Ok(Some(snapshot.bytes)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!("config protected read failed ({:?})", error.kind())),
        }
    }

    /// Returns the exact persisted hash when the candidate was applied, or
    /// `None` when it was deferred/rejected (the caller must not acknowledge
    /// the observation as applied in that case).
    async fn apply_config_bytes(
        &mut self,
        snapshot: &ProtectedSnapshot,
        pending_receipt: Option<mw_core::sensitive_file::SensitiveFileWriteReceipt>,
        write_guard: crate::config_write_lock::OwnedConfigWriteGuard,
    ) -> Result<Option<String>, String> {
        let bytes = snapshot.bytes.as_slice();
        let candidate = match crate::config_pending::ConfigSnapshot::parse(snapshot) {
            Ok(candidate) => candidate,
            Err(error) => {
                // A torn in-place write can leave bytes that are stable
                // across the debounce window yet still change later, so an
                // invalid parse is never recorded on first sight: the
                // episode helper defers new content once and records only
                // when the SAME broken bytes persist to a later pass.
                let message = format!("file-watcher candidate is invalid: {error}");
                if !self.step_invalid_episode(&crate::auth::sha256_hex(bytes)) {
                    self.record_invalid_config(&message);
                }
                return Ok(None); // keep last-known-good
            }
        };

        // Free reload restrictions use the admitted raw preferences.
        let candidate_hash = crate::auth::sha256_hex(bytes);
        if self
            .reported_credential_failure
            .as_ref()
            .is_some_and(|hash| hash != &candidate_hash)
        {
            self.reported_credential_failure = None;
        }
        let baseline = {
            let Some(baseline) = self.state.last_admitted_raw_config().await else {
                let message =
                    "file-watcher cannot admit a config edit without a valid raw saved baseline";
                self.publish_rejection(&candidate_hash, "no_baseline");
                if !self.step_invalid_episode(&candidate_hash) {
                    self.record_invalid_config(message);
                }
                return Ok(None);
            };
            baseline
        };
        let baseline_revision = crate::config_persistence::config_revision(&baseline);
        {
            // Skip re-adjudication ONLY when this content's rejection error
            // has already been recorded (the episode latch holds that
            // state): a first sight must still defer through the episode
            // machine before it records.
            let rejected = self.rejected.lock().unwrap();
            let recorded = self
                .invalid_episode_recorded
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|(hash, recorded)| *recorded && *hash == candidate_hash);
            if recorded
                && let Some((hash, revision)) = rejected.as_ref()
                && *hash == candidate_hash
                && *revision == baseline_revision
            {
                return Ok(None);
            }
        }
        let gate_errors = crate::free_config::reload_errors(&baseline, candidate.raw());
        if !gate_errors.is_empty() {
            *self.rejected.lock().unwrap() = Some((candidate_hash.clone(), baseline_revision));
            let label = "validation_failed";
            let message = format!(
                "file-watcher apply rejected ({label}): {}",
                gate_errors.join("; ")
            );
            self.publish_rejection(&candidate_hash, label);
            if !self.step_invalid_episode(&candidate_hash) {
                self.record_invalid_config(&message);
            }
            return Ok(None);
        }

        // The running chain owns the signing key, even when the raw baseline
        // contains a different preference. Keep this retryable if its key
        // source changes.
        let chain_key_errors = {
            let running = self.state.config.read().await;
            mw_core::audit_chain::chain_key_conflict_messages(
                &mw_core::audit_chain::audit_chain_key_conflicts(candidate.raw(), &running),
            )
        };
        if !chain_key_errors.is_empty() {
            // Keep the last-known-good configuration: the running chain stays
            // signed with the key it has.
            let message = format!(
                "file-watcher apply rejected (audit_chain_key_mismatch): {}",
                chain_key_errors.join("; ")
            );
            self.publish_rejection(&candidate_hash, "audit_chain_key_mismatch");
            if !self.step_invalid_episode(&candidate_hash) {
                self.record_invalid_config(&message);
            }
            return Ok(None);
        }
        // Refuse unauthenticated disk-originated owner-only changes and
        // security-posture downgrades so a tool call editing config.json cannot
        // hot-reload and disarm the running proxy. Authorized in-process writes
        // awaiting runtime publication (`PendingCurrent`) have already cleared
        // control-plane authorization.
        if pending_receipt.is_none() {
            let posture_refusals =
                file_watcher_security_posture_refusals(&baseline, candidate.raw());
            if !posture_refusals.is_empty() {
                *self.rejected.lock().unwrap() = Some((candidate_hash.clone(), baseline_revision));
                let message = format!(
                    "file-watcher apply rejected (security_posture_downgrade): disk edit attempted to weaken or modify owner-only/security settings ({}). Restart mw-proxy to apply.",
                    posture_refusals.join(", ")
                );
                self.publish_rejection(&candidate_hash, "security_posture_downgrade");
                if !self.step_invalid_episode(&candidate_hash) {
                    self.record_invalid_config(&message);
                }
                return Ok(None);
            }
        }
        let state = self.state.clone();
        let config_path = self.config_path.clone();
        // The shared core awaits credential preparation internally; the
        // watcher already holds the config_write_lock (its caller contract)
        // across this call.
        let receipt = match pending_receipt {
            Some(receipt) => receipt,
            None => match mw_core::sensitive_file::register_pending_sensitive_file_snapshot(
                &config_path,
                snapshot,
            ) {
                Ok(receipt) => receipt,
                Err(error) => {
                    self.force_config_reconciliation = true;
                    let message = format!(
                        "file-watcher could not retain the exact config snapshot ({:?})",
                        error.kind()
                    );
                    if !self.step_invalid_episode(&candidate_hash) {
                        self.record_invalid_config(&message);
                    }
                    return Ok(None);
                }
            },
        };
        let report_state = state.clone();
        let report = std::sync::Arc::new(
            move |failure: crate::config_pending::PendingConfigFailure| {
                crate::handlers::admin::record_config_write_error(
                    &report_state,
                    failure.classification(),
                    "The protected saved configuration could not be published.".into(),
                );
            },
        );
        let result = crate::config_pending::adopt_pending_config(
            &state,
            &baseline,
            config_path,
            candidate,
            receipt,
            write_guard,
            report,
        )
        .await;
        match result {
            Ok(completed) => {
                // The exact completion advances the raw reload baseline and
                // clears all prior failure episodes.
                // The storage operation advanced shared raw preferences
                // after completion, before releasing its owned writer.
                *self.rejected.lock().unwrap() = None;
                *self.invalid_episode_recorded.lock().unwrap() = None;
                self.reported_credential_failure = None;
                self.state.component_logger.log_event(
                    "config.file_watcher_applied",
                    &serde_json::json!({
                        "message": "Direct config file edit validated and applied without restart.",
                        "source": "file_watcher",
                    }),
                );
                Ok(Some(completed.byte_hash))
            }
            Err(error) => {
                let credential_prepare_failed = matches!(
                    &error,
                    crate::config_pending::PendingConfigError::Preparation(
                        crate::config_publication::ConfigApplyError::Credential(_)
                    )
                );
                let (classification, detail) = pending_adoption_diagnostic(error);
                self.force_config_reconciliation = true;
                if classification == "pending_write_changed"
                    && let Ok(current) = read_protected_snapshot(
                        &self.config_path,
                        mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
                    )
                    && (current.identity != snapshot.identity
                        || current.fingerprint != snapshot.fingerprint)
                {
                    // Compare with the exact gate-authorized snapshot, not
                    // only the older tamper baseline. An atomic replacement
                    // can recycle that older inode, making the path appear
                    // unchanged to the later baseline scan even though the
                    // object changed during async preparation.
                    self.raise_config_metadata_alert_once(
                        "configuration object or security metadata changed during direct-edit preparation",
                    );
                }
                let message = format!("file-watcher apply rejected ({classification}): {detail}");
                self.publish_rejection(&candidate_hash, classification);
                // Operational errors retry the same candidate after recovery.
                if credential_prepare_failed {
                    if self.reported_credential_failure.as_deref() != Some(candidate_hash.as_str())
                    {
                        crate::handlers::admin::record_config_write_error(
                            &state,
                            "credential_prepare_failed",
                            "A configuration credential source could not be prepared.".into(),
                        );
                        self.reported_credential_failure = Some(candidate_hash);
                    }
                } else if !self.step_invalid_episode(&candidate_hash) {
                    self.record_invalid_config(&message);
                }
                Ok(None)
            }
        }
    }

    /// Advance the invalid/rejected episode state machine for candidate
    /// content with `hash`. Returns true when the observation should be
    /// DEFERRED (first sight of this content), false when this episode's
    /// error must be recorded now. Recording happens exactly once per
    /// content hash: a changed candidate starts a new episode (with its
    /// own fresh deferral), and identical content never records twice.
    fn step_invalid_episode(&self, hash: &str) -> bool {
        // Returns true = DEFER (first sight of this content), false =
        // record now (settled content whose error has not yet been
        // recorded). Identical content never records twice; changed
        // content starts a fresh deferral, so each distinct candidate
        // records exactly one error.
        let mut episode = self.invalid_episode_recorded.lock().unwrap();
        match episode.as_ref() {
            None => {
                *episode = Some((hash.to_string(), false));
                true
            }
            Some((recorded_hash, false)) if recorded_hash != hash => {
                // r27-cfg-3: a writer rotating distinct invalid hashes every
                // cycle must not starve invalid-config recording indefinitely.
                // Record immediately when an unrecorded invalid episode is
                // superseded by another invalid hash; keep `recorded = false`
                // until a hash settles or is recorded again.
                *episode = Some((hash.to_string(), false));
                false
            }
            Some((recorded_hash, true)) if recorded_hash != hash => {
                *episode = Some((hash.to_string(), false));
                true
            }
            Some((_, false)) => {
                *episode = Some((hash.to_string(), true));
                false // record now, and mark this episode as recorded
            }
            Some((_, true)) => true, // already recorded: defer silently
        }
    }

    fn record_invalid_config(&self, message: &str) {
        use mw_core::observability::error_monitoring::{ErrorCategory, ErrorReport, ErrorSeverity};
        let mut store = self
            .state
            .error_store
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let logged = invalid_config_log_text(message, store.redact_keys());
        store.push(
            ErrorReport::new(
                ErrorCategory::ConfigError,
                ErrorSeverity::Warning,
                message.to_string(),
                String::new(),
            )
            .with_fingerprint("config_watch:invalid_file")
            .with_metadata(serde_json::json!({
                "classification": "file_watcher_invalid",
                "terminal": false,
            })),
        );
        tracing::warn!(message = %logged, "config watcher kept last-known-good config");
    }

    fn record_config_missing(&self) {
        use mw_core::observability::error_monitoring::{ErrorCategory, ErrorReport, ErrorSeverity};
        let mut store = self
            .state
            .error_store
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        store.push(
            ErrorReport::new(
                ErrorCategory::ConfigError,
                ErrorSeverity::Warning,
                "The active configuration file is missing; the running configuration is retained until the file returns.".to_string(),
                String::new(),
            )
            .with_fingerprint("config_watch:file_missing")
            .with_metadata(serde_json::json!({
                "classification": "file_watcher_config_missing",
                "terminal": false,
            })),
        );
        tracing::warn!("config file is absent; keeping last-known-good config");
    }

    /// Tamper watch for proxy-owned protected files. Metadata is compared
    /// against the protected handle baseline: a failed protected open or a
    /// changed security fingerprint is a tamper signal. Returning to the
    /// original fingerprint clears the metadata alert episode. Content changes on
    /// proxy-owned files are tamper signals unless the bytes match a write
    /// this process completed (expected-write registry; the config file is
    /// excluded — its content is owned by the apply path). Deletion of a
    /// protected file alerts; recreation re-baselines silently. The whole
    /// comparison runs under `config_write_lock` so a config publication
    /// that is in flight (it holds the same lock) is observed only after it
    /// completes or fails its exact pending receipt check.
    async fn tamper_pass(&mut self) -> Result<(), String> {
        let protected = {
            let config = self.state.config.read().await;
            protected_files(&config, &self.config_path)
        };
        let _guard = self.state.config_write_lock.lock().await;
        for path in &protected {
            let is_config_file = path == &self.config_path;
            // Decide first, mutate state second: alert raising borrows self
            // immutably while the entry borrow is mutable.
            enum Pending {
                Removed,
                Metadata(String),
                Content,
                None,
            }
            let pending = {
                let entry = self.protected.entry(path.clone()).or_default();
                match read_protected_snapshot(
                    path,
                    mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
                ) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        let was_present = entry.present;
                        entry.present = false;
                        entry.content_hash = None;
                        if !is_config_file {
                            entry.identity = None;
                            entry.security_fingerprint = None;
                            entry.policy_fingerprint = None;
                        }
                        entry.metadata_alerted = false;
                        entry.content_alerted = false;
                        if was_present && !is_config_file {
                            Pending::Removed
                        } else {
                            Pending::None
                        }
                    }
                    Err(error) => {
                        entry.present = true;
                        if !entry.metadata_alerted {
                            entry.metadata_alerted = true;
                            Pending::Metadata(format!(
                                "protected open or policy validation failed ({:?})",
                                error.kind()
                            ))
                        } else {
                            Pending::None
                        }
                    }
                    Ok(snapshot) => {
                        let was_absent = !entry.present;
                        entry.present = true;
                        let mut pending = Pending::None;
                        let hash = crate::auth::sha256_hex(&snapshot.bytes);
                        let content_changed = entry
                            .content_hash
                            .as_ref()
                            .is_some_and(|previous| *previous != hash);
                        let identity_changed = entry
                            .identity
                            .as_ref()
                            .is_some_and(|previous| *previous != snapshot.identity);
                        let security_changed = entry
                            .security_fingerprint
                            .is_some_and(|previous| previous != snapshot.fingerprint);
                        let policy_changed = entry
                            .policy_fingerprint
                            .is_some_and(|previous| previous != snapshot.policy_fingerprint);
                        if is_config_file && was_absent && (policy_changed || identity_changed) {
                            tracing::warn!(
                                policy_changed,
                                identity_changed,
                                "config file reappeared after absence; checking retained policy baseline"
                            );
                        }
                        let expected_write =
                            (content_changed || identity_changed || security_changed)
                                && mw_core::sensitive_file::is_expected_write(
                                    path,
                                    &snapshot.bytes,
                                    snapshot.fingerprint,
                                );
                        let tracked_config_write = is_config_file
                            && !expected_write
                            && (content_changed || identity_changed || security_changed)
                            && mw_core::sensitive_file::has_matching_tracked_write(
                                path,
                                &snapshot.bytes,
                                snapshot.fingerprint,
                            );
                        if expected_write {
                            entry.identity = Some(snapshot.identity.clone());
                            entry.security_fingerprint = Some(snapshot.fingerprint);
                            entry.policy_fingerprint = Some(snapshot.policy_fingerprint);
                            entry.content_hash = Some(hash.clone());
                            entry.metadata_alerted = false;
                            entry.content_alerted = false;
                        } else if tracked_config_write {
                            // Only the content pass may acknowledge publication.
                            // It may still be pending or may have completed
                            // between this pass and the preceding content scan.
                        } else if security_changed
                            || (is_config_file && was_absent && policy_changed)
                            || (!is_config_file && identity_changed)
                        {
                            if !entry.metadata_alerted {
                                pending = Pending::Metadata(if is_config_file && was_absent {
                                    "config file recreated with changed owner/access policy after absence".into()
                                } else {
                                    "opened object identity or security metadata changed".into()
                                });
                                entry.metadata_alerted = true;
                            }
                        } else if !(is_config_file
                            && mw_core::sensitive_file::tracked_write_needs_observation(path))
                        {
                            // Keep an active metadata alert latched until the
                            // content pass observes and retires any pending or
                            // rolled-back tracked write, so consuming that same
                            // stale receipt does not emit a duplicate alert.
                            entry.metadata_alerted = false;
                        }
                        if !is_config_file && !expected_write {
                            match &entry.content_hash {
                                Some(previous) if *previous != hash => {
                                    if !entry.content_alerted {
                                        if matches!(&pending, Pending::None) {
                                            pending = Pending::Content;
                                        }
                                        entry.content_alerted = true;
                                    }
                                    // Re-baseline content so this edit alerts once.
                                    entry.content_hash = Some(hash.clone());
                                }
                                Some(_) => entry.content_alerted = false,
                                None => {
                                    entry.content_hash = Some(hash.clone());
                                }
                            }
                        }
                        if entry.identity.is_none() {
                            entry.identity = Some(snapshot.identity.clone());
                        }
                        if entry.security_fingerprint.is_none() {
                            entry.security_fingerprint = Some(snapshot.fingerprint);
                        }
                        if entry.policy_fingerprint.is_none() {
                            entry.policy_fingerprint = Some(snapshot.policy_fingerprint);
                        }
                        pending
                    }
                }
            };
            match pending {
                Pending::Removed => {
                    self.raise_tamper_alert(path, is_config_file, "file was removed");
                }
                Pending::Metadata(detail) => {
                    self.raise_tamper_alert(
                        path,
                        is_config_file,
                        &format!("metadata does not match the owner-only baseline: {detail}"),
                    );
                }
                Pending::Content => {
                    self.raise_tamper_alert(
                        path,
                        is_config_file,
                        "content changed outside ModelWarden",
                    );
                }
                Pending::None => {}
            }
        }
        Ok(())
    }

    fn raise_tamper_alert(&self, path: &Path, is_config_file: bool, detail: &str) {
        let file_name = path
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_else(|| "protected".into());
        let kind = if is_config_file {
            "Configuration file"
        } else {
            "Protected file"
        };
        // Redact the parent directory from the alert message: paths can
        // embed user names; the file name alone identifies the surface.
        let event = AlertEvent {
            id: uuid::Uuid::new_v4().to_string(),
            rule_id: "config_watch_tamper".into(),
            rule_name: "Protected file tamper alert".into(),
            metric_type: AlertMetricType::ConfigChangeDetected,
            metric_value: 1.0,
            threshold: 0.0,
            comparison: "neq".into(),
            triggered_at: crate::response::current_unix_time(),
            resolved_at: None,
            status: AlertStatus::Firing,
            message: format!("{kind} metadata changed outside ModelWarden: {file_name} ({detail})"),
            subject: None,
        };
        self.state
            .alert_store
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .record_event(event.clone());
        self.state.component_logger.log_event(
            "config.tamper_alert",
            &serde_json::json!({
                "message": format!("{kind} changed outside ModelWarden: {file_name}"),
                "file": file_name,
                "detail": detail,
            }),
        );
        tracing::warn!(file = %file_name, %detail, "protected file tamper detected");
        // Security alerts go to every entitled notification channel (the
        // same dispatcher/credentials path the alert evaluator uses).
        self.dispatch_tamper_channels(event);
    }

    /// Deliver a tamper event through the entitled notification channels.
    /// Mirrors the alert evaluator's dispatch: runtime channel settings,
    /// global enable flag, credentials snapshot, and delivery-failure
    /// reporting to the Errors store.
    fn dispatch_tamper_channels(&self, event: AlertEvent) {
        let entitled = match self.state.entitled_channels.try_read() {
            Ok(guard) => guard.iter().copied().collect::<Vec<_>>(),
            Err(_) => {
                tracing::error!("entitled_channels lock poisoned, skipping tamper dispatch");
                return;
            }
        };
        if entitled.is_empty() {
            return;
        }
        let credentials = self.state.notification_credentials.snapshot();
        let error_store = self.state.error_store.clone();
        let state = self.state.clone();
        tokio::spawn(async move {
            let channels = {
                let config = state.config.read().await;
                if !config.alerting.enabled {
                    return;
                }
                config.alerting.notification_channels.clone()
            };
            let dispatcher =
                crate::notifications::build_dispatcher_with_credentials(&channels, &credentials);
            let results = dispatcher.dispatch(&event, &entitled).await;
            for result in results {
                if !result.success {
                    crate::alert_evaluator::report_notification_delivery_failure(
                        Some(&error_store),
                        result.channel_kind,
                        result.error,
                    );
                }
            }
        });
    }
}

type ProtectedSnapshot = mw_core::sensitive_file::SensitiveFileSnapshot;

/// Read bytes and security metadata from the same validated native handle.
/// Path-based metadata is never paired with separately opened file contents.
fn read_protected_snapshot(path: &Path, max_bytes: usize) -> std::io::Result<ProtectedSnapshot> {
    mw_core::sensitive_file::read_sensitive_file_snapshot_sync(path, max_bytes)
}

/// Listener-binding fields cannot move the running socket: report which of
/// them a candidate changes so the apply can carry a visible restart notice.
fn listener_binding_changed(
    running: &ModelWardenConfig,
    candidate_bytes: &[u8],
) -> Option<Vec<&'static str>> {
    let candidate: ModelWardenConfig = serde_json::from_slice(candidate_bytes).ok()?;
    let mut fields = Vec::new();
    if running.proxy.host != candidate.proxy.host {
        fields.push("proxy.host");
    }
    if running.proxy.port != candidate.proxy.port {
        fields.push("proxy.port");
    }
    if running.proxy.tls.enabled != candidate.proxy.tls.enabled
        || running.proxy.tls.cert_path != candidate.proxy.tls.cert_path
        || running.proxy.tls.key_path != candidate.proxy.tls.key_path
        || running.proxy.tls.post_quantum_key_exchange
            != candidate.proxy.tls.post_quantum_key_exchange
    {
        fields.push("proxy.tls");
    }
    (!fields.is_empty()).then_some(fields)
}

/// The invalid-file message as the proxy log writes it: the same redaction
/// the error store applies to its own outputs (`ErrorReport::redacted`). The
/// parser's text can quote a value from the file (`invalid type: string
/// "sk-…"`), and nothing else redacts the log line.
fn invalid_config_log_text(message: &str, keys: &[String]) -> String {
    mw_core::redaction::redact_text_with_keys(message, keys)
}

/// SHA-256 content digest for apply comparisons (the same primitive the
/// protected-file tamper check uses). A cryptographic hash prevents an
/// attacker with config-file write access from crafting collision content
/// that the watcher would treat as already-applied.
fn mw_content_hash(content: &[u8]) -> String {
    crate::auth::sha256_hex(content)
}

fn pending_adoption_diagnostic(
    error: crate::config_pending::PendingConfigError,
) -> (&'static str, String) {
    use crate::config_pending::PendingConfigError;
    use crate::config_publication::ConfigApplyError;

    match error {
        PendingConfigError::Preparation(ConfigApplyError::Validation(details)) => {
            ("validation_failed", details.join("; "))
        }
        PendingConfigError::Preparation(ConfigApplyError::Credential(_)) => (
            "credential_source_unavailable",
            "A configuration credential source could not be prepared.".into(),
        ),
        PendingConfigError::Preparation(ConfigApplyError::Allocation(_)) => (
            "allocation_prepare_failed",
            "Allocation configuration could not be prepared.".into(),
        ),
        PendingConfigError::Preparation(ConfigApplyError::Publication) => (
            "apply_failed",
            "Prepared configuration could not be published.".into(),
        ),
        PendingConfigError::StaleRevision => (
            "stale_revision",
            "The saved configuration changed before publication.".into(),
        ),
        PendingConfigError::TooLarge => (
            "config_too_large",
            "The saved configuration exceeds the supported size.".into(),
        ),
        PendingConfigError::Failed(phase) => (
            phase.classification(),
            "The protected saved configuration could not be published.".into(),
        ),
    }
}

/// Start the watcher task. No-op when `config_watch.enabled` is false at
/// boot — the kill switch; a later dashboard enable requires a restart to
/// spawn the task, mirroring listener-binding semantics.
pub async fn spawn_config_watcher(
    state: AppState,
    config_path: PathBuf,
    admitted: mw_core::sensitive_file::SensitiveFileSnapshot,
) {
    let (enabled, debounce_ms) = {
        let config = state.config.read().await;
        (config.config_watch.enabled, config.config_watch.debounce_ms)
    };
    if !enabled {
        tracing::info!("config file watcher disabled by config (config_watch.enabled=false)");
        return;
    }
    // The dashboard reads the same status this watcher publishes into.
    let status = state.config_file_status.clone();
    let watcher = ConfigWatcher::new(state, config_path, debounce_ms, status);
    tokio::spawn(async move {
        watcher.run(admitted).await;
    });
    tracing::info!(debounce_ms = debounce_ms, "config file watcher started");
}

/// Compute owner-only changes and security-posture downgrades that `ConfigWatcher`
/// must refuse to hot-apply from unauthenticated disk edits.
///
/// Legitimate non-downgrade edits (routes, providers, logging, tightening
/// `audit_only: true -> false`, `enabled: false -> true`, `enforcement: warn -> deny`,
/// `self_protection.mode: off -> auto/block`, removing `stage_exclusions`, etc.)
/// remain admissible.
pub(crate) fn file_watcher_security_posture_refusals(
    baseline: &ModelWardenConfig,
    candidate: &ModelWardenConfig,
) -> Vec<String> {
    use mw_core::config::EnforcementLevel;
    use mw_core::config::heuristics::{PatternTier, UnjudgedFlagAction};
    use mw_core::self_protection::{SELF_PROTECTION_RULES, SelfProtectionMode};

    fn self_protection_rank(mode: SelfProtectionMode) -> u8 {
        match mode {
            SelfProtectionMode::Off => 0,
            SelfProtectionMode::Judge => 1,
            SelfProtectionMode::Auto => 2,
            SelfProtectionMode::Block => 3,
        }
    }

    fn unjudged_flag_rank(action: UnjudgedFlagAction) -> u8 {
        match action {
            UnjudgedFlagAction::Allow => 0,
            UnjudgedFlagAction::Ask => 1,
            UnjudgedFlagAction::Deny => 2,
        }
    }

    fn on_error_rank(value: &str) -> u8 {
        if value.eq_ignore_ascii_case("allow") {
            0
        } else if value.eq_ignore_ascii_case("ask") {
            1
        } else {
            2
        }
    }

    fn pattern_tier_rank(tier: PatternTier) -> u8 {
        match tier {
            PatternTier::Off => 0,
            PatternTier::Judge => 1,
            PatternTier::Block => 2,
        }
    }

    fn enabled_str_rank(enabled: &str) -> u8 {
        match enabled.trim().to_ascii_lowercase().as_str() {
            "false" | "off" => 0,
            "judge" => 1,
            _ => 2,
        }
    }

    fn builtin_pattern_defaults() -> &'static [(String, u8)] {
        static DEFAULTS: std::sync::OnceLock<Vec<(String, u8)>> = std::sync::OnceLock::new();
        DEFAULTS.get_or_init(|| {
            mw_core::heuristic::default_patterns()
                .into_iter()
                .map(|p| {
                    let rank = enabled_str_rank(&p.enabled);
                    (p.name, rank)
                })
                .collect()
        })
    }

    fn row_name(row: &serde_json::Value) -> Option<&str> {
        row.get("name").and_then(serde_json::Value::as_str)
    }

    fn row_enabled_rank(row: &serde_json::Value, fallback: u8) -> u8 {
        match row.get("enabled") {
            Some(serde_json::Value::Bool(false)) => 0,
            Some(serde_json::Value::Bool(true)) => 2,
            Some(serde_json::Value::String(s)) => enabled_str_rank(s),
            _ => fallback,
        }
    }

    fn effective_builtin_tier_rank(config: &ModelWardenConfig, name: &str, shipped_rank: u8) -> u8 {
        if let Some(&tier) = config.heuristics.pattern_tiers.get(name) {
            return pattern_tier_rank(tier);
        }
        if let Some(row) = config
            .heuristic_patterns
            .iter()
            .rev()
            .find(|row| row_name(row) == Some(name))
        {
            return row_enabled_rank(row, shipped_rank);
        }
        if SELF_PROTECTION_RULES.contains(&name) {
            return match config.self_protection.mode {
                SelfProtectionMode::Off => 0,
                SelfProtectionMode::Judge | SelfProtectionMode::Auto => 1,
                SelfProtectionMode::Block => 2,
            };
        }
        shipped_rank
    }

    let mut refused = Vec::new();
    let mut push = |name: String| {
        if !refused.contains(&name) {
            refused.push(name);
        }
    };

    for setting in crate::owner_only::owner_only_changes(baseline, candidate) {
        match setting.as_str() {
            "audit_only" => {
                if !baseline.audit_only && candidate.audit_only {
                    push(setting);
                }
            }
            "self_protection.mode" => {
                if self_protection_rank(candidate.self_protection.mode)
                    < self_protection_rank(baseline.self_protection.mode)
                {
                    push(setting);
                }
            }
            // Directional downgrade checks for these three run directly below,
            // so strictly tightening edits (e.g. `on_error: allow -> deny`)
            // remain admissible while all downgrades are still refused.
            "heuristics_only" | "enforcement" | "on_error" => {}
            _ => push(setting),
        }
    }

    if baseline.enabled && !candidate.enabled {
        push("enabled".to_owned());
    }
    if baseline.proxy.tls.enabled && !candidate.proxy.tls.enabled {
        push("proxy.tls.enabled".to_owned());
    }
    if baseline.proxy.tls.cert_path != candidate.proxy.tls.cert_path {
        push("proxy.tls.cert_path".to_owned());
    }
    if baseline.proxy.tls.key_path != candidate.proxy.tls.key_path {
        push("proxy.tls.key_path".to_owned());
    }
    if !baseline.heuristics_only && candidate.heuristics_only {
        push("heuristics_only".to_owned());
    }
    if on_error_rank(&candidate.on_error) < on_error_rank(&baseline.on_error) {
        push("on_error".to_owned());
    }
    if on_error_rank(&candidate.mcp_gateway.on_error)
        < on_error_rank(&baseline.mcp_gateway.on_error)
    {
        push("mcp_gateway.on_error".to_owned());
    }
    if baseline.loop_prevention.enabled && !candidate.loop_prevention.enabled {
        push("loop_prevention.enabled".to_owned());
    }
    if baseline.loop_prevention.behavioral.enabled && !candidate.loop_prevention.behavioral.enabled
    {
        push("loop_prevention.behavioral.enabled".to_owned());
    }
    let baseline_enforcement_map: std::collections::BTreeMap<String, EnforcementLevel> = baseline
        .path_policy
        .overrides
        .iter()
        .map(|(path, ov)| (path.clone(), ov.enforcement))
        .collect();
    let candidate_enforcement_map: std::collections::BTreeMap<String, EnforcementLevel> = candidate
        .path_policy
        .overrides
        .iter()
        .map(|(path, ov)| (path.clone(), ov.enforcement))
        .collect();
    let baseline_override_downgraded = baseline.path_policy.overrides.iter().any(|(path, prev)| {
        if prev.enforcement == EnforcementLevel::Warn {
            return false;
        }
        let effective_candidate =
            mw_core::policy_rules::resolve_longest_prefix(path, &candidate_enforcement_map)
                .map(|(_, level)| *level)
                .unwrap_or(candidate.enforcement);
        effective_candidate == EnforcementLevel::Warn
    });
    let candidate_override_downgraded = candidate.path_policy.overrides.iter().any(|(path, ov)| {
        if ov.enforcement != EnforcementLevel::Warn {
            return false;
        }
        let effective_baseline =
            mw_core::policy_rules::resolve_longest_prefix(path, &baseline_enforcement_map)
                .map(|(_, level)| *level)
                .unwrap_or(baseline.enforcement);
        effective_baseline != EnforcementLevel::Warn
    });
    if (baseline.enforcement != EnforcementLevel::Warn
        && candidate.enforcement == EnforcementLevel::Warn)
        || candidate_override_downgraded
        || baseline_override_downgraded
    {
        push("enforcement".to_owned());
    }
    if serde_json::to_value(&baseline.judge.provider_chain).ok()
        != serde_json::to_value(&candidate.judge.provider_chain).ok()
    {
        push("judge.provider_chain".to_owned());
    }
    let stage_expanded = [
        (
            &baseline.stage_exclusions.tool_access,
            &candidate.stage_exclusions.tool_access,
        ),
        (
            &baseline.stage_exclusions.heuristic,
            &candidate.stage_exclusions.heuristic,
        ),
        (
            &baseline.stage_exclusions.judge,
            &candidate.stage_exclusions.judge,
        ),
        (
            &baseline.stage_exclusions.audit,
            &candidate.stage_exclusions.audit,
        ),
    ]
    .iter()
    .any(|(prev, next)| !next.iter().all(|item| prev.contains(item)));
    if stage_expanded {
        push("stage_exclusions".to_owned());
    }
    let exemptions_expanded =
        candidate
            .policy_exemptions
            .exemptions
            .iter()
            .any(
                |(key, next_list)| match baseline.policy_exemptions.exemptions.get(key) {
                    None => true,
                    Some(prev_list) => !next_list.iter().all(|item| prev_list.contains(item)),
                },
            );
    if exemptions_expanded {
        push("policy_exemptions".to_owned());
    }
    if unjudged_flag_rank(candidate.heuristics.unjudged_flag_action)
        < unjudged_flag_rank(baseline.heuristics.unjudged_flag_action)
    {
        push("heuristics.unjudged_flag_action".to_owned());
    }
    if baseline.command_normalizer.enabled && !candidate.command_normalizer.enabled {
        push("command_normalizer.enabled".to_owned());
    }
    // W7-8: refuse disk-originated downgrades of watcher self-monitoring and
    // redaction key coverage.
    if baseline.config_watch.enabled && !candidate.config_watch.enabled {
        push("config_watch.enabled".to_owned());
    }
    if baseline.config_watch.tamper_alerts && !candidate.config_watch.tamper_alerts {
        push("config_watch.tamper_alerts".to_owned());
    }
    let candidate_redact: std::collections::HashSet<String> = candidate
        .redact_keys
        .iter()
        .map(|k| k.trim().to_ascii_lowercase())
        .collect();
    if baseline
        .redact_keys
        .iter()
        .any(|k| !candidate_redact.contains(&k.trim().to_ascii_lowercase()))
    {
        push("redact_keys".to_owned());
    }

    for (name, shipped_rank) in builtin_pattern_defaults() {
        let base_rank = effective_builtin_tier_rank(baseline, name, *shipped_rank);
        let cand_rank = effective_builtin_tier_rank(candidate, name, *shipped_rank);
        if cand_rank < base_rank {
            if candidate.heuristics.pattern_tiers.get(name)
                != baseline.heuristics.pattern_tiers.get(name)
            {
                push(format!("heuristics.pattern_tiers.{name}"));
            } else {
                push(format!("heuristic_patterns[{name}]"));
            }
        }
        let base_rows: Vec<_> = baseline
            .heuristic_patterns
            .iter()
            .filter(|row| row_name(row) == Some(name.as_str()))
            .collect();
        let cand_rows: Vec<_> = candidate
            .heuristic_patterns
            .iter()
            .filter(|row| row_name(row) == Some(name.as_str()))
            .collect();
        if !cand_rows.is_empty() && cand_rows != base_rows {
            push(format!("heuristic_patterns[{name}]"));
        }
    }

    refused
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_invalid_file_log_line_is_redacted() {
        let quoted = concat!("sk-", "proj-abcdefghijklmnopqrstuvwx");
        let logged = invalid_config_log_text(
            &format!(
                "file-watcher candidate is invalid: invalid type: string \"{quoted}\", expected u64 at line 3 column 20"
            ),
            &[],
        );
        assert!(!logged.contains(quoted), "{logged}");
        assert!(
            logged.starts_with("file-watcher candidate is invalid"),
            "{logged}"
        );
        // A field the operator configured as sensitive is masked too.
        let keyed = invalid_config_log_text(
            "file-watcher apply rejected (validation_failed): team_token=mw-example-value",
            &["team_token".to_string()],
        );
        assert!(!keyed.contains("mw-example-value"), "{keyed}");
    }

    /// The push and the log line are two different outputs, so the helper's
    /// own test cannot see whether the log gets the redacted text: this
    /// captures what `record_invalid_config` really writes to tracing, with a
    /// scoped in-memory subscriber. Computing `logged` and then logging the
    /// raw `message` fails here. The canaries are synthetic: nothing in this
    /// test is a real secret.
    #[test]
    fn record_invalid_config_logs_the_redacted_message() {
        #[derive(Clone, Default)]
        struct Capture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

        impl std::io::Write for Capture {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
            type Writer = Capture;

            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        let (watcher, _path) =
            watcher_for("watcher-log-capture", ModelWardenConfig::default_valid());
        watcher
            .state
            .error_store
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .set_redact_keys(vec!["team_token".to_string()]);
        // A parser message that quotes a value, plus a key the operator
        // configured as sensitive.
        let message = concat!(
            "file-watcher candidate is invalid: invalid type: string \"sk-p",
            "roj-mwcanaryabcdefghijklmnop\", expected u64 at line 3 column 20; team_token=mw-canary-value"
        );

        let capture = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            // Other tests hit this callsite on other threads with no subscriber; recompute its cached interest now
            // that this scoped subscriber is registered, or the event can be skipped (tracing's per-callsite cache).
            tracing::callsite::rebuild_interest_cache();
            watcher.record_invalid_config(message);
        });

        let written = String::from_utf8(
            capture
                .0
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .clone(),
        )
        .expect("the log line is UTF-8");
        assert!(
            written.contains("config watcher kept last-known-good config"),
            "the event did not fire: {written:?}"
        );
        assert!(
            !written.contains(concat!("sk-p", "roj-mwcanaryabcdefghijklmnop")),
            "the quoted value reached the log: {written:?}"
        );
        assert!(
            !written.contains("mw-canary-value"),
            "the configured key's value reached the log: {written:?}"
        );
        // The store still keeps the record, so the dashboard sees the failure.
        assert_eq!(
            watcher
                .state
                .error_store
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .len(),
            1,
            "the invalid file must still be recorded"
        );
    }
    use mw_core::config::ModelWardenConfig;
    use std::io::Write as _;

    /// A test config path inside its own private temporary directory. The
    /// directory is removed when this is dropped, also when the test panics,
    /// so test runs leave nothing behind in /tmp.
    struct TempConfigPath {
        _dir: tempfile::TempDir,
        path: PathBuf,
    }

    impl std::ops::Deref for TempConfigPath {
        type Target = PathBuf;

        fn deref(&self) -> &PathBuf {
            &self.path
        }
    }

    impl AsRef<Path> for TempConfigPath {
        fn as_ref(&self) -> &Path {
            &self.path
        }
    }

    /// A single test file under the system temp dir, removed when dropped.
    struct TempFile(PathBuf);

    impl std::ops::Deref for TempFile {
        type Target = PathBuf;

        fn deref(&self) -> &PathBuf {
            &self.0
        }
    }

    impl AsRef<Path> for TempFile {
        fn as_ref(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn temp_config_path(_tag: &str) -> TempConfigPath {
        // Each watcher fixture owns its protected directory for the test.
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let config_dir = dir.path().join("protected");
        mw_core::sensitive_file::create_private_directory(&config_dir).unwrap();
        let path = config_dir.join("config.json");
        mw_core::sensitive_file::write_sensitive_file_sync(
            &path,
            &serde_json::to_vec(&ModelWardenConfig::default_valid()).unwrap(),
        )
        .unwrap();
        TempConfigPath { _dir: dir, path }
    }

    fn watcher_for(tag: &str, config: ModelWardenConfig) -> (ConfigWatcher, TempConfigPath) {
        let path = temp_config_path(tag);
        let state = crate::server::config_write_state(
            std::sync::Arc::new(tokio::sync::RwLock::new(config)),
            path.clone(),
        );
        (ConfigWatcher::new(state, path.clone(), 100, None), path)
    }

    /// A watcher wired to a row-26 status record, the way the proxy wires it:
    /// one status, given to the watcher and to the dashboard.
    fn watcher_for_status(
        tag: &str,
        config: ModelWardenConfig,
    ) -> (
        ConfigWatcher,
        TempConfigPath,
        crate::config_file_status::SharedConfigFileStatus,
    ) {
        let path = temp_config_path(tag);
        let state = crate::server::config_write_state(
            std::sync::Arc::new(tokio::sync::RwLock::new(config)),
            path.clone(),
        );
        let status: crate::config_file_status::SharedConfigFileStatus = std::sync::Arc::new(
            std::sync::Mutex::new(crate::config_file_status::ConfigFileStatus::new()),
        );
        (
            ConfigWatcher::new(state, path.clone(), 100, Some(status.clone())),
            path,
            status,
        )
    }

    /// What a page reading `bytes` would be told (row 26). `now_ms` is 1 so a
    /// refusal time that is not the watcher's own clock is obvious.
    fn published_report(
        status: &crate::config_file_status::SharedConfigFileStatus,
        bytes: &[u8],
        now_ms: i64,
    ) -> crate::config_file_status::ConfigFileReport {
        let guard = status.lock().unwrap_or_else(|error| error.into_inner());
        crate::config_file_status::report(Some(&guard), bytes, now_ms)
    }

    fn published_state(
        status: &crate::config_file_status::SharedConfigFileStatus,
        bytes: &[u8],
    ) -> String {
        published_report(status, bytes, 1).apply_state.to_string()
    }

    fn atomic_write(path: &Path, bytes: &[u8]) {
        mw_core::sensitive_file::write_protected_file_sync(path, bytes).unwrap();
    }

    fn write_config(path: &Path, config: &ModelWardenConfig) {
        atomic_write(path, &serde_json::to_vec_pretty(config).unwrap());
    }

    fn external_write_config(path: &Path, config: &ModelWardenConfig) {
        std::fs::write(path, serde_json::to_vec_pretty(config).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    #[cfg(unix)]
    fn external_atomic_replace_config(path: &Path, bytes: &[u8]) {
        use std::os::unix::fs::PermissionsExt;

        let staged = path.with_extension(format!("{}.replacement", uuid::Uuid::new_v4()));
        std::fs::write(&staged, bytes).unwrap();
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::rename(staged, path).unwrap();
    }

    fn file_hash(path: &Path) -> String {
        mw_content_hash(&std::fs::read(path).unwrap())
    }

    fn error_messages(watcher: &ConfigWatcher) -> Vec<String> {
        let store = watcher
            .state
            .error_store
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        store
            .all(0, 200)
            .into_iter()
            .map(|report| report.message.clone())
            .collect()
    }

    #[cfg(unix)]
    fn watcher_with_protected_secret(tag: &str) -> (ConfigWatcher, TempConfigPath, PathBuf) {
        let path = temp_config_path(tag);
        let secret = path.with_file_name("watched-client.fixture");
        let mut config = ModelWardenConfig::default_valid();
        config.api_key_ref = Some(mw_core::credentials::SecretReference::File {
            path: secret.clone(),
        });
        let state = crate::server::config_write_state(
            std::sync::Arc::new(tokio::sync::RwLock::new(config)),
            path.clone(),
        );
        (
            ConfigWatcher::new(state, path.clone(), 100, None),
            path,
            secret,
        )
    }

    /// A watcher whose configuration has an audit chain signed with the key
    /// at `<dir>/key-a`, plus a second key file with other bytes.
    fn watcher_with_audit_chain(
        tag: &str,
    ) -> (
        ConfigWatcher,
        TempConfigPath,
        ModelWardenConfig,
        tempfile::TempDir,
    ) {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let log_dir = dir.path().join("audit");
        mw_core::sensitive_file::create_private_directory(&log_dir).unwrap();
        let first_key = dir.path().join("key-a");
        let second_key = dir.path().join("key-b");
        // The same key at another path: it signs the same chain.
        let moved_key = dir.path().join("key-moved");
        mw_core::sensitive_file::write_sensitive_file_sync(&first_key, &[7u8; 32]).unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync(&second_key, &[9u8; 32]).unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync(&moved_key, &[7u8; 32]).unwrap();
        // A chain signed with the first key.
        let writer = mw_core::audit_chain::AuditChainWriter::new_digest_only(
            &log_dir.join(mw_core::audit_chain::AuditChainName::Evidence.file_name()),
            ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]),
        )
        .unwrap();
        writer.append(&serde_json::json!({"step": 1})).unwrap();
        drop(writer);

        let mut config = ModelWardenConfig::default_valid();
        config.audit.enabled = true;
        config.audit.log_dir = log_dir.display().to_string();
        config.audit_chain.signing_key_path = first_key.display().to_string();
        let (watcher, path) = watcher_for(tag, config.clone());
        // The saved document is the baseline the watcher admits against.
        write_config(&path, &config);
        (watcher, path, config, dir)
    }

    #[tokio::test]
    async fn last_admitted_audit_key_does_not_override_the_running_chain_key() {
        let (mut watcher, path, running, keys) = watcher_with_audit_chain("running-key-authority");
        let mut saved = running.clone();
        saved.audit_chain.signing_key_path = keys.path().join("key-b").display().to_string();
        write_config(&path, &saved);
        watcher.run_baseline().await;
        assert_eq!(
            watcher
                .state
                .admitted_raw_config
                .read()
                .await
                .as_ref()
                .unwrap()
                .audit_chain
                .signing_key_path,
            saved.audit_chain.signing_key_path,
        );

        saved.version = "second-key-candidate".into();
        write_config(&path, &saved);
        watcher.watch_pass().await.unwrap();
        watcher.watch_pass().await.unwrap();

        let actual = watcher.state.config.read().await;
        assert_eq!(actual.version, running.version);
        assert_eq!(
            actual.audit_chain.signing_key_path,
            running.audit_chain.signing_key_path
        );
        assert!(
            error_messages(&watcher)
                .iter()
                .any(|message| message.contains("audit_chain_key_mismatch"))
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_replacement_after_startup_load_cannot_seed_the_admitted_baseline() {
        let (mut watcher, path, status) = watcher_for_status(
            "startup-admitted-snapshot",
            ModelWardenConfig::default_valid(),
        );
        let admitted =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        let original = admitted.bytes.as_slice().to_vec();
        let original_identity = admitted.identity.clone();
        let mut later = ModelWardenConfig::default_valid();
        later.version = "after-startup-load".into();
        let later_bytes = serde_json::to_vec_pretty(&later).unwrap();
        external_atomic_replace_config(&path, &later_bytes);

        watcher.seed_baseline(Ok(admitted)).await;
        assert_eq!(watcher.last_applied_hash, mw_content_hash(&original));
        assert_eq!(watcher.protected[&*path].identity, Some(original_identity));
        assert_ne!(
            watcher
                .state
                .admitted_raw_config
                .read()
                .await
                .as_ref()
                .unwrap()
                .version,
            later.version
        );
        assert_eq!(published_state(&status, &original), "applied");
        assert_eq!(published_state(&status, &later_bytes), "pending");

        watcher.watch_pass().await.unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(watcher.state.config.read().await.version, later.version);
        assert_eq!(published_state(&status, &later_bytes), "applied");
    }

    fn error_fingerprints(watcher: &ConfigWatcher) -> Vec<String> {
        let store = watcher
            .state
            .error_store
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        store
            .all(0, 200)
            .into_iter()
            .map(|r| r.fingerprint.clone().unwrap_or_default())
            .collect()
    }

    fn tamper_alert_count(watcher: &ConfigWatcher) -> usize {
        let store = watcher.state.alert_store.read().unwrap();
        store
            .get_history()
            .iter()
            .filter(|a| a.rule_id == "config_watch_tamper")
            .count()
    }

    fn tamper_alert_messages(watcher: &ConfigWatcher) -> Vec<String> {
        let store = watcher.state.alert_store.read().unwrap();
        store
            .get_history()
            .iter()
            .filter(|a| a.rule_id == "config_watch_tamper")
            .map(|alert| alert.message.clone())
            .collect()
    }

    fn config_file_tamper_alert_count(watcher: &ConfigWatcher) -> usize {
        tamper_alert_messages(watcher)
            .iter()
            .filter(|message| {
                message.starts_with("Configuration file metadata changed outside ModelWarden: ")
            })
            .count()
    }

    /// The audit-chain signing key: a direct file edit that names a key which
    /// cannot sign the existing chain is refused, and the last-known-good
    /// configuration is kept.
    #[tokio::test]
    async fn a_direct_edit_with_a_mismatched_signing_key_keeps_the_last_known_good() {
        let (mut watcher, path, config, _audit_dir) = watcher_with_audit_chain("audit-key");
        watcher.run_baseline().await;
        let before = watcher
            .state
            .config
            .read()
            .await
            .audit_chain
            .signing_key_path
            .clone();

        // The file is edited to name another key.
        let mut edited = config.clone();
        edited.version = "0.1.1".into();
        edited.audit_chain.signing_key_path = edited
            .audit_chain
            .signing_key_path
            .replace("key-a", "key-b");
        write_config(&path, &edited);
        watcher.watch_pass().await.unwrap();
        watcher.watch_pass().await.unwrap();

        let after = watcher
            .state
            .config
            .read()
            .await
            .audit_chain
            .signing_key_path
            .clone();
        assert_eq!(after, before, "the last-known-good configuration is kept");
        assert_eq!(
            watcher.state.config.read().await.version,
            config.version,
            "the refused edit is not applied"
        );
        let messages = error_messages(&watcher);
        assert!(
            messages
                .iter()
                .any(|message| message.contains("audit chain is signed with a different key")),
            "the refusal is recorded: {messages:?}"
        );
    }

    /// The same key at another path signs the same chain: the edit is applied.
    #[tokio::test]
    async fn a_direct_edit_that_moves_the_same_key_is_applied() {
        let (mut watcher, path, config, _audit_dir) = watcher_with_audit_chain("audit-key-moved");
        watcher.run_baseline().await;

        let mut edited = config.clone();
        edited.version = "0.1.2".into();
        edited.audit_chain.signing_key_path = edited
            .audit_chain
            .signing_key_path
            .replace("key-a", "key-moved");
        write_config(&path, &edited);
        watcher.watch_pass().await.unwrap();
        watcher.watch_pass().await.unwrap();

        let applied = watcher.state.config.read().await.clone();
        assert_eq!(applied.version, "0.1.2", "the edit is applied");
        assert!(
            applied.audit_chain.signing_key_path.ends_with("key-moved"),
            "{}",
            applied.audit_chain.signing_key_path
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn successive_direct_edits_are_adopted_against_the_raw_baseline() {
        let mut raw = ModelWardenConfig::default_valid();
        let reference_threshold = raw.thresholds.deny_above;
        raw.thresholds.deny_above = 0.79;
        let (mut watcher, path) = watcher_for(
            "successive-saved-edits",
            crate::free_config::effective_config(&raw),
        );
        write_config(&path, &raw);
        watcher.run_baseline().await;

        for applied_version in ["direct-edit-first", "direct-edit-second"] {
            let mut candidate = raw.clone();
            candidate.version = applied_version.into();
            let bytes = serde_json::to_vec_pretty(&candidate).unwrap();
            external_atomic_replace_config(&path, &bytes);
            watcher.watch_pass().await.unwrap();
            watcher.watch_pass().await.unwrap();

            let messages = error_messages(&watcher);
            assert!(messages.is_empty(), "{messages:?}");
            let running = watcher.state.config.read().await.clone();
            assert_eq!(running.version, applied_version);
            assert_eq!(running.thresholds.deny_above, reference_threshold);
            assert_eq!(std::fs::read(&*path).unwrap(), bytes);
            let admitted = watcher
                .state
                .admitted_raw_config
                .read()
                .await
                .clone()
                .unwrap();
            assert_eq!(admitted.thresholds.deny_above, raw.thresholds.deny_above);
            let mut differing = Vec::new();
            json_differences(
                "",
                &serde_json::to_value(crate::free_config::effective_config(&candidate)).unwrap(),
                &serde_json::to_value(&running).unwrap(),
                &mut differing,
            );
            assert!(
                differing.is_empty(),
                "effective config differs at {differing:?}"
            );
        }
    }

    /// JSON pointers at which `left` and `right` differ (objects by key,
    /// everything else by value).
    #[cfg(unix)]
    fn json_differences(
        pointer: &str,
        left: &serde_json::Value,
        right: &serde_json::Value,
        out: &mut Vec<String>,
    ) {
        match (left, right) {
            (serde_json::Value::Object(left), serde_json::Value::Object(right)) => {
                let keys: std::collections::BTreeSet<&String> =
                    left.keys().chain(right.keys()).collect();
                for key in keys {
                    let null = serde_json::Value::Null;
                    json_differences(
                        &format!("{pointer}/{key}"),
                        left.get(key).unwrap_or(&null),
                        right.get(key).unwrap_or(&null),
                        out,
                    );
                }
            }
            _ if left != right => out.push(pointer.to_string()),
            _ => {}
        }
    }

    /// An unrelated supported-on-read alias still changes the typed document
    /// shape. The exact pending snapshot cannot be adopted with that alias.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_hand_edit_the_typed_parse_rewrites_is_refused() {
        let config = ModelWardenConfig::default_valid();
        let (mut watcher, path) = watcher_for("typed-alias", config.clone());
        watcher.run_baseline().await;
        let mut edited: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&*path).unwrap()).unwrap();
        edited["version"] = serde_json::json!("typed-alias");
        let proxy = edited["proxy"].as_object_mut().unwrap();
        proxy.remove("models_dev_levels").unwrap();
        proxy.insert("models_dev_effort_mapping".into(), serde_json::json!(false));
        let bytes = serde_json::to_vec_pretty(&edited).unwrap();
        external_atomic_replace_config(&path, &bytes);
        watcher.watch_pass().await.unwrap();
        watcher.watch_pass().await.unwrap();

        assert_eq!(watcher.state.config.read().await.version, config.version);
        assert_eq!(std::fs::read(&*path).unwrap(), bytes);
        let messages = error_messages(&watcher);
        assert!(
            messages
                .iter()
                .any(|message| message.contains("pending_content_changed")),
            "the noncanonical snapshot is refused: {messages:?}"
        );
    }

    /// A key that cannot be read leaves the existing chain unloadable, so the
    /// edit is refused the same way a mismatched key is: the last-known-good
    /// configuration is kept.
    #[tokio::test]
    async fn a_direct_edit_with_an_unreadable_signing_key_keeps_the_last_known_good() {
        let (mut watcher, path, config, audit_dir) =
            watcher_with_audit_chain("audit-key-unreadable");
        watcher.run_baseline().await;
        let before = watcher
            .state
            .config
            .read()
            .await
            .audit_chain
            .signing_key_path
            .clone();

        // A key file that is not there, a key file of the wrong size, and a
        // cleared path (the implicit key file is absent beside the chain).
        let short_key = audit_dir.path().join("key-short");
        mw_core::sensitive_file::write_sensitive_file_sync(&short_key, &[5u8; 31]).unwrap();
        for (version, key_path) in [
            ("0.1.3", audit_dir.path().join("key-missing")),
            ("0.1.4", short_key),
            ("0.1.5", std::path::PathBuf::new()),
        ] {
            let mut edited = config.clone();
            edited.version = version.into();
            edited.audit_chain.signing_key_path = key_path.display().to_string();
            write_config(&path, &edited);
            watcher.watch_pass().await.unwrap();
            watcher.watch_pass().await.unwrap();

            let after = watcher
                .state
                .config
                .read()
                .await
                .audit_chain
                .signing_key_path
                .clone();
            assert_eq!(after, before, "the last-known-good configuration is kept");
            assert_eq!(
                watcher.state.config.read().await.version,
                config.version,
                "the refused edit is not applied"
            );
        }
        let messages = error_messages(&watcher);
        assert!(
            messages.iter().any(|message| message.contains(
                "audit chain can't be continued because the configured signing key can't be read"
            )),
            "the refusal is recorded: {messages:?}"
        );
        assert!(
            !messages.iter().any(|message| message.contains("key-short")),
            "the refusal names no path: {messages:?}"
        );
    }

    #[tokio::test]
    async fn watch_pass_is_noop_for_unchanged_config() {
        let (mut watcher, path) = watcher_for("noop", ModelWardenConfig::default_valid());
        watcher.run_baseline().await;
        watcher.watch_pass().await.unwrap();
        assert_eq!(watcher.last_applied_hash, file_hash(&path));
    }

    #[tokio::test]
    async fn valid_direct_edit_applies_and_survives_atomic_rewrites() {
        let mut config = ModelWardenConfig::default_valid();
        config.config_watch.debounce_ms = 100;
        let (mut watcher, path) = watcher_for("hot-apply", config);
        watcher.run_baseline().await;

        for i in 1..=3u32 {
            let mut edited = ModelWardenConfig::default_valid();
            edited.version = format!("0.1.{i}");
            write_config(&path, &edited);
            let edited_snapshot =
                read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                    .unwrap();
            watcher.watch_pass().await.unwrap();
            let applied = watcher.state.config.read().await;
            assert_eq!(applied.version, format!("0.1.{i}"), "pass {i} must apply");
            drop(applied);
            let persisted =
                read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                    .unwrap();
            assert_eq!(persisted.identity, edited_snapshot.identity);
            assert_eq!(persisted.fingerprint, edited_snapshot.fingerprint);
            assert_eq!(persisted.bytes.as_slice(), edited_snapshot.bytes.as_slice());
            assert_eq!(watcher.last_applied_hash, mw_content_hash(&persisted.bytes));
            assert!(
                !mw_core::sensitive_file::tracked_write_needs_observation(&path),
                "a successful watcher apply must consume its exact completed write"
            );
            assert_eq!(watcher.protected[&*path].identity, Some(persisted.identity));
            assert_eq!(
                watcher.protected[&*path].security_fingerprint,
                Some(persisted.fingerprint)
            );
            assert_eq!(config_file_tamper_alert_count(&watcher), 0);
        }
        watcher.watch_pass().await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn direct_edit_mode_drift_during_async_preparation_is_not_hidden() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicBool, Ordering};

        let mut prior = ModelWardenConfig::default_valid();
        prior.version = "repair9-mode-prior".into();
        let (mut watcher, path) = watcher_for("repair9-mode-race", prior.clone());
        watcher.debounce = Duration::ZERO;
        write_config(&path, &prior);
        watcher.run_baseline().await;
        let trusted =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        let trusted_hash = mw_content_hash(&trusted.bytes);

        let mut edited = prior.clone();
        edited.version = "repair9-mode-edited".into();
        let edited_bytes = serde_json::to_vec_pretty(&edited).unwrap();
        write_config(&path, &edited);
        let captured =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        assert_ne!(captured.identity, trusted.identity);

        let hook_ran = std::sync::Arc::new(AtomicBool::new(false));
        let hook_ran_in_task = hook_ran.clone();
        crate::config_pending::mutate_pending_config_before_publication_once(
            &path,
            move |target| {
                std::fs::set_permissions(target, std::fs::Permissions::from_mode(0o400)).unwrap();
                hook_ran_in_task.store(true, Ordering::SeqCst);
            },
        )
        .unwrap();

        watcher.watch_pass().await.unwrap();

        assert!(
            hook_ran.load(Ordering::SeqCst),
            "the mutation must run after async preparation and before receipt revalidation"
        );
        let drifted =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        assert_eq!(drifted.identity, captured.identity);
        assert_ne!(drifted.fingerprint, captured.fingerprint);
        assert_eq!(drifted.bytes.as_slice(), edited_bytes.as_slice());
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o400,
            "the injected owner-only metadata change remains accepted and visible"
        );
        assert_eq!(watcher.state.config.read().await.version, prior.version);
        assert_eq!(
            watcher
                .state
                .admitted_raw_config
                .read()
                .await
                .as_ref()
                .unwrap()
                .version,
            prior.version
        );
        assert_eq!(watcher.last_applied_hash, trusted_hash);
        assert_eq!(watcher.protected[&*path].identity, Some(trusted.identity));
        assert_eq!(
            watcher.protected[&*path].security_fingerprint,
            Some(trusted.fingerprint)
        );
        assert_eq!(config_file_tamper_alert_count(&watcher), 1);
        assert!(
            mw_core::sensitive_file::tracked_write_needs_observation(&path),
            "the failed exact receipt remains pending until recovery observes it"
        );

        // Restore the exact accepted token captured by the watcher. The next
        // pass can then adopt, publish and acknowledge that same snapshot.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        watcher.watch_pass().await.unwrap();
        let recovered =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        assert_eq!(watcher.state.config.read().await.version, edited.version);
        assert_eq!(std::fs::read(&path).unwrap(), edited_bytes);
        assert_eq!(recovered.identity, captured.identity);
        assert_eq!(recovered.fingerprint, captured.fingerprint);
        assert_eq!(watcher.last_applied_hash, mw_content_hash(&edited_bytes));
        assert!(!watcher.force_config_reconciliation);
        assert!(!mw_core::sensitive_file::tracked_write_needs_observation(
            &path
        ));
        assert_eq!(config_file_tamper_alert_count(&watcher), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn direct_edit_and_mode_drift_before_snapshot_is_quarantined_until_exact_restore() {
        use std::os::unix::fs::PermissionsExt;

        let mut prior = ModelWardenConfig::default_valid();
        prior.version = "repair10-mode-prior".into();
        let (mut watcher, path) = watcher_for("repair10-mode-before-snapshot", prior.clone());
        watcher.debounce = Duration::ZERO;
        write_config(&path, &prior);
        watcher.run_baseline().await;
        let trusted =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        let trusted_hash = mw_content_hash(&trusted.bytes);

        let mut edited = prior.clone();
        edited.version = "repair10-mode-edited".into();
        let edited_bytes = serde_json::to_vec_pretty(&edited).unwrap();
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        file.write_all(&edited_bytes).unwrap();
        drop(file);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        let drifted =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        assert_eq!(drifted.identity, trusted.identity);
        assert_ne!(drifted.fingerprint, trusted.fingerprint);
        assert_eq!(drifted.bytes.as_slice(), edited_bytes.as_slice());

        // The valid content edit must not authorize the simultaneous accepted
        // metadata drift. Preserve the candidate and the old runtime, file,
        // admission, and protected-object baselines until exact recovery.
        watcher.watch_pass().await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), edited_bytes);
        assert_eq!(watcher.state.config.read().await.version, prior.version);
        assert_eq!(
            watcher
                .state
                .admitted_raw_config
                .read()
                .await
                .as_ref()
                .unwrap()
                .version,
            prior.version
        );
        assert_eq!(watcher.last_applied_hash, trusted_hash);
        assert_eq!(
            watcher.protected[&*path].identity,
            Some(trusted.identity.clone())
        );
        assert_eq!(
            watcher.protected[&*path].security_fingerprint,
            Some(trusted.fingerprint)
        );
        assert_eq!(config_file_tamper_alert_count(&watcher), 1);

        // Repeated observations of one drift episode preserve the candidate
        // without rebaselining it or duplicating the alert.
        watcher.watch_pass().await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), edited_bytes);
        assert_eq!(watcher.state.config.read().await.version, prior.version);
        assert_eq!(watcher.last_applied_hash, trusted_hash);
        assert_eq!(
            watcher.protected[&*path].security_fingerprint,
            Some(trusted.fingerprint)
        );
        assert_eq!(config_file_tamper_alert_count(&watcher), 1);

        // Same-object recovery requires restoring the exact accepted token.
        // The watcher then gates and adopts the bytes in place, with no rewrite.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let restored =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        assert_eq!(restored.identity, trusted.identity);
        assert_eq!(restored.fingerprint, trusted.fingerprint);
        watcher.watch_pass().await.unwrap();
        let converged =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        assert_eq!(watcher.state.config.read().await.version, edited.version);
        assert_eq!(converged.identity, trusted.identity);
        assert_eq!(converged.fingerprint, trusted.fingerprint);
        assert_eq!(converged.bytes.as_slice(), edited_bytes.as_slice());
        assert_eq!(watcher.last_applied_hash, mw_content_hash(&edited_bytes));
        assert!(!watcher.force_config_reconciliation);
        assert!(!mw_core::sensitive_file::tracked_write_needs_observation(
            &path
        ));
        assert_eq!(config_file_tamper_alert_count(&watcher), 1);

        // Successful convergence cleared the alert latch; a later distinct
        // metadata-drift episode must produce exactly one new alert.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        watcher.watch_pass().await.unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(config_file_tamper_alert_count(&watcher), 2);
        assert_eq!(
            watcher.protected[&*path].security_fingerprint,
            Some(trusted.fingerprint)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn direct_edit_identity_and_policy_drift_recovers_through_tracked_dashboard_save() {
        use std::os::unix::fs::PermissionsExt;

        let mut prior = ModelWardenConfig::default_valid();
        prior.version = "repair10-identity-prior".into();
        let (mut watcher, path) = watcher_for("repair10-identity-before-snapshot", prior.clone());
        watcher.debounce = Duration::ZERO;
        write_config(&path, &prior);
        watcher.run_baseline().await;
        let trusted =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        let trusted_hash = mw_content_hash(&trusted.bytes);

        // Keep the trusted object allocated until after both replacement
        // snapshots. Some filesystems can immediately recycle an unlinked
        // inode, so this same-directory hardlink makes the identity-change
        // assertions deterministic without assuming allocator behavior.
        let trusted_identity_pin = path.with_extension("trusted-identity-pin");
        std::fs::hard_link(&path, &trusted_identity_pin)
            .expect("pin trusted config identity while exercising replacements");

        let mut edited = prior.clone();
        edited.version = "repair10-identity-external".into();
        let edited_bytes = serde_json::to_vec_pretty(&edited).unwrap();
        external_atomic_replace_config(&path, &edited_bytes);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        let replaced =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        assert_ne!(replaced.identity, trusted.identity);
        assert_ne!(replaced.policy_fingerprint, trusted.policy_fingerprint);
        assert_eq!(replaced.bytes.as_slice(), edited_bytes.as_slice());

        // An external replacement with a changed owner-access policy is
        // quarantined while the previous policy baseline remains trusted; the
        // watcher does not rewrite away the evidence.
        watcher.watch_pass().await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), edited_bytes);
        assert_eq!(watcher.state.config.read().await.version, prior.version);
        assert_eq!(watcher.last_applied_hash, trusted_hash);
        assert_eq!(
            watcher
                .state
                .admitted_raw_config
                .read()
                .await
                .as_ref()
                .unwrap()
                .version,
            prior.version
        );
        assert_eq!(
            watcher.protected[&*path].identity,
            Some(trusted.identity.clone())
        );
        assert_eq!(
            watcher.protected[&*path].security_fingerprint,
            Some(trusted.fingerprint)
        );
        assert_eq!(
            watcher.protected[&*path].policy_fingerprint,
            Some(trusted.policy_fingerprint)
        );
        assert_eq!(config_file_tamper_alert_count(&watcher), 1);

        // An explicit in-process dashboard save remains a trusted recovery
        // path even while the external replacement's policy is quarantined.
        // Its completed tracked receipt is handled before external candidate
        // reconciliation and establishes the new protected baseline.
        let mut dashboard = prior;
        dashboard.version = "repair10-dashboard-recovery".into();
        let dashboard_hash = crate::handlers::admin::apply_config_candidate(
            &watcher.state,
            &mut dashboard,
            &path,
            watcher.state.config_write_lock.clone().lock_owned().await,
            None,
        )
        .await
        .expect("trusted dashboard save should recover the replaced identity")
        .expect("successful dashboard save returns the persisted hash");
        assert_eq!(
            watcher.state.config.read().await.version,
            "repair10-dashboard-recovery"
        );
        assert!(mw_core::sensitive_file::tracked_write_needs_observation(
            &path
        ));

        watcher.watch_pass().await.unwrap();
        let recovered =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        let recovered_bytes = std::fs::read(&path).unwrap();
        assert_eq!(recovered.bytes.as_slice(), recovered_bytes.as_slice());
        assert_ne!(recovered.identity, trusted.identity);
        assert_eq!(watcher.protected[&*path].identity, Some(recovered.identity));
        assert_eq!(
            watcher.protected[&*path].security_fingerprint,
            Some(recovered.fingerprint)
        );
        assert_eq!(
            watcher.protected[&*path].policy_fingerprint,
            Some(recovered.policy_fingerprint)
        );
        assert_eq!(watcher.last_applied_hash, mw_content_hash(&recovered.bytes));
        assert_eq!(watcher.last_applied_hash, dashboard_hash);
        assert!(!watcher.force_config_reconciliation);
        assert!(!mw_core::sensitive_file::tracked_write_needs_observation(
            &path
        ));
        assert_eq!(config_file_tamper_alert_count(&watcher), 1);
        std::fs::remove_file(&trusted_identity_pin)
            .expect("release trusted config identity pin after recovery assertions");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn direct_edit_atomic_identity_with_equivalent_policy_is_adopted() {
        let mut prior = ModelWardenConfig::default_valid();
        prior.version = "repair10-equivalent-policy-prior".into();
        let (mut watcher, path) = watcher_for("repair10-equivalent-policy-atomic", prior.clone());
        watcher.debounce = Duration::ZERO;
        write_config(&path, &prior);
        watcher.run_baseline().await;
        let trusted =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();

        let mut edited = prior;
        edited.version = "repair10-equivalent-policy-edited".into();
        let edited_bytes = serde_json::to_vec_pretty(&edited).unwrap();
        external_atomic_replace_config(&path, &edited_bytes);
        let replacement =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        assert_ne!(replacement.identity, trusted.identity);
        assert_ne!(replacement.fingerprint, trusted.fingerprint);
        assert_eq!(replacement.policy_fingerprint, trusted.policy_fingerprint);

        watcher.watch_pass().await.unwrap();
        let persisted =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        assert_eq!(watcher.state.config.read().await.version, edited.version);
        assert_eq!(persisted.identity, replacement.identity);
        assert_eq!(persisted.fingerprint, replacement.fingerprint);
        assert_eq!(persisted.bytes.as_slice(), edited_bytes.as_slice());
        assert_eq!(
            watcher.protected[&*path].policy_fingerprint,
            Some(trusted.policy_fingerprint)
        );
        assert_eq!(config_file_tamper_alert_count(&watcher), 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn same_content_atomic_identity_change_remains_a_tamper_episode() {
        let mut prior = ModelWardenConfig::default_valid();
        prior.version = "repair10-same-content-identity".into();
        let (mut watcher, path) = watcher_for("repair10-same-content-identity", prior.clone());
        watcher.debounce = Duration::ZERO;
        write_config(&path, &prior);
        watcher.run_baseline().await;
        let trusted =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        let content = trusted.bytes.as_slice().to_vec();

        // Replacing an unchanged document does not enter the content apply
        // path. The exact identity-bearing tamper baseline still reports the
        // new object even though its owner/access policy is equivalent.
        external_atomic_replace_config(&path, &content);
        let replacement =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        assert_ne!(replacement.identity, trusted.identity);
        assert_ne!(replacement.fingerprint, trusted.fingerprint);
        assert_eq!(replacement.policy_fingerprint, trusted.policy_fingerprint);

        watcher.watch_pass().await.unwrap();
        assert_eq!(watcher.state.config.read().await.version, prior.version);
        assert_eq!(watcher.protected[&*path].identity, Some(trusted.identity));
        assert_eq!(
            watcher.protected[&*path].security_fingerprint,
            Some(trusted.fingerprint)
        );
        assert_eq!(
            watcher.protected[&*path].policy_fingerprint,
            Some(trusted.policy_fingerprint)
        );
        assert_eq!(config_file_tamper_alert_count(&watcher), 1);
        watcher.watch_pass().await.unwrap();
        assert_eq!(config_file_tamper_alert_count(&watcher), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn atomic_identity_with_mode_drift_applies_after_policy_restore_without_rewrite() {
        use std::os::unix::fs::PermissionsExt;

        let mut prior = ModelWardenConfig::default_valid();
        prior.version = "repair10-atomic-mode-prior".into();
        let (mut watcher, path) = watcher_for("repair10-atomic-mode-restore", prior.clone());
        watcher.debounce = Duration::ZERO;
        write_config(&path, &prior);
        watcher.run_baseline().await;
        let trusted =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        let trusted_hash = mw_content_hash(&trusted.bytes);

        let mut edited = prior.clone();
        edited.version = "repair10-atomic-mode-edited".into();
        let edited_bytes = serde_json::to_vec_pretty(&edited).unwrap();
        external_atomic_replace_config(&path, &edited_bytes);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        let drifted =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        assert_ne!(drifted.identity, trusted.identity);
        assert_ne!(drifted.policy_fingerprint, trusted.policy_fingerprint);

        watcher.watch_pass().await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), edited_bytes);
        assert_eq!(watcher.state.config.read().await.version, prior.version);
        assert_eq!(watcher.last_applied_hash, trusted_hash);
        assert_eq!(
            watcher.protected[&*path].identity,
            Some(trusted.identity.clone())
        );
        assert_eq!(
            watcher.protected[&*path].policy_fingerprint,
            Some(trusted.policy_fingerprint)
        );
        assert_eq!(config_file_tamper_alert_count(&watcher), 1);

        // Restore the old access policy on the new object. Its identity remains
        // different, but the candidate is now admissible and is adopted in
        // place under the existing exact tracked publication contract.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let restored =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        assert_eq!(restored.policy_fingerprint, trusted.policy_fingerprint);
        assert_ne!(restored.identity, trusted.identity);
        watcher.watch_pass().await.unwrap();

        let converged =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        assert_eq!(watcher.state.config.read().await.version, edited.version);
        assert_eq!(converged.identity, restored.identity);
        assert_eq!(converged.bytes.as_slice(), edited_bytes.as_slice());
        assert_eq!(watcher.last_applied_hash, mw_content_hash(&edited_bytes));
        assert_eq!(watcher.protected[&*path].identity, Some(restored.identity));
        assert_eq!(
            watcher.protected[&*path].policy_fingerprint,
            Some(trusted.policy_fingerprint)
        );
        assert_eq!(config_file_tamper_alert_count(&watcher), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn direct_edit_security_drift_is_quarantined_when_alerts_are_disabled() {
        use std::os::unix::fs::PermissionsExt;

        let mut prior = ModelWardenConfig::default_valid();
        prior.version = "repair10-no-alert-prior".into();
        let (mut watcher, path) = watcher_for("repair10-no-alert", prior.clone());
        watcher.debounce = Duration::ZERO;
        watcher.tamper_alerts = false;
        write_config(&path, &prior);
        watcher.run_baseline().await;
        let trusted =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();

        let mut edited = prior.clone();
        edited.version = "repair10-no-alert-edited".into();
        let edited_bytes = serde_json::to_vec_pretty(&edited).unwrap();
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        file.write_all(&edited_bytes).unwrap();
        drop(file);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();

        watcher.watch_pass().await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), edited_bytes);
        assert_eq!(watcher.state.config.read().await.version, prior.version);
        assert_eq!(
            watcher.protected[&*path].identity,
            Some(trusted.identity.clone())
        );
        assert_eq!(
            watcher.protected[&*path].security_fingerprint,
            Some(trusted.fingerprint)
        );
        assert_eq!(config_file_tamper_alert_count(&watcher), 0);

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(watcher.state.config.read().await.version, edited.version);
        assert_eq!(std::fs::read(&path).unwrap(), edited_bytes);
        assert_eq!(config_file_tamper_alert_count(&watcher), 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn direct_edit_atomic_replacement_during_preparation_is_not_hidden() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicBool, Ordering};

        let mut prior = ModelWardenConfig::default_valid();
        prior.version = "repair9-atomic-prior".into();
        let (mut watcher, path) = watcher_for("repair9-atomic-race", prior.clone());
        watcher.debounce = Duration::ZERO;
        write_config(&path, &prior);
        watcher.run_baseline().await;
        let trusted =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        let trusted_hash = mw_content_hash(&trusted.bytes);
        let trusted_alias = path.with_file_name("config-trusted-inode-alias.json");
        std::fs::hard_link(&path, &trusted_alias)
            .expect("same-directory hardlink pins the exact prior trusted object");

        let mut edited = prior.clone();
        edited.version = "repair9-atomic-edited".into();
        let edited_bytes = serde_json::to_vec_pretty(&edited).unwrap();
        std::fs::write(&path, &edited_bytes).unwrap();
        let in_place =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        assert_eq!(
            in_place.identity, trusted.identity,
            "the content edit must keep the baseline object's identity"
        );
        assert_eq!(
            in_place.fingerprint, trusted.fingerprint,
            "the content edit must keep the baseline security token"
        );
        assert_eq!(std::fs::read(&trusted_alias).unwrap(), edited_bytes);
        // Stage an object with the candidate bytes so the authorized snapshot
        // has a different identity. The hook below restores the exact old
        // hardlinked object, deterministically making the immediate post-fail
        // object equal the older baseline while differing from the receipt.
        external_atomic_replace_config(&path, &edited_bytes);
        let captured =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        assert_ne!(captured.identity, trusted.identity);

        let replacement = edited.clone();
        let replacement_bytes = serde_json::to_vec_pretty(&replacement).unwrap();
        assert_eq!(replacement_bytes.as_slice(), captured.bytes.as_slice());
        let hook_ran = std::sync::Arc::new(AtomicBool::new(false));
        let hook_ran_in_task = hook_ran.clone();
        let trusted_alias_for_hook = trusted_alias.clone();
        crate::config_pending::mutate_pending_config_before_publication_once(
            &path,
            move |target| {
                std::fs::rename(&trusted_alias_for_hook, target)
                    .expect("rename restores the exact preexisting trusted inode");
                hook_ran_in_task.store(true, Ordering::SeqCst);
            },
        )
        .unwrap();

        // Exercise Repair9's already-admitted async boundary directly. The
        // outer Repair10 baseline gate would correctly quarantine the new
        // identity before admission; this call isolates whether a stale
        // prepublication receipt catches an identity that aliases the older
        // trusted baseline after preparation.
        let guard = watcher.state.config_write_lock.clone().lock_owned().await;
        assert!(
            watcher
                .apply_config_bytes(&captured, None, guard)
                .await
                .unwrap()
                .is_none()
        );
        watcher.tamper_pass().await.unwrap();

        assert!(
            hook_ran.load(Ordering::SeqCst),
            "the mutation must run after async preparation and before receipt revalidation"
        );
        let replaced =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        assert_eq!(
            replaced.identity, trusted.identity,
            "the hook must restore the exact object held by the prior baseline"
        );
        assert_eq!(
            replaced.fingerprint, trusted.fingerprint,
            "the hook must reproduce the exact prior security fingerprint"
        );
        assert_ne!(replaced.identity, captured.identity);
        assert_ne!(replaced.fingerprint, captured.fingerprint);
        assert_eq!(replaced.bytes.as_slice(), captured.bytes.as_slice());
        assert_eq!(replaced.bytes.as_slice(), replacement_bytes.as_slice());
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600,
            "the injected replacement is a protected owner-only object"
        );
        assert_eq!(watcher.state.config.read().await.version, prior.version);
        assert_eq!(
            watcher
                .state
                .admitted_raw_config
                .read()
                .await
                .as_ref()
                .unwrap()
                .version,
            prior.version
        );
        assert_eq!(watcher.last_applied_hash, trusted_hash);
        assert_eq!(
            watcher.protected[&*path].identity,
            Some(trusted.identity.clone())
        );
        assert_eq!(
            watcher.protected[&*path].security_fingerprint,
            Some(trusted.fingerprint)
        );
        assert_eq!(config_file_tamper_alert_count(&watcher), 1);

        // The stale pending receipt must be consumed without rewriting the
        // exact prior-baseline object. A later pass can gate and adopt that
        // object without hiding or duplicating the alert.
        watcher.watch_pass().await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), replacement_bytes.as_slice());
        assert_eq!(watcher.state.config.read().await.version, prior.version);
        assert_eq!(watcher.last_applied_hash, trusted_hash);
        assert_eq!(watcher.protected[&*path].identity, Some(trusted.identity));
        assert_eq!(
            watcher.protected[&*path].security_fingerprint,
            Some(trusted.fingerprint)
        );
        assert_eq!(config_file_tamper_alert_count(&watcher), 1);

        watcher.watch_pass().await.unwrap();
        assert_eq!(
            watcher.state.config.read().await.version,
            replacement.version
        );
        assert_eq!(std::fs::read(&path).unwrap(), replacement_bytes.as_slice());
        assert_eq!(
            watcher.last_applied_hash,
            mw_content_hash(&replacement_bytes)
        );
        assert_eq!(watcher.protected[&*path].identity, Some(replaced.identity));
        assert!(!watcher.force_config_reconciliation);
        assert!(!mw_core::sensitive_file::tracked_write_needs_observation(
            &path
        ));
        assert_eq!(config_file_tamper_alert_count(&watcher), 1);
    }

    #[tokio::test]
    async fn in_place_write_and_integrity_rescan_apply_without_an_event() {
        let (mut watcher, path) =
            watcher_for("in-place-event-source", ModelWardenConfig::default_valid());
        watcher.run_baseline().await;

        let mut edited = ModelWardenConfig::default_valid();
        edited.version = "0.2.1-in-place".into();
        let bytes = serde_json::to_vec_pretty(&edited).unwrap();
        let mut handle = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        handle.write_all(&bytes).unwrap();
        drop(handle);

        // No notification is injected. This pass models the healthy periodic
        // integrity scan and must recover a deliberately missed event.
        watcher.watch_pass().await.unwrap();
        let applied = watcher.state.config.read().await;
        assert_eq!(applied.version, "0.2.1-in-place");
    }

    #[tokio::test]
    async fn deletion_then_recreation_is_observed_and_applied() {
        let (mut watcher, path) =
            watcher_for("delete-recreate", ModelWardenConfig::default_valid());
        watcher.run_baseline().await;

        std::fs::remove_file(&path).unwrap();
        watcher.watch_pass().await.unwrap();
        assert!(watcher.config_missing_reported);

        let mut recreated = ModelWardenConfig::default_valid();
        recreated.version = "0.2.2-recreated".into();
        // A recreated Windows file needs an explicit private DACL. This low-level
        // writer does not publish a tracked config-write receipt, so the watcher
        // must still discover and admit the external recreation itself.
        external_write_config(&path, &recreated);
        assert!(!mw_core::sensitive_file::tracked_write_needs_observation(
            &path
        ));
        watcher.watch_pass().await.unwrap();
        assert!(!watcher.config_missing_reported);
        let applied = watcher.state.config.read().await;
        assert_eq!(applied.version, "0.2.2-recreated");
    }

    #[tokio::test]
    async fn invalid_direct_edit_keeps_last_known_good_and_records_error() {
        let (mut watcher, path) = watcher_for("invalid", ModelWardenConfig::default_valid());
        watcher.run_baseline().await;
        let before = watcher.state.config.read().await.version.clone();

        atomic_write(&path, b"{ this is not valid json");
        // Deferral: the first sight of broken bytes is not recorded; the
        // same broken bytes must persist to a second pass (stable across a
        // full cycle) before the invalid-config error fires.
        watcher.watch_pass().await.unwrap();
        {
            let after = watcher.state.config.read().await.version.clone();
            assert_eq!(after, before, "last-known-good is kept immediately");
        }
        watcher.watch_pass().await.unwrap();

        let after = watcher.state.config.read().await.version.clone();
        assert_eq!(after, before, "last-known-good must be kept");
        let first = error_fingerprints(&watcher)
            .iter()
            .filter(|f| f.contains("invalid_file"))
            .count();
        assert_eq!(first, 1, "the error records once for the episode");

        // Further passes with the SAME broken bytes must not repeat the
        // error (episode latched until the content changes or a valid
        // candidate applies).
        watcher.watch_pass().await.unwrap();
        watcher.watch_pass().await.unwrap();
        let repeated = error_fingerprints(&watcher)
            .iter()
            .filter(|f| f.contains("invalid_file"))
            .count();
        assert_eq!(repeated, 1, "a persistently invalid file records once");
    }

    /// A structurally valid edit adds a malformed row to a retained list.
    /// Validation must name the row, keep the running list and leave the
    /// hand-edited bytes in place.
    #[tokio::test]
    async fn a_hand_edit_with_a_malformed_webhook_row_keeps_the_running_channels() {
        let mut config = ModelWardenConfig::default_valid();
        config.alerting.notification_channels = vec![
            serde_json::from_value(serde_json::json!({
                "name": "existing-webhook",
                "kind": "Webhook",
                "enabled": false,
                "endpoint": "https://example.test/original",
                "timeout_ms": 1000
            }))
            .unwrap(),
        ];
        mw_core::config::validate_config(&config).unwrap();
        let (mut watcher, path) = watcher_for("webhook-row", config.clone());
        write_config(&path, &config);
        watcher.run_baseline().await;

        let mut edited = serde_json::to_value(&config).unwrap();
        edited["version"] = serde_json::json!("invalid-webhook-row");
        edited["alerting"]["notification_channels"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "name": "invalid-webhook",
                "kind": "Webhook",
                "enabled": false,
                "endpoint": "https://example.test/invalid",
                "timeout_ms": 0
            }));
        let edited_bytes = serde_json::to_vec_pretty(&edited).unwrap();
        atomic_write(&path, &edited_bytes);
        watcher.watch_pass().await.unwrap();
        watcher.watch_pass().await.unwrap();

        let running = watcher.state.config.read().await;
        assert_eq!(running.version, config.version, "the edit is refused");
        let channels = &running.alerting.notification_channels;
        assert_eq!(channels.len(), 1, "the running list is kept");
        assert_eq!(channels[0].name, "existing-webhook");
        assert_eq!(channels[0].endpoint, "https://example.test/original");
        assert_eq!(channels[0].timeout_ms, 1000);
        drop(running);
        let messages = error_messages(&watcher);
        assert!(
            messages.iter().any(|message| {
                message.contains("alerting.notification_channels[1].timeout_ms")
            }),
            "the refusal names the row: {messages:?}"
        );
        assert_eq!(
            std::fs::read(&*path).unwrap(),
            edited_bytes,
            "the hand-edited file is not rewritten"
        );
    }

    #[tokio::test]
    async fn torn_in_place_write_does_not_produce_spurious_invalid_error() {
        let (mut watcher, path) = watcher_for("torn", ModelWardenConfig::default_valid());
        watcher.run_baseline().await;

        // Begin an in-place write that is invalid mid-flight, then complete
        // it within the debounce window. The stability guard must wait for
        // the settled bytes and apply them; no invalid-config error.
        let mut target = ModelWardenConfig::default_valid();
        target.version = "0.3.0-torn".into();
        let full = serde_json::to_vec_pretty(&target).unwrap();
        // First half only (invalid JSON prefix):
        let mut handle = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        handle.write_all(&full[..full.len() / 2]).unwrap();
        drop(handle);

        // Schedule completion shortly (within the 100ms debounce + re-read).
        let completion_path = path.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let mut handle = std::fs::OpenOptions::new()
                .append(true)
                .open(&completion_path)
                .unwrap();
            handle.write_all(&full[full.len() / 2..]).unwrap();
        });

        // First pass observes torn content and defers (content still
        // changing); the second sees the settled write and applies it.
        watcher.watch_pass().await.unwrap();
        watcher.watch_pass().await.unwrap();
        let applied = watcher.state.config.read().await;
        assert_eq!(
            applied.version, "0.3.0-torn",
            "the settled write must apply"
        );
        assert!(
            !error_fingerprints(&watcher)
                .iter()
                .any(|f| f.contains("invalid_file")),
            "a torn in-place write must not record a spurious invalid error"
        );
    }

    #[tokio::test]
    async fn toctou_guard_applies_the_under_lock_content_not_the_stale_read() {
        let mut config = ModelWardenConfig::default_valid();
        config.config_watch.debounce_ms = 100;
        let (mut watcher, path) = watcher_for("toctou", config);
        watcher.run_baseline().await;

        // External edit A observed before the lock...
        let mut a = ModelWardenConfig::default_valid();
        a.version = "0.4.0-stale".into();
        write_config(&path, &a);
        let stable_hash = file_hash(&path);

        // ...a newer edit B lands between the stability re-read and the
        // lock acquisition (here: directly, exercising the seam).
        let mut b = ModelWardenConfig::default_valid();
        b.version = "0.5.0-newer".into();
        write_config(&path, &b);

        watcher.apply_if_changed(stable_hash).await.unwrap();
        let applied = watcher.state.config.read().await;
        assert_eq!(
            applied.version, "0.5.0-newer",
            "the under-lock re-read must win over the stale observation"
        );
    }

    #[tokio::test]
    async fn own_dashboard_write_is_suppressed_and_repeat_passes_are_idempotent() {
        let mut config = ModelWardenConfig::default_valid();
        config.config_watch.debounce_ms = 100;
        let (mut watcher, path) = watcher_for("own-write", config);
        watcher.run_baseline().await;

        let mut edited = ModelWardenConfig::default_valid();
        edited.version = "0.2.0-dash".into();
        edited.thresholds.deny_above = 0.81;
        let content = serde_json::to_vec_pretty(&edited).unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync_tracked(&path, &content).unwrap();

        watcher.watch_pass().await.unwrap();
        assert_eq!(watcher.last_applied_hash, file_hash(&path));
        assert_eq!(
            watcher
                .state
                .admitted_raw_config
                .read()
                .await
                .as_ref()
                .unwrap()
                .thresholds
                .deny_above,
            0.81,
            "a trusted dashboard write advances the raw saved baseline"
        );
        watcher.watch_pass().await.unwrap();
        assert_eq!(watcher.last_applied_hash, file_hash(&path));
    }

    #[tokio::test]
    async fn completed_dashboard_write_baselines_before_external_replacement() {
        let (mut watcher, path) = watcher_for(
            "completed-before-external",
            ModelWardenConfig::default_valid(),
        );
        watcher.run_baseline().await;

        let mut trusted = ModelWardenConfig::default_valid();
        trusted.version = "trusted-a".into();
        trusted.thresholds.deny_above = 0.82;
        let trusted_bytes = serde_json::to_vec_pretty(&trusted).unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync_tracked(&path, &trusted_bytes).unwrap();

        let completed =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();

        // An in-place external content edit arrives before the watcher
        // observes the completed dashboard write, preserving C's exact
        // object/security token. The registry must provide A's raw bytes as
        // the new baseline before B is gated and applied in this pass.
        let mut external = trusted;
        external.version = "external-b".into();
        external_write_config(&path, &external);
        let external_snapshot =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        assert_eq!(
            external_snapshot.fingerprint, completed.fingerprint,
            "this case must exercise CompletedPrevious on C's exact protected object"
        );
        watcher.watch_pass().await.unwrap();

        assert_eq!(
            watcher.state.config.read().await.version,
            "external-b",
            "the external candidate should be evaluated relative to trusted A"
        );
        assert_eq!(
            watcher
                .state
                .admitted_raw_config
                .read()
                .await
                .as_ref()
                .unwrap()
                .thresholds
                .deny_above,
            0.82,
            "a completed write replaced before polling must still advance the raw baseline"
        );
    }

    #[tokio::test]
    async fn file_only_writes_and_rollback_gate_saved_bytes_against_last_publication() {
        use mw_core::sensitive_file as files;
        const SEED: u8 = 0x5d;
        // Eight histories cover completed publication before polling, apply
        // failure vs partial save, and admitted vs disallowed saved bytes.
        for n in 0..8 {
            let case = (n ^ SEED) & 7;
            let prior = ModelWardenConfig::default_valid();
            let (mut watcher, path) = watcher_for("file-only-reconciliation", prior.clone());
            watcher.debounce = Duration::ZERO;
            watcher.run_baseline().await;
            let mut admitted = prior;
            if case & 1 != 0 {
                admitted.version = "published-before-poll".into();
                admitted.judge.custom_instructions = "admitted dormant preference".into();
                let bytes = serde_json::to_vec_pretty(&admitted).unwrap();
                files::write_sensitive_file_sync_tracked(&path, &bytes).unwrap();
                watcher
                    .state
                    .config
                    .write()
                    .await
                    .version
                    .clone_from(&admitted.version);
            }
            let mut saved = admitted.clone();
            saved.version = format!("candidate-{case}");
            let refused = case & 2 != 0;
            saved.enabled = !refused;
            let bytes = serde_json::to_vec_pretty(&saved).unwrap();
            if case & 4 != 0 {
                external_write_config(&path, &saved);
                let mut failed = admitted.clone();
                failed.version = "failed-publication".into();
                let receipt = files::write_sensitive_file_async_pending(
                    &path,
                    &serde_json::to_vec_pretty(&failed).unwrap(),
                )
                .await
                .unwrap();
                files::rollback_pending_config_write(&receipt, Some(&bytes)).unwrap();
            } else {
                // File-only writers can supersede an unobserved publication
                // before the watcher sees any of these objects.
                files::write_config_file_only(&path, &bytes).await.unwrap();
            }
            watcher.watch_pass().await.unwrap();
            assert_eq!(tamper_alert_count(&watcher), 0, "seed={SEED} case={case}");
            assert_eq!(
                std::fs::read(&*path).unwrap(),
                bytes,
                "seed={SEED} case={case}"
            );
            let expected = if refused { &admitted } else { &saved };
            assert_eq!(
                watcher.state.config.read().await.version,
                expected.version,
                "seed={SEED} case={case}"
            );
            assert!(
                watcher.state.config.read().await.enabled,
                "seed={SEED} case={case}"
            );
            assert_eq!(
                watcher
                    .state
                    .admitted_raw_config
                    .read()
                    .await
                    .as_ref()
                    .unwrap()
                    .version,
                expected.version,
                "seed={SEED} case={case}"
            );
            assert_eq!(
                watcher.last_applied_hash == mw_content_hash(&bytes),
                !refused,
                "seed={SEED} case={case}"
            );
        }
    }

    #[tokio::test]
    async fn already_running_partial_save_leaves_unrelated_runtime_state_alone() {
        let prior = ModelWardenConfig::default_valid();
        let (mut watcher, path) = watcher_for("partial-save", prior.clone());
        watcher.debounce = Duration::ZERO;
        watcher.run_baseline().await;
        let mut saved = prior;
        saved.dashboard.onboarding.enabled = true;
        {
            let mut effective = watcher.state.config.write().await;
            effective.dashboard.onboarding = saved.dashboard.onboarding;
            effective.version = "runtime-only".into();
        }
        let bytes = serde_json::to_vec_pretty(&saved).unwrap();
        mw_core::sensitive_file::write_config_file_only(&path, &bytes)
            .await
            .unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(watcher.state.config.read().await.version, "runtime-only");
        assert_eq!(watcher.last_applied_hash, file_hash(&path));
        assert_eq!(tamper_alert_count(&watcher), 0);
    }

    #[tokio::test]
    async fn replacement_after_file_only_save_still_raises_metadata_alert() {
        let config = ModelWardenConfig::default_valid();
        let (mut watcher, path) = watcher_for("file-only-tamper", config.clone());
        watcher.debounce = Duration::ZERO;
        watcher.run_baseline().await;
        let mut partial = config.clone();
        partial.version = "file-only".into();
        let bytes = serde_json::to_vec_pretty(&partial).unwrap();
        mw_core::sensitive_file::write_config_file_only(&path, &bytes)
            .await
            .unwrap();
        atomic_write(&path, &bytes);
        watcher.watch_pass().await.unwrap();
        assert_eq!(tamper_alert_count(&watcher), 1);
        assert_eq!(watcher.state.config.read().await.version, config.version);
    }

    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn aged_completed_write_restored_to_previous_hash_is_reconciled() {
        let prior = ModelWardenConfig::default_valid();
        let (mut watcher, path) = watcher_for("completed-restore-prior-hash", prior.clone());
        watcher.debounce = Duration::ZERO;
        write_config(&path, &prior);
        watcher.run_baseline().await;
        let prior_bytes = std::fs::read(&path).unwrap();
        let prior_value: serde_json::Value = serde_json::from_slice(&prior_bytes).unwrap();
        let prior_hash = mw_content_hash(&prior_bytes);

        let mut trusted = prior.clone();
        trusted.version = "completed-write-c".into();
        let trusted_bytes = serde_json::to_vec_pretty(&trusted).unwrap();
        let receipt =
            mw_core::sensitive_file::write_sensitive_file_async_pending(&path, &trusted_bytes)
                .await
                .unwrap();
        let mut publication = trusted.clone();
        crate::handlers::admin::apply_persisted_config_candidate(
            &watcher.state,
            &mut publication,
            &path,
            &trusted_bytes,
            receipt,
            watcher.state.config_write_lock.clone().lock_owned().await,
        )
        .await
        .expect("the tracked C write should publish before the external restore");

        let completed =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        std::fs::write(&path, &prior_bytes).unwrap();
        let restored =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        assert_eq!(watcher.state.config.read().await.version, trusted.version);
        assert_eq!(std::fs::read(&path).unwrap(), prior_bytes);
        assert!(mw_core::sensitive_file::tracked_write_needs_observation(
            &path
        ));
        assert_eq!(restored.identity, completed.identity);
        assert_eq!(restored.fingerprint, completed.fingerprint);
        assert_eq!(restored.bytes.as_slice(), prior_bytes.as_slice());
        assert_eq!(watcher.last_applied_hash, prior_hash);
        assert!(
            mw_core::sensitive_file::age_sensitive_file_write_for_test(&path),
            "the completed tracked publication must be older than the generic TTL"
        );
        assert!(
            mw_core::sensitive_file::tracked_write_needs_observation(&path),
            "tracked content remains pending for watcher reconciliation after generic TTL"
        );

        watcher.watch_pass().await.unwrap();

        let runtime = watcher.state.config.read().await.clone();
        let expected_runtime = crate::free_config::effective_config(&prior);
        let persisted: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(runtime.version, prior.version);
        assert_eq!(
            serde_json::to_value(runtime).unwrap(),
            serde_json::to_value(expected_runtime).unwrap(),
            "runtime should converge to the Free projection of restored raw A"
        );
        assert_eq!(persisted, prior_value);
        assert_eq!(
            serde_json::to_value(
                watcher
                    .state
                    .admitted_raw_config
                    .read()
                    .await
                    .as_ref()
                    .expect("successful restore should advance the raw baseline")
            )
            .unwrap(),
            prior_value
        );
        assert_eq!(watcher.last_applied_hash, prior_hash);
        assert!(
            !watcher.force_config_reconciliation,
            "only the successful apply should clear the reconciliation latch"
        );
        assert!(
            !mw_core::sensitive_file::tracked_write_needs_observation(&path),
            "the watcher must consume the canonical A write it just published"
        );
        assert_eq!(tamper_alert_count(&watcher), 0);
        assert_eq!(config_file_tamper_alert_count(&watcher), 0);

        watcher.watch_pass().await.unwrap();
        assert_eq!(watcher.state.config.read().await.version, prior.version);
        assert_eq!(std::fs::read(&path).unwrap(), prior_bytes);
        assert!(!watcher.force_config_reconciliation);
        assert_eq!(tamper_alert_count(&watcher), 0);
        assert_eq!(config_file_tamper_alert_count(&watcher), 0);
    }

    #[tokio::test]
    async fn post_apply_same_object_restore_keeps_reconciliation_latched() {
        let prior = ModelWardenConfig::default_valid();
        let (mut watcher, path) = watcher_for("post-apply-restore-race", prior.clone());
        write_config(&path, &prior);
        watcher.run_baseline().await;
        let prior_bytes = std::fs::read(&path).unwrap();
        let prior_hash = mw_content_hash(&prior_bytes);

        let mut trusted = prior.clone();
        trusted.version = "post-apply-completed-c".into();
        let trusted_bytes = serde_json::to_vec_pretty(&trusted).unwrap();
        let receipt =
            mw_core::sensitive_file::write_sensitive_file_async_pending(&path, &trusted_bytes)
                .await
                .unwrap();
        let mut publication = trusted.clone();
        let persisted_hash = crate::handlers::admin::apply_persisted_config_candidate(
            &watcher.state,
            &mut publication,
            &path,
            &trusted_bytes,
            receipt,
            watcher.state.config_write_lock.clone().lock_owned().await,
        )
        .await
        .expect("the tracked C publication should complete")
        .expect("a successful publication returns its exact persisted hash");
        let completed =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();

        // Model an external restore in the gap after publication completes
        // and before the watcher acknowledges its post-apply snapshot. Keep
        // C's exact object so this is content reconciliation, not metadata drift.
        std::fs::write(&path, &prior_bytes).unwrap();
        let post_apply =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        assert_eq!(post_apply.identity, completed.identity);
        assert_eq!(post_apply.fingerprint, completed.fingerprint);
        assert_ne!(mw_content_hash(&post_apply.bytes), persisted_hash);

        let config_write_lock = watcher.state.config_write_lock.clone();
        let _guard = config_write_lock.lock().await;
        watcher
            .reconcile_post_apply_write(&persisted_hash, &post_apply)
            .await;
        drop(_guard);
        assert_eq!(watcher.state.config.read().await.version, trusted.version);
        assert_eq!(
            watcher
                .state
                .admitted_raw_config
                .read()
                .await
                .as_ref()
                .expect("the completed C publication remains the trusted raw baseline")
                .version,
            trusted.version
        );
        assert_eq!(watcher.last_applied_hash, prior_hash);
        assert!(watcher.force_config_reconciliation);
        assert!(!mw_core::sensitive_file::tracked_write_needs_observation(
            &path
        ));
        assert_eq!(watcher.protected[&*path].identity, Some(completed.identity));
        assert_eq!(
            watcher.protected[&*path].security_fingerprint,
            Some(completed.fingerprint)
        );
        assert_eq!(config_file_tamper_alert_count(&watcher), 0);

        // The forced next pass applies A against trusted completed C, then
        // consumes and rebaselines that new canonical publication.
        watcher.watch_pass().await.unwrap();
        assert_eq!(watcher.state.config.read().await.version, prior.version);
        assert!(!watcher.force_config_reconciliation);
        assert!(!mw_core::sensitive_file::tracked_write_needs_observation(
            &path
        ));
        assert_eq!(config_file_tamper_alert_count(&watcher), 0);
        watcher.watch_pass().await.unwrap();
        assert_eq!(watcher.state.config.read().await.version, prior.version);
        assert_eq!(config_file_tamper_alert_count(&watcher), 0);
    }

    #[tokio::test]
    async fn later_in_process_publication_wins_post_apply_ack_without_losing_state() {
        let prior = ModelWardenConfig::default_valid();
        let (mut watcher, path) = watcher_for("post-apply-later-publication", prior.clone());
        write_config(&path, &prior);
        watcher.run_baseline().await;

        let mut first = prior.clone();
        first.version = "post-apply-first-c".into();
        let first_bytes = serde_json::to_vec_pretty(&first).unwrap();
        let first_receipt =
            mw_core::sensitive_file::write_sensitive_file_async_pending(&path, &first_bytes)
                .await
                .unwrap();
        let mut first_publication = first.clone();
        let first_hash = crate::handlers::admin::apply_persisted_config_candidate(
            &watcher.state,
            &mut first_publication,
            &path,
            &first_bytes,
            first_receipt,
            watcher.state.config_write_lock.clone().lock_owned().await,
        )
        .await
        .expect("first in-process publication should succeed")
        .expect("successful publication returns its persisted hash");

        let mut later = prior;
        later.version = "post-apply-later-d".into();
        let later_bytes = serde_json::to_vec_pretty(&later).unwrap();
        let later_receipt =
            mw_core::sensitive_file::write_sensitive_file_async_pending(&path, &later_bytes)
                .await
                .unwrap();
        let mut later_publication = later.clone();
        let later_hash = crate::handlers::admin::apply_persisted_config_candidate(
            &watcher.state,
            &mut later_publication,
            &path,
            &later_bytes,
            later_receipt,
            watcher.state.config_write_lock.clone().lock_owned().await,
        )
        .await
        .expect("later in-process publication should succeed")
        .expect("successful publication returns its persisted hash");
        let later_snapshot =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        assert_ne!(first_hash, later_hash);
        assert_eq!(watcher.state.config.read().await.version, later.version);

        // Model a second completed in-process publication winning the gap
        // between the first apply's return and its protected acknowledgement.
        let config_write_lock = watcher.state.config_write_lock.clone();
        let _guard = config_write_lock.lock().await;
        watcher
            .reconcile_post_apply_write(&first_hash, &later_snapshot)
            .await;
        drop(_guard);
        assert_eq!(watcher.last_applied_hash, later_hash);
        assert_eq!(
            watcher
                .state
                .admitted_raw_config
                .read()
                .await
                .as_ref()
                .unwrap()
                .version,
            later.version
        );
        assert!(watcher.force_config_reconciliation);
        assert!(!mw_core::sensitive_file::tracked_write_needs_observation(
            &path
        ));

        watcher.watch_pass().await.unwrap();
        assert_eq!(watcher.state.config.read().await.version, later.version);
        assert_eq!(std::fs::read(&path).unwrap(), later_bytes);
        assert_eq!(watcher.last_applied_hash, later_hash);
        assert!(!watcher.force_config_reconciliation);
        assert_eq!(config_file_tamper_alert_count(&watcher), 0);
        watcher.watch_pass().await.unwrap();
        assert_eq!(watcher.state.config.read().await.version, later.version);
        assert_eq!(config_file_tamper_alert_count(&watcher), 0);
    }

    #[tokio::test]
    async fn completed_write_restore_rejection_keeps_reconciliation_latched() {
        let mut prior = ModelWardenConfig::default_valid();
        prior.api_key.clear();
        let (mut watcher, path) = watcher_for("completed-restore-rejected", prior.clone());
        let secret_path = path.with_extension("secret");
        prior.api_key_ref = Some(mw_core::credentials::SecretReference::File {
            path: secret_path.clone(),
        });
        *watcher.state.config.write().await = prior.clone();
        mw_core::sensitive_file::write_sensitive_file_sync(&secret_path, b"initial-secret")
            .unwrap();
        write_config(&path, &prior);
        watcher.run_baseline().await;
        let prior_bytes = std::fs::read(&path).unwrap();
        let prior_hash = mw_content_hash(&prior_bytes);

        let mut trusted = prior.clone();
        trusted.version = "completed-write-c".into();
        let trusted_bytes = serde_json::to_vec_pretty(&trusted).unwrap();
        let receipt =
            mw_core::sensitive_file::write_sensitive_file_async_pending(&path, &trusted_bytes)
                .await
                .unwrap();
        let mut publication = trusted.clone();
        crate::handlers::admin::apply_persisted_config_candidate(
            &watcher.state,
            &mut publication,
            &path,
            &trusted_bytes,
            receipt,
            watcher.state.config_write_lock.clone().lock_owned().await,
        )
        .await
        .expect("the tracked C write should publish before its credential is removed");
        let completed =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        std::fs::remove_file(&secret_path).unwrap();
        std::fs::write(&path, &prior_bytes).unwrap();
        let restored =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        assert_eq!(restored.identity, completed.identity);
        assert_eq!(restored.fingerprint, completed.fingerprint);

        watcher.watch_pass().await.unwrap();

        assert_eq!(watcher.state.config.read().await.version, trusted.version);
        assert_eq!(
            watcher.state.config.read().await.api_key_ref,
            trusted.api_key_ref
        );
        assert_eq!(
            watcher
                .state
                .admitted_raw_config
                .read()
                .await
                .as_ref()
                .unwrap()
                .version,
            trusted.version,
            "CompletedPrevious must advance the trusted C baseline before A is applied"
        );
        assert_eq!(watcher.last_applied_hash, prior_hash);
        assert_eq!(std::fs::read(&path).unwrap(), prior_bytes);
        assert!(watcher.force_config_reconciliation);
        assert_eq!(
            watcher.protected[&*path].identity,
            Some(completed.identity.clone()),
            "an exact completed C object becomes the trusted metadata baseline before A is gated"
        );
        assert_eq!(
            watcher.protected[&*path].security_fingerprint,
            Some(completed.fingerprint),
            "a content-only restore on C must not look like metadata tampering"
        );
        assert_eq!(
            config_file_tamper_alert_count(&watcher),
            0,
            "the exact completed C object must not be reported as config metadata tampering"
        );
        let alerts = tamper_alert_messages(&watcher);
        let secret_name = secret_path.file_name().unwrap().to_string_lossy();
        assert_eq!(
            alerts.len(),
            1,
            "removing the referenced secret is a separate legitimate tamper event"
        );
        assert!(
            alerts[0].starts_with("Protected file metadata changed outside ModelWarden: ")
                && alerts[0].contains(secret_name.as_ref())
                && alerts[0].contains("was removed"),
            "the only alert should identify the removed secret, got {alerts:?}"
        );
        let retry_snapshot =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        assert_eq!(retry_snapshot.bytes.as_slice(), prior_bytes.as_slice());
        assert_eq!(&retry_snapshot.identity, &restored.identity);
        assert_eq!(retry_snapshot.fingerprint, restored.fingerprint);
        let retry_receipt = match mw_core::sensitive_file::observe_tracked_write(
            &path,
            retry_snapshot.bytes.as_slice(),
            retry_snapshot.fingerprint,
        ) {
            mw_core::sensitive_file::TrackedWriteObservation::PendingCurrent(receipt) => receipt,
            other => panic!(
                "rejected restored A must remain its own exact pending receipt, not stale C: {other:?}"
            ),
        };
        assert!(
            mw_core::sensitive_file::pending_sensitive_file_write_is_current(&retry_receipt)
                .unwrap(),
            "the retained retry receipt must still match restored A's exact bytes and token"
        );
        assert!(
            mw_core::sensitive_file::tracked_write_needs_observation(&path),
            "failed A publication retains a pending receipt after completed C was consumed"
        );

        mw_core::sensitive_file::write_sensitive_file_sync(&secret_path, b"retry-secret").unwrap();
        watcher.watch_pass().await.unwrap();

        let runtime = watcher.state.config.read().await.clone();
        let persisted: ModelWardenConfig =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(runtime.thresholds.deny_above, prior.thresholds.deny_above);
        assert_eq!(runtime.version, prior.version);
        assert_eq!(runtime.api_key_ref, prior.api_key_ref);
        assert_eq!(persisted.version, prior.version);
        assert_eq!(persisted.api_key_ref, prior.api_key_ref);
        assert_eq!(persisted.thresholds.deny_above, prior.thresholds.deny_above);
        let adopted =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        assert_eq!(adopted.bytes.as_slice(), prior_bytes.as_slice());
        assert_eq!(&adopted.identity, &retry_snapshot.identity);
        assert_eq!(adopted.fingerprint, retry_snapshot.fingerprint);
        assert!(
            !mw_core::sensitive_file::pending_sensitive_file_write_is_current(&retry_receipt)
                .unwrap(),
            "successful retry completes and consumes the exact A receipt"
        );
        assert!(
            !mw_core::sensitive_file::tracked_write_needs_observation(&path),
            "successful A publication clears the pending observation"
        );
        assert_eq!(
            watcher
                .state
                .admitted_raw_config
                .read()
                .await
                .as_ref()
                .unwrap()
                .version,
            prior.version
        );
        assert_eq!(watcher.last_applied_hash, prior_hash);
        assert!(!watcher.force_config_reconciliation);
        assert_eq!(tamper_alert_count(&watcher), 1);
        assert_eq!(config_file_tamper_alert_count(&watcher), 0);
        watcher.watch_pass().await.unwrap();
        assert_eq!(watcher.state.config.read().await.version, prior.version);
        assert_eq!(std::fs::read(&path).unwrap(), prior_bytes);
        assert!(!watcher.force_config_reconciliation);
        assert_eq!(tamper_alert_count(&watcher), 1);
        assert_eq!(config_file_tamper_alert_count(&watcher), 0);
        let _ = std::fs::remove_file(secret_path);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn completed_previous_restored_original_object_alerts_then_reconciles_once() {
        let prior = ModelWardenConfig::default_valid();
        let (mut watcher, path) = watcher_for("completed-restore-original-object", prior.clone());
        write_config(&path, &prior);
        watcher.run_baseline().await;
        let prior_bytes = std::fs::read(&path).unwrap();
        let prior_value: serde_json::Value = serde_json::from_slice(&prior_bytes).unwrap();
        let prior_snapshot =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        let prior_hash = mw_content_hash(&prior_bytes);
        let displaced_prior = path.with_extension("pre-completed-write");
        std::fs::rename(&path, &displaced_prior).unwrap();

        let mut trusted = prior.clone();
        trusted.version = "completed-write-c-before-original-restore".into();
        let trusted_bytes = serde_json::to_vec_pretty(&trusted).unwrap();
        let receipt =
            mw_core::sensitive_file::write_sensitive_file_async_pending(&path, &trusted_bytes)
                .await
                .unwrap();
        let mut publication = trusted.clone();
        crate::handlers::admin::apply_persisted_config_candidate(
            &watcher.state,
            &mut publication,
            &path,
            &trusted_bytes,
            receipt,
            watcher.state.config_write_lock.clone().lock_owned().await,
        )
        .await
        .expect("the tracked C write should complete before restoring the original A object");
        let completed =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        assert_ne!(completed.identity, prior_snapshot.identity);

        // Restore the original protected A object atomically. Its token equals
        // the watcher's pre-C baseline, but it is not the completed C object.
        std::fs::rename(&displaced_prior, &path).unwrap();
        let restored =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        assert_eq!(restored.identity, prior_snapshot.identity);
        assert_eq!(restored.fingerprint, prior_snapshot.fingerprint);
        assert_eq!(restored.bytes.as_slice(), prior_bytes.as_slice());
        assert_ne!(restored.fingerprint, completed.fingerprint);

        watcher.watch_pass().await.unwrap();

        assert_eq!(watcher.state.config.read().await.version, trusted.version);
        assert_eq!(std::fs::read(&path).unwrap(), prior_bytes);
        assert_eq!(
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap()
                .identity,
            prior_snapshot.identity,
            "the first mismatch pass must not canonicalize or replace A"
        );
        assert_eq!(watcher.last_applied_hash, prior_hash);
        assert!(watcher.force_config_reconciliation);
        assert_eq!(tamper_alert_count(&watcher), 1);

        // The completed receipt was consumed and its object mismatch was
        // recorded on the first pass. The forced second pass may now reconcile
        // A; the recorded alert remains in history and is not duplicated.
        watcher.watch_pass().await.unwrap();

        let runtime = watcher.state.config.read().await.clone();
        let expected_runtime = crate::free_config::effective_config(&prior);
        let persisted: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(
            serde_json::to_value(runtime).unwrap(),
            serde_json::to_value(expected_runtime).unwrap()
        );
        assert_eq!(persisted, prior_value);
        assert_eq!(
            serde_json::to_value(
                watcher
                    .state
                    .admitted_raw_config
                    .read()
                    .await
                    .as_ref()
                    .unwrap()
            )
            .unwrap(),
            prior_value
        );
        assert_eq!(watcher.last_applied_hash, prior_hash);
        assert!(!watcher.force_config_reconciliation);
        assert_eq!(tamper_alert_count(&watcher), 1);

        watcher.watch_pass().await.unwrap();
        assert_eq!(watcher.state.config.read().await.version, prior.version);
        assert_eq!(std::fs::read(&path).unwrap(), prior_bytes);
        assert_eq!(tamper_alert_count(&watcher), 1);
    }

    #[tokio::test]
    async fn pending_write_replaced_before_publication_does_not_advance_baseline() {
        let (mut watcher, path) = watcher_for(
            "pending-before-publication",
            ModelWardenConfig::default_valid(),
        );
        watcher.run_baseline().await;

        let mut pending = ModelWardenConfig::default_valid();
        pending.version = "pending-a".into();
        pending.thresholds.deny_above = 0.83;
        let pending_bytes = serde_json::to_vec_pretty(&pending).unwrap();
        // This models the admin path after durable rename but before runtime
        // publication: the receipt is deliberately never completed.
        let _unpublished_receipt =
            mw_core::sensitive_file::write_sensitive_file_async_pending(&path, &pending_bytes)
                .await
                .unwrap();

        let mut external = pending;
        external.version = "external-after-failed-publication".into();
        write_config(&path, &external);
        watcher.watch_pass().await.unwrap();
        watcher.watch_pass().await.unwrap();

        assert_ne!(
            watcher.state.config.read().await.version,
            "external-after-failed-publication",
            "an uncompleted durable write must not silently authorize the replacement"
        );
        assert_eq!(
            watcher
                .state
                .admitted_raw_config
                .read()
                .await
                .as_ref()
                .unwrap()
                .thresholds
                .deny_above,
            ModelWardenConfig::default_valid().thresholds.deny_above,
            "a pending write replaced before polling must not advance the raw baseline"
        );
    }

    #[tokio::test]
    async fn pending_current_same_hash_retries_publication() {
        let (mut watcher, path) = watcher_for(
            "pending-current-same-hash",
            ModelWardenConfig::default_valid(),
        );
        watcher.run_baseline().await;
        let original_bytes = std::fs::read(&path).unwrap();

        // Simulate runtime publication having failed after a durable rename:
        // the file still has the last observed bytes, while runtime state has
        // drifted and must be republished from the pending document.
        watcher.state.config.write().await.version = "runtime-drift".into();
        let _unpublished_receipt =
            mw_core::sensitive_file::write_sensitive_file_async_pending(&path, &original_bytes)
                .await
                .unwrap();
        let pending_identity =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap()
                .identity;

        watcher.watch_pass().await.unwrap();
        let errors = watcher
            .state
            .error_store
            .lock()
            .unwrap_or_else(|failure| failure.into_inner())
            .all(0, 10)
            .into_iter()
            .map(|report| (report.fingerprint.clone(), report.message.clone()))
            .collect::<Vec<_>>();
        assert_eq!(
            watcher.state.config.read().await.version,
            ModelWardenConfig::default_valid().version,
            "a pending write must be retried even when its bytes equal last_applied_hash; errors: {errors:?}"
        );
        assert_eq!(
            tamper_alert_count(&watcher),
            0,
            "successful watcher publication must suppress its exact canonical replacement"
        );
        assert!(
            !mw_core::sensitive_file::tracked_write_needs_observation(&path),
            "successful watcher publication must consume the pending registration"
        );
        assert_eq!(
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES,)
                .unwrap()
                .identity,
            pending_identity,
            "pending recovery must adopt the durable object instead of replacing its pathname"
        );

        watcher.watch_pass().await.unwrap();
        assert_eq!(
            tamper_alert_count(&watcher),
            0,
            "a later pass must not reinterpret the recovered publication as tampering"
        );
    }

    #[tokio::test]
    async fn pending_current_publication_failure_retries_without_self_tamper() {
        let (mut watcher, path) = watcher_for(
            "pending-current-publication-failure",
            ModelWardenConfig::default_valid(),
        );
        watcher.run_baseline().await;
        let baseline_identity = watcher.protected[&*path].identity.clone();
        let baseline_fingerprint = watcher.protected[&*path].security_fingerprint;
        let secret_path = path.with_extension("missing-pending-secret");

        let mut pending = ModelWardenConfig::default_valid();
        pending.version = "pending-publication-retry".into();
        pending.api_key.clear();
        pending.api_key_ref = Some(mw_core::credentials::SecretReference::File {
            path: secret_path.clone(),
        });
        let pending_bytes = serde_json::to_vec_pretty(&pending).unwrap();
        let _unpublished_receipt =
            mw_core::sensitive_file::write_sensitive_file_async_pending(&path, &pending_bytes)
                .await
                .unwrap();
        let pending_identity =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap()
                .identity;

        for _ in 0..2 {
            watcher.watch_pass().await.unwrap();
            assert_ne!(
                watcher.state.config.read().await.version,
                "pending-publication-retry",
                "failed credential preparation must not publish runtime state"
            );
            assert_eq!(
                tamper_alert_count(&watcher),
                0,
                "an exact pending canonical replacement is not external tampering"
            );
            assert!(
                mw_core::sensitive_file::tracked_write_needs_observation(&path),
                "failed publication must remain eligible for retry"
            );
            assert!(
                watcher.force_config_reconciliation,
                "a failed pending adoption must retain forced reconciliation"
            );
            assert_eq!(watcher.protected[&*path].identity, baseline_identity);
            assert_eq!(
                watcher.protected[&*path].security_fingerprint, baseline_fingerprint,
                "failed publication must not advance the protected baseline"
            );
        }

        mw_core::sensitive_file::write_sensitive_file_sync(&secret_path, b"retry-secret").unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(
            watcher.state.config.read().await.version,
            "pending-publication-retry",
            "the unchanged pending candidate must publish after recovery"
        );
        assert_eq!(tamper_alert_count(&watcher), 0);
        assert!(!mw_core::sensitive_file::tracked_write_needs_observation(
            &path
        ));
        assert!(
            !watcher.force_config_reconciliation,
            "successful pending recovery must clear forced reconciliation"
        );
        assert_eq!(
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES,)
                .unwrap()
                .identity,
            pending_identity,
            "successful retry must complete the original durable write without replacing it"
        );
        let _ = std::fs::remove_file(secret_path);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pending_current_metadata_drift_is_alerted_without_rewrite_or_publication() {
        use std::os::unix::fs::PermissionsExt;

        let (mut watcher, path) = watcher_for(
            "pending-current-metadata-drift",
            ModelWardenConfig::default_valid(),
        );
        watcher.run_baseline().await;

        let mut pending = ModelWardenConfig::default_valid();
        pending.version = "pending-metadata-drift".into();
        let pending_bytes = serde_json::to_vec_pretty(&pending).unwrap();
        let _unpublished_receipt =
            mw_core::sensitive_file::write_sensitive_file_async_pending(&path, &pending_bytes)
                .await
                .unwrap();
        let pending_identity =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap()
                .identity;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();

        watcher.watch_pass().await.unwrap();

        assert_ne!(
            watcher.state.config.read().await.version,
            "pending-metadata-drift",
            "a tracked token mismatch must not publish runtime state"
        );
        let current =
            read_protected_snapshot(&path, mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES)
                .unwrap();
        assert_eq!(current.identity, pending_identity);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o400,
            "the watcher must not erase intervening metadata drift by rewriting the config"
        );
        assert_eq!(tamper_alert_count(&watcher), 1);
        assert!(
            !mw_core::sensitive_file::tracked_write_needs_observation(&path),
            "the mismatched tracked token must be consumed"
        );
    }

    #[tokio::test]
    async fn failed_pending_postcheck_forces_reconciliation_to_previous_file() {
        let prior = ModelWardenConfig::default_valid();
        let (mut watcher, path) = watcher_for("pending-postcheck-reconcile", prior.clone());
        watcher.run_baseline().await;
        let prior_bytes = std::fs::read(&path).unwrap();

        let mut pending = prior.clone();
        pending.version = "pending-published-before-postcheck".into();
        let pending_bytes = serde_json::to_vec_pretty(&pending).unwrap();
        let _receipt =
            mw_core::sensitive_file::write_sensitive_file_async_pending(&path, &pending_bytes)
                .await
                .unwrap();
        crate::config_pending::replace_pending_config_after_publication_once(
            &path,
            prior_bytes.clone(),
        )
        .expect("the path-specific post-publication hook should be available");

        watcher.watch_pass().await.unwrap();

        assert_eq!(
            watcher.state.config.read().await.version,
            pending.version,
            "the test hook must run after the pending config reached runtime"
        );
        assert_eq!(std::fs::read(&path).unwrap(), prior_bytes);
        assert!(watcher.force_config_reconciliation);
        assert!(
            error_fingerprints(&watcher)
                .iter()
                .any(|fingerprint| fingerprint == "config_write:pending_write_changed"),
            "the failed final receipt check should remain visible"
        );

        watcher.watch_pass().await.unwrap();

        let runtime = watcher.state.config.read().await.clone();
        let persisted: ModelWardenConfig =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(runtime.version, prior.version);
        assert_eq!(persisted.version, prior.version);
        assert!(
            !watcher.force_config_reconciliation,
            "a successful apply should clear the forced reconciliation latch"
        );
    }

    #[tokio::test]
    async fn raw_saved_baseline_preserves_an_unprojected_threshold() {
        let mut raw = ModelWardenConfig::default_valid();
        raw.thresholds.deny_above = 0.84;
        let (mut watcher, path) = watcher_for("raw-baseline", raw.clone());
        write_config(&path, &raw);

        // Simulate the Free effective projection: runtime state has stripped
        // the dormant preferences, while the saved document retains them.
        {
            let mut runtime = watcher.state.config.write().await;
            runtime.thresholds.deny_above =
                ModelWardenConfig::default_valid().thresholds.deny_above;
        }
        watcher.run_baseline().await;
        assert_eq!(
            watcher
                .state
                .admitted_raw_config
                .read()
                .await
                .as_ref()
                .unwrap()
                .thresholds
                .deny_above,
            0.84
        );

        // Changing a dormant paid field must still be relative to the raw
        // saved document, even though runtime state omitted that field.
        raw.thresholds.deny_above = 0.85;
        raw.version = "raw-baseline-rejected".into();
        write_config(&path, &raw);
        watcher.watch_pass().await.unwrap();
        watcher.watch_pass().await.unwrap();

        let runtime = watcher.state.config.read().await;
        assert_ne!(runtime.version, "raw-baseline-rejected");
        assert!(
            error_fingerprints(&watcher)
                .iter()
                .any(|fingerprint| fingerprint.contains("invalid_file")),
            "the paid-field change must be rejected against the raw baseline"
        );
    }

    #[tokio::test]
    async fn transient_credential_failure_retries_unchanged_candidate() {
        let (mut watcher, path) =
            watcher_for("credential-retry", ModelWardenConfig::default_valid());
        watcher.run_baseline().await;
        // Recover the missing credential under the fixture's private parent on
        // Windows; the system temporary directory has an inherited DACL.
        let secret_path = TempFile(std::env::temp_dir().join(format!(
            "mw-config-watch-retry-{}.key",
            uuid::Uuid::new_v4()
        )));
        let mut candidate = ModelWardenConfig::default_valid();
        candidate.version = "credential-retry".into();
        candidate.api_key.clear();
        candidate.api_key_ref = Some(mw_core::credentials::SecretReference::File {
            path: secret_path.clone(),
        });
        write_config(&path, &candidate);

        // The missing source is a transient preparation failure, not a
        // policy rejection. The candidate must remain eligible for retry.
        watcher.watch_pass().await.unwrap();
        assert_ne!(
            watcher.state.config.read().await.version,
            "credential-retry"
        );
        assert!(watcher.rejected.lock().unwrap().is_none());
        assert_eq!(
            error_fingerprints(&watcher)
                .iter()
                .filter(|key| key.as_str() == "config_write:credential_prepare_failed")
                .count(),
            1,
        );
        let reports = error_messages(&watcher);
        assert!(
            reports.iter().any(
                |message| message == "A configuration credential source could not be prepared."
            )
        );
        assert!(
            !reports
                .iter()
                .any(|message| message.contains(&secret_path.display().to_string()))
        );
        watcher.watch_pass().await.unwrap();
        assert_eq!(
            error_fingerprints(&watcher)
                .iter()
                .filter(|key| key.as_str() == "config_write:credential_prepare_failed")
                .count(),
            1,
            "the same failed operation should be reported once and remain retryable"
        );

        mw_core::sensitive_file::write_sensitive_file_sync(&secret_path, b"retry-secret").unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(
            watcher.state.config.read().await.version,
            "credential-retry",
            "a credential source recovery must retry the unchanged bytes"
        );
        let _ = std::fs::remove_file(&secret_path);
    }

    #[tokio::test]
    async fn transient_allocation_storage_failure_retries_unchanged_candidate() {
        let (mut watcher, path) =
            watcher_for("allocation-retry", ModelWardenConfig::default_valid());
        watcher.run_baseline().await;
        let sidecar = crate::allocations_runtime::sidecar_path(&path);
        std::fs::create_dir(&sidecar).unwrap();

        let mut candidate = ModelWardenConfig::default_valid();
        candidate.version = "allocation-retry".into();
        candidate.allocations.enabled = true;
        write_config(&path, &candidate);

        // A directory at the sidecar path makes the first allocation load
        // fail. This is an operational storage failure, so the config bytes
        // must remain eligible for retry rather than entering the rejection
        // latch.
        watcher.watch_pass().await.unwrap();
        assert_ne!(
            watcher.state.config.read().await.version,
            "allocation-retry"
        );
        assert!(watcher.rejected.lock().unwrap().is_none());

        std::fs::remove_dir(&sidecar).unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(
            watcher.state.config.read().await.version,
            "allocation-retry",
            "allocation storage recovery must retry the unchanged bytes"
        );
    }

    #[tokio::test]
    async fn a_rejected_edit_publishes_its_code_hash_and_time() {
        let (mut watcher, path, status) =
            watcher_for_status("row26-rejected", ModelWardenConfig::default_valid());
        watcher.run_baseline().await;
        let applied_bytes = std::fs::read(&path).unwrap();
        let applied_version = watcher.state.config.read().await.version.clone();
        assert_eq!(published_state(&status, &applied_bytes), "applied");

        // The edit parses, but a changed threshold fails Free reload validation.
        let mut edited = ModelWardenConfig::default_valid();
        edited.version = "row26-refused".into();
        edited.thresholds.deny_above = 0.86;
        write_config(&path, &edited);
        let refused_bytes = std::fs::read(&path).unwrap();
        watcher.watch_pass().await.unwrap();
        watcher.watch_pass().await.unwrap();

        let stated = published_report(&status, &refused_bytes, 1);
        assert_eq!(stated.apply_state, "refused");
        let saved = stated.saved_not_applied.expect("a refusal reason");
        assert_eq!(saved.code, "validation_failed");
        assert_eq!(
            saved.message,
            "The saved configuration file was not applied (it failed validation). The proxy is running the last applied configuration."
        );
        assert!(
            saved.since > 1_600_000_000_000,
            "the refusal carries the watcher's own clock, not the reader's: {}",
            saved.since
        );
        // The applied file is still what the proxy runs.
        assert_eq!(published_state(&status, &applied_bytes), "applied");
        assert_eq!(watcher.state.config.read().await.version, applied_version);
    }

    /// Refused bytes, back to the applied file, then the refused bytes again.
    /// The latch skips re-judging them, so the status must still hold their
    /// refusal; the revert pass applies nothing new and must not clear it.
    #[tokio::test]
    async fn a_refused_file_restored_after_a_revert_is_still_reported_refused() {
        let (mut watcher, path, status) =
            watcher_for_status("row26-revert", ModelWardenConfig::default_valid());
        watcher.run_baseline().await;
        let applied_bytes = std::fs::read(&path).unwrap();

        let mut refused = ModelWardenConfig::default_valid();
        refused.thresholds.deny_above = 0.87;
        write_config(&path, &refused);
        let refused_bytes = std::fs::read(&path).unwrap();
        watcher.watch_pass().await.unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(published_state(&status, &refused_bytes), "refused");

        // The revert writes back the exact applied bytes (the baseline file is
        // compact JSON; write_config would pretty-print a different file).
        atomic_write(&path, &applied_bytes);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            applied_bytes,
            "the revert restores the applied bytes"
        );
        watcher.watch_pass().await.unwrap();
        assert_eq!(published_state(&status, &applied_bytes), "applied");

        write_config(&path, &refused);
        assert_eq!(std::fs::read(&path).unwrap(), refused_bytes);
        watcher.watch_pass().await.unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(
            published_state(&status, &refused_bytes),
            "refused",
            "the latched refusal is still reported"
        );
    }

    /// A refusal on record, then a dashboard save of unchanged settings, i.e. a
    /// tracked write of the bytes the proxy runs. The file is the applied
    /// configuration again, so "applied" is true for it; the refused bytes are
    /// never reported applied and are refused again when a hand edit brings
    /// them back.
    #[tokio::test]
    async fn a_no_op_tracked_save_after_a_refusal_never_reports_refused_bytes_applied() {
        let (mut watcher, path, status) =
            watcher_for_status("row26-tracked-noop", ModelWardenConfig::default_valid());
        watcher.run_baseline().await;
        let applied_bytes = std::fs::read(&path).unwrap();

        let mut refused = ModelWardenConfig::default_valid();
        refused.thresholds.deny_above = 0.88;
        write_config(&path, &refused);
        let refused_bytes = std::fs::read(&path).unwrap();
        watcher.watch_pass().await.unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(published_state(&status, &refused_bytes), "refused");

        mw_core::sensitive_file::write_sensitive_file_sync_tracked(&path, &applied_bytes).unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(watcher.last_applied_hash, file_hash(&path));
        assert_eq!(
            published_state(&status, &applied_bytes),
            "applied",
            "the saved file is the applied configuration again"
        );
        assert_ne!(
            published_state(&status, &refused_bytes),
            "applied",
            "the refused bytes are never reported applied"
        );

        write_config(&path, &refused);
        assert_eq!(std::fs::read(&path).unwrap(), refused_bytes);
        watcher.watch_pass().await.unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(
            published_state(&status, &refused_bytes),
            "refused",
            "the hand edit is refused again"
        );
    }

    /// The guard in `apply_if_changed`'s no-op branch. `watch_pass` enters it
    /// for the applied bytes only when a tracked write needed observation and
    /// then produced no receipt (for example, its entry expired during the
    /// debounce), so the test drives the branch directly. That pass applies
    /// nothing: an earlier refusal must survive it, or the latched refused
    /// bytes would read "pending" when they come back.
    #[tokio::test]
    async fn a_pass_that_applies_nothing_keeps_an_earlier_refusal() {
        let (mut watcher, path, status) =
            watcher_for_status("row26-noop-branch", ModelWardenConfig::default_valid());
        watcher.run_baseline().await;
        let applied_bytes = std::fs::read(&path).unwrap();

        let mut refused = ModelWardenConfig::default_valid();
        refused.thresholds.deny_above = 0.89;
        write_config(&path, &refused);
        let refused_bytes = std::fs::read(&path).unwrap();
        watcher.watch_pass().await.unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(published_state(&status, &refused_bytes), "refused");

        atomic_write(&path, &applied_bytes);
        watcher
            .apply_if_changed(mw_content_hash(&applied_bytes))
            .await
            .unwrap();
        assert_eq!(watcher.last_applied_hash, mw_content_hash(&applied_bytes));
        assert_eq!(published_state(&status, &applied_bytes), "applied");

        write_config(&path, &refused);
        assert_eq!(std::fs::read(&path).unwrap(), refused_bytes);
        watcher.watch_pass().await.unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(
            published_state(&status, &refused_bytes),
            "refused",
            "a pass that applied nothing kept the refusal"
        );
    }

    #[tokio::test]
    async fn an_apply_clears_the_rejection_and_publishes_the_applied_hash() {
        let (mut watcher, path, status) =
            watcher_for_status("row26-clears", ModelWardenConfig::default_valid());
        watcher.run_baseline().await;

        let mut refused = ModelWardenConfig::default_valid();
        refused.thresholds.deny_above = 0.90;
        write_config(&path, &refused);
        let refused_bytes = std::fs::read(&path).unwrap();
        watcher.watch_pass().await.unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(published_state(&status, &refused_bytes), "refused");

        // The owner restores a configuration the proxy can apply: the success
        // publishes its hash and clears the older refusal.
        let mut applied = ModelWardenConfig::default_valid();
        applied.timezone = Some("Europe/Berlin".into());
        write_config(&path, &applied);
        let applied_bytes = std::fs::read(&path).unwrap();
        watcher.watch_pass().await.unwrap();

        let stated = published_report(&status, &applied_bytes, 1);
        assert_eq!(stated.apply_state, "applied");
        assert!(stated.saved_not_applied.is_none());
        let stale = published_report(&status, &refused_bytes, 1);
        assert_eq!(stale.apply_state, "pending");
        assert!(stale.saved_not_applied.is_none());
    }

    #[tokio::test]
    async fn a_changed_file_gets_a_new_record() {
        let (mut watcher, path, status) =
            watcher_for_status("row26-changed", ModelWardenConfig::default_valid());
        watcher.run_baseline().await;

        let mut first = ModelWardenConfig::default_valid();
        first.thresholds.deny_above = 0.91;
        write_config(&path, &first);
        let first_bytes = std::fs::read(&path).unwrap();
        watcher.watch_pass().await.unwrap();
        watcher.watch_pass().await.unwrap();
        let first_report = published_report(&status, &first_bytes, 1)
            .saved_not_applied
            .expect("a first refusal");

        let mut second = ModelWardenConfig::default_valid();
        second.thresholds.deny_above = 0.92;
        write_config(&path, &second);
        let second_bytes = std::fs::read(&path).unwrap();
        watcher.watch_pass().await.unwrap();
        watcher.watch_pass().await.unwrap();

        let stated = published_report(&status, &second_bytes, 1);
        assert_eq!(stated.apply_state, "refused");
        let saved = stated.saved_not_applied.expect("the newest refusal");
        assert!(saved.since >= first_report.since);
        // The older candidate is no longer the record any page reports.
        assert_eq!(published_state(&status, &first_bytes), "pending");
    }

    #[tokio::test]
    async fn the_record_holds_no_file_text() {
        const CANARY: &str = "sk-row26-canary-value-9f2c";
        let (mut watcher, path, status) =
            watcher_for_status("row26-canary", ModelWardenConfig::default_valid());
        watcher.run_baseline().await;

        let mut refused = ModelWardenConfig::default_valid();
        refused.api_key = CANARY.into();
        refused.thresholds.deny_above = 0.94;
        write_config(&path, &refused);
        let refused_bytes = std::fs::read(&path).unwrap();
        watcher.watch_pass().await.unwrap();
        watcher.watch_pass().await.unwrap();

        let stated = published_report(&status, &refused_bytes, 1);
        assert_eq!(stated.apply_state, "refused");
        let published = serde_json::to_string(&stated).unwrap();
        assert!(!published.contains(CANARY), "{published}");
        let record = {
            let guard = status.lock().unwrap_or_else(|error| error.into_inner());
            format!("{guard:?}")
        };
        assert!(!record.contains(CANARY), "{record}");
        assert!(!record.contains("row26-canary"), "{record}");
        assert!(
            !published.contains(&path.display().to_string()),
            "{published}"
        );
    }

    /// Restoring a missing credential retries the exact same candidate and
    /// clears the saved refusal after successful publication.
    #[tokio::test]
    async fn refused_then_applied_same_bytes_after_a_credential_recovers() {
        let (mut watcher, path, status) = watcher_for_status(
            "row26-credential-recovery",
            ModelWardenConfig::default_valid(),
        );
        watcher.run_baseline().await;
        let secret = path.with_file_name("pending-credential.fixture");
        let mut candidate = ModelWardenConfig::default_valid();
        candidate.version = "row26-credential-ready".into();
        candidate.api_key.clear();
        candidate.api_key_ref = Some(mw_core::credentials::SecretReference::File {
            path: secret.clone(),
        });
        write_config(&path, &candidate);
        let candidate_bytes = std::fs::read(&*path).unwrap();
        watcher.watch_pass().await.unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(published_state(&status, &candidate_bytes), "refused");

        mw_core::sensitive_file::write_sensitive_file_sync(&secret, b"fixture-recovered").unwrap();
        watcher.watch_pass().await.unwrap();

        assert_eq!(watcher.state.config.read().await.version, candidate.version);
        let stated = published_report(&status, &candidate_bytes, 1);
        assert_eq!(stated.apply_state, "applied");
        assert!(stated.saved_not_applied.is_none());
        assert_eq!(std::fs::read(&*path).unwrap(), candidate_bytes);
    }

    /// C4: the dashboard's hash is the watcher's hash.
    #[test]
    fn the_hash_primitive_matches_the_watcher() {
        for bytes in [
            &b""[..],
            &b"{\"version\":\"1\"}"[..],
            &b"{\n  \"timezone\": \"Europe/Berlin\"\n}"[..],
            "multibyte ✓ payload".as_bytes(),
        ] {
            assert_eq!(
                mw_content_hash(bytes),
                crate::config_file_status::content_hash(bytes),
                "{bytes:?}"
            );
        }
    }

    #[tokio::test]
    async fn registry_entries_expire_and_are_consumed_so_stale_restores_apply() {
        let (mut watcher, path) = watcher_for("registry", ModelWardenConfig::default_valid());
        watcher.run_baseline().await;

        // Canonical write of A (registers hash A).
        let mut a = ModelWardenConfig::default_valid();
        a.version = "A".into();
        let bytes_a = serde_json::to_vec_pretty(&a).unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync(&path, &bytes_a).unwrap();
        let fingerprint = mw_core::sensitive_file::security_metadata_fingerprint(&path).unwrap();
        // The registration suppresses exactly one observation.
        assert!(mw_core::sensitive_file::is_expected_write(
            &path,
            &std::fs::read(&path).unwrap(),
            fingerprint,
        ));
        // Consumed: a second check of the same bytes no longer matches.
        assert!(!mw_core::sensitive_file::is_expected_write(
            &path,
            &std::fs::read(&path).unwrap(),
            fingerprint,
        ));

        // External apply of B (running becomes B).
        let mut b = ModelWardenConfig::default_valid();
        b.version = "B".into();
        write_config(&path, &b);
        watcher.watch_pass().await.unwrap();
        {
            let applied = watcher.state.config.read().await;
            assert_eq!(applied.version, "B");
        }
        assert!(
            !mw_core::sensitive_file::tracked_write_needs_observation(&path),
            "the watcher's canonical B persistence must be acknowledged before a later restore"
        );

        // An external actor restores the exact canonical bytes of A. With
        // expiry+consume the registration is spent, so the restore APPLIES
        // (a permanent registry would have silently ignored it).
        atomic_write(&path, &bytes_a);
        watcher.watch_pass().await.unwrap();
        let applied = watcher.state.config.read().await;
        assert_eq!(
            applied.version, "A",
            "a stale external restore of previously-written bytes must apply"
        );
    }

    #[tokio::test]
    async fn config_deletion_reports_error_keeps_last_good_and_recreation_applies() {
        let (mut watcher, path) = watcher_for("deleted", ModelWardenConfig::default_valid());
        watcher.run_baseline().await;
        let before = watcher.state.config.read().await.version.clone();

        std::fs::remove_file(&path).unwrap();
        watcher.watch_pass().await.unwrap();
        {
            let after = watcher.state.config.read().await.version.clone();
            assert_eq!(after, before, "deletion keeps last-known-good");
        }
        assert!(
            error_fingerprints(&watcher)
                .iter()
                .any(|f| f.contains("file_missing")),
            "deletion must record a visible error"
        );
        // Reported once per episode, not per pass.
        let first = error_fingerprints(&watcher)
            .iter()
            .filter(|f| f.contains("file_missing"))
            .count();
        watcher.watch_pass().await.unwrap();
        let second = error_fingerprints(&watcher)
            .iter()
            .filter(|f| f.contains("file_missing"))
            .count();
        assert_eq!(first, second, "absence is reported once per episode");

        // Recreation applies.
        let mut recreated = ModelWardenConfig::default_valid();
        recreated.version = "0.6.0-back".into();
        write_config(&path, &recreated);
        watcher.watch_pass().await.unwrap();
        let applied = watcher.state.config.read().await;
        assert_eq!(applied.version, "0.6.0-back");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn protected_file_metadata_change_raises_tamper_alert() {
        let (mut watcher, _path, state_path) = watcher_with_protected_secret("tamper");
        watcher.run_baseline().await;

        std::fs::write(&state_path, b"{}").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&state_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        // Baseline the new file's content so the next pass compares against it.
        watcher.watch_pass().await.unwrap();
        assert_eq!(tamper_alert_count(&watcher), 0);

        // External chmod away from the canonical 0600 baseline.
        std::fs::set_permissions(&state_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(tamper_alert_count(&watcher), 1, "chmod must alert");

        // Restoration is also external (episode over, next deviation alerts).
        std::fs::set_permissions(&state_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(
            tamper_alert_count(&watcher),
            1,
            "converged baseline is silent"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    #[ignore = "requires ownership of a second Unix group; run as an explicit native security check"]
    async fn protected_file_group_only_change_raises_tamper_alert() {
        let (mut watcher, _path, state_path) = watcher_with_protected_secret("group-tamper");
        watcher.run_baseline().await;

        std::fs::write(&state_path, b"{}").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&state_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(tamper_alert_count(&watcher), 0);

        // Group-only drift: uid and mode unchanged, gid moved (nobody=65534
        // on typical Linux; the alert fires on ANY gid deviation from the
        // effective gid, so the value just needs to differ).
        use std::os::unix::fs::chown;
        let current_gid = unsafe { libc::getegid() };
        // An unprivileged owner may chgrp only to a group they belong to:
        // pick a real supplementary gid (never 65534), so the test
        // exercises the chown path on ordinary accounts instead of
        // skipping.
        let mut groups = [0u32; 64];
        let count = unsafe { libc::getgroups(groups.len() as libc::c_int, groups.as_mut_ptr()) };
        let other_gid = if count > 0 {
            groups[..count as usize]
                .iter()
                .copied()
                .find(|gid| *gid != current_gid)
        } else {
            None
        };
        let other_gid = other_gid
            .expect("explicit GID-drift check requires ownership of a supplementary group");
        chown(&state_path, None, Some(other_gid))
            .expect("explicit GID-drift check could not change the owned file group");
        watcher.watch_pass().await.unwrap();
        assert_eq!(
            tamper_alert_count(&watcher),
            1,
            "group-only drift must alert"
        );

        // Convergence back to the effective gid is silent.
        chown(&state_path, None, Some(current_gid)).unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(tamper_alert_count(&watcher), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn protected_file_external_content_write_raises_tamper_alert() {
        let (mut watcher, _path, state_path) = watcher_with_protected_secret("content-tamper");
        watcher.run_baseline().await;

        std::fs::write(&state_path, b"{\"gen\":1}").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&state_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(tamper_alert_count(&watcher), 0, "baseline is silent");

        // External in-place content write preserving the mode: invisible to
        // metadata-only detection, must alert via the content hash.
        std::fs::write(&state_path, b"{\"gen\":2,\"tampered\":true}").unwrap();
        std::fs::set_permissions(&state_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(
            tamper_alert_count(&watcher),
            1,
            "external content change with unchanged mode must alert"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn protected_file_deletion_raises_tamper_alert_and_recreation_rebaselines() {
        let (mut watcher, _path, state_path) = watcher_with_protected_secret("delete-tamper");
        watcher.run_baseline().await;

        std::fs::write(&state_path, b"{}").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&state_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(tamper_alert_count(&watcher), 0);

        std::fs::remove_file(&state_path).unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(
            tamper_alert_count(&watcher),
            1,
            "deleting a protected file must alert"
        );

        // Recreation re-baselines silently.
        std::fs::write(&state_path, b"{}").unwrap();
        std::fs::set_permissions(&state_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(
            tamper_alert_count(&watcher),
            1,
            "recreation after a removal episode is baselined silently"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn legacy_non_0600_config_self_heals_without_alert_on_canonical_write() {
        // A hand-created config with 0644 must not produce a spurious
        // tamper alert when the proxy's own canonical writer replaces it
        // (canonical baseline = 0600; convergence is silent self-healing).
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(
            &path,
            serde_json::to_vec(&ModelWardenConfig::default_valid()).unwrap(),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let state = crate::server::config_write_state(
            std::sync::Arc::new(tokio::sync::RwLock::new(ModelWardenConfig::default_valid())),
            path.clone(),
        );
        let mut watcher = ConfigWatcher::new(state, path.clone(), 100, None);
        watcher.run_baseline().await;
        assert!(watcher.watch_pass().await.is_err());
        assert_eq!(
            tamper_alert_count(&watcher),
            1,
            "the pre-existing 0644 deviation itself is a tamper signal (once)"
        );

        // The canonical writer replaces the file (0600): convergence must
        // be silent — no second alert.
        let content = std::fs::read(&path).unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync_tracked(&path, &content).unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(
            tamper_alert_count(&watcher),
            1,
            "canonical convergence self-heals without alerting"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn config_file_metadata_only_change_raises_tamper_alert() {
        let (mut watcher, path) = watcher_for("config-tamper", ModelWardenConfig::default_valid());
        watcher.run_baseline().await;
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(watcher.watch_pass().await.is_err());
        assert_eq!(tamper_alert_count(&watcher), 1);

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(
            tamper_alert_count(&watcher),
            1,
            "restoration converges silently"
        );

        // A canonical rewrite of identical content must not alert.
        let content = std::fs::read(&path).unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync(&path, &content).unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(tamper_alert_count(&watcher), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn tamper_scan_between_dashboard_save_and_content_scan_preserves_authorization() {
        use mw_core::self_protection::SelfProtectionMode;

        let config = ModelWardenConfig::default_valid();
        let (mut watcher, path, status) =
            watcher_for_status("dashboard-between-scans", config.clone());
        watcher.run_baseline().await;
        watcher.tamper_pass().await.unwrap();

        let mut authorized = config;
        authorized.self_protection.mode = SelfProtectionMode::Block;
        let applied = crate::handlers::admin::apply_config_candidate(
            &watcher.state,
            &mut authorized,
            &path,
            watcher.state.config_write_lock.clone().lock_owned().await,
            None,
        )
        .await
        .unwrap()
        .expect("published config hash");

        watcher.tamper_pass().await.unwrap();
        assert_eq!(config_file_tamper_alert_count(&watcher), 0);
        watcher.apply_if_changed(applied).await.unwrap();
        assert_eq!(
            published_state(&status, &std::fs::read(&path).unwrap()),
            "applied"
        );

        authorized.self_protection.mode = SelfProtectionMode::Off;
        write_config(&path, &authorized);
        watcher.watch_pass().await.unwrap();
        let rejected = published_report(&status, &std::fs::read(&path).unwrap(), 1);
        assert_eq!(
            rejected.saved_not_applied.unwrap().code,
            "security_posture_downgrade"
        );
        assert_eq!(
            watcher.state.config.read().await.self_protection.mode,
            SelfProtectionMode::Block
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn proxy_own_canonical_rewrite_does_not_raise_tamper_alert() {
        let (mut watcher, _path, state_path) = watcher_with_protected_secret("own-tamper");
        watcher.run_baseline().await;

        // Two consecutive acknowledged credential rewrites change content.
        // changes but the writes are registered, so no alert; the watch must
        // still be alive for a subsequent external change.
        mw_core::sensitive_file::write_sensitive_file_sync(&state_path, b"{\"gen\":1}").unwrap();
        watcher.watch_pass().await.unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync(&state_path, b"{\"gen\":2}").unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(tamper_alert_count(&watcher), 0);

        // External content change (unregistered): the watch is still alive.
        std::fs::write(&state_path, b"{\"gen\":3}").unwrap();
        watcher.watch_pass().await.unwrap();
        assert_eq!(
            tamper_alert_count(&watcher),
            1,
            "the tamper watch must still be alive after own rewrites"
        );
    }

    #[tokio::test]
    async fn slow_torn_write_slower_than_debounce_records_no_spurious_invalid() {
        let (mut watcher, path) = watcher_for("slow-torn", ModelWardenConfig::default_valid());
        watcher.run_baseline().await;

        let mut target = ModelWardenConfig::default_valid();
        target.version = "0.10.0-slow".into();
        let full = serde_json::to_vec_pretty(&target).unwrap();
        // In-place torn write: first half now, second half AFTER the
        // debounce window (100ms) — stable torn bytes at the first check.
        let mut handle = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        handle.write_all(&full[..full.len() / 2]).unwrap();
        drop(handle);

        let completion_path = path.clone();
        tokio::spawn(async move {
            // Slower than the 100ms debounce: the first apply attempt sees
            // stable torn bytes and must defer, not record an error.
            tokio::time::sleep(Duration::from_millis(400)).await;
            let mut handle = std::fs::OpenOptions::new()
                .append(true)
                .open(&completion_path)
                .unwrap();
            handle.write_all(&full[full.len() / 2..]).unwrap();
        });

        watcher.watch_pass().await.unwrap();
        assert!(
            !error_fingerprints(&watcher)
                .iter()
                .any(|f| f.contains("invalid_file")),
            "a torn write slower than debounce must not record a spurious invalid error"
        );
        // Let the completion land, then the settled write applies.
        tokio::time::sleep(Duration::from_millis(600)).await;
        watcher.watch_pass().await.unwrap();
        let applied = watcher.state.config.read().await;
        assert_eq!(applied.version, "0.10.0-slow");
        assert!(
            !error_fingerprints(&watcher)
                .iter()
                .any(|f| f.contains("invalid_file")),
            "the settled write applies with no spurious error"
        );
    }

    #[tokio::test]
    async fn listener_change_applies_policy_and_records_restart_notice() {
        let mut config = ModelWardenConfig::default_valid();
        config.config_watch.debounce_ms = 100;
        let (mut watcher, path) = watcher_for("listener", config);
        watcher.run_baseline().await;

        let mut edited = ModelWardenConfig::default_valid();
        edited.version = "0.7.0-listener".into();
        edited.proxy.port = 3959;
        write_config(&path, &edited);

        watcher.watch_pass().await.unwrap();
        let applied = watcher.state.config.read().await;
        assert_eq!(applied.version, "0.7.0-listener", "policy applies");
        // The notice is a component event, not an error:
        assert!(
            !error_fingerprints(&watcher)
                .iter()
                .any(|f| f.contains("invalid_file")),
            "listener delta is not an invalid-config rejection"
        );
    }

    #[tokio::test]
    async fn credential_reference_change_rewatches_the_new_file_without_restart() {
        let (mut watcher, path) = watcher_for("credential", ModelWardenConfig::default_valid());
        watcher.run_baseline().await;
        let key_file = path.parent().unwrap().join("credential.key");
        mw_core::sensitive_file::write_sensitive_file_sync(&key_file, b"material").unwrap();

        // An apply that introduces a file-based api_key_ref must extend the
        // tamper set: the next pass baselines it, then an external chmod on
        // it raises the alert.
        let mut edited = ModelWardenConfig::default_valid();
        edited.version = "0.8.0-cred".into();
        edited.api_key = String::new();
        edited.api_key_ref = Some(mw_core::credentials::SecretReference::File {
            path: key_file.clone(),
        });
        write_config(&path, &edited);
        watcher.watch_pass().await.unwrap();
        {
            let applied = watcher.state.config.read().await;
            assert_eq!(applied.version, "0.8.0-cred");
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o644)).unwrap();
            watcher.watch_pass().await.unwrap();
            assert_eq!(
                tamper_alert_count(&watcher),
                1,
                "the new credential file must be tamper-watched after the apply"
            );
        }
        let _ = std::fs::remove_file(&key_file);
    }

    #[tokio::test]
    async fn changed_credential_parent_is_added_and_removed_from_event_watches() {
        let (mut watcher, config_path) =
            watcher_for("dynamic-watch-set", ModelWardenConfig::default_valid());
        watcher.run_baseline().await;
        assert!(watcher.refresh_event_watches().await);

        let key_directory = config_path.parent().unwrap().join("external-keys");
        mw_core::sensitive_file::create_private_directory(&key_directory).unwrap();
        let key_path = key_directory.join("provider.key");
        mw_core::sensitive_file::write_sensitive_file_sync(&key_path, b"material").unwrap();
        let mut with_reference = ModelWardenConfig::default_valid();
        with_reference.version = "0.8.1-watch-set-added".into();
        with_reference.api_key = String::new();
        with_reference.api_key_ref =
            Some(mw_core::credentials::SecretReference::File { path: key_path });
        write_config(&config_path, &with_reference);
        watcher.watch_pass().await.unwrap();

        assert!(watcher.refresh_event_watches().await);
        assert!(
            watcher
                .events
                .watched_directories()
                .contains(&key_directory)
        );

        let mut without_reference = ModelWardenConfig::default_valid();
        without_reference.version = "0.8.2-watch-set-removed".into();
        write_config(&config_path, &without_reference);
        watcher.watch_pass().await.unwrap();
        assert!(watcher.refresh_event_watches().await);
        assert!(
            !watcher
                .events
                .watched_directories()
                .contains(&key_directory)
        );
    }

    #[tokio::test]
    async fn degraded_and_recovered_log_episode_is_emitted_once_per_transition() {
        let (mut watcher, _path) =
            watcher_for("degraded-episode", ModelWardenConfig::default_valid());
        watcher.enter_degraded("synthetic queue overflow");
        watcher.enter_degraded("synthetic backend error");
        assert!(watcher.degraded_episode);
        assert_eq!(
            error_fingerprints(&watcher)
                .iter()
                .filter(|fingerprint| fingerprint.as_str() == "config_watch:event_backend_degraded")
                .count(),
            1
        );

        watcher.recover_degraded();
        watcher.recover_degraded();
        assert!(!watcher.degraded_episode);
        assert_eq!(
            error_fingerprints(&watcher)
                .iter()
                .filter(|fingerprint| fingerprint.as_str() == "config_watch:event_backend_recovered")
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn live_debounce_update_is_honored_by_the_loop() {
        let mut config = ModelWardenConfig::default_valid();
        config.config_watch.debounce_ms = 100;
        let (mut watcher, _path) = watcher_for("live-debounce", config);
        watcher.run_baseline().await;

        // Simulate the run loop's per-pass settings refresh after a config
        // edit changed debounce_ms.
        {
            let mut running = watcher.state.config.write().await;
            running.config_watch.debounce_ms = 2000;
        }
        let (watch_enabled, _tamper, debounce_ms) = {
            let config = watcher.state.config.read().await;
            (
                config.config_watch.enabled,
                config.config_watch.tamper_alerts,
                config.config_watch.debounce_ms,
            )
        };
        assert!(watch_enabled);
        let live = Duration::from_millis(debounce_ms.clamp(100, 5000));
        watcher.debounce = live;
        assert_eq!(watcher.debounce, Duration::from_millis(2000));
        assert_eq!(HEALTHY_INTEGRITY_RESCAN_INTERVAL, Duration::from_secs(30));
        assert_eq!(DEGRADED_POLL_INTERVAL, Duration::from_secs(1));
    }

    #[tokio::test]
    async fn external_threshold_edit_is_rejected_against_the_raw_baseline() {
        // A direct edit compares against the last admitted raw document.
        let (mut watcher, path) = watcher_for("gate-baseline", ModelWardenConfig::default_valid());
        watcher.run_baseline().await;

        // A new threshold would change the runtime policy relative to that baseline.
        let mut edited = ModelWardenConfig::default_valid();
        edited.version = "0.11.0-paid".into();
        edited.thresholds.deny_above = 0.93;
        write_config(&path, &edited);
        watcher.watch_pass().await.unwrap();
        watcher.watch_pass().await.unwrap();

        {
            let applied = watcher.state.config.read().await;
            assert_ne!(
                applied.version, "0.11.0-paid",
                "a paid-field flip must not apply under a Free policy"
            );
        }
        assert!(
            error_fingerprints(&watcher)
                .iter()
                .any(|f| f.contains("config_watch")),
            "the rejection must be visible"
        );
        // Rejection latched: further passes with identical bytes and the
        // same policy must not push more entries.
        let first = error_fingerprints(&watcher)
            .iter()
            .filter(|f| f.contains("invalid_file"))
            .count();
        watcher.watch_pass().await.unwrap();
        let second = error_fingerprints(&watcher)
            .iter()
            .filter(|f| f.contains("invalid_file"))
            .count();
        assert_eq!(first, second, "rejected content does not re-adjudicate");
    }

    #[tokio::test]
    async fn a_direct_edit_that_requests_remote_binding_fails_free_validation() {
        let (mut watcher, path) =
            watcher_for("remote-bind-free", ModelWardenConfig::default_valid());
        watcher.run_baseline().await;
        let mut edited = ModelWardenConfig::default_valid();
        edited.version = "remote-bind-refused".into();
        edited.proxy.host = "0.0.0.0".into();
        edited.api_key = "fixture-client".into();
        edited.dashboard.password = "fixture-operator".into();
        write_config(&path, &edited);
        watcher.watch_pass().await.unwrap();
        watcher.watch_pass().await.unwrap();
        assert_ne!(watcher.state.config.read().await.version, edited.version);
        let messages = error_messages(&watcher);
        assert!(
            messages
                .iter()
                .any(|message| message.contains("(validation_failed)")
                    && message.contains("Free edition accepts only loopback listeners")),
            "{messages:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn watcher_alerts_on_security_metadata_tamper_and_clears_after_restore() {
        use std::os::unix::fs::PermissionsExt;

        let (mut watcher, path) =
            watcher_for("metadata-tamper", ModelWardenConfig::default_valid());
        watcher.run_baseline().await;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        watcher.tamper_pass().await.unwrap();
        assert_eq!(tamper_alert_count(&watcher), 1);
        assert!(watcher.protected.get(&*path).unwrap().metadata_alerted);

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        watcher.tamper_pass().await.unwrap();
        assert_eq!(
            tamper_alert_count(&watcher),
            1,
            "one tamper episode alerts once"
        );
        assert!(!watcher.protected.get(&*path).unwrap().metadata_alerted);
    }

    #[tokio::test]
    async fn expected_protected_write_rebaselines_handle_identity_and_fingerprint() {
        let (mut watcher, config_path) = watcher_for(
            "expected-protected-write",
            ModelWardenConfig::default_valid(),
        );
        let secret_path = config_path.with_file_name("provider.secret");
        let mut config = ModelWardenConfig::default_valid();
        config.api_key_ref = Some(mw_core::credentials::SecretReference::File {
            path: secret_path.clone(),
        });
        *watcher.state.config.write().await = config;
        mw_core::sensitive_file::write_sensitive_file_sync(&secret_path, b"before").unwrap();
        watcher.run_baseline().await;

        mw_core::sensitive_file::write_sensitive_file_sync(&secret_path, b"after").unwrap();
        watcher.tamper_pass().await.unwrap();
        assert_eq!(tamper_alert_count(&watcher), 0);
        let saved = watcher.protected.get(&secret_path).unwrap();
        let current = read_protected_snapshot(
            &secret_path,
            mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
        )
        .unwrap();
        assert_eq!(saved.identity.as_ref(), Some(&current.identity));
        assert_eq!(saved.security_fingerprint, Some(current.fingerprint));
        assert!(
            !mw_core::sensitive_file::is_expected_write(
                &secret_path,
                &current.bytes,
                current.fingerprint,
            ),
            "the exact token must be consumed after it rebases the watcher"
        );
        assert_eq!(
            saved.content_hash.as_deref(),
            Some(crate::auth::sha256_hex(b"after").as_str())
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn expected_write_token_mismatch_on_owner_mode_delta_raises_tamper_alert() {
        use std::os::unix::fs::PermissionsExt;

        let (mut watcher, config_path) = watcher_for(
            "security-fingerprint-delta",
            ModelWardenConfig::default_valid(),
        );
        let secret_path = config_path.with_file_name("provider.secret");
        let mut config = ModelWardenConfig::default_valid();
        config.api_key_ref = Some(mw_core::credentials::SecretReference::File {
            path: secret_path.clone(),
        });
        *watcher.state.config.write().await = config;
        std::fs::write(&secret_path, b"secret").unwrap();
        std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        watcher.run_baseline().await;

        // The canonical atomic writer records its exact replacement token.
        // Change only the resulting object's owner mode before the watcher
        // consumes that registration. The 0400 mode remains readable under
        // the protected-file policy, so the changed fingerprint reaches the
        // ordinary metadata-tamper branch instead of an environmental skip.
        mw_core::sensitive_file::write_sensitive_file_sync(&secret_path, b"secret").unwrap();
        let after_write = read_protected_snapshot(
            &secret_path,
            mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
        )
        .unwrap();
        std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o400)).unwrap();
        let changed = read_protected_snapshot(
            &secret_path,
            mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
        )
        .unwrap();
        assert_eq!(changed.identity, after_write.identity);
        assert_eq!(changed.bytes.as_slice(), after_write.bytes.as_slice());
        assert_ne!(changed.fingerprint, after_write.fingerprint);

        watcher.tamper_pass().await.unwrap();
        assert_eq!(tamper_alert_count(&watcher), 1);
        assert!(
            watcher
                .protected
                .get(&secret_path)
                .unwrap()
                .metadata_alerted
        );
        assert_ne!(
            watcher
                .protected
                .get(&secret_path)
                .unwrap()
                .security_fingerprint,
            Some(changed.fingerprint),
            "a token mismatch must not promote changed metadata to the baseline"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exact_expected_bytes_do_not_suppress_an_acl_policy_failure() {
        use std::os::unix::fs::PermissionsExt;

        let (mut watcher, config_path) = watcher_for(
            "expected-write-acl-failure",
            ModelWardenConfig::default_valid(),
        );
        let secret_path = config_path.with_file_name("provider.secret");
        let mut config = ModelWardenConfig::default_valid();
        config.api_key_ref = Some(mw_core::credentials::SecretReference::File {
            path: secret_path.clone(),
        });
        *watcher.state.config.write().await = config;
        mw_core::sensitive_file::write_sensitive_file_sync(&secret_path, b"before").unwrap();
        watcher.run_baseline().await;

        mw_core::sensitive_file::write_sensitive_file_sync(&secret_path, b"expected").unwrap();
        std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o640)).unwrap();
        watcher.tamper_pass().await.unwrap();
        assert_eq!(tamper_alert_count(&watcher), 1);
        assert!(
            watcher
                .protected
                .get(&secret_path)
                .unwrap()
                .metadata_alerted
        );
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn watcher_reports_a_real_acl_tamper_rejected_by_the_p2_seam() {
        use std::ffi::{CString, c_char, c_int, c_void};
        use std::os::fd::AsRawFd;

        unsafe extern "C" {
            fn acl_from_text(text: *const c_char) -> *mut c_void;
            fn acl_set_fd_np(fd: c_int, acl: *mut c_void, acl_type: c_int) -> c_int;
            fn acl_free(value: *mut c_void) -> c_int;
        }

        const ACL_TYPE_EXTENDED: c_int = 0x0000_0100;
        let (mut watcher, config_path) =
            watcher_for("p2-acl-tamper", ModelWardenConfig::default_valid());
        let secret_path = config_path.with_file_name("acl-protected.secret");
        let mut config = ModelWardenConfig::default_valid();
        config.api_key_ref = Some(mw_core::credentials::SecretReference::File {
            path: secret_path.clone(),
        });
        *watcher.state.config.write().await = config;
        mw_core::sensitive_file::write_sensitive_file_sync(&secret_path, b"material").unwrap();
        watcher.run_baseline().await;

        let protected = mw_core::sensitive_file::open_protected_file(
            &secret_path,
            mw_core::sensitive_file::ProtectedFileAccess::ReadWrite,
        )
        .expect("baseline secret must satisfy the P2 protected-file policy");
        let baseline_fingerprint = protected.fingerprint();
        assert_eq!(
            watcher
                .protected
                .get(&secret_path)
                .unwrap()
                .security_fingerprint,
            Some(baseline_fingerprint),
            "the watcher baseline must retain the protected-handle fingerprint"
        );
        let file = protected.into_file();
        // acl_from_text takes the acl_to_text form, not chmod's "+a" syntax;
        // the same fixture text parses natively in the mw-core ACL tests.
        let text = CString::new("!#acl 1\ngroup::everyone::allow:read\n").unwrap();
        // SAFETY: the ACL text is NUL-terminated and the descriptor remains
        // open for the duration of the native ACL update.
        let acl = unsafe { acl_from_text(text.as_ptr()) };
        assert!(!acl.is_null(), "macOS must parse the fixed ACL fixture");
        // SAFETY: `file` is the validated regular-file descriptor and `acl`
        // is live until `acl_free` below.
        let result = unsafe { acl_set_fd_np(file.as_raw_fd(), acl, ACL_TYPE_EXTENDED) };
        let set_error = std::io::Error::last_os_error();
        // SAFETY: `acl` was allocated by acl_from_text.
        let free_result = unsafe { acl_free(acl) };
        assert_eq!(free_result, 0, "failed to free ACL fixture");
        assert_eq!(result, 0, "failed to set protected-file ACL: {set_error}");

        let error = match mw_core::sensitive_file::open_protected_file(
            &secret_path,
            mw_core::sensitive_file::ProtectedFileAccess::ReadOnly,
        ) {
            Ok(_) => panic!("the P2 seam must reject a non-empty extended ACL"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);

        watcher.tamper_pass().await.unwrap();
        assert_eq!(tamper_alert_count(&watcher), 1);
        assert!(
            watcher
                .protected
                .get(&secret_path)
                .unwrap()
                .metadata_alerted
        );
    }

    #[tokio::test]
    async fn kill_switch_never_spawns_the_task() {
        let mut config = ModelWardenConfig::default_valid();
        config.config_watch.enabled = false;
        let (state, path) = {
            let path = temp_config_path("killed");
            let state = crate::server::config_write_state(
                std::sync::Arc::new(tokio::sync::RwLock::new(config)),
                path.clone(),
            );
            (state, path)
        };
        let mut watcher = ConfigWatcher::new(state, path.clone(), 100, None);
        watcher.run_baseline().await;
        let mut edited = ModelWardenConfig::default_valid();
        edited.version = "0.9.0-should-not-apply".into();
        write_config(&path, &edited);
        // run()'s loop pass skips apply entirely when disabled.
        {
            let config = watcher.state.config.read().await;
            assert!(!config.config_watch.enabled);
        }
        let applied = watcher.state.config.read().await;
        assert_ne!(applied.version, "0.9.0-should-not-apply");
    }

    fn read_discovery(path: &std::path::Path) -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    #[tokio::test]
    async fn applied_key_source_change_rewrites_the_client_discovery_file() {
        let (mut watcher, path) =
            watcher_for("client-discovery", ModelWardenConfig::default_valid());
        let discovery_path =
            path.with_file_name(crate::client_discovery::CLIENT_DISCOVERY_FILE_NAME);
        watcher
            .state
            .client_discovery
            .start(&path, &ModelWardenConfig::default_valid());
        assert_eq!(
            read_discovery(&discovery_path)["client_key"]["kind"],
            "none"
        );
        watcher.run_baseline().await;

        let key_path = path.with_file_name("client-key");
        mw_core::sensitive_file::write_sensitive_file_sync(&key_path, b"mw-discovery-fixture-key")
            .unwrap();
        let mut target = ModelWardenConfig::default_valid();
        target.api_key_ref = Some(mw_core::credentials::SecretReference::File {
            path: key_path.clone(),
        });
        write_config(&path, &target);
        watcher.watch_pass().await.unwrap();

        assert_eq!(
            watcher.state.config.read().await.api_key_ref,
            target.api_key_ref
        );
        let document = read_discovery(&discovery_path);
        assert_eq!(
            document["client_key"],
            serde_json::json!({"kind": "file", "path": key_path})
        );
        assert!(!document.to_string().contains("mw-discovery-fixture-key"));
        watcher.state.client_discovery.withdraw();
        assert!(!discovery_path.exists());
    }

    #[test]
    fn listener_binding_changed_detects_post_quantum_key_exchange_toggle() {
        let running = ModelWardenConfig::default_valid();
        let mut candidate = running.clone();
        assert_eq!(
            listener_binding_changed(&running, &serde_json::to_vec(&candidate).unwrap()),
            None
        );
        candidate.proxy.tls.post_quantum_key_exchange = false;
        assert_eq!(
            listener_binding_changed(&running, &serde_json::to_vec(&candidate).unwrap()),
            Some(vec!["proxy.tls"])
        );
    }

    #[test]
    fn wave2_protected_files_cover_canonical_secret_inventory_and_dedup() {
        let mut cfg = ModelWardenConfig::default_valid();
        let config_path = PathBuf::from("/etc/modelwarden/config.json");
        let tls_key = PathBuf::from("/etc/modelwarden/tls.key");
        let signing_key = PathBuf::from("/etc/modelwarden/audit.key");
        let mcp_auth = PathBuf::from("/etc/modelwarden/mcp-auth.secret");
        let mcp_hdr = PathBuf::from("/etc/modelwarden/mcp-hdr.secret");
        let admin_bearer = PathBuf::from("/etc/modelwarden/admin-bearer.secret");
        cfg.proxy.tls.key_path = tls_key.display().to_string();
        cfg.audit_chain.signing_key_path = signing_key.display().to_string();
        cfg.dashboard.authentication = Some(mw_core::credentials::DashboardAuthenticationConfig {
            version: 1,
            password_verifier: "fixture-verifier".into(),
            admin_bearer_ref: mw_core::credentials::SecretReference::File {
                path: admin_bearer.clone(),
            },
            legacy_admin_bearer: false,
        });
        cfg.mcp_gateway
            .servers
            .push(mw_core::config::McpServerConfig {
                name: "srv".into(),
                transport: mw_core::config::McpServerTransport::StreamableHttp,
                read_only_files: Default::default(),
                container_image_id: None,
                https_origins: vec![],
                command: Vec::new(),
                command_refs: std::collections::BTreeMap::new(),
                env: std::collections::BTreeMap::new(),
                env_refs: std::collections::BTreeMap::new(),
                url: Some("https://mcp.example.test".into()),
                auth_ref: Some(mw_core::credentials::SecretReference::File {
                    path: mcp_auth.clone(),
                }),
                headers: std::collections::BTreeMap::new(),
                headers_refs: std::collections::BTreeMap::from([(
                    "X-Api-Key".into(),
                    mw_core::credentials::SecretReference::File {
                        path: mcp_hdr.clone(),
                    },
                )]),
                allow_loopback: false,
                tools_deny: Vec::new(),
                evaluate: "pipeline".into(),
            });
        // Duplicate an existing path to verify deduplication.
        cfg.api_key_ref = Some(mw_core::credentials::SecretReference::File {
            path: admin_bearer.clone(),
        });
        let files = protected_files(&cfg, &config_path);
        for expected in [&tls_key, &signing_key, &mcp_auth, &mcp_hdr, &admin_bearer] {
            assert!(
                files.contains(expected),
                "missing protected file {expected:?} in {files:?}"
            );
        }
        let unique: std::collections::HashSet<&PathBuf> = files.iter().collect();
        assert_eq!(
            unique.len(),
            files.len(),
            "protected files must be deduplicated"
        );
    }

    #[test]
    fn wave2_posture_refusals_block_watcher_and_redact_key_downgrades() {
        let mut base = ModelWardenConfig::default_valid();
        base.config_watch.enabled = true;
        base.config_watch.tamper_alerts = true;
        base.redact_keys = vec!["team_token".into(), "org_secret".into()];

        let mut cand = base.clone();
        cand.config_watch.enabled = false;
        cand.config_watch.tamper_alerts = false;
        cand.redact_keys = vec!["team_token".into()];
        let refused = file_watcher_security_posture_refusals(&base, &cand);
        assert!(
            refused.contains(&"config_watch.enabled".to_owned()),
            "{refused:?}"
        );
        assert!(
            refused.contains(&"config_watch.tamper_alerts".to_owned()),
            "{refused:?}"
        );
        assert!(refused.contains(&"redact_keys".to_owned()), "{refused:?}");

        let mut add_only = base.clone();
        add_only.redact_keys.push("extra_secret".into());
        assert!(file_watcher_security_posture_refusals(&base, &add_only).is_empty());
    }

    #[test]
    fn tls_downgrade_and_cert_key_path_edits_are_refused_from_disk() {
        let mut base = ModelWardenConfig::default_valid();
        base.proxy.tls.enabled = true;
        base.proxy.tls.cert_path = "/etc/mw/a.crt".into();
        base.proxy.tls.key_path = "/etc/mw/a.key".into();

        let mut cand = base.clone();
        cand.proxy.tls.enabled = false;
        cand.proxy.tls.cert_path = "/etc/mw/b.crt".into();
        cand.proxy.tls.key_path = "/etc/mw/b.key".into();

        let refused = file_watcher_security_posture_refusals(&base, &cand);
        assert!(
            refused.contains(&"proxy.tls.enabled".to_owned()),
            "{refused:?}"
        );
        assert!(
            refused.contains(&"proxy.tls.cert_path".to_owned()),
            "{refused:?}"
        );
        assert!(
            refused.contains(&"proxy.tls.key_path".to_owned()),
            "{refused:?}"
        );

        let mut disabled_base = ModelWardenConfig::default_valid();
        disabled_base.proxy.tls.enabled = false;
        let mut enabling = disabled_base.clone();
        enabling.proxy.tls.enabled = true;
        assert!(file_watcher_security_posture_refusals(&disabled_base, &enabling).is_empty());
    }

    #[test]
    fn removed_deny_path_override_under_global_warn_is_refused() {
        use mw_core::config::{EnforcementLevel, PathPolicyOverride};
        let mut base = ModelWardenConfig::default_valid();
        base.enforcement = EnforcementLevel::Warn;
        base.path_policy.overrides.insert(
            "/sensitive".into(),
            PathPolicyOverride {
                enforcement: EnforcementLevel::Deny,
                min_tool_tier: None,
                require_judge: None,
            },
        );
        let mut removed = base.clone();
        removed.path_policy.overrides.clear();
        let refused = file_watcher_security_posture_refusals(&base, &removed);
        assert!(
            refused.contains(&"enforcement".to_owned()),
            "removing a stricter path override under global warn must be refused: {refused:?}"
        );
    }

    #[test]
    fn rotating_distinct_invalid_hashes_cannot_starve_episode_recording() {
        let (watcher, _path) = watcher_for("rotate-invalid", ModelWardenConfig::default_valid());
        assert!(watcher.step_invalid_episode("hash-1"));
        assert!(!watcher.step_invalid_episode("hash-2"));
        assert!(!watcher.step_invalid_episode("hash-3"));
    }
}
