use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use mw_core::health_history::HealthHistory;
use mw_core::kill_switch::{KillSwitchChange, KillSwitchState};
use mw_core::notifications::{NotificationDispatcher, NotificationErrorKind};
use mw_core::observability::{
    AlertChannel, AlertEvent, AlertMetricType, AlertStatus, AlertStore, ErrorCategory, ErrorReport,
    ErrorSeverity, ErrorStore, ObservabilityMetricSnapshot, ObservabilityStore,
};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;

struct CachedNotificationDispatcher {
    fingerprint: [u8; 32],
    creds: Arc<mw_core::notification_credentials::PreparedNotificationCredentials>,
    dispatcher: Arc<NotificationDispatcher>,
}

pub struct AlertMetricSources {
    pub kill_switch: Arc<KillSwitchState>,
    pub health_history: Arc<RwLock<HealthHistory>>,
    pub config_version: Arc<AtomicU64>,
    pub circuit_breaker_trip_count: Arc<AtomicU64>,
}

/// Where the evaluator stopped reading the kill-switch change log (row 12):
/// the last sequence it recorded and the switch's state after it.
#[derive(Debug, Clone, Copy, Default)]
struct KillSwitchCursor {
    sequence: u64,
    active: bool,
}

/// The detail of one kill-switch change (row 12): fixed source names only,
/// never a path, a signal payload or a configuration value.
fn kill_switch_change_detail(change: &KillSwitchChange) -> String {
    let others: Vec<&str> = change
        .active_sources
        .iter()
        .filter(|source| **source != change.source)
        .map(|source| source.as_str())
        .collect();
    let mut detail = format!(
        "source: {} {}",
        change.source.as_str(),
        if change.active { "on" } else { "off" }
    );
    if !others.is_empty() {
        detail.push_str(&format!(
            " ({}: {})",
            if change.active {
                "also active"
            } else {
                "still active"
            },
            others.join(", ")
        ));
    }
    detail
}

/// Record one kill-switch change in the alert history only (row 12). It is
/// never dispatched, and the rule's firing and cooldown state are left alone.
/// Its status follows the switch, so the rule's latest entry still says
/// whether the alert is open. Without an enabled kill-switch rule nothing is
/// recorded, as for a firing.
fn record_kill_switch_note(store: &mut AlertStore, active: bool, at_unix: i64, detail: &str) {
    let Some(rule) = store
        .get_rules()
        .iter()
        .find(|rule| rule.enabled && rule.metric_type == AlertMetricType::KillSwitchActivated)
        .cloned()
    else {
        return;
    };
    let (status, message) = if active {
        (AlertStatus::Firing, format!("{}: {detail}", rule.name))
    } else {
        (
            AlertStatus::Resolved,
            format!("{} resolved: {detail}", rule.name),
        )
    };
    store.record_event(AlertEvent {
        id: uuid::Uuid::new_v4().to_string(),
        rule_id: rule.id,
        rule_name: rule.name,
        metric_type: rule.metric_type,
        metric_value: if active { 1.0 } else { 0.0 },
        threshold: rule.threshold,
        comparison: format!("{:?}", rule.comparison),
        triggered_at: at_unix,
        resolved_at: (!active).then_some(at_unix),
        status,
        message,
        subject: None,
    });
}

/// Format unhealthy provider names for an alert detail line (bounded).
fn names_for_detail(names: &[String]) -> String {
    const MAX_NAMES_IN_DETAIL: usize = 10;
    if names.len() <= MAX_NAMES_IN_DETAIL {
        names.join(", ")
    } else {
        format!(
            "{}, … (+{} more)",
            names[..MAX_NAMES_IN_DETAIL].join(", "),
            names.len() - MAX_NAMES_IN_DETAIL
        )
    }
}

const MAX_CONCURRENT_ALERT_DISPATCHES: usize = 16;

pub struct AlertEvaluator {
    alert_store: Arc<std::sync::RwLock<AlertStore>>,
    observability_store: Arc<RwLock<ObservabilityStore>>,
    metric_sources: AlertMetricSources,
    notification_dispatcher: Arc<NotificationDispatcher>,
    notification_config: Option<Arc<RwLock<mw_core::config::ModelWardenConfig>>>,
    notification_credentials: mw_core::notification_credentials::NotificationCredentialState,
    cached_dispatcher: Arc<RwLock<Option<CachedNotificationDispatcher>>>,
    error_store: Option<Arc<std::sync::Mutex<ErrorStore>>>,
    entitled_channels: Arc<std::sync::RwLock<Vec<AlertChannel>>>,
    dispatch_sem: Arc<tokio::sync::Semaphore>,
    poll_interval: Duration,
    kill_switch_cursor: std::sync::Mutex<KillSwitchCursor>,
    last_config_version: std::sync::Mutex<u64>,
    last_circuit_breaker_trip_count: std::sync::Mutex<u64>,
}

impl AlertEvaluator {
    pub fn new(
        alert_store: Arc<std::sync::RwLock<AlertStore>>,
        observability_store: Arc<RwLock<ObservabilityStore>>,
        metric_sources: AlertMetricSources,
        notification_dispatcher: Arc<NotificationDispatcher>,
        entitled_channels: Arc<std::sync::RwLock<Vec<AlertChannel>>>,
    ) -> Self {
        let initial_config_version = metric_sources.config_version.load(Ordering::Relaxed);
        let initial_trip_count = metric_sources
            .circuit_breaker_trip_count
            .load(Ordering::Relaxed);
        Self {
            alert_store,
            observability_store,
            metric_sources,
            notification_dispatcher,
            notification_config: None,
            notification_credentials:
                mw_core::notification_credentials::NotificationCredentialState::locked(),
            cached_dispatcher: Arc::new(RwLock::new(None)),
            error_store: None,
            entitled_channels,
            dispatch_sem: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_ALERT_DISPATCHES)),
            poll_interval: Duration::from_secs(60),
            kill_switch_cursor: std::sync::Mutex::new(KillSwitchCursor::default()),
            last_config_version: std::sync::Mutex::new(initial_config_version),
            last_circuit_breaker_trip_count: std::sync::Mutex::new(initial_trip_count),
        }
    }

    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval;
        self
    }

    /// Runtime dispatch reads the latest channel settings and global enable
    /// flag. Tests that inject a dispatcher can omit this config source.
    pub fn with_notification_credentials(
        mut self,
        credentials: mw_core::notification_credentials::NotificationCredentialState,
    ) -> Self {
        self.notification_credentials = credentials;
        self
    }

    pub fn with_notification_config(
        mut self,
        config: Arc<RwLock<mw_core::config::ModelWardenConfig>>,
    ) -> Self {
        self.notification_config = Some(config);
        self
    }

    /// Record automatic notification delivery failures in the same bounded
    /// operational store used by the dashboard. Embedders may omit this and
    /// retain the safe tracing fallback.
    pub fn with_error_store(mut self, error_store: Arc<std::sync::Mutex<ErrorStore>>) -> Self {
        self.error_store = Some(error_store);
        self
    }

    pub fn start(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            tracing::info!(
                "Alert evaluator started (interval: {:?})",
                self.poll_interval
            );
            loop {
                tokio::time::sleep(self.poll_interval).await;
                self.run_cycle().await;
            }
        })
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn dispatch_event(&self, event: AlertEvent) {
        let selected = match self.alert_store.try_read() {
            Ok(store) => dispatch_channels(&store, &event.rule_id),
            Err(_) => return,
        };
        self.dispatch_event_with_channels(event, selected);
    }

    fn dispatch_event_with_channels(&self, event: AlertEvent, selected: Vec<AlertChannel>) {
        let dispatcher = self.notification_dispatcher.clone();
        let config_source = self.notification_config.clone();
        let credentials = self.notification_credentials.clone();
        let cached_dispatcher = self.cached_dispatcher.clone();
        let error_store = self.error_store.clone();
        let entitled = match self.entitled_channels.try_read() {
            Ok(guard) => guard
                .iter()
                .copied()
                .filter(|channel| selected.contains(channel))
                .collect::<Vec<_>>(),
            Err(_) => {
                tracing::error!("entitled_channels lock poisoned, skipping dispatch");
                return;
            }
        };
        if entitled.is_empty() {
            return;
        }
        let Ok(permit) = self.dispatch_sem.clone().try_acquire_owned() else {
            tracing::warn!(
                rule_id = %event.rule_id,
                "alert dispatch concurrency cap reached; dropping overflow notification dispatch"
            );
            return;
        };
        tokio::spawn(async move {
            let _permit = permit;
            let config_snapshot = if let Some(config) = config_source {
                let config = config.read().await;
                if !config.alerting.enabled {
                    return;
                }
                let creds = credentials.snapshot();
                let encoded = serde_json::to_vec(&(
                    &config.alerting.notification_channels,
                    &config.egress,
                    &config.redact_keys,
                ))
                .unwrap_or_default();
                let mut hasher = Sha256::new();
                hasher.update(&encoded);
                let fingerprint: [u8; 32] = hasher.finalize().into();
                Some((
                    config.alerting.notification_channels.clone(),
                    mw_core::egress_policy::EgressPolicy::from_config(&config),
                    config.redact_keys.clone(),
                    creds,
                    fingerprint,
                ))
            } else {
                None
            };
            let dispatcher = if let Some((channels, egress, redact_keys, creds, fingerprint)) =
                config_snapshot
            {
                let cached = {
                    let guard = cached_dispatcher.read().await;
                    guard.as_ref().and_then(|entry| {
                        if entry.fingerprint == fingerprint && Arc::ptr_eq(&entry.creds, &creds) {
                            Some(entry.dispatcher.clone())
                        } else {
                            None
                        }
                    })
                };
                if let Some(hit) = cached {
                    hit
                } else {
                    let built = Arc::new(
                        crate::notifications::build_dispatcher_with_credentials_and_policy_and_redact(
                            &channels,
                            &creds,
                            &egress,
                            &redact_keys,
                        ),
                    );
                    *cached_dispatcher.write().await = Some(CachedNotificationDispatcher {
                        fingerprint,
                        creds,
                        dispatcher: built.clone(),
                    });
                    built
                }
            } else {
                dispatcher
            };
            let results = dispatcher.dispatch(&event, &entitled).await;
            for result in results {
                if !result.success {
                    report_notification_delivery_failure(
                        error_store.as_ref(),
                        result.channel_kind,
                        result.error,
                    );
                }
            }
        });
    }

    pub async fn run_cycle(&self) {
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;

        let rules: Vec<_> = {
            let alert_store = match self.alert_store.try_read() {
                Ok(guard) => guard,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    tracing::error!("AlertStore lock poisoned");
                    return;
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    tracing::warn!("AlertStore lock busy, skipping cycle");
                    return;
                }
            };
            let rules: Vec<_> = alert_store
                .get_rules()
                .iter()
                .filter(|r| r.enabled)
                .map(|r| (r.id.clone(), r.metric_type, r.evaluation_window_seconds))
                .collect();
            rules
        };

        let windows: Vec<u64> = {
            let mut windows: Vec<u64> = rules
                .iter()
                .filter_map(|(_, _, window_secs)| {
                    if *window_secs == 0 {
                        None
                    } else {
                        Some(*window_secs)
                    }
                })
                .collect();
            windows.sort_unstable();
            windows.dedup();
            windows
        };

        let snapshots: Vec<(u64, ObservabilityMetricSnapshot)> = {
            let obs_guard =
                tokio::time::timeout(Duration::from_millis(100), self.observability_store.read())
                    .await;

            let obs = match obs_guard {
                Ok(guard) => guard,
                Err(_) => {
                    tracing::warn!("ObservabilityStore lock timeout, skipping cycle");
                    return;
                }
            };

            windows
                .iter()
                .map(|window_secs| {
                    let window_minutes = (*window_secs).div_ceil(60);
                    (*window_secs, obs.get_overview(window_minutes.max(1)))
                })
                .collect()
        };

        for (rule_id, metric_type, window_secs) in &rules {
            if *window_secs == 0 {
                continue;
            }
            let Some((_, snap)) = snapshots.iter().find(|(w, _)| w == window_secs) else {
                continue;
            };
            // A count of zero is a valid observation: it can resolve a busy
            // window or trigger a quiet-window rule. Rates have no denominator
            // in an empty window and retain their existing no-data behavior.
            if snap.total_calls == 0 && *metric_type != AlertMetricType::TotalCalls {
                continue;
            }

            let value = match metric_type {
                AlertMetricType::BlockRate => snap.block_rate,
                AlertMetricType::AskRate => snap.ask_rate,
                AlertMetricType::ErrorRate => snap.error_rate,
                AlertMetricType::AllowRate => snap.allow_rate,
                AlertMetricType::TotalCalls => snap.total_calls as f64,
                AlertMetricType::KillSwitchActivated => continue,
                AlertMetricType::AnomalyBlockRate
                | AlertMetricType::AnomalyErrorRate
                | AlertMetricType::AnomalyLatency
                | AlertMetricType::AnomalyScore => continue,
                AlertMetricType::UptimeEndpointDown | AlertMetricType::UptimePercentageLow => {
                    continue;
                }
                AlertMetricType::CronJobAlert => continue,
                AlertMetricType::JudgeUnavailable
                | AlertMetricType::ProviderUnhealthy
                | AlertMetricType::JudgeProviderUnavailable
                | AlertMetricType::LicenseExpiryApproaching
                | AlertMetricType::ConfigChangeDetected
                | AlertMetricType::CircuitBreakerTripped => continue,
            };

            match self.alert_store.try_write() {
                Ok(mut alert_store) => {
                    let _ = alert_store.evaluate_rule_metric(rule_id, metric_type, value, now_unix);
                }
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    tracing::error!("AlertStore lock poisoned");
                    return;
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    tracing::warn!("AlertStore lock busy, skipping metric evaluation");
                    continue;
                }
            }
        }

        // Row 12: one history entry per kill-switch source change, in order,
        // at the change's own time. An on/off transition of the switch as a
        // whole still goes through the rule (firing, resolve, cooldown,
        // dispatch) as the old 60 s sampling did, now without missing short
        // ones; every other change, and a transition the rule's cooldown
        // swallows, is recorded in history only and never dispatched.
        let cursor = match self.kill_switch_cursor.lock() {
            Ok(cursor) => *cursor,
            Err(_) => {
                tracing::error!("Alert evaluator kill-switch cursor lock poisoned");
                return;
            }
        };
        let kill_changes = self
            .metric_sources
            .kill_switch
            .changes_since(cursor.sequence)
            .await;
        if kill_changes.missed > 0 || !kill_changes.changes.is_empty() {
            match self.alert_store.try_write() {
                Ok(mut alert_store) => {
                    let mut active = cursor.active;
                    if kill_changes.missed > 0 {
                        let at_unix = kill_changes
                            .changes
                            .first()
                            .map_or(now_unix, |change| change.at_unix);
                        record_kill_switch_note(
                            &mut alert_store,
                            active,
                            at_unix,
                            &format!("{} earlier source changes not shown", kill_changes.missed),
                        );
                    }
                    for change in &kill_changes.changes {
                        let detail = kill_switch_change_detail(change);
                        let event = if change.active_after != active {
                            alert_store.evaluate_metric_with_detail(
                                &AlertMetricType::KillSwitchActivated,
                                if change.active_after { 1.0 } else { 0.0 },
                                change.at_unix,
                                Some(&detail),
                            )
                        } else {
                            None
                        };
                        if event.is_none() {
                            record_kill_switch_note(
                                &mut alert_store,
                                change.active_after,
                                change.at_unix,
                                &detail,
                            );
                        }
                        active = change.active_after;
                    }
                    match self.kill_switch_cursor.lock() {
                        Ok(mut stored) => {
                            *stored = KillSwitchCursor {
                                sequence: kill_changes.next,
                                active,
                            };
                        }
                        Err(_) => {
                            tracing::error!("Alert evaluator kill-switch cursor lock poisoned");
                        }
                    }
                }
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    tracing::error!("AlertStore lock poisoned");
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    // The cursor stays put: the next cycle records these.
                    tracing::warn!(
                        "AlertStore lock busy, kill-switch changes kept for the next cycle"
                    );
                }
            }
        }

        // Poll: ProviderUnhealthy (binding-scoped, dashboard probes) +
        // JudgeProviderUnavailable (judge-chain-scoped, derived from the
        // global judge cooldown store: actively-cooled slots = repeatedly
        // failed providers).
        {
            let health = self.metric_sources.health_history.try_read();
            if let Ok(health_history) = health {
                let statuses = health_history.all_current_statuses();
                let unhealthy_bindings: Vec<String> = statuses
                    .iter()
                    .filter(|(_, status)| {
                        **status == mw_core::health_history::HealthStatus::Unhealthy
                    })
                    .map(|(name, _)| name.clone())
                    .collect();

                let now_unix_for_judge = crate::response::current_unix_time();
                let redact_keys = self
                    .notification_config
                    .as_ref()
                    .and_then(|cfg| cfg.try_read().ok().map(|c| c.redact_keys.clone()))
                    .unwrap_or_default();
                let cooled_judges: Vec<String> = mw_core::judge_cooldown::global_cooldown_store()
                    .active_snapshot(now_unix_for_judge)
                    .into_iter()
                    .map(|(endpoint, model, _until)| {
                        let safe_endpoint =
                            mw_core::redaction::redact_egress_text(&endpoint, &redact_keys);
                        format!("judge:{model} @ {safe_endpoint}")
                    })
                    .collect();

                // Evaluate BOTH health metrics on EVERY cycle (value 0.0 when
                // healthy) so AlertStore's Resolved machinery fires when a
                // binding or judge recovers.
                match self.alert_store.try_write() {
                    Ok(mut alert_store) => {
                        let binding_metric = if unhealthy_bindings.is_empty() {
                            0.0
                        } else {
                            1.0
                        };
                        let _ = alert_store.evaluate_metric_with_detail(
                            &AlertMetricType::ProviderUnhealthy,
                            binding_metric,
                            now_unix,
                            (!unhealthy_bindings.is_empty())
                                .then(|| names_for_detail(&unhealthy_bindings))
                                .as_deref(),
                        );
                        let judge_metric = if cooled_judges.is_empty() { 0.0 } else { 1.0 };
                        let _ = alert_store.evaluate_metric_with_detail(
                            &AlertMetricType::JudgeProviderUnavailable,
                            judge_metric,
                            now_unix,
                            (!cooled_judges.is_empty())
                                .then(|| names_for_detail(&cooled_judges))
                                .as_deref(),
                        );
                    }
                    Err(std::sync::TryLockError::Poisoned(_)) => {
                        tracing::error!("AlertStore lock poisoned");
                    }
                    Err(std::sync::TryLockError::WouldBlock) => {
                        tracing::warn!("AlertStore lock busy, skipping provider-health evaluation");
                    }
                }
            } else {
                tracing::warn!("HealthHistory lock busy, skipping provider-health evaluation");
            }
        }

        // Poll: ConfigChangeDetected
        {
            let current_version = self.metric_sources.config_version.load(Ordering::Relaxed);
            let mut last_seen = match self.last_config_version.lock() {
                Ok(guard) => guard,
                Err(_) => {
                    tracing::error!("last_config_version lock poisoned");
                    return;
                }
            };
            if current_version != *last_seen {
                match self.alert_store.try_write() {
                    Ok(mut alert_store) => {
                        let _ = alert_store.evaluate_metric(
                            &AlertMetricType::ConfigChangeDetected,
                            current_version as f64,
                            now_unix,
                        );
                        *last_seen = current_version;
                    }
                    Err(std::sync::TryLockError::Poisoned(_)) => {
                        tracing::error!("AlertStore lock poisoned");
                    }
                    Err(std::sync::TryLockError::WouldBlock) => {
                        tracing::warn!("AlertStore lock busy, skipping config-change evaluation");
                    }
                }
            }
        }

        // Poll: CircuitBreakerTripped
        {
            let current_trip_count = self
                .metric_sources
                .circuit_breaker_trip_count
                .load(Ordering::Relaxed);
            let mut last_trip_count = match self.last_circuit_breaker_trip_count.lock() {
                Ok(guard) => guard,
                Err(_) => {
                    tracing::error!("last_circuit_breaker_trip_count lock poisoned");
                    return;
                }
            };
            if current_trip_count > *last_trip_count {
                let tripped = current_trip_count - *last_trip_count;
                match self.alert_store.try_write() {
                    Ok(mut alert_store) => {
                        let _ = alert_store.evaluate_metric(
                            &AlertMetricType::CircuitBreakerTripped,
                            tripped as f64,
                            now_unix,
                        );
                        *last_trip_count = current_trip_count;
                    }
                    Err(std::sync::TryLockError::Poisoned(_)) => {
                        tracing::error!("AlertStore lock poisoned");
                    }
                    Err(std::sync::TryLockError::WouldBlock) => {
                        tracing::warn!("AlertStore lock busy, skipping circuit-breaker evaluation");
                    }
                }
            }
        }

        // Drain all rule and subject alerts atomically with their resolved
        // delivery channels so dispatch never re-locks `alert_store`.
        let pending = match self.alert_store.try_write() {
            Ok(mut alert_store) => alert_store.take_pending_dispatch_with_channels(),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                tracing::error!("AlertStore lock poisoned");
                Vec::new()
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                tracing::warn!("AlertStore lock busy, delivering alerts next cycle");
                Vec::new()
            }
        };

        for (event, channels) in pending {
            self.dispatch_event_with_channels(event, channels);
        }
    }
}

pub(crate) fn report_notification_delivery_failure(
    error_store: Option<&Arc<std::sync::Mutex<ErrorStore>>>,
    channel_kind: AlertChannel,
    error_kind: Option<NotificationErrorKind>,
) {
    let error_kind = error_kind.unwrap_or(NotificationErrorKind::Internal);
    let (category, phase) = match error_kind {
        NotificationErrorKind::Configuration => (ErrorCategory::ConfigError, "configuration"),
        NotificationErrorKind::Http
        | NotificationErrorKind::Smtp
        | NotificationErrorKind::Timeout => (ErrorCategory::UpstreamError, "delivery"),
        NotificationErrorKind::Serialize | NotificationErrorKind::Internal => {
            (ErrorCategory::InternalError, "internal")
        }
    };
    let message = match category {
        ErrorCategory::ConfigError => {
            format!("Configured {channel_kind:?} notification settings are invalid")
        }
        ErrorCategory::UpstreamError => {
            format!("Configured {channel_kind:?} notification delivery failed")
        }
        _ => format!("Configured {channel_kind:?} notification runtime failed"),
    };
    let report = ErrorReport::new(category, ErrorSeverity::Error, message, String::new())
        .with_fingerprint(format!(
            "automatic.notification_delivery:{phase}:{channel_kind:?}"
        ))
        .with_metadata(serde_json::json!({
            "operation": "notification_delivery",
            "phase": phase,
            "channel_kind": channel_kind,
        }));

    if let Some(store) = error_store
        && let Ok(mut store) = store.lock()
    {
        store.push(report);
        return;
    }

    tracing::error!(
        channel_kind = ?channel_kind,
        error_kind = ?error_kind,
        phase,
        code = "notification_delivery_failed",
        "Configured notification delivery failed",
    );
}

#[allow(dead_code)]
fn dispatch_channels(store: &AlertStore, rule_id: &str) -> Vec<AlertChannel> {
    store.dispatch_channels(rule_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mw_core::health_history::HealthStatus;
    use mw_core::notifications::{NotificationError, NotificationSender};
    use tracing_subscriber::prelude::*;

    #[test]
    fn builtin_delivery_toggles_reach_dispatch_without_authored_rules() {
        let mut stored = mw_core::observability::alerting::default_alert_rules()
            .into_iter()
            .find(|rule| rule.id == "default_kill_switch_activated")
            .unwrap();
        stored
            .channels
            .extend([AlertChannel::Email, AlertChannel::Webhook]);
        let mut store = AlertStore::new();
        store.apply_config_rules(&[stored]);

        // Without authored rules the pure built-in rule is evaluated, yet the
        // stored Email/Webhook toggles still reach dispatch.
        store.set_authored_rules_policy(Arc::new(|| false));
        let channels = dispatch_channels(&store, "default_kill_switch_activated");
        for channel in [
            AlertChannel::History,
            AlertChannel::Log,
            AlertChannel::Email,
            AlertChannel::Webhook,
        ] {
            assert!(channels.contains(&channel), "{channels:?}");
        }
        // Untoggled built-in rules stay History and Log only.
        assert_eq!(
            dispatch_channels(&store, "default_high_block_rate"),
            vec![AlertChannel::History, AlertChannel::Log]
        );
        assert_eq!(
            dispatch_channels(&store, "default_high_ask_rate"),
            vec![AlertChannel::History, AlertChannel::Log]
        );
    }

    /// Serializes tests that touch the process-global judge cooldown store.
    static JUDGE_STORE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    struct OutcomeSender {
        channel: AlertChannel,
        error: Option<NotificationErrorKind>,
        attempts: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl NotificationSender for OutcomeSender {
        fn channel_kind(&self) -> AlertChannel {
            self.channel
        }

        fn name(&self) -> &str {
            "private-destination-canary"
        }

        async fn send(&self, _event: &AlertEvent) -> Result<(), NotificationError> {
            self.attempts.fetch_add(1, Ordering::Relaxed);
            match self.error {
                None => Ok(()),
                Some(NotificationErrorKind::Configuration) => {
                    Err(NotificationError::Config("private-config-cause".into()))
                }
                Some(NotificationErrorKind::Http) => {
                    Err(NotificationError::Http("private-http-cause".into()))
                }
                Some(NotificationErrorKind::Smtp) => {
                    Err(NotificationError::Smtp("private-smtp-cause".into()))
                }
                Some(NotificationErrorKind::Timeout) => {
                    Err(NotificationError::Timeout("private-timeout-cause".into()))
                }
                Some(NotificationErrorKind::Serialize) => Err(NotificationError::Serialize(
                    "private-serialize-cause".into(),
                )),
                Some(NotificationErrorKind::Internal) => {
                    Err(NotificationError::Internal("private-internal-cause".into()))
                }
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn automatic_delivery_reports_each_safe_category_once_without_trace_duplicates() {
        let error_store = Arc::new(std::sync::Mutex::new(ErrorStore::new()));
        let (capture_layer, mut capture_handle) = crate::error_capture::layer();
        capture_handle.attach(&error_store).unwrap();
        let subscriber = tracing_subscriber::registry().with(capture_layer);
        let dispatch = tracing::Dispatch::new(subscriber);
        let _default = tracing::dispatcher::set_default(&dispatch);

        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let unentitled_attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let kinds = [
            NotificationErrorKind::Configuration,
            NotificationErrorKind::Http,
            NotificationErrorKind::Smtp,
            NotificationErrorKind::Timeout,
            NotificationErrorKind::Serialize,
            NotificationErrorKind::Internal,
        ];
        let mut senders: Vec<Box<dyn NotificationSender>> = kinds
            .into_iter()
            .map(|error| {
                Box::new(OutcomeSender {
                    channel: AlertChannel::Webhook,
                    error: Some(error),
                    attempts: attempts.clone(),
                }) as Box<dyn NotificationSender>
            })
            .collect();
        senders.push(Box::new(OutcomeSender {
            channel: AlertChannel::Webhook,
            error: None,
            attempts: attempts.clone(),
        }));
        senders.push(Box::new(OutcomeSender {
            channel: AlertChannel::Email,
            error: Some(NotificationErrorKind::Smtp),
            attempts: unentitled_attempts.clone(),
        }));

        let mut alerts = AlertStore::new();
        let mut rule = mw_core::observability::default_alert_rules()[0].clone();
        rule.id = "automatic-delivery".into();
        rule.channels = vec![AlertChannel::Webhook, AlertChannel::Email];
        alerts.add_rule(rule);
        let evaluator = AlertEvaluator::new(
            Arc::new(std::sync::RwLock::new(alerts)),
            Arc::new(RwLock::new(ObservabilityStore::new())),
            AlertMetricSources {
                kill_switch: Arc::new(KillSwitchState::new(&Default::default())),
                health_history: Arc::new(RwLock::new(HealthHistory::new())),
                config_version: Arc::new(AtomicU64::new(0)),
                circuit_breaker_trip_count: Arc::new(AtomicU64::new(0)),
            },
            Arc::new(NotificationDispatcher::with_senders(senders)),
            Arc::new(std::sync::RwLock::new(vec![AlertChannel::Webhook])),
        )
        .with_error_store(error_store.clone());

        evaluator.dispatch_event(AlertEvent {
            id: "private-event-id".into(),
            rule_id: "automatic-delivery".into(),
            rule_name: "private-rule-name".into(),
            metric_type: AlertMetricType::TotalCalls,
            metric_value: 1.0,
            threshold: 0.0,
            comparison: "GreaterThan".into(),
            triggered_at: 1,
            resolved_at: None,
            status: mw_core::observability::AlertStatus::Firing,
            message: "private-rule-payload".into(),
            subject: None,
        });
        // Item 11: an exact repeat (the same phase and channel) is counted on
        // its entry, so captures are summed, not entries.
        let captured = |store: &ErrorStore| -> usize {
            store
                .all(0, usize::MAX)
                .iter()
                .map(|report| usize::try_from(report.occurrence_count()).unwrap_or(usize::MAX))
                .sum()
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if captured(&error_store.lock().unwrap()) == kinds.len() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        capture_handle.flush().unwrap();

        assert_eq!(attempts.load(Ordering::Relaxed), kinds.len() + 1);
        assert_eq!(unentitled_attempts.load(Ordering::Relaxed), 0);
        let store = error_store.lock().unwrap();
        assert_eq!(
            captured(&store),
            kinds.len(),
            "direct reports must not be recaptured"
        );
        assert_eq!(store.group_count(), 3);
        let mut config_failures = 0;
        let mut delivery_failures = 0;
        let mut internal_failures = 0;
        for report in store.all(0, kinds.len()) {
            assert_eq!(report.severity, ErrorSeverity::Error);
            assert_eq!(
                report.message,
                match report.category {
                    ErrorCategory::ConfigError =>
                        "Configured Webhook notification settings are invalid",
                    ErrorCategory::UpstreamError =>
                        "Configured Webhook notification delivery failed",
                    ErrorCategory::InternalError =>
                        "Configured Webhook notification runtime failed",
                    other => panic!("unexpected category: {other:?}"),
                }
            );
            assert!(report.stack.is_empty());
            let fingerprint = report.fingerprint.as_deref().unwrap();
            let metadata = report.metadata.as_ref().unwrap();
            assert_eq!(metadata["operation"], "notification_delivery");
            assert_eq!(
                metadata["channel_kind"],
                serde_json::json!(AlertChannel::Webhook)
            );
            match report.category {
                ErrorCategory::ConfigError => {
                    config_failures += report.occurrence_count();
                    assert_eq!(report.category, ErrorCategory::ConfigError);
                    assert_eq!(metadata["phase"], "configuration");
                    assert_eq!(
                        fingerprint,
                        "automatic.notification_delivery:configuration:Webhook"
                    );
                }
                ErrorCategory::UpstreamError => {
                    delivery_failures += report.occurrence_count();
                    assert_eq!(report.category, ErrorCategory::UpstreamError);
                    assert_eq!(metadata["phase"], "delivery");
                    assert_eq!(
                        fingerprint,
                        "automatic.notification_delivery:delivery:Webhook"
                    );
                }
                ErrorCategory::InternalError => {
                    internal_failures += report.occurrence_count();
                    assert_eq!(report.category, ErrorCategory::InternalError);
                    assert_eq!(metadata["phase"], "internal");
                    assert_eq!(
                        fingerprint,
                        "automatic.notification_delivery:internal:Webhook"
                    );
                }
                other => panic!("unexpected notification failure category: {other:?}"),
            }
            let projection = serde_json::to_string(report).unwrap();
            for secret in [
                "private-destination-canary",
                "private-config-cause",
                "private-http-cause",
                "private-smtp-cause",
                "private-timeout-cause",
                "private-serialize-cause",
                "private-internal-cause",
                "private-event-id",
                "private-rule-name",
                "private-rule-payload",
            ] {
                assert!(
                    !projection.contains(secret),
                    "leaked {secret}: {projection}"
                );
            }
        }
        assert_eq!(
            (config_failures, delivery_failures, internal_failures),
            (1, 3, 2)
        );

        drop(store);
        report_notification_delivery_failure(Some(&error_store), AlertChannel::Email, None);
        let store = error_store.lock().unwrap();
        let report = store.all(0, 1)[0];
        assert_eq!(report.category, ErrorCategory::InternalError);
        assert_eq!(
            report.fingerprint.as_deref(),
            Some("automatic.notification_delivery:internal:Email")
        );
    }

    #[tokio::test]
    async fn total_calls_evaluates_empty_windows_without_inventing_rates() {
        use mw_core::observability::{AlertRule, AlertStatus, ComparisonOperator};
        let (evaluator, store) = evaluator_with_history(vec![]);
        let busy = AlertRule {
            id: "count-busy".into(),
            name: "Busy window".into(),
            description: None,
            enabled: true,
            metric_type: AlertMetricType::TotalCalls,
            comparison: ComparisonOperator::GreaterThan,
            threshold: 0.0,
            evaluation_window_seconds: 60,
            cooldown_seconds: 300,
            channels: vec![AlertChannel::History],
        };
        let quiet = AlertRule {
            id: "count-quiet".into(),
            name: "Quiet window".into(),
            comparison: ComparisonOperator::LessThan,
            threshold: 1.0,
            ..busy.clone()
        };
        let rate = AlertRule {
            id: "rate-without-data".into(),
            metric_type: AlertMetricType::BlockRate,
            ..quiet.clone()
        };
        store.write().unwrap().apply_config_rules(&[busy, quiet]);
        evaluator
            .observability_store
            .write()
            .await
            .ingest_audit_event(&mw_core::types::AuditEvent {
                allocation_id: None,
                allocation_displaced_flag_reason: None,
                allocation_observation_status: None,
                timestamp: chrono::Utc::now().to_rfc3339(),
                final_action: "Allow".into(),
                ..Default::default()
            });
        evaluator.run_cycle().await;
        evaluator.run_cycle().await;
        assert_eq!(
            store
                .read()
                .unwrap()
                .get_history()
                .iter()
                .filter(|e| e.rule_id == "count-busy")
                .count(),
            1
        );

        // Model an expired metric window without waiting on wall-clock minutes.
        *evaluator.observability_store.write().await = ObservabilityStore::new();
        store.write().unwrap().add_rule(rate);
        evaluator.run_cycle().await;
        evaluator.run_cycle().await;
        let history = store.read().unwrap().get_owned_history();
        let busy: Vec<_> = history
            .iter()
            .filter(|e| e.rule_id == "count-busy")
            .collect();
        assert_eq!(busy.len(), 2);
        assert_eq!(busy[0].status, AlertStatus::Firing);
        assert_eq!(busy[1].status, AlertStatus::Resolved);
        assert_eq!(busy[1].metric_value, 0.0);
        let quiet: Vec<_> = history
            .iter()
            .filter(|e| e.rule_id == "count-quiet")
            .collect();
        assert_eq!(quiet.len(), 1);
        assert_eq!(quiet[0].status, AlertStatus::Firing);
        assert_eq!(quiet[0].metric_value, 0.0);
        assert!(!history.iter().any(|e| e.rule_id == "rate-without-data"));
    }

    fn evaluator_with_history(
        entries: Vec<(String, HealthStatus)>,
    ) -> (AlertEvaluator, Arc<std::sync::RwLock<AlertStore>>) {
        let alert_store = Arc::new(std::sync::RwLock::new(AlertStore::new()));
        let mut health = HealthHistory::new();
        for (name, status) in entries {
            health.record(name, status);
        }
        let evaluator = AlertEvaluator::new(
            alert_store.clone(),
            Arc::new(RwLock::new(ObservabilityStore::new())),
            AlertMetricSources {
                kill_switch: Arc::new(KillSwitchState::new(&Default::default())),
                health_history: Arc::new(RwLock::new(health)),
                config_version: Arc::new(AtomicU64::new(0)),
                circuit_breaker_trip_count: Arc::new(AtomicU64::new(0)),
            },
            Arc::new(crate::notifications::build_dispatcher(&[])),
            Arc::new(std::sync::RwLock::new(Vec::new())),
        );
        (evaluator, alert_store)
    }

    #[tokio::test]
    async fn provider_and_judge_alerts_fire_scoped_with_names() {
        // Judge health derives from the GLOBAL cooldown store; serialize.
        let _judge_guard = JUDGE_STORE_LOCK.lock().await;
        mw_core::judge_cooldown::global_cooldown_store().clear_all();
        let judge_store = mw_core::judge_cooldown::global_cooldown_store();
        // DOOM_THRESHOLD = 2 consecutive dooms create an active cooldown.
        // Use wall-clock timestamps so the cooldown is active at run_cycle.
        let now_sec = crate::response::current_unix_time();
        judge_store.record_doom("https://judge.example/v1", "mimo-judge", now_sec);
        judge_store.record_doom("https://judge.example/v1", "mimo-judge", now_sec + 1);
        // Release the global-isolation guard before any await point.

        let (evaluator, alert_store) = evaluator_with_history(vec![
            ("bailucode_x".to_string(), HealthStatus::Unhealthy),
            ("glm-primary".to_string(), HealthStatus::Healthy),
        ]);
        evaluator.run_cycle().await;

        let guard = alert_store.try_read().expect("alert store");
        let messages: Vec<String> = guard
            .get_history()
            .iter()
            .map(|event| event.message.clone())
            .collect();

        assert!(
            messages
                .iter()
                .any(|m| m.contains("Provider Unhealthy") && m.contains("bailucode_x")),
            "binding-scoped alert must name the unhealthy binding, got: {messages:?}"
        );
        assert!(
            messages
                .iter()
                .any(|m| m.contains("Judge Provider Unavailable")
                    && m.contains("mimo-judge")
                    && m.contains("judge.example")),
            "judge alert must name the cooled judge provider, got: {messages:?}"
        );
        // Scoping: the binding alert must NOT include judge provider names.
        for message in &messages {
            if message.contains("Provider Unhealthy")
                && !message.contains("Judge Provider Unavailable")
            {
                assert!(
                    !message.contains("mimo-judge"),
                    "binding alert must not include judge names: {message}"
                );
            }
        }
    }

    #[tokio::test]
    async fn healthy_history_fires_nothing() {
        // The judge cooldown store is process-global; serialize access.
        let _judge_guard = JUDGE_STORE_LOCK.lock().await;
        mw_core::judge_cooldown::global_cooldown_store().clear_all();
        let (evaluator, alert_store) = evaluator_with_history(vec![
            ("glm-primary".to_string(), HealthStatus::Healthy),
            ("ollama-x".to_string(), HealthStatus::Degraded),
        ]);
        evaluator.run_cycle().await;
        let guard = alert_store.try_read().expect("alert store");
        assert!(
            guard.get_history().is_empty(),
            "no unhealthy bindings ⇒ no events, got {:?}",
            guard
                .get_history()
                .iter()
                .map(|e| e.message.clone())
                .collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn truncated_detail_when_many_unhealthy() {
        let _judge_guard = JUDGE_STORE_LOCK.lock().await;
        mw_core::judge_cooldown::global_cooldown_store().clear_all();
        let entries = (0..15)
            .map(|i| (format!("bad-{i}"), HealthStatus::Unhealthy))
            .collect();
        let (evaluator, alert_store) = evaluator_with_history(entries);
        evaluator.run_cycle().await;
        let guard = alert_store.try_read().expect("alert store");
        let message = guard
            .get_history()
            .iter()
            .find(|e| e.message.contains("bad-"))
            .expect("provider unhealthy fired")
            .message
            .clone();
        assert!(
            message.contains("… (+5 more)"),
            "detail truncates: {message}"
        );
    }

    /// reviewer's DS4 review (2026-10-18): uptime and cron alerts stopped at
    /// history. A subject event fired through its built-in rule is now
    /// delivered on the next evaluator cycle, through that rule's channels.
    #[tokio::test]
    async fn subject_events_reach_the_rule_channels_on_the_next_cycle() {
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut alerts = AlertStore::new();
        let mut rule = alerts
            .get_rules()
            .iter()
            .find(|rule| rule.id == mw_core::observability::DEFAULT_UPTIME_ENDPOINT_DOWN_ID)
            .expect("built-in uptime rule")
            .clone();
        rule.channels = vec![AlertChannel::History, AlertChannel::Webhook];
        alerts
            .update_rule(
                mw_core::observability::DEFAULT_UPTIME_ENDPOINT_DOWN_ID,
                rule,
            )
            .unwrap();
        let alert_store = Arc::new(std::sync::RwLock::new(alerts));
        let evaluator = AlertEvaluator::new(
            alert_store.clone(),
            Arc::new(RwLock::new(ObservabilityStore::new())),
            AlertMetricSources {
                kill_switch: Arc::new(KillSwitchState::new(&Default::default())),
                health_history: Arc::new(RwLock::new(HealthHistory::new())),
                config_version: Arc::new(AtomicU64::new(0)),
                circuit_breaker_trip_count: Arc::new(AtomicU64::new(0)),
            },
            Arc::new(NotificationDispatcher::with_senders(vec![Box::new(
                OutcomeSender {
                    channel: AlertChannel::Webhook,
                    error: None,
                    attempts: attempts.clone(),
                },
            )])),
            Arc::new(std::sync::RwLock::new(vec![AlertChannel::Webhook])),
        );

        let fired = alert_store.write().unwrap().report_subject_state(
            &AlertMetricType::UptimeEndpointDown,
            "example-api",
            "down",
            1.0,
            "Uptime endpoint 'example-api' is down",
            1_700_000_000,
        );
        assert_eq!(fired.len(), 1);
        assert_eq!(
            fired[0].rule_id,
            mw_core::observability::DEFAULT_UPTIME_ENDPOINT_DOWN_ID
        );
        evaluator.run_cycle().await;
        tokio::time::timeout(Duration::from_secs(2), async {
            while attempts.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the uptime alert reaches its rule's Webhook channel");
        assert_eq!(attempts.load(Ordering::Relaxed), 1);
        // Delivered once: the queue is empty afterwards.
        assert!(
            alert_store
                .write()
                .unwrap()
                .take_pending_dispatch()
                .is_empty()
        );
    }

    // ---- Row 12: kill-switch source changes in the alert history ----

    fn unix_now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64
    }

    fn evaluator_with_kill_switch(
        dispatcher: NotificationDispatcher,
        webhook_toggled: bool,
    ) -> (
        AlertEvaluator,
        Arc<std::sync::RwLock<AlertStore>>,
        Arc<KillSwitchState>,
    ) {
        let mut store = AlertStore::new();
        if webhook_toggled {
            let mut stored = mw_core::observability::alerting::default_alert_rules()
                .into_iter()
                .find(|rule| rule.id == "default_kill_switch_activated")
                .unwrap();
            stored.channels.push(AlertChannel::Webhook);
            store.apply_config_rules(&[stored]);
        }
        let alert_store = Arc::new(std::sync::RwLock::new(store));
        let kill_switch = Arc::new(KillSwitchState::new(&Default::default()));
        let evaluator = AlertEvaluator::new(
            alert_store.clone(),
            Arc::new(RwLock::new(ObservabilityStore::new())),
            AlertMetricSources {
                kill_switch: kill_switch.clone(),
                health_history: Arc::new(RwLock::new(HealthHistory::new())),
                config_version: Arc::new(AtomicU64::new(0)),
                circuit_breaker_trip_count: Arc::new(AtomicU64::new(0)),
            },
            Arc::new(dispatcher),
            Arc::new(std::sync::RwLock::new(vec![AlertChannel::Webhook])),
        );
        (evaluator, alert_store, kill_switch)
    }

    /// The kill-switch rule's history, oldest first: (status, message, time).
    fn kill_switch_history(
        store: &Arc<std::sync::RwLock<AlertStore>>,
    ) -> Vec<(AlertStatus, String, i64)> {
        store
            .try_read()
            .expect("alert store")
            .get_history()
            .iter()
            .filter(|event| event.rule_id == "default_kill_switch_activated")
            .map(|event| (event.status, event.message.clone(), event.triggered_at))
            .collect()
    }

    fn kill_switch_open(store: &Arc<std::sync::RwLock<AlertStore>>) -> bool {
        kill_switch_history(store)
            .last()
            .is_some_and(|(status, _, _)| *status == AlertStatus::Firing)
    }

    #[tokio::test]
    async fn a_sentinel_activation_records_an_event_naming_the_source() {
        let (evaluator, store, kill_switch) =
            evaluator_with_kill_switch(NotificationDispatcher::empty(), false);
        let at = unix_now() - 30;
        kill_switch
            .set_source_at(mw_core::kill_switch::KillSwitchSource::Sentinel, true, at)
            .await;
        evaluator.run_cycle().await;
        let history = kill_switch_history(&store);
        assert_eq!(history.len(), 1, "{history:?}");
        assert_eq!(history[0].0, AlertStatus::Firing);
        assert!(
            history[0].1.ends_with(": source: sentinel on"),
            "{history:?}"
        );
        assert_eq!(history[0].2, at, "the event carries the change's own time");
        // Nothing changed since: the next cycle records nothing.
        evaluator.run_cycle().await;
        assert_eq!(kill_switch_history(&store).len(), 1);
    }

    #[tokio::test]
    async fn a_short_activation_between_passes_still_records_on_and_off() {
        use mw_core::kill_switch::KillSwitchSource::Dashboard;
        let (evaluator, store, kill_switch) =
            evaluator_with_kill_switch(NotificationDispatcher::empty(), false);
        let at = unix_now() - 60;
        kill_switch.set_source_at(Dashboard, true, at).await;
        kill_switch.set_source_at(Dashboard, false, at + 5).await;
        evaluator.run_cycle().await;
        let history = kill_switch_history(&store);
        assert_eq!(history.len(), 2, "{history:?}");
        assert_eq!(history[0].0, AlertStatus::Firing);
        assert!(history[0].1.ends_with(": source: dashboard on"));
        assert_eq!(history[1].0, AlertStatus::Resolved);
        assert!(history[1].1.ends_with(": source: dashboard off"));
        assert!(!kill_switch_open(&store));

        // Again inside the rule's 30-minute cooldown: still recorded, and the
        // alert shows open while the switch is on.
        kill_switch.set_source_at(Dashboard, true, at + 10).await;
        evaluator.run_cycle().await;
        let history = kill_switch_history(&store);
        assert_eq!(history.len(), 3, "{history:?}");
        assert!(history[2].1.ends_with(": source: dashboard on"));
        assert!(kill_switch_open(&store));
        kill_switch.set_source_at(Dashboard, false, at + 15).await;
        evaluator.run_cycle().await;
        let history = kill_switch_history(&store);
        assert_eq!(history.len(), 4, "{history:?}");
        assert!(history[3].1.ends_with(": source: dashboard off"));
        assert!(!kill_switch_open(&store));
    }

    #[tokio::test]
    async fn a_second_source_joining_is_recorded() {
        use mw_core::kill_switch::KillSwitchSource::{Config, Dashboard};
        let (evaluator, store, kill_switch) =
            evaluator_with_kill_switch(NotificationDispatcher::empty(), false);
        let at = unix_now() - 60;
        kill_switch.set_source_at(Config, true, at).await;
        evaluator.run_cycle().await;
        kill_switch.set_source_at(Dashboard, true, at + 5).await;
        evaluator.run_cycle().await;
        kill_switch.set_source_at(Config, false, at + 10).await;
        evaluator.run_cycle().await;
        let history = kill_switch_history(&store);
        let messages: Vec<&str> = history
            .iter()
            .map(|(_, message, _)| message.as_str())
            .collect();
        assert_eq!(history.len(), 3, "{messages:?}");
        assert!(messages[0].ends_with(": source: config on"));
        assert!(messages[1].ends_with(": source: dashboard on (also active: config)"));
        assert!(messages[2].ends_with(": source: config off (still active: dashboard)"));
        assert!(
            history
                .iter()
                .all(|(status, _, _)| *status == AlertStatus::Firing),
            "one source off while another stays on keeps the alert open: {history:?}"
        );
        assert!(kill_switch_open(&store));
    }

    #[tokio::test]
    async fn a_config_reload_on_and_off_gives_two_named_events() {
        let (evaluator, store, kill_switch) =
            evaluator_with_kill_switch(NotificationDispatcher::empty(), false);
        kill_switch.set_config_sources(true, false).await;
        kill_switch.set_config_sources(false, false).await;
        evaluator.run_cycle().await;
        let history = kill_switch_history(&store);
        assert_eq!(history.len(), 2, "{history:?}");
        assert_eq!(history[0].0, AlertStatus::Firing);
        assert!(history[0].1.ends_with(": source: config on"));
        assert_eq!(history[1].0, AlertStatus::Resolved);
        assert!(history[1].1.ends_with(": source: config off"));
    }

    #[tokio::test]
    async fn a_gap_beyond_the_log_is_reported_once() {
        use mw_core::kill_switch::KillSwitchSource::Dashboard;
        let (evaluator, store, kill_switch) =
            evaluator_with_kill_switch(NotificationDispatcher::empty(), false);
        let at = unix_now() - 600;
        for step in 0..70 {
            kill_switch
                .set_source_at(Dashboard, step % 2 == 0, at + step)
                .await;
        }
        evaluator.run_cycle().await;
        let history = kill_switch_history(&store);
        let gaps: Vec<&String> = history
            .iter()
            .map(|(_, message, _)| message)
            .filter(|message| message.contains("earlier source changes not shown"))
            .collect();
        assert_eq!(gaps.len(), 1, "{gaps:?}");
        assert!(gaps[0].contains("6 earlier source changes not shown"));
        assert_eq!(history.len(), 65, "one gap line plus the 64 kept changes");
        assert!(
            history[0].1.contains("not shown"),
            "the gap line comes first"
        );
        let times: Vec<i64> = history[1..].iter().map(|(_, _, at)| *at).collect();
        assert_eq!(times, (6..70).map(|step| at + step).collect::<Vec<_>>());
        // The last change turned the dashboard off.
        assert!(!kill_switch_open(&store));
    }

    #[tokio::test]
    async fn the_detail_holds_only_fixed_source_names() {
        use mw_core::kill_switch::KillSwitchSource;
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let marker_path = temp.path().join("PRIVATE-SENTINEL-MARKER.kill");
        let kill_switch = Arc::new(KillSwitchState::new(&mw_core::config::KillSwitchConfig {
            sentinel_path: marker_path.display().to_string(),
            ..Default::default()
        }));
        let alert_store = Arc::new(std::sync::RwLock::new(AlertStore::new()));
        let evaluator = AlertEvaluator::new(
            alert_store.clone(),
            Arc::new(RwLock::new(ObservabilityStore::new())),
            AlertMetricSources {
                kill_switch: kill_switch.clone(),
                health_history: Arc::new(RwLock::new(HealthHistory::new())),
                config_version: Arc::new(AtomicU64::new(0)),
                circuit_breaker_trip_count: Arc::new(AtomicU64::new(0)),
            },
            Arc::new(NotificationDispatcher::empty()),
            Arc::new(std::sync::RwLock::new(Vec::new())),
        );
        std::fs::write(&marker_path, "PRIVATE-PAYLOAD").unwrap();
        assert!(kill_switch.check_sentinel().await);
        kill_switch.set_config_sources(true, true).await;
        #[cfg(unix)]
        kill_switch.set_source(KillSwitchSource::Signal, true).await;
        #[cfg(windows)]
        kill_switch
            .set_source(KillSwitchSource::LocalControl, true)
            .await;
        kill_switch
            .set_source(KillSwitchSource::Dashboard, true)
            .await;
        kill_switch.set_config_sources(false, false).await;
        evaluator.run_cycle().await;
        let history = kill_switch_history(&alert_store);
        assert!(history.len() >= 5, "{history:?}");
        let allowed = [
            "source:",
            "config",
            "signal",
            "local_control",
            "sentinel",
            "dashboard",
            "on",
            "off",
            "(also",
            "(still",
            "active:",
        ];
        for (_, message, _) in &history {
            assert!(!message.contains("PRIVATE"), "{message}");
            let detail = &message[message.find("source:").expect(message)..];
            for word in detail.split_whitespace() {
                let word = word.trim_end_matches([',', ')']);
                assert!(
                    allowed.contains(&word),
                    "unexpected word {word:?} in {message}"
                );
            }
        }
    }

    #[tokio::test]
    async fn history_entries_never_dispatch_extra_notifications() {
        use mw_core::kill_switch::KillSwitchSource::{Config, Dashboard};
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let dispatcher = NotificationDispatcher::with_senders(vec![Box::new(OutcomeSender {
            channel: AlertChannel::Webhook,
            error: None,
            attempts: attempts.clone(),
        })]);
        let (evaluator, store, kill_switch) = evaluator_with_kill_switch(dispatcher, true);
        let at = unix_now() - 60;
        // On (fires), a second source joins, the first leaves, the switch goes
        // off (resolves), then on and off again inside the cooldown.
        kill_switch.set_source_at(Config, true, at).await;
        kill_switch.set_source_at(Dashboard, true, at + 1).await;
        kill_switch.set_source_at(Config, false, at + 2).await;
        kill_switch.set_source_at(Dashboard, false, at + 3).await;
        kill_switch.set_source_at(Dashboard, true, at + 4).await;
        kill_switch.set_source_at(Dashboard, false, at + 5).await;
        evaluator.run_cycle().await;
        assert_eq!(kill_switch_history(&store).len(), 6);
        tokio::time::timeout(Duration::from_secs(2), async {
            while attempts.load(Ordering::Relaxed) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the firing and the resolve are delivered");
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            attempts.load(Ordering::Relaxed),
            2,
            "only the switch's first firing and its resolve are notified"
        );
    }

    #[tokio::test]
    async fn a_source_joining_after_the_cooldown_sends_no_second_notification() {
        use mw_core::kill_switch::KillSwitchSource::{Config, Dashboard};
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let dispatcher = NotificationDispatcher::with_senders(vec![Box::new(OutcomeSender {
            channel: AlertChannel::Webhook,
            error: None,
            attempts: attempts.clone(),
        })]);
        let (evaluator, store, kill_switch) = evaluator_with_kill_switch(dispatcher, true);
        let at = unix_now() - 4_000;
        kill_switch.set_source_at(Config, true, at).await;
        evaluator.run_cycle().await;
        // Past the rule's 30-minute cooldown, a second source joins while the
        // switch stays on: recorded, but it is not a new aggregate firing.
        kill_switch.set_source_at(Dashboard, true, at + 3_900).await;
        evaluator.run_cycle().await;
        let history = kill_switch_history(&store);
        assert_eq!(history.len(), 2, "{history:?}");
        assert!(
            history[1]
                .1
                .ends_with(": source: dashboard on (also active: config)")
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while attempts.load(Ordering::Relaxed) < 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the first firing is delivered");
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        assert_eq!(attempts.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn dispatch_concurrency_is_bounded_by_semaphore() {
        let alert_store = Arc::new(std::sync::RwLock::new(AlertStore::new()));
        let obs_store = Arc::new(RwLock::new(ObservabilityStore::new()));
        let evaluator = AlertEvaluator::new(
            alert_store,
            obs_store,
            AlertMetricSources {
                kill_switch: Arc::new(KillSwitchState::new(&Default::default())),
                health_history: Arc::new(RwLock::new(HealthHistory::new())),
                config_version: Arc::new(AtomicU64::new(0)),
                circuit_breaker_trip_count: Arc::new(AtomicU64::new(0)),
            },
            Arc::new(NotificationDispatcher::empty()),
            Arc::new(std::sync::RwLock::new(vec![AlertChannel::Webhook])),
        );
        // Saturate all dispatch permits and verify overflow returns immediately.
        let held: Vec<_> = (0..MAX_CONCURRENT_ALERT_DISPATCHES)
            .map(|_| evaluator.dispatch_sem.clone().try_acquire_owned().unwrap())
            .collect();
        assert_eq!(evaluator.dispatch_sem.available_permits(), 0);
        evaluator.dispatch_event_with_channels(
            AlertEvent {
                id: "overflow-1".into(),
                rule_id: "r1".into(),
                rule_name: "r1".into(),
                metric_type: AlertMetricType::BlockRate,
                metric_value: 1.0,
                threshold: 0.5,
                comparison: "GreaterThan".into(),
                triggered_at: 1,
                resolved_at: None,
                status: AlertStatus::Firing,
                message: "overflow".into(),
                subject: None,
            },
            vec![AlertChannel::Webhook],
        );
        assert_eq!(evaluator.dispatch_sem.available_permits(), 0);
        drop(held);
        assert_eq!(
            evaluator.dispatch_sem.available_permits(),
            MAX_CONCURRENT_ALERT_DISPATCHES
        );
    }
}
