use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use mw_core::config::KillSwitchConfig;
use mw_core::health_history::HealthHistory;
use mw_core::kill_switch::{KillSwitchSource, KillSwitchState};
use mw_core::notifications::NotificationDispatcher;
use mw_core::observability::{
    AlertChannel, AlertEvent, AlertMetricType, AlertStatus, AlertStore, ObservabilityStore,
};
use mw_core::types::AuditEvent;
use mw_proxy::alert_evaluator::{AlertEvaluator, AlertMetricSources};
use tokio::sync::RwLock;
use uuid::Uuid;

fn make_event(provider: &str, action: &str) -> AuditEvent {
    use chrono::Utc;
    AuditEvent {
        allocation_id: None,
        allocation_displaced_flag_reason: None,
        allocation_observation_status: None,
        timestamp: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        event_id: Uuid::new_v4(),
        session_id: "test-session".to_string(),
        trace_id: None,
        provider: provider.to_string(),
        model: "test-model".to_string(),
        tool_name: "bash".to_string(),
        tool_args_redacted: serde_json::json!({}),
        heuristic_result: "none".to_string(),
        judge_result: None,
        chain_result: None,
        final_action: action.to_string(),
        risk_level: "low".to_string(),
        latency_ms: 0,
        judge_reasoning: None,
        judge_concerns: None,
        judge_suggestions: None,
        wire_format: String::new(),
        upstream_provider_name: String::new(),
        upstream_provider_endpoint: String::new(),
        upstream_model: String::new(),
        route_model: String::new(),
        judge_provider_name: None,
        judge_model: None,
        judge_endpoint: None,
        judge_attempt_count: 0,
        judge_latency_ms: None,
        judge_timeout_ms: None,
        judge_provider_count: None,
        decision_source: String::new(),
        judge_routing_reason: None,
        judge_skip_reason: None,
        ..Default::default()
    }
}

fn setup_kill_switch(active: bool) -> (Arc<KillSwitchState>, tempfile::TempDir) {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let sentinel_path = directory.path().join("modelwarden.kill");
    let ks = KillSwitchState::new(&KillSwitchConfig {
        enabled: true,
        active,
        sentinel_path: sentinel_path.to_string_lossy().into_owned(),
        poll_interval_ms: 60000,
    });
    (Arc::new(ks), directory)
}

fn build_evaluator(
    observability_store: Arc<tokio::sync::RwLock<ObservabilityStore>>,
    alert_store: Arc<std::sync::RwLock<AlertStore>>,
    kill_switch: Arc<KillSwitchState>,
) -> AlertEvaluator {
    AlertEvaluator::new(
        alert_store,
        observability_store,
        AlertMetricSources {
            kill_switch,
            health_history: Arc::new(RwLock::new(HealthHistory::new())),
            config_version: Arc::new(AtomicU64::new(0)),
            circuit_breaker_trip_count: Arc::new(AtomicU64::new(0)),
        },
        Arc::new(NotificationDispatcher::empty()),
        Arc::new(std::sync::RwLock::new(vec![
            AlertChannel::Email,
            AlertChannel::Webhook,
        ])),
    )
}

fn firing_events(alert_store: &std::sync::RwLock<AlertStore>) -> Vec<AlertEvent> {
    let guard = alert_store.read().unwrap();
    guard
        .get_history()
        .into_iter()
        .filter(|e| e.status == AlertStatus::Firing)
        .cloned()
        .collect()
}

fn resolved_events(alert_store: &std::sync::RwLock<AlertStore>) -> Vec<AlertEvent> {
    let guard = alert_store.read().unwrap();
    guard
        .get_history()
        .into_iter()
        .filter(|e| e.status == AlertStatus::Resolved)
        .cloned()
        .collect()
}

fn all_events(alert_store: &std::sync::RwLock<AlertStore>) -> Vec<AlertEvent> {
    let guard = alert_store.read().unwrap();
    guard.get_history().into_iter().cloned().collect()
}

#[tokio::test]
async fn test_alert_evaluator_fires_on_high_block_rate() {
    let obs_store = Arc::new(tokio::sync::RwLock::new(ObservabilityStore::new()));
    let alert_store = Arc::new(std::sync::RwLock::new(AlertStore::new()));

    {
        let mut store = obs_store.write().await;
        store.ingest_audit_event(&make_event("openai", "deny"));
    }

    let (ks, _sentinel_dir) = setup_kill_switch(false);
    let evaluator = build_evaluator(obs_store.clone(), alert_store.clone(), ks);
    evaluator.run_cycle().await;

    let firing = firing_events(&alert_store);
    assert!(!firing.is_empty(), "Expected at least one firing event");

    let first = &firing[0];
    let expected_block_rate = 1.0;
    assert!(
        (first.metric_value - expected_block_rate).abs() < 0.01,
        "Expected block rate ~{:.2}, got {:.2}",
        expected_block_rate,
        first.metric_value
    );
}

#[tokio::test]
async fn test_alert_evaluator_resolves_after_rate_drops() {
    let obs_store = Arc::new(tokio::sync::RwLock::new(ObservabilityStore::new()));
    let alert_store = Arc::new(std::sync::RwLock::new(AlertStore::new()));

    {
        let mut store = obs_store.write().await;
        store.ingest_audit_event(&make_event("openai", "deny"));
    }

    let (ks, _sentinel_dir) = setup_kill_switch(false);
    let evaluator = build_evaluator(obs_store.clone(), alert_store.clone(), ks.clone());

    evaluator.run_cycle().await;

    {
        let mut store = obs_store.write().await;
        // Built-in default_high_block_rate threshold is > 0.5; adding two allows
        // drops the block rate to 1/3 (~0.33), triggering resolution.
        store.ingest_audit_event(&make_event("openai", "allow"));
        store.ingest_audit_event(&make_event("openai", "allow"));
    }

    evaluator.run_cycle().await;

    let resolved = resolved_events(&alert_store);
    assert!(
        !resolved.is_empty(),
        "Expected a resolved event after rate drops"
    );

    let firing = firing_events(&alert_store);
    assert!(!firing.is_empty(), "Expected at least one firing event");
}

#[tokio::test]
async fn test_alert_evaluator_kill_switch_transition() {
    let obs_store = Arc::new(tokio::sync::RwLock::new(ObservabilityStore::new()));
    let alert_store = Arc::new(std::sync::RwLock::new(AlertStore::new()));

    let (ks, _sentinel_dir) = setup_kill_switch(false);
    let evaluator = build_evaluator(obs_store.clone(), alert_store.clone(), ks.clone());

    evaluator.run_cycle().await;

    ks.set_source(KillSwitchSource::Dashboard, true).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    evaluator.run_cycle().await;

    let firing = firing_events(&alert_store);
    let ks_firing: Vec<_> = firing
        .iter()
        .filter(|e| e.metric_type == AlertMetricType::KillSwitchActivated)
        .collect();

    assert!(
        !ks_firing.is_empty(),
        "Expected firing event on kill switch activation"
    );

    ks.set_source(KillSwitchSource::Dashboard, false).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    evaluator.run_cycle().await;

    let resolved = resolved_events(&alert_store);
    let ks_resolved: Vec<_> = resolved
        .iter()
        .filter(|e| e.metric_type == AlertMetricType::KillSwitchActivated)
        .collect();

    assert!(
        !ks_resolved.is_empty(),
        "Expected resolved event on kill switch deactivation"
    );

    evaluator.run_cycle().await;

    let all = all_events(&alert_store);
    let ks_events: Vec<_> = all
        .iter()
        .filter(|e| e.metric_type == AlertMetricType::KillSwitchActivated)
        .collect();
    assert_eq!(
        ks_events.len(),
        2,
        "Expected exactly 2 kill switch events (firing + resolved)"
    );
}

#[tokio::test]
async fn test_alert_evaluator_empty_store_no_false_positives() {
    let obs_store = Arc::new(tokio::sync::RwLock::new(ObservabilityStore::new()));
    let alert_store = Arc::new(std::sync::RwLock::new(AlertStore::new()));

    let (ks, _sentinel_dir) = setup_kill_switch(false);
    let evaluator = build_evaluator(obs_store.clone(), alert_store.clone(), ks);
    evaluator.run_cycle().await;

    let events = all_events(&alert_store);
    assert!(
        events.is_empty(),
        "Expected no alert events from empty store"
    );
}

#[tokio::test]
async fn test_alert_evaluator_cooldown_suppresses_repeated_firing() {
    let obs_store = Arc::new(tokio::sync::RwLock::new(ObservabilityStore::new()));
    let alert_store = Arc::new(std::sync::RwLock::new(AlertStore::new()));

    {
        let mut store = obs_store.write().await;
        store.ingest_audit_event(&make_event("openai", "deny"));
    }

    let (ks, _sentinel_dir) = setup_kill_switch(false);
    let evaluator = build_evaluator(obs_store.clone(), alert_store.clone(), ks);

    evaluator.run_cycle().await;

    let events = all_events(&alert_store);
    assert_eq!(events.len(), 1, "First cycle should fire");

    evaluator.run_cycle().await;

    let events = all_events(&alert_store);
    assert_eq!(events.len(), 1, "Cooldown should suppress second firing");
}

#[tokio::test]
async fn evaluator_dispatches_only_selected_builtin_channels() {
    use mw_core::notifications::{NotificationError, NotificationSender};
    struct CaptureSender {
        kind: AlertChannel,
        output: tokio::sync::mpsc::UnboundedSender<AlertChannel>,
    }
    #[async_trait::async_trait]
    impl NotificationSender for CaptureSender {
        fn channel_kind(&self) -> AlertChannel {
            self.kind
        }
        fn name(&self) -> &str {
            "synthetic-sender"
        }
        async fn send(&self, _: &AlertEvent) -> Result<(), NotificationError> {
            self.output.send(self.kind).unwrap();
            Ok(())
        }
    }
    let (output, mut received) = tokio::sync::mpsc::unbounded_channel();
    let dispatcher = NotificationDispatcher::with_senders(
        [AlertChannel::Email, AlertChannel::Webhook]
            .into_iter()
            .map(|kind| {
                Box::new(CaptureSender {
                    kind,
                    output: output.clone(),
                }) as Box<dyn NotificationSender>
            })
            .collect(),
    );
    let store = Arc::new(std::sync::RwLock::new(AlertStore::new()));
    {
        let mut alert_store = store.write().unwrap();
        let mut block_rule = alert_store
            .get_rules()
            .iter()
            .find(|rule| rule.metric_type == AlertMetricType::BlockRate)
            .cloned()
            .expect("built-in block rate rule");
        block_rule.channels = vec![AlertChannel::Webhook];
        alert_store.apply_config_rules(&[block_rule]);
    }
    let obs = Arc::new(RwLock::new(ObservabilityStore::new()));
    obs.write()
        .await
        .ingest_audit_event(&make_event("fixture", "deny"));
    let (ks, _sentinel_dir) = setup_kill_switch(false);
    let evaluator = AlertEvaluator::new(
        store.clone(),
        obs,
        AlertMetricSources {
            kill_switch: ks.clone(),
            health_history: Arc::new(RwLock::new(HealthHistory::new())),
            config_version: Arc::new(AtomicU64::new(0)),
            circuit_breaker_trip_count: Arc::new(AtomicU64::new(0)),
        },
        Arc::new(dispatcher),
        Arc::new(std::sync::RwLock::new(vec![
            AlertChannel::Email,
            AlertChannel::Webhook,
        ])),
    );
    evaluator.run_cycle().await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), received.recv())
            .await
            .unwrap(),
        Some(AlertChannel::Webhook)
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), received.recv())
            .await
            .is_err(),
        "Unselected Email must not be dispatched"
    );

    // Built-in kill-switch rule defaults to History + Log only (no external channels).
    ks.set_source(KillSwitchSource::Dashboard, true).await;
    evaluator.run_cycle().await;
    assert!(
        firing_events(&store)
            .iter()
            .any(|event| event.metric_type == AlertMetricType::KillSwitchActivated)
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), received.recv())
            .await
            .is_err(),
        "History/log-only alerts must not invoke external senders"
    );
}
