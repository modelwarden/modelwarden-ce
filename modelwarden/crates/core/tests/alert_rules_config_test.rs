use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use mw_core::{
    config::{ModelWardenConfig, validate_config},
    observability::{AlertMetricType, AlertStore, default_alert_rules},
};

#[test]
fn authored_rules_survive_revocation_while_evaluation_returns_to_defaults() {
    let mut store = AlertStore::new();
    let mut custom = default_alert_rules()[0].clone();
    custom.id = "authored-rule".into();
    custom.metric_type = AlertMetricType::TotalCalls;
    custom.threshold = 1.0;
    custom.cooldown_seconds = 0;
    let mut overridden_default = default_alert_rules()[0].clone();
    overridden_default.threshold = 0.9;
    store.apply_config_rules(&[custom.clone(), overridden_default]);
    let allowed = Arc::new(AtomicBool::new(true));
    let policy = allowed.clone();
    store.set_authored_rules_policy(Arc::new(move || policy.load(Ordering::SeqCst)));
    assert!(
        store
            .evaluate_rule_metric(&custom.id, &AlertMetricType::TotalCalls, 2.0, 1000)
            .is_some()
    );
    allowed.store(false, Ordering::SeqCst);
    assert_eq!(store.get_rules().len(), default_alert_rules().len());
    assert_eq!(store.get_rules()[0].threshold, 0.5);
    assert!(
        store
            .evaluate_rule_metric(&custom.id, &AlertMetricType::TotalCalls, 2.0, 1001)
            .is_none()
    );
    allowed.store(true, Ordering::SeqCst);
    assert_eq!(store.get_rules()[0].threshold, 0.9);
    assert!(store.get_rules().iter().any(|rule| rule.id == custom.id));
    assert_eq!(store.get_history().len(), 1);
    store.apply_config_rules(&[]);
    assert_eq!(store.get_rules().len(), default_alert_rules().len());
    assert_eq!(
        store.get_history().len(),
        1,
        "config reload preserves history"
    );
}

#[test]
fn config_rules_validate_builtin_zero_windows_and_reject_duplicates_or_unbounded_values() {
    let mut config = ModelWardenConfig::default_valid();
    config.alerting.rules = default_alert_rules();
    assert!(validate_config(&config).is_ok());
    config.alerting.rules.push(config.alerting.rules[0].clone());
    assert!(
        validate_config(&config)
            .unwrap_err()
            .to_string()
            .contains("duplicated")
    );
    config.alerting.rules.pop();
    config.alerting.rules[0].cooldown_seconds = 86401;
    assert!(
        validate_config(&config)
            .unwrap_err()
            .to_string()
            .contains("cooldown_seconds")
    );
    config.alerting.rules[0].cooldown_seconds = 60;
    config.alerting.rules[0].evaluation_window_seconds = u64::MAX;
    assert!(
        validate_config(&config)
            .unwrap_err()
            .to_string()
            .contains("evaluation_window_seconds")
    );
}
