//! Subject alerts (cron jobs, uptime endpoints) go through their alert rules
//! (reviewer's DS4 review, 2026-10-18): the rule's switch, threshold, cooldown per
//! subject and id apply. Monitors report every subject's state on every cycle;
//! a subject alerts once per state, again when its state changes, and resolves
//! once (Bulwark's cron-r1 C3).
use mw_core::observability::{
    AlertEvent, AlertMetricType, AlertStatus, AlertStore, DEFAULT_CRON_JOB_ALERT_ID,
    DEFAULT_UPTIME_ENDPOINT_DOWN_ID, DEFAULT_UPTIME_PERCENTAGE_LOW_ID,
};

const NOW: i64 = 1_700_000_000;

fn endpoint(store: &mut AlertStore, endpoint: &str, down: bool, now: i64) -> Vec<AlertEvent> {
    let message = if down {
        format!("Uptime endpoint '{endpoint}' is down")
    } else {
        format!("Uptime endpoint '{endpoint}' is up again")
    };
    store.report_subject_state(
        &AlertMetricType::UptimeEndpointDown,
        endpoint,
        "down",
        if down { 1.0 } else { 0.0 },
        &message,
        now,
    )
}

fn cron(store: &mut AlertStore, job: &str, state: &str, now: i64) -> Vec<AlertEvent> {
    let value = if state == "healthy" { 0.0 } else { 1.0 };
    let message = format!("Cron job '{job}' {state}");
    store.report_subject_state(
        &AlertMetricType::CronJobAlert,
        job,
        state,
        value,
        &message,
        now,
    )
}

#[test]
fn a_subject_alerts_once_per_state_and_resolves_once() {
    let mut store = AlertStore::new();
    let fired = endpoint(&mut store, "api-a", true, NOW);
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].status, AlertStatus::Firing);
    assert_eq!(fired[0].rule_id, DEFAULT_UPTIME_ENDPOINT_DOWN_ID);
    assert_eq!(fired[0].subject.as_deref(), Some("api-a"));
    // Still down on every later cycle: nothing more.
    for cycle in 1..=20 {
        assert!(endpoint(&mut store, "api-a", true, NOW + cycle * 30).is_empty());
    }
    let resolved = endpoint(&mut store, "api-a", false, NOW + 700);
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].status, AlertStatus::Resolved);
    assert_eq!(resolved[0].resolved_at, Some(NOW + 700));
    assert!(resolved[0].message.contains("up again"));
    assert!(endpoint(&mut store, "api-a", false, NOW + 730).is_empty());

    let delivered = store.take_pending_dispatch();
    assert_eq!(delivered.len(), 2, "one alert and one Resolved");
    assert!(store.take_pending_dispatch().is_empty(), "delivered once");
    assert_eq!(store.get_owned_history().len(), 2, "recorded in history");
}

#[test]
fn each_subject_has_its_own_state_and_cooldown() {
    let mut store = AlertStore::new();
    assert_eq!(endpoint(&mut store, "api-a", true, NOW).len(), 1);
    // Another endpoint going down at once still alerts.
    assert_eq!(endpoint(&mut store, "api-b", true, NOW).len(), 1);
    // api-a flaps: it resolves, and going down again inside the rule's 600 s
    // cooldown does not page again until the cooldown has passed.
    assert_eq!(endpoint(&mut store, "api-a", false, NOW + 60).len(), 1);
    assert!(endpoint(&mut store, "api-a", true, NOW + 90).is_empty());
    assert!(endpoint(&mut store, "api-a", true, NOW + 599).is_empty());
    assert_eq!(endpoint(&mut store, "api-a", true, NOW + 600).len(), 1);
    // api-b stayed down throughout and resolves on its own.
    let resolved = endpoint(&mut store, "api-b", false, NOW + 610);
    assert_eq!(resolved[0].subject.as_deref(), Some("api-b"));
}

#[test]
fn a_state_change_while_alerting_alerts_at_once() {
    let mut store = AlertStore::new();
    assert_eq!(cron(&mut store, "nightly-backup", "delayed", NOW).len(), 1);
    // Delayed to missed, well inside the cron rule's 300 s cooldown.
    let missed = cron(&mut store, "nightly-backup", "missed", NOW + 60);
    assert_eq!(missed.len(), 1);
    assert_eq!(missed[0].message, "Cron job 'nightly-backup' missed");
    assert!(cron(&mut store, "nightly-backup", "missed", NOW + 120).is_empty());
    let resolved = cron(&mut store, "nightly-backup", "healthy", NOW + 180);
    assert_eq!(resolved[0].status, AlertStatus::Resolved);
    assert_eq!(resolved[0].rule_id, DEFAULT_CRON_JOB_ALERT_ID);
    // The Alerts page's per-rule History link filters on this id.
    assert_eq!(resolved[0].rule_name, "Cron Job Alert");
}

#[test]
fn the_rule_threshold_decides_whether_uptime_is_low_and_when_it_recovers() {
    let mut store = AlertStore::new();
    let mut low = |pct: f64, now: i64| {
        store.report_subject_state(
            &AlertMetricType::UptimePercentageLow,
            "api",
            "low",
            pct,
            &format!("Uptime for endpoint 'api' is {:.1}%", pct * 100.0),
            now,
        )
    };
    // Built-in threshold: below 80 %.
    assert!(low(0.95, NOW).is_empty());
    let fired = low(0.62, NOW + 30);
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].rule_id, DEFAULT_UPTIME_PERCENTAGE_LOW_ID);
    assert_eq!(fired[0].threshold, 0.8);
    // Still low, even lower: the same state sends nothing.
    assert!(low(0.55, NOW + 60).is_empty());
    let resolved = low(0.81, NOW + 90);
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].status, AlertStatus::Resolved);
}

#[test]
fn a_switched_off_rule_records_and_delivers_nothing_and_forgets_its_subjects() {
    let mut store = AlertStore::new();
    assert_eq!(cron(&mut store, "nightly-backup", "missed", NOW).len(), 1);
    store.take_pending_dispatch();
    let mut rule = store
        .get_rules()
        .iter()
        .find(|rule| rule.id == DEFAULT_CRON_JOB_ALERT_ID)
        .unwrap()
        .clone();
    rule.enabled = false;
    store
        .update_rule(DEFAULT_CRON_JOB_ALERT_ID, rule.clone())
        .unwrap();
    let history = store.get_owned_history().len();
    assert!(cron(&mut store, "health-probe", "missed", NOW + 10).is_empty());
    // Its open alert is forgotten without a Resolved through the switched-off rule.
    assert!(cron(&mut store, "nightly-backup", "healthy", NOW + 20).is_empty());
    assert_eq!(store.get_owned_history().len(), history);
    assert!(store.take_pending_dispatch().is_empty());

    // Switched on again later, a job that is late then alerts afresh.
    rule.enabled = true;
    store.update_rule(DEFAULT_CRON_JOB_ALERT_ID, rule).unwrap();
    assert_eq!(
        cron(&mut store, "nightly-backup", "missed", NOW + 400).len(),
        1
    );
}
